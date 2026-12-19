# Benchmarks

This directory contains self-contained, zero-harness (`harness = false`) benchmarks for `baid64`:

| Target | Source | Scope |
| :--- | :--- | :--- |
| `baid64` | [`benches/baid64.rs`](./baid64.rs) | Standalone `crate::baid64` benchmarks: raw `ENGINE` slices, HRI-keyed SHA-256 + mnemonic `WordTriple` initialization, `DisplayBaid64` / `Baid64Display` formatting flags, `FromBaid64Str` parsing, `alloc` helpers, and `amplify_io` streaming. |
| `base64` | [`benches/base64.rs`](./base64.rs) | Head-to-head comparison of `crate::base64` against the standalone [`::base64`](https://crates.io/crates/base64) (`0.23.1`) crate across RFC 4648 slice, custom-alphabet, `Display`, `alloc`, and streaming I/O APIs. |
| — | [`benches/common/mod.rs`](./common/mod.rs) | Shared CLI filter, calibration, warmup, and median / MAD (`±%`) statistics harness. |

---

## Running Benchmarks

```bash
# Run both benchmark suites with all features (alloc + std + amplify_io)
cargo bench --locked --all-features

# Run an individual suite
cargo bench --bench baid64 --locked --all-features
cargo bench --bench base64 --locked --all-features

# Filter benchmark rows by operation or payload size substring
cargo bench --bench baid64 --locked --all-features -- "32 B"
cargo bench --bench base64 --locked --all-features -- "encode_slice"

# Run no_std / no-alloc core benchmarks only
cargo bench --locked --no-default-features

# Run fast byte-for-byte parity & round-trip smoke checks (also Miri-safe)
cargo test --benches --locked --all-features
```

### Reference Environment & Methodology

- **Hardware / OS**: Apple M3 Max (`aarch64-apple-darwin`)
- **Toolchain**: `rustc 1.100.1` (`edition = "2024"`, `bench` profile: `opt-level = 3`)
- **Crates**:
  - `baid64` `0.5.0` (`#![forbid(unsafe_code)]`, `#![no_std]` core, `const fn` codecs, `--all-features`)
  - `::base64` `0.23.1` (default features: `std`, `alloc`, `simd-unsafe`)
- **Methodology**: Every benchmark asserts output / round-trip equivalence first, calibrates loop iterations to ~`3 ms` per sample, performs `2` warmup passes, and records the **median** latency, payload throughput (`MiB/s` of raw unencoded bytes), and **median absolute deviation** (`MAD %`) across `25` samples using `std::hint::black_box`.

---

## 1. `crate::baid64` vs `crate::base64`

### Architectural Relationship

`crate::baid64` builds typed, human-verifiable fixed-size identifiers on top of `crate::base64`:

- **Zero-cost raw codec layer**: `crate::baid64::ENGINE` is defined at compile time as `crate::base64::Engine::new(ALPHABET, Padding::Unpadded)` over the URI- and chunking-safe alphabet `A-Za-z0-9_~`. Raw slice encoding and decoding have **identical (`~1.00x`)** performance to `crate::base64`.
- **Typed identifier layer (`DisplayBaid64` / `Baid64Display` / `FromBaid64Str`)**: Adds domain-separated integrity and human-readability features specified in [`doc/RFC.md`](../doc/RFC.md):
  1. **HRI-keyed double SHA-256 checksum**: `SHA-256(SHA-256(ASCII(HRI)) || payload)[0..4]` computed via pure-Rust `cypherhash`.
  2. **Mnemonic checksum (`WordTriple`)**: Bijective `24`-bit (`3 × 11`-bit / `1626`-word dictionary) `word-word-word` encoding and lookup (`#mnemonic` suffix).
  3. **Structural formatting & hardened parsing**: `<hri>:` prefixing, `(8, 7)` hyphen chunking, strict `%x21-7E` printable-ASCII validation, canonical trailing-bit verification, and byte-accurate error offsets.

### 1.1. Raw Slice Codec Parity (`crate::baid64::ENGINE` vs `crate::base64::Engine`)

| Operation | Payload | `crate::baid64::ENGINE` | `crate::base64::Engine` | Ratio (`baid64 / base64`) |
| :--- | ---: | ---: | ---: | ---: |
| `encode_slice` | `16 B` | `12.26 ns` (`1245.0 MiB/s`) | `13.00 ns` (`1173.8 MiB/s`, `STD`) | `0.94x` |
| `decode_slice` | `16 B` | `12.24 ns` (`1246.6 MiB/s`) | `12.56 ns` (`1215.0 MiB/s`, `STD`) | `0.97x` |
| `encode_slice` (unpadded) | `32 B` | `21.56 ns` (`1415.8 MiB/s`) | `21.53 ns` (`1417.2 MiB/s`, `URL_NO_PAD`) | `1.00x` |
| `decode_slice` (unpadded) | `32 B` | `21.20 ns` (`1439.6 MiB/s`) | `20.96 ns` (`1455.9 MiB/s`, `URL_NO_PAD`) | `1.01x` |
| `encode_slice` (`32 B + 4 B` crc) | `36 B` | `21.41 ns` (`1603.4 MiB/s`) | `21.33 ns` (`1609.3 MiB/s`, `STD`) | `1.00x` |
| `decode_slice` (`32 B + 4 B` crc) | `36 B` | `23.58 ns` (`1455.8 MiB/s`) | `23.66 ns` (`1451.0 MiB/s`, `STD`) | `1.00x` |
| `encode_slice` (unpadded) | `64 B` | `37.05 ns` (`1647.3 MiB/s`) | `37.04 ns` (`1647.9 MiB/s`, `URL_NO_PAD`) | `1.00x` |
| `decode_slice` (unpadded) | `64 B` | `40.58 ns` (`1504.2 MiB/s`) | `39.23 ns` (`1555.7 MiB/s`, `URL_NO_PAD`) | `1.03x` |
| `encode_slice` | `256 B` | `132.42 ns` (`1843.7 MiB/s`) | `132.15 ns` (`1847.4 MiB/s`, `STD`) | `1.00x` |
| `decode_slice` | `256 B` | `154.19 ns` (`1583.4 MiB/s`) | `153.64 ns` (`1589.0 MiB/s`, `STD`) | `1.00x` |

*(At `16 B`, `ENGINE` emits `22` unpadded characters vs `24` padded characters in `Engine::STANDARD`, accounting for the slight `0.94x` difference.)*

### 1.2. Typed Identifier Operations vs Raw `crate::base64` (`32 B` Canonical ID & `256 B`)

| Layer | `crate::baid64` Operation | Payload | `crate::baid64` | `crate::base64` Baseline | Ratio |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Checksum init** | `baid64_mnemonic` (`SHA-256×2` + `WordTriple`) | `16 B` | `301.68 ns` (`3.31 Mop/s`) | — | — |
| **Checksum init** | `display_baid64` (`Baid64Display` init) | `32 B` | `457.87 ns` (`2.18 Mop/s`) | — | — |
| **Checksum init** | `display_baid64` (`Baid64Display` init) | `64 B` | `449.49 ns` (`2.22 Mop/s`) | — | — |
| **Cached `Display`** | `Baid64Display::fmt {:-#}` (chunked body) | `32 B` | `85.70 ns` (`11.67 Mop/s`) | `37.69 ns` (`base64::display`) | `2.27x` |
| **Cached `Display`** | `Baid64Display::fmt {:#}` (`hri:` + chunked) | `32 B` | `91.37 ns` (`10.94 Mop/s`) | `37.69 ns` (`base64::display`) | `2.42x` |
| **Cached `Display`** | `Baid64Display::fmt {:-}` (chunked + `#mnemo`) | `32 B` | `99.17 ns` (`10.08 Mop/s`) | `37.69 ns` (`base64::display`) | `2.63x` |
| **Cached `Display`** | `Baid64Display::fmt {}` (`hri:` + chunked + `#mnemo`) | `32 B` | `104.84 ns` (`9.54 Mop/s`) | `37.69 ns` (`base64::display`) | `2.78x` |
| **One-shot `Display`** | `fmt_baid64` (plain) | `32 B` | `498.57 ns` (`2.01 Mop/s`) | `37.69 ns` (`base64::display`) | `13.23x` |
| **One-shot `Display`** | `fmt_baid64` (`hri` + chunk + embedded crc) | `32 B` | `561.57 ns` (`1.78 Mop/s`) | `37.69 ns` (`base64::display`) | `14.90x` |
| **One-shot `Display`** | `fmt_baid64` (`hri` + chunk + `#mnemonic`) | `32 B` | `569.77 ns` (`1.76 Mop/s`) | `37.69 ns` (`base64::display`) | `15.12x` |
| **One-shot `Display`** | `fmt_baid64` (`hri` + chunk + `#mnemonic`) | `256 B` | `1503.69 ns` (`0.67 Mop/s`) | `158.53 ns` (`base64::display`) | `9.49x` |
| **`alloc` `String`** | `to_baid64_string` (plain) | `32 B` | `540.02 ns` (`1.85 Mop/s`) | `40.86 ns` (`encode_url`) | `13.22x` |
| **`alloc` `String`** | `to_baid64_string` (`hri` + chunk + embedded crc) | `32 B` | `656.06 ns` (`1.52 Mop/s`) | `40.86 ns` (`encode_url`) | `16.06x` |
| **`alloc` `String`** | `to_baid64_string` (`hri` + chunk + `#mnemonic`) | `32 B` | `696.20 ns` (`1.44 Mop/s`) | `40.86 ns` (`encode_url`) | `17.04x` |
| **Parse / Decode** | `from_baid64_str` (plain, stack `[u8; 32]`) | `32 B` | `596.32 ns` (`1.68 Mop/s`) | `20.96 ns` (`decode_slice`) / `32.61 ns` (`decode_url`) | `28.45x` / `18.29x` |
| **Parse / Decode** | `from_baid64_str` (`hri` + chunk + embedded crc) | `32 B` | `640.49 ns` (`1.56 Mop/s`) | `20.96 ns` (`decode_slice`) / `32.61 ns` (`decode_url`) | `30.56x` / `19.64x` |
| **Parse / Decode** | `from_baid64_str` (`hri` + chunk + `#mnemonic`) | `32 B` | `765.23 ns` (`1.31 Mop/s`) | `20.96 ns` (`decode_slice`) / `32.61 ns` (`decode_url`) | `36.51x` / `23.47x` |
| **Parse / Decode** | `from_baid64_str` (`hri` + chunk + `#mnemonic`) | `256 B` | `2471.50 ns` (`0.40 Mop/s`) | `153.64 ns` (`decode_slice`) / `164.90 ns` (`decode_url`) | `16.09x` / `14.99x` |
| **Streaming `Write`** | `write_baid64` (plain) | `32 B` | `489.33 ns` (`2.04 Mop/s`) | `31.07 ns` (`Engine::encode_to`) | `15.75x` |
| **Streaming `Write`** | `write_baid64` (`hri` + chunk + `#mnemonic`) | `32 B` | `590.96 ns` (`1.69 Mop/s`) | `31.07 ns` (`Engine::encode_to`) | `19.02x` |
| **Streaming `Read`** | `from_baid64_reader` (plain) | `32 B` | `759.44 ns` (`1.32 Mop/s`) | `75.96 ns` (`Engine::decode_reader`) | `10.00x` |
| **Streaming `Read`** | `from_baid64_reader` (`hri` + chunk + `#mnemonic`) | `32 B` | `993.77 ns` (`1.01 Mop/s`) | `75.96 ns` (`Engine::decode_reader`) | `13.08x` |

### Key Takeaways (`crate::baid64` vs `crate::base64`)

1. **Keyed double SHA-256 accounts for ~80–85% of one-shot `baid64` latency**: `Baid64Display::with` (called by `display_baid64`, `fmt_baid64`, `to_baid64_string`, and `write_baid64`) eagerly computes `check(hri, &payload)` and `WordTriple::encode(checksum)` (`~458 ns` on `32 B`) so runtime format flags (`{}`, `{:-}`, `{:#}`, `{:-#}`) can toggle prefixes or `#mnemonic` suffixes without recomputing hashes. Similarly, `from_baid64_str` and `from_baid64_reader` compute `check(hri, &payload)` to verify any present embedded or mnemonic checksum.
2. **SHA-256 compression-block step (`16 B` vs `32 B` vs `64 B`)**: `key = SHA-256(HRI)` always processes `1` SHA-256 block (`64 B`). The outer hash `SHA-256(key [32 B] || payload [N B])` fits into **1 block** when `32 + N <= 55` (`16 B` payload -> `48 B` -> `2` blocks total, `~302 ns`), and **2 blocks** when `56 <= 32 + N <= 119` (`32 B` -> `64 B` and `64 B` -> `96 B`, both `3` blocks total, `~441–452 ns`). Consequently, `64 B` identifiers have almost the exact same checksum cost as `32 B` identifiers.
3. **Reuse `Baid64Display` when formatting an identifier multiple times**: Once `let disp = id.display_baid64();` is constructed, formatting takes `85.7`–`104.8 ns` (`~9.5`–`11.7 Mop/s`), only `2.27x`–`2.78x` raw `crate::base64::display` (`+48`–`67 ns` for `(8, 7)` hyphen chunking, `<hri>:`, and `#word-word-word` output).
4. **Throughput suffices for millions of IDs per second**: Even full `32 B` HRI + chunked + mnemonic formatting (`1.76 Mop/s`, `570 ns`) and hardened parsing (`1.31 Mop/s`, `765 ns`) execute in under a microsecond with zero heap allocations.

---

## 2. `crate::base64` vs `::base64` (`0.23.1`)

### Design Trade-Offs

| Property | `crate::base64` (`baid64 0.5.0`) | `::base64` (`0.23.1`) |
| :--- | :--- | :--- |
| **`unsafe` code** | `#![forbid(unsafe_code)]` | Optional `simd-unsafe` enabled by default (`unsafe` in SIMD / table paths) |
| **`const fn` support** | Full `const fn` (`Alphabet::new`, `Engine::new`, `encode_slice`, `decode_slice`) | `Alphabet::new` is `const fn`; `GeneralPurpose::new` and codecs are runtime-only |
| **Lookup tables per `Engine`** | `320 B` (`[u8; 64]` encode + `[u8; 256]` decode), `0 ns` when `const` | `~16 KiB` (`8 × [u64; 256]` unrolled multi-lane tables), `~2.06 µs` runtime init |
| **`encode_slice` return type** | `Result<&str, _>` (includes safe `core::str::from_utf8` validation) | `Result<usize, _>` (raw bytes written; caller must validate UTF-8 if `&str` needed) |
| **Streaming I/O** | `amplify_io::{Read, Write}` (`no_std`-compatible, `96 B` / `128 B` stack buffers) | `std::io::{Read, Write}` (`EncoderWriter` / `DecoderReader` with `1 KiB+` buffers) |

### 2.1. Zero-Allocation Slice & Custom-Alphabet Benchmarks

`Ratio` is `crate::base64 / ::base64` (**`< 1.00x` means `crate::base64` is faster**).

| Operation | Size | `crate::base64` | `::base64` `0.23.1` | Ratio (`own / ext`) |
| :--- | ---: | ---: | ---: | ---: |
| `Alphabet + Engine::new` | `64 B` | **`45.57 ns`** (`0 ns` in `const`) | `2057.15 ns` | **`0.02x` (45x faster)** |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `16 B` | `13.00 ns` (`1173.8 MiB/s`, ±0.9%) | `7.89 ns` (`1933.4 MiB/s`, ±0.3%) | `1.65x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `32 B` | `22.12 ns` (`1379.6 MiB/s`, ±1.3%) | `9.72 ns` (`3139.2 MiB/s`, ±0.3%) | `2.28x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `36 B` | `21.33 ns` (`1609.3 MiB/s`, ±0.4%) | `10.89 ns` (`3153.7 MiB/s`, ±0.4%) | `1.96x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `64 B` | `37.61 ns` (`1622.8 MiB/s`, ±1.2%) | `18.41 ns` (`3315.9 MiB/s`, ±0.3%) | `2.04x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `256 B` | `132.15 ns` (`1847.4 MiB/s`, ±0.4%) | `64.31 ns` (`3796.6 MiB/s`, ±0.4%) | `2.06x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `1 KiB` | `518.04 ns` (`1885.1 MiB/s`, ±0.3%) | `245.76 ns` (`3973.6 MiB/s`, ±0.2%) | `2.11x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `16 KiB` | `8163.57 ns` (`1914.0 MiB/s`, ±0.4%) | `3761.77 ns` (`4153.6 MiB/s`, ±0.5%) | `2.17x` |
| `encode_slice` (`STANDARD`, raw `usize` in ext) | `1 MiB` | `520.05 µs` (`1922.9 MiB/s`, ±0.8%) | `248.45 µs` (`4024.9 MiB/s`, ±1.5%) | `2.09x` |
| `encode_slice -> &str` (UTF-8 parity) | `16 B` | `13.01 ns` (`1173.1 MiB/s`, ±0.3%) | `11.64 ns` (`1311.4 MiB/s`, ±0.3%) | `1.12x` |
| `encode_slice -> &str` (UTF-8 parity) | `32 B` | `22.34 ns` (`1366.1 MiB/s`, ±1.0%) | `15.27 ns` (`1998.8 MiB/s`, ±0.5%) | `1.46x` |
| `encode_slice -> &str` (UTF-8 parity) | `64 B` | `36.76 ns` (`1660.5 MiB/s`, ±0.7%) | `23.67 ns` (`2578.9 MiB/s`, ±1.2%) | `1.55x` |
| `encode_slice -> &str` (UTF-8 parity) | `256 B` | `132.90 ns` (`1837.1 MiB/s`, ±0.5%) | `74.71 ns` (`3268.0 MiB/s`, ±0.8%) | `1.78x` |
| `encode_slice -> &str` (UTF-8 parity) | `1 KiB` | `516.51 ns` (`1890.7 MiB/s`, ±1.2%) | `277.29 ns` (`3521.8 MiB/s`, ±1.5%) | `1.86x` |
| `encode_slice -> &str` (UTF-8 parity) | `16 KiB` | `8177.51 ns` (`1910.7 MiB/s`, ±1.3%) | `4318.52 ns` (`3618.1 MiB/s`, ±2.1%) | `1.89x` |
| `encode_slice -> &str` (UTF-8 parity) | `1 MiB` | `523.87 µs` (`1908.9 MiB/s`, ±0.8%) | `282.18 µs` (`3543.8 MiB/s`, ±2.1%) | `1.86x` |
| `decode_slice` (`STANDARD`) | `16 B` | **`12.56 ns`** (`1215.0 MiB/s`, ±1.1%) | `25.19 ns` (`605.7 MiB/s`, ±1.2%) | **`0.50x` (2.0x faster)** |
| `decode_slice` (`STANDARD`) | `32 B` | `21.34 ns` (`1430.2 MiB/s`, ±1.3%) | `16.86 ns` (`1810.5 MiB/s`, ±1.1%) | `1.27x` |
| `decode_slice` (`STANDARD`) | `36 B` | `23.66 ns` (`1451.0 MiB/s`, ±1.4%) | `18.34 ns` (`1872.4 MiB/s`, ±1.8%) | `1.29x` |
| `decode_slice` (`STANDARD`) | `64 B` | `40.94 ns` (`1490.7 MiB/s`, ±1.8%) | `25.70 ns` (`2375.0 MiB/s`, ±0.5%) | `1.59x` |
| `decode_slice` (`STANDARD`) | `256 B` | `153.64 ns` (`1589.0 MiB/s`, ±0.6%) | `75.95 ns` (`3214.5 MiB/s`, ±0.7%) | `2.02x` |
| `decode_slice` (`STANDARD`) | `1 KiB` | `580.82 ns` (`1681.4 MiB/s`, ±0.3%) | `275.63 ns` (`3543.0 MiB/s`, ±0.3%) | `2.11x` |
| `decode_slice` (`STANDARD`) | `16 KiB` | `9129.31 ns` (`1711.5 MiB/s`, ±0.4%) | `4288.39 ns` (`3643.6 MiB/s`, ±0.4%) | `2.13x` |
| `decode_slice` (`STANDARD`) | `1 MiB` | `591.58 µs` (`1690.4 MiB/s`, ±2.8%) | `286.32 µs` (`3492.6 MiB/s`, ±0.6%) | `2.07x` |
| `encode_slice` (`STANDARD_NO_PAD`) | `32 B` | `21.57 ns` (`1415.0 MiB/s`, ±0.6%) | `9.39 ns` (`3248.6 MiB/s`, ±0.3%) | `2.30x` |
| `decode_slice` (`STANDARD_NO_PAD`) | `32 B` | `21.14 ns` (`1443.4 MiB/s`, ±0.5%) | `16.31 ns` (`1870.9 MiB/s`, ±0.2%) | `1.30x` |
| `encode_slice` (`URL_SAFE_NO_PAD`) | `32 B` | `21.53 ns` (`1417.2 MiB/s`, ±1.2%) | `9.41 ns` (`3244.6 MiB/s`, ±0.5%) | `2.29x` |
| `decode_slice` (`URL_SAFE_NO_PAD`) | `32 B` | `20.96 ns` (`1455.9 MiB/s`, ±0.6%) | `16.33 ns` (`1868.6 MiB/s`, ±0.2%) | `1.28x` |
| `encode_slice` (`CUSTOM` unpadded) | `1 KiB` | `517.76 ns` (`1886.1 MiB/s`, ±0.5%) | `246.61 ns` (`3960.0 MiB/s`, ±0.3%) | `2.10x` |
| `decode_slice` (`CUSTOM` unpadded) | `1 KiB` | `585.85 ns` (`1666.9 MiB/s`, ±0.5%) | `274.21 ns` (`3561.4 MiB/s`, ±1.0%) | `2.14x` |

### 2.2. `Display`, Allocating (`String` / `Vec<u8>`), and Streaming I/O

| Operation | Size | `crate::base64` | `::base64` `0.23.1` | Ratio (`own / ext`) |
| :--- | ---: | ---: | ---: | ---: |
| `Display` (`fmt::Write`) | `32 B` | `37.69 ns` (`809.7 MiB/s`, ±1.3%) | `31.36 ns` (`973.2 MiB/s`, ±0.8%) | `1.20x` |
| `Display` (`fmt::Write`) | `256 B` | `158.53 ns` (`1540.0 MiB/s`, ±0.5%) | `90.09 ns` (`2710.0 MiB/s`, ±0.2%) | `1.76x` |
| `Display` (`fmt::Write`) | `1 KiB` | `599.48 ns` (`1629.0 MiB/s`, ±0.3%) | `313.01 ns` (`3119.9 MiB/s`, ±0.5%) | `1.92x` |
| `Display` (`fmt::Write`) | `16 KiB` | `9288.14 ns` (`1682.3 MiB/s`, ±0.4%) | `4706.49 ns` (`3319.9 MiB/s`, ±0.3%) | `1.97x` |
| `encode -> String` (`STANDARD`) | `32 B` | `41.42 ns` (`736.8 MiB/s`, ±0.5%) | `28.35 ns` (`1076.6 MiB/s`, ±2.8%) | `1.46x` |
| `decode -> Vec<u8>` (`STANDARD`) | `32 B` | `33.18 ns` (`919.6 MiB/s`, ±0.5%) | `28.11 ns` (`1085.7 MiB/s`, ±0.6%) | `1.18x` |
| `encode -> String` (`STANDARD`) | `1 KiB` | `577.54 ns` (`1690.9 MiB/s`, ±1.0%) | `305.48 ns` (`3196.8 MiB/s`, ±0.4%) | `1.89x` |
| `decode -> Vec<u8>` (`STANDARD`) | `1 KiB` | `609.81 ns` (`1601.4 MiB/s`, ±0.9%) | `302.89 ns` (`3224.2 MiB/s`, ±0.2%) | `2.01x` |
| `encode -> String` (`STANDARD`) | `1 MiB` | `557.34 µs` (`1794.2 MiB/s`, ±1.5%) | `295.65 µs` (`3382.4 MiB/s`, ±0.5%) | `1.89x` |
| `decode -> Vec<u8>` (`STANDARD`) | `1 MiB` | `595.34 µs` (`1679.7 MiB/s`, ±0.8%) | `296.88 µs` (`3368.3 MiB/s`, ±0.3%) | `2.01x` |
| `encode_url -> String` | `32 B` | `40.86 ns` (`746.8 MiB/s`, ±0.9%) | `29.82 ns` (`1023.3 MiB/s`, ±2.5%) | `1.37x` |
| `decode_url -> Vec<u8>` | `32 B` | `32.61 ns` (`935.8 MiB/s`, ±0.6%) | `27.75 ns` (`1099.8 MiB/s`, ±0.3%) | `1.18x` |
| `encode_to` (`Writer`) | `32 B` | **`31.07 ns`** (`982.1 MiB/s`, ±0.7%) | `34.56 ns` (`882.9 MiB/s`, ±0.5%) | **`0.90x` (1.1x faster)** |
| `decode_to` (`Writer`) | `32 B` | **`83.50 ns`** (`365.5 MiB/s`, ±0.3%) | `135.42 ns` (`225.4 MiB/s`, ±0.9%) | **`0.62x` (1.6x faster)** |
| `encode_reader` (`Read -> Write`) | `32 B` | `53.15 ns` (`574.2 MiB/s`, ±1.7%) | `40.82 ns` (`747.6 MiB/s`, ±0.9%) | `1.30x` |
| `decode_reader` (`Read -> Write`) | `32 B` | `75.96 ns` (`401.7 MiB/s`, ±0.9%) | `64.95 ns` (`469.9 MiB/s`, ±0.3%) | `1.17x` |
| `encode_to` (`Writer`) | `1 KiB` | `630.41 ns` (`1549.1 MiB/s`, ±1.0%) | `299.12 ns` (`3264.7 MiB/s`, ±0.3%) | `2.11x` |
| `decode_to` (`Writer`) | `1 KiB` | `1213.97 ns` (`804.4 MiB/s`, ±0.5%) | `428.84 ns` (`2277.2 MiB/s`, ±0.6%) | `2.83x` |
| `encode_reader` (`Read -> Write`) | `1 KiB` | `685.02 ns` (`1425.6 MiB/s`, ±0.9%) | `306.54 ns` (`3185.8 MiB/s`, ±0.4%) | `2.23x` |
| `decode_reader` (`Read -> Write`) | `1 KiB` | `801.52 ns` (`1218.4 MiB/s`, ±1.2%) | `356.67 ns` (`2738.0 MiB/s`, ±0.4%) | `2.25x` |
| `encode_to` (`Writer`) | `1 MiB` | `639.36 µs` (`1564.1 MiB/s`, ±0.4%) | `282.87 µs` (`3535.2 MiB/s`, ±0.3%) | `2.26x` |
| `decode_to` (`Writer`) | `1 MiB` | `1167.56 µs` (`856.5 MiB/s`, ±2.1%) | `329.68 µs` (`3033.2 MiB/s`, ±0.2%) | `3.54x` |
| `encode_reader` (`Read -> Write`) | `1 MiB` | `660.18 µs` (`1514.7 MiB/s`, ±0.9%) | `297.95 µs` (`3356.3 MiB/s`, ±0.4%) | `2.22x` |
| `decode_reader` (`Read -> Write`) | `1 MiB` | `781.35 µs` (`1279.8 MiB/s`, ±0.5%) | `333.69 µs` (`2996.8 MiB/s`, ±0.4%) | `2.34x` |

### Key Takeaways (`crate::base64` vs `::base64`)

1. **Where `crate::base64` is faster (`< 1.00x`)**:
   - **Custom engine construction (`0.02x`, ~45x faster at runtime, `0 ns` in `const`)**: `crate::base64::Engine::new` initializes `320 B` of lookup tables and works in `const` items, whereas `::base64::engine::GeneralPurpose::new` populates `16 KiB` (`8 × [u64; 256]`) of multi-lane tables at runtime.
   - **Short-slice decoding (`16 B` `decode_slice`: `0.50x`, 2.0x faster)**: Default `::base64` (`simd-unsafe`) incurs dispatch/setup overhead on tiny slices; disabling `simd-unsafe` in `::base64` lowers its `16 B` decode from `25.19 ns` to `~10.7 ns` (`1.18x`) without materially changing `1 MiB` throughput on `aarch64`.
   - **Small-payload writer streaming (`32 B` `encode_to`: `0.90x`, `decode_to`: `0.62x`)**: `crate::base64` streams directly through compact stack buffers (`96 B` / `128 B`) rather than initializing `1 KiB` `EncoderWriter` / `DecoderReader` state.
2. **Competitive latency on `16 B`–`64 B` payloads**: Across `&str`-validated slice encoding, slice decoding, `Display`, and `String` / `Vec<u8>` helpers, `crate::base64` stays within **`1`–`15 ns`** per call of `::base64` (`1.12x`–`1.59x`).
3. **Why bulk (`256 B`–`1 MiB`) throughput differs by ~`2x` (`~1.92 GiB/s` vs `~4.02 GiB/s` encode; `~1.71 GiB/s` vs `~3.54 GiB/s` decode)**:
   - **Single-quantum `const fn` loop vs `u64` multi-quantum unrolling**: `crate::base64` processes one `3 B <-> 4 B` quantum per `while` iteration using `u32` shifts so the exact same code runs at compile time (`const fn`) and under `#![forbid(unsafe_code)]`; `::base64` unrolls `24`–`32 B` chunks with `u64` multi-table lookups.
   - **Safe UTF-8 validation**: `Engine::encode_slice` returns `&str` via `core::str::from_utf8` (closing the `1 MiB` ratio from `2.09x` to `1.86x` when `::base64` also validates UTF-8), and `Engine::encode -> String` validates UTF-8 both in `encode_slice` and `String::from_utf8`.
   - **Streaming chunk granularity**: On `1 MiB` streams, `encode_to` / `encode_reader` / `decode_reader` are `~2.2x`–`2.3x` due to smaller stack buffers (`96 B` / `128 B`), while `decode_to` (`~3.5x`) writes 3-byte decoded quanta directly to the `Write` sink to remain allocation-free on tiny stack frames.
