# Baid64: Chunking- and URL-Safe Base64 Encoding for Fixed-Size Identifiers

| Field | Value |
| :--- | :--- |
| **Document** | Baid64 Specification (Initial Version) |
| **Category** | Informational |
| **Date** | December 2026 |
| **Author** | Dr. Maxim Orlovsky, UBIDECO Institute (`<orlovsky@ubideco.org>`) |

## Abstract

This document specifies **Baid64**, a compact ASCII text encoding for fixed-size binary identifiers. Baid64 uses an unpadded 64-character URI-unreserved alphabet (`A-Za-z0-9_~`), reserving `-` and `:` as structural delimiters so identifiers can be optionally prefixed with a Human-Readable Identifier (`<hri>:`), visually segmented into hyphen-separated chunks, and protected by an optional HRI-keyed 32-bit SHA-256 checksum without percent-encoding or delimiter ambiguity.

## 1. Introduction

Standard Base64 encodings [RFC4648] are poorly suited for typed protocol identifiers:

- Standard Base64 (`+`, `/`, `=`) requires escaping in URIs, filenames, and shell arguments.
- URL-safe Base64 (`base64url`, `-`, `_`) consumes the hyphen (`-`), precluding unambiguous hyphen chunking for human readability.
- Neither provides namespace prefixes or domain-separated error-detecting checksums, whereas encodings that do (such as Bech32) sacrifice compactness (5 bits vs. 6 bits per character) or case-sensitive density.

Baid64 addresses these limitations for identifiers whose raw byte length is fixed per type:

1. All 64 alphabet characters (`A-Za-z0-9_~`) are URI unreserved characters [RFC3986].
2. Padding (`=`) is omitted and non-canonical trailing bits are forbidden, ensuring a 1-to-1 mapping for any byte sequence.
3. Hyphens (`-`), colons (`:`), and number signs (`#`) are excluded from the Base64 alphabet, enabling unambiguous `<hri>:` prefixes, `-` chunking, and URI fragment compatibility.
4. A 4-octet checksum keyed by the identifier's HRI detects transcription errors and cross-type substitution even when the prefix is omitted on display.

### 1.1. Requirements Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

## 2. Syntax and Identifier Profile

### 2.1. Identifier Type Profile

Every identifier type using Baid64 MUST define a static profile consisting of:

| Parameter | Type | Constraints / Default | Description |
| :--- | :--- | :--- | :--- |
| `LEN` | Integer | `4 <= LEN <= 65535` | Fixed raw payload length in octets (commonly `32`). |
| `HRI` | ASCII string | `1..=16` octets (Section 4) | Canonical Human-Readable Identifier and checksum key. |
| `PREFIX` | Boolean | Profile-defined | Whether encoders emit `<hri>:` by default. |
| `CHUNKING` | Boolean | Profile-defined | Whether encoders insert `-` chunk separators by default. |
| `CHUNK_FIRST` | Integer | `> 0` (default `8`) | Character length of the first Base64 chunk. |
| `CHUNK_LEN` | Integer | `> 0` (default `7`) | Character length of each subsequent Base64 chunk. |
| `EMBED_CHECKSUM` | Boolean | Profile-defined | Whether encoders append the 4-octet checksum before Base64 encoding. |

`PREFIX`, `CHUNKING`, `CHUNK_FIRST`, `CHUNK_LEN`, and `EMBED_CHECKSUM` govern canonical formatting; compliant decoders accept valid representations with or without the prefix, chunking, or embedded checksum as specified in Section 7.

### 2.2. ABNF Grammar

The syntax of a Baid64 string is defined using ABNF [RFC5234]:

```abnf
baid64     = [ hri ":" ] body

hri        = hri-edge [ *14hri-char hri-edge ] ; 1 to 16 octets
hri-char   = %x21-22 / %x24-7E                 ; VCHAR except "#"
hri-edge   = %x21-22 / %x24-39 / %x3B-7E       ; hri-char except ":"

body       = 1*b64-char *( "-" 1*b64-char )
b64-char   = ALPHA / DIGIT / "_" / "~"
```

All characters in a valid Baid64 string are printable non-whitespace US-ASCII (`%x21-7E`). Whitespace, control characters, and non-ASCII octets are forbidden.

## 3. Base64 Alphabet and Canonical Encoding

### 3.1. Alphabet

Baid64 uses [RFC4648] 6-bit quantum grouping with the following 64-character case-sensitive alphabet:

| 6-Bit Value | Character | ASCII Hex |
| :--- | :--- | :--- |
| `0`–`25` | `A`–`Z` | `%x41-5A` |
| `26`–`51` | `a`–`z` | `%x61-7A` |
| `52`–`61` | `0`–`9` | `%x30-39` |
| `62` | `_` (Low Line) | `%x5F` |
| `63` | `~` (Tilde) | `%x7E` |

### 3.2. Unpadded Bit-Packing and Canonical Trailing Bits

Let `data` be the octet sequence to encode, of length `N` (`N = LEN` without embedded checksum, or `N = LEN + 4` with embedded checksum):

1. Each full 3-octet group `(b0, b1, b2)` is packed big-endian into 24 bits `(b0 << 16) | (b1 << 8) | b2` and emitted as four 6-bit symbols.
2. Padding (`=`, `%x3D`) MUST NOT be emitted by encoders and MUST be rejected by decoders.
3. Remaining octets `r = N mod 3` are encoded as follows:
   - `r = 0`: no trailing characters.
   - `r = 1`: 1 octet `b0` is encoded as two 6-bit symbols `s0 = b0 >> 2` and `s1 = (b0 & 0x03) << 4`. Decoders MUST reject inputs where `s1 & 0x0F != 0`.
   - `r = 2`: 2 octets `(b0, b1)` are encoded as three 6-bit symbols `s0 = b0 >> 2`, `s1 = ((b0 & 0x03) << 4) | (b1 >> 4)`, and `s2 = (b1 & 0x0F) << 2`. Decoders MUST reject inputs where `s2 & 0x03 != 0`.

The exact unchunked Base64 character count `M` for `N` octets is:

```text
M = ceil(4 * N / 3) = (4 * N + 2) / 3    (integer division)
```

An unchunked Base64 length satisfying `M mod 4 == 1` cannot represent an integral number of octets and MUST be rejected.

## 4. Human-Readable Identifier (HRI)

An HRI identifies the semantic type or protocol namespace of the payload and keys its checksum. A valid `HRI`:

1. MUST be between `1` and `16` octets in length, inclusive.
2. MUST consist solely of graphic non-whitespace ASCII characters (`%x21-7E`).
3. MUST NOT contain `#` (`%x23`), preserving compatibility with URI fragment delimiters [RFC3986] and future suffix extensions.
4. MUST NOT begin or end with `:` (`%x3A`), which separates `hri` from `body`. Interior `:` characters MAY be used for hierarchical namespaces (e.g., `rgb:sch`).
5. MUST be compared case-sensitively.

When `PREFIX` is enabled, encoders prepend `<HRI>:` before `body`. Even when `<HRI>:` is omitted on output or input, the type's canonical `HRI` MUST still be used to compute or verify the checksum.

## 5. Keyed Checksum

The Baid64 checksum is a 4-octet tag derived from `HRI` and the raw `LEN`-octet `payload` using SHA-256 [RFC6234]:

```text
key      = SHA-256(ASCII(HRI))            ; 32 octets
digest   = SHA-256(key || payload)        ; 32 octets
checksum = digest[0..4]                   ; first 4 octets
```

When `EMBED_CHECKSUM` is enabled, encoders Base64-encode the `(LEN + 4)`-octet concatenation `payload || checksum`. When `EMBED_CHECKSUM` is disabled, encoders Base64-encode the `LEN`-octet `payload` alone.

## 6. Chunking

### 6.1. Encoding

When `CHUNKING` is disabled or the Base64 length satisfies `M <= CHUNK_FIRST`, encoders emit the `M` Base64 characters contiguously without hyphens.

When `CHUNKING` is enabled and `M > CHUNK_FIRST` (with `CHUNK_FIRST > 0` and `CHUNK_LEN > 0`), encoders:

1. Emit the first `CHUNK_FIRST` Base64 characters.
2. Emit `-` (`%x2D`) followed by up to `CHUNK_LEN` Base64 characters, repeating until all `M` characters are written. No trailing `-` is emitted.

With the default parameters `CHUNK_FIRST = 8` and `CHUNK_LEN = 7`, a 32-octet payload without an embedded checksum (`M = 43`) formats into one 8-character lead chunk followed by five equal 7-character chunks (`8 + 5 * 7 = 43`).

### 6.2. Decoding

Chunking is presentation-only. Decoders MUST NOT require hyphens to appear at `CHUNK_FIRST` / `CHUNK_LEN` boundaries and MUST accept both chunked and unchunked inputs:

- A `body` starting with `-`, ending with `-`, or containing consecutive hyphens (`--`) MUST be rejected.
- All single interior `-` characters in `body` MUST be stripped prior to Base64 decoding.

## 7. Decoding and Validation Procedure

Given an input string `S` and a target identifier profile `(LEN, HRI)`, a decoder MUST perform validation equivalent to the following steps:

1. **Length Bound**: Reject `S` if its byte length exceeds a fixed bound for `LEN`. The tightest valid maximum is `16 + 2 * ceil(4 * (LEN + 4) / 3)` octets.
2. **Character Set**: Reject `S` if any octet is outside `%x21-7E`.
3. **Prefix Resolution**: Because neither `b64-char` nor `-` contains `:`, check for the last `:` octet in `S`:
   - If present, split `S` at that `:` into `found_hri` and `body`. If `found_hri` does not exactly equal `HRI`, reject `S`.
   - If absent, set `body = S`.
4. **Chunking Validation**: Reject `S` if `body` is empty, starts with `-`, ends with `-`, or contains `--`. Remove all `-` octets from `body` to obtain `stripped` of length `M`.
5. **Base64 Decoding**: Reject `S` if `M == 0`, `M mod 4 == 1`, any octet in `stripped` is outside `A-Za-z0-9_~` (including `=`, `:`, or `#`), or the final quantum has non-zero trailing bits (Section 3.2). Decode `stripped` into `raw` of length `N`.
6. **Payload Length**: Reject `S` unless `N == LEN` or `N == LEN + 4`. Let `payload = raw[0..LEN]`.
7. **Checksum Verification**: If `N == LEN + 4`, compute `expected = SHA-256(SHA-256(ASCII(HRI)) || payload)[0..4]` and reject `S` if `raw[LEN..LEN+4] != expected`.
8. **Type Validation**: Apply any type-specific semantic constraints on `payload`; if satisfied, return `payload`.

## 8. Security Considerations

- **Error Detection vs. Integrity**: The 32-bit checksum provides accidental corruption and cross-type misuse detection (random collision probability `2^-32`), not cryptographic message authentication against an active adversary. Because decoders accept both `LEN` and `LEN + 4` payloads, applications requiring mandatory transcription-error detection over manual user input SHOULD enforce checksum presence at the application layer.
- **Namespace Domain Separation**: Keying the checksum with `SHA-256(HRI)` binds an embedded checksum to its identifier type even when the `<hri>:` prefix is omitted, preventing silent substitution of one identifier type for another of equal `LEN`.
- **Canonical Non-Malleability**: Rejecting `=` padding and non-zero trailing Base64 bits prevents distinct Base64 bodies from decoding to the same byte sequence (modulo optional prefix, chunking, and checksum presence).
- **Terminal and Parser Safety**: Restricting inputs strictly to `%x21-7E` prior to error reporting or further parsing prevents ANSI escape sequence injection (`%x1B`), NUL truncation, and Unicode homoglyph spoofing.
- **Denial-of-Service Mitigation**: Enforcing the `LEN`-derived byte limit before or during streaming parse bounds memory and CPU consumption on untrusted streams.

## 9. IANA Considerations

This document has no IANA actions.

## 10. Test Vectors

### 10.1. Valid Encodings

#### Vector 1: 4-Octet Payload (`LEN = 4`, `HRI = "id"`)

- **Payload (hex)**: `deadbeef`
- **Checksum (hex)**: `63bb854b`
- **Unprefixed, chunked `(8, 7)`, no checksum**: `3q2_7w`
- **Prefixed, chunked `(8, 7)`, embedded checksum**: `id:3q2_72O7-hUs`

#### Vector 2: 8-Octet Payload with Hierarchical HRI (`LEN = 8`, `HRI = "rgb:sch"`)

- **Payload (hex)**: `0102030405060708`
- **Checksum (hex)**: `ebd757a9`
- **Prefixed, chunked `(8, 7)`, no checksum**: `rgb:sch:AQIDBAUG-Bwg`
- **Prefixed, chunked `(4, 4)`, no checksum**: `rgb:sch:AQID-BAUG-Bwg`
- **Prefixed, unchunked, embedded checksum**: `rgb:sch:AQIDBAUGBwjr11ep`

#### Vector 3: 32-Octet All-Zero Payload (`LEN = 32`, `HRI = "contract"`)

- **Payload (hex)**: `0000000000000000000000000000000000000000000000000000000000000000`
- **Checksum (hex)**: `70c5f5cf`
- **Prefixed, chunked `(8, 7)`, no checksum**: `contract:AAAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA`
- **Prefixed, chunked `(8, 7)`, embedded checksum**: `contract:AAAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAB-wxfXP`

#### Vector 4: 32-Octet Sequential Payload (`LEN = 32`, `HRI = "testHRI"`)

- **Payload (hex)**: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- **`SHA-256("testHRI")` (hex)**: `d87caa1d0dde0acd90f2474c15da66c362df6adf54a2805e3f3755a9bdf249cf`
- **Checksum (hex)**: `bd8e9fe9`
- **Prefixed, chunked `(8, 7)`, no checksum**: `testHRI:AAECAwQF-BgcICQo-LDA0ODx-AREhMUF-RYXGBka-GxwdHh8`
- **Prefixed, unchunked, embedded checksum**: `testHRI:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_9jp~p`

### 10.2. Invalid Inputs (Must Reject for `LEN = 32`, `HRI = "testHRI"`)

| Input | Rejection Reason |
| :--- | :--- |
| `wrongHRI:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` | HRI mismatch (`wrongHRI` != `testHRI`) |
| `testhri:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` | Case-sensitive HRI mismatch |
| `-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` | Leading chunking hyphen |
| `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-` | Trailing chunking hyphen |
| `AAAAAAAA--AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` | Consecutive chunking hyphens |
| `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=` | Forbidden `=` padding |
| `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB` | Non-zero trailing bit in final character |
| `AAAAAAAAAAAAA` | Invalid Base64 length (`13 mod 4 == 1`) |
| `AAAAAAAAAAAAAAAAAAAAAAAAAAA` | Decoded length mismatch (`20` octets; expected `32` or `36`) |
| `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh~~~~~~` | Embedded checksum mismatch (`ffffffff` != `bd8e9fe9`) |

## 11. References

### 11.1. Normative References

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC4648]** Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006.
- **[RFC5234]** Crocker, D., Ed., and P. Overell, "Augmented BNF for Syntax Specifications: ABNF", STD 68, RFC 5234, January 2008.
- **[RFC6234]** Eastlake 3rd, D. and T. Hansen, "US Secure Hash Algorithms (SHA and SHA-based HMAC and HKDF)", RFC 6234, May 2011.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.

### 11.2. Informative References

- **[RFC3986]** Berners-Lee, T., Fielding, R., and L. Masinter, "Uniform Resource Identifier (URI): Generic Syntax", STD 66, RFC 3986, January 2005.
