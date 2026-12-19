// Base64 encoding extended with HRP and mnemonic checksum information
//
// SPDX-License-Identifier: Apache-2.0
//
// Written in 2024-2027 by
//     Dr. Maxim Orlovsky <orlovsky@ubideco.org>
//
// Copyright (C) 2024-2027 UBIDECO Institute, Switzerland. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Standalone benchmarks for `baid64` identity encoding, checksum generation,
//! formatting (`DisplayBaid64` / `Baid64Display`), string parsing
//! (`FromBaid64Str`), allocating helpers, and streaming `amplify_io` readers
//! and writers.

mod common;

use core::fmt::{self, Display, Formatter, Write as _};
use core::str::FromStr;
use std::hint::black_box;

#[cfg(feature = "amplify_io")]
use baid64::amplify_io::Cursor as AmplifyCursor;
use baid64::baid64::ENGINE as BAID64_ENGINE;
use baid64::{Baid64ParseError, DisplayBaid64, FromBaid64Str};
use common::{
    Config, SinkBuf, Stats, fmt_latency, fmt_size, make_array, make_data, measure, mib_per_sec,
};

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct PlainId<const N: usize>([u8; N]);

impl<const N: usize> DisplayBaid64<N> for PlainId<N> {
    const HRI: &'static str = "id";
    const CHUNKING: bool = false;
    const PREFIX: bool = false;
    const EMBED_CHECKSUM: bool = false;
    const MNEMONIC: bool = false;

    fn to_baid64_payload(&self) -> [u8; N] { self.0 }
}

impl<const N: usize> From<[u8; N]> for PlainId<N> {
    fn from(value: [u8; N]) -> Self { Self(value) }
}

impl<const N: usize> FromBaid64Str<N> for PlainId<N> {}

impl<const N: usize> Display for PlainId<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { self.fmt_baid64(f) }
}

impl<const N: usize> FromStr for PlainId<N> {
    type Err = Baid64ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> { Self::from_baid64_str(s) }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct EmbedId<const N: usize>([u8; N]);

impl<const N: usize> DisplayBaid64<N> for EmbedId<N> {
    const HRI: &'static str = "utxo";
    const CHUNKING: bool = true;
    const PREFIX: bool = true;
    const EMBED_CHECKSUM: bool = true;
    const MNEMONIC: bool = false;

    fn to_baid64_payload(&self) -> [u8; N] { self.0 }
}

impl<const N: usize> From<[u8; N]> for EmbedId<N> {
    fn from(value: [u8; N]) -> Self { Self(value) }
}

impl<const N: usize> FromBaid64Str<N> for EmbedId<N> {}

impl<const N: usize> Display for EmbedId<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { self.fmt_baid64(f) }
}

impl<const N: usize> FromStr for EmbedId<N> {
    type Err = Baid64ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> { Self::from_baid64_str(s) }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct MnemoId<const N: usize>([u8; N]);

impl<const N: usize> DisplayBaid64<N> for MnemoId<N> {
    const HRI: &'static str = "contract";
    const CHUNKING: bool = true;
    const PREFIX: bool = true;
    const EMBED_CHECKSUM: bool = false;
    const MNEMONIC: bool = true;

    fn to_baid64_payload(&self) -> [u8; N] { self.0 }
}

impl<const N: usize> From<[u8; N]> for MnemoId<N> {
    fn from(value: [u8; N]) -> Self { Self(value) }
}

impl<const N: usize> FromBaid64Str<N> for MnemoId<N> {}

impl<const N: usize> Display for MnemoId<N> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { self.fmt_baid64(f) }
}

impl<const N: usize> FromStr for MnemoId<N> {
    type Err = Baid64ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> { Self::from_baid64_str(s) }
}

fn print_separator(cfg: &Config) {
    if cfg.bench_mode {
        println!(
            "|------------------------------------|---------|-------------|---------------|--------------|---------|"
        );
    }
}

fn print_row(label: &str, size: usize, stats: &Stats) {
    let mib_s = mib_per_sec(size, stats.median_ns);
    let mops_s = if stats.median_ns > 0.0 {
        1_000.0 / stats.median_ns
    } else {
        0.0
    };
    println!(
        "| {:<34} | {:>7} | {} | {:>7.1} MiB/s | {:>6.2} Mop/s | +-{:>4.1}% |",
        label,
        fmt_size(size),
        fmt_latency(stats.median_ns),
        mib_s,
        mops_s,
        stats.mad_pct,
    );
}

fn run_single<F: FnMut()>(cfg: &Config, label: &str, size: usize, mut f: F) {
    if !cfg.matches(label, size) {
        return;
    }
    if !cfg.bench_mode {
        f();
        return;
    }
    let stats = measure(&mut f);
    print_row(label, size, &stats);
}

fn bench_raw_engine(cfg: &Config) {
    let sizes: &[usize] = if cfg.bench_mode {
        &[16, 20, 32, 36, 64, 256]
    } else {
        &[16, 32, 64]
    };

    for &size in sizes {
        let raw = make_data(size);
        let enc_len = BAID64_ENGINE
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut enc_buf = vec![0u8; enc_len];
        let mut dec_buf = vec![0u8; size];

        let encoded_len = BAID64_ENGINE
            .encode_slice(&raw, &mut enc_buf)
            .expect("encode_slice succeeds")
            .len();
        assert_eq!(encoded_len, enc_len);

        run_single(cfg, "ENGINE::encode_slice", size, || {
            let s = BAID64_ENGINE
                .encode_slice(black_box(&raw), black_box(&mut enc_buf))
                .expect("encode_slice succeeds");
            black_box(s);
        });

        let d = BAID64_ENGINE
            .decode_slice(&enc_buf, &mut dec_buf)
            .expect("decode_slice succeeds");
        assert_eq!(d, raw.as_slice());

        run_single(cfg, "ENGINE::decode_slice", size, || {
            let out = BAID64_ENGINE
                .decode_slice(black_box(&enc_buf), black_box(&mut dec_buf))
                .expect("decode_slice succeeds");
            black_box(out.len());
        });
    }
}

fn bench_checksum_and_display_init<const N: usize>(cfg: &Config) {
    let id = MnemoId(make_array::<N>(0xA5));

    run_single(cfg, "baid64_mnemonic (WordTriple)", N, || {
        let triple = black_box(&id).baid64_mnemonic();
        let _ = black_box(triple);
    });

    run_single(cfg, "display_baid64 (init)", N, || {
        let disp = black_box(&id).display_baid64();
        let _ = black_box(disp);
    });
}

fn bench_fmt_and_parse_plain<const N: usize>(cfg: &Config) {
    let id = PlainId(make_array::<N>(0x11));
    let mut sink = SinkBuf::with_capacity(id.display_baid64().encoded_len());
    write!(&mut sink, "{id}").expect("fmt write succeeds");
    let encoded = sink.as_str().to_owned();
    assert_eq!(PlainId::<N>::from_baid64_str(&encoded).expect("parse succeeds"), id);

    run_single(cfg, "fmt_baid64 (plain)", N, || {
        sink.clear();
        write!(&mut sink, "{}", black_box(&id)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    run_single(cfg, "from_baid64_str (plain)", N, || {
        let parsed =
            PlainId::<N>::from_baid64_str(black_box(encoded.as_str())).expect("parse succeeds");
        black_box(parsed);
    });
}

fn bench_fmt_and_parse_embedded<const N: usize>(cfg: &Config) {
    let id = EmbedId(make_array::<N>(0x22));
    let mut sink = SinkBuf::with_capacity(id.display_baid64().encoded_len());
    write!(&mut sink, "{id}").expect("fmt write succeeds");
    let encoded = sink.as_str().to_owned();
    assert_eq!(EmbedId::<N>::from_baid64_str(&encoded).expect("parse succeeds"), id);

    run_single(cfg, "fmt_baid64 (hri+chunk+embed)", N, || {
        sink.clear();
        write!(&mut sink, "{}", black_box(&id)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    run_single(cfg, "from_baid64_str (hri+chunk+embed)", N, || {
        let parsed =
            EmbedId::<N>::from_baid64_str(black_box(encoded.as_str())).expect("parse succeeds");
        black_box(parsed);
    });
}

fn bench_fmt_and_parse_mnemonic<const N: usize>(cfg: &Config) {
    let id = MnemoId(make_array::<N>(0x33));
    let mut sink = SinkBuf::with_capacity(id.display_baid64().encoded_len());
    write!(&mut sink, "{id}").expect("fmt write succeeds");
    let encoded = sink.as_str().to_owned();
    assert_eq!(MnemoId::<N>::from_baid64_str(&encoded).expect("parse succeeds"), id);

    run_single(cfg, "fmt_baid64 (hri+chunk+mnemo)", N, || {
        sink.clear();
        write!(&mut sink, "{}", black_box(&id)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    run_single(cfg, "from_baid64_str (hri+chunk+mnemo)", N, || {
        let parsed =
            MnemoId::<N>::from_baid64_str(black_box(encoded.as_str())).expect("parse succeeds");
        black_box(parsed);
    });
}

fn bench_format_flags_32(cfg: &Config) {
    let id = MnemoId(make_array::<32>(0x44));
    let disp = id.display_baid64();
    let mut sink = SinkBuf::with_capacity(disp.encoded_len() + 16);

    // Pre-formatted Baid64Display (reusing precomputed checksum + mnemonic)
    run_single(cfg, "Baid64Display::fmt {}", 32, || {
        sink.clear();
        write!(&mut sink, "{}", black_box(&disp)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    run_single(cfg, "Baid64Display::fmt {:-}", 32, || {
        sink.clear();
        write!(&mut sink, "{:-}", black_box(&disp)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    run_single(cfg, "Baid64Display::fmt {:#}", 32, || {
        sink.clear();
        write!(&mut sink, "{:#}", black_box(&disp)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    sink.clear();
    write!(&mut sink, "{:-#}", disp).expect("fmt write succeeds");
    let chunked_only = sink.as_str().to_owned();
    assert_eq!(MnemoId::<32>::from_baid64_str(&chunked_only).expect("parse succeeds"), id);

    run_single(cfg, "Baid64Display::fmt {:-#}", 32, || {
        sink.clear();
        write!(&mut sink, "{:-#}", black_box(&disp)).expect("fmt write succeeds");
        black_box(sink.buf.len());
    });

    run_single(cfg, "from_baid64_str (chunked only)", 32, || {
        let parsed = MnemoId::<32>::from_baid64_str(black_box(chunked_only.as_str()))
            .expect("parse succeeds");
        black_box(parsed);
    });
}

#[cfg(feature = "alloc")]
fn bench_alloc(cfg: &Config) {
    print_separator(cfg);

    let plain32 = PlainId(make_array::<32>(0x51));
    let embed32 = EmbedId(make_array::<32>(0x52));
    let mnemo16 = MnemoId(make_array::<16>(0x53));
    let mnemo32 = MnemoId(make_array::<32>(0x54));
    let mnemo64 = MnemoId(make_array::<64>(0x55));

    run_single(cfg, "to_baid64_string (plain)", 32, || {
        let s = black_box(&plain32).to_baid64_string();
        black_box(s);
    });

    run_single(cfg, "to_baid64_string (embed)", 32, || {
        let s = black_box(&embed32).to_baid64_string();
        black_box(s);
    });

    run_single(cfg, "to_baid64_string (mnemo)", 16, || {
        let s = black_box(&mnemo16).to_baid64_string();
        black_box(s);
    });

    run_single(cfg, "to_baid64_string (mnemo)", 32, || {
        let s = black_box(&mnemo32).to_baid64_string();
        black_box(s);
    });

    run_single(cfg, "to_baid64_string (mnemo)", 64, || {
        let s = black_box(&mnemo64).to_baid64_string();
        black_box(s);
    });

    run_single(cfg, "to_baid64_mnemonic (String)", 32, || {
        let s = black_box(&mnemo32).to_baid64_mnemonic();
        black_box(s);
    });
}

#[cfg(feature = "amplify_io")]
fn bench_io_pair<const N: usize, T>(cfg: &Config, tag: &str, id: T)
where
    T: DisplayBaid64<N> + FromBaid64Str<N> + Copy + Eq + fmt::Debug,
    <T as TryFrom<[u8; N]>>::Error: core::error::Error,
{
    let enc_len = id.display_baid64().encoded_len();
    let mut buf = vec![0u8; enc_len];

    let written = {
        let mut w = AmplifyCursor::new(buf.as_mut_slice());
        id.write_baid64(&mut w).expect("write_baid64 succeeds")
    };
    assert_eq!(written, enc_len);

    {
        let mut r = AmplifyCursor::new(&buf[..written]);
        let parsed = T::from_baid64_reader(&mut r).expect("from_baid64_reader succeeds");
        assert_eq!(parsed, id);
    }

    let write_label = format!("write_baid64 ({tag})");
    run_single(cfg, &write_label, N, || {
        let mut writer = AmplifyCursor::new(buf.as_mut_slice());
        let n = black_box(&id)
            .write_baid64(&mut writer)
            .expect("write_baid64 succeeds");
        black_box(n);
    });

    let read_label = format!("from_baid64_reader ({tag})");
    let encoded_slice = &buf[..written];
    run_single(cfg, &read_label, N, || {
        let mut reader = AmplifyCursor::new(black_box(encoded_slice));
        let parsed = T::from_baid64_reader(&mut reader).expect("from_baid64_reader succeeds");
        black_box(parsed);
    });
}

#[cfg(feature = "amplify_io")]
fn bench_streaming_io(cfg: &Config) {
    print_separator(cfg);

    bench_io_pair(cfg, "plain", PlainId(make_array::<32>(0x61)));
    bench_io_pair(cfg, "embed", EmbedId(make_array::<32>(0x62)));
    bench_io_pair(cfg, "mnemo", MnemoId(make_array::<16>(0x63)));
    bench_io_pair(cfg, "mnemo", MnemoId(make_array::<32>(0x64)));
    bench_io_pair(cfg, "mnemo", MnemoId(make_array::<64>(0x65)));
    bench_io_pair(cfg, "mnemo", MnemoId(make_array::<256>(0x66)));
}

fn main() {
    let cfg = Config::from_args();
    if cfg.list_only {
        return;
    }

    if cfg.bench_mode {
        println!(
            "=== Benchmark: baid64 {} standalone (alloc = {}, amplify_io = {}) ===\n",
            env!("CARGO_PKG_VERSION"),
            cfg!(feature = "alloc"),
            cfg!(feature = "amplify_io"),
        );
        println!(
            "| Operation                          | Payload | Median      | Throughput    | Rate         | MAD     |"
        );
        print_separator(&cfg);
    }

    bench_raw_engine(&cfg);

    print_separator(&cfg);
    bench_checksum_and_display_init::<16>(&cfg);
    bench_checksum_and_display_init::<32>(&cfg);
    bench_checksum_and_display_init::<64>(&cfg);

    print_separator(&cfg);
    bench_fmt_and_parse_plain::<16>(&cfg);
    bench_fmt_and_parse_plain::<32>(&cfg);
    bench_fmt_and_parse_plain::<64>(&cfg);

    print_separator(&cfg);
    bench_fmt_and_parse_embedded::<20>(&cfg);
    bench_fmt_and_parse_embedded::<32>(&cfg);
    bench_fmt_and_parse_embedded::<64>(&cfg);

    print_separator(&cfg);
    bench_fmt_and_parse_mnemonic::<16>(&cfg);
    bench_fmt_and_parse_mnemonic::<32>(&cfg);
    bench_fmt_and_parse_mnemonic::<64>(&cfg);
    if cfg.bench_mode {
        bench_fmt_and_parse_mnemonic::<256>(&cfg);
    }

    print_separator(&cfg);
    bench_format_flags_32(&cfg);

    #[cfg(feature = "alloc")]
    bench_alloc(&cfg);

    #[cfg(feature = "amplify_io")]
    bench_streaming_io(&cfg);

    if cfg.bench_mode && !cfg!(feature = "amplify_io") {
        println!(
            "\nNote: pass `--all-features` (`cargo bench --bench baid64 --all-features`) to \
             include `amplify_io` streaming benchmarks."
        );
    }
}
