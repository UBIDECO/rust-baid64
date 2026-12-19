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

//! Benchmarks comparing `baid64::base64` (this crate's RFC 4648 Base64 module)
//! against the standalone `base64` crate across zero-allocation slice,
//! custom-alphabet, `Display`, allocating, and streaming I/O APIs.

mod common;

use core::fmt::Write as _;
use std::hint::black_box;
#[cfg(feature = "amplify_io")]
use std::io::{self, Cursor as StdCursor, Read as _, Write as _};

#[cfg(feature = "amplify_io")]
use baid64::amplify_io::Cursor as AmplifyCursor;
use baid64::base64::{
    self as own_b64, Alphabet as OwnAlphabet, Engine as OwnEngine, Padding as OwnPadding,
};
use base64::Engine as _;
use base64::alphabet::Alphabet as ExtAlphabet;
use base64::display::Base64Display as ExtDisplay;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::{
    NO_PAD, STANDARD as EXT_STANDARD, STANDARD_NO_PAD as EXT_STANDARD_NO_PAD,
    URL_SAFE_NO_PAD as EXT_URL_SAFE_NO_PAD,
};
#[cfg(feature = "amplify_io")]
use base64::read::DecoderReader;
#[cfg(feature = "amplify_io")]
use base64::write::EncoderWriter;
use common::{Config, SinkBuf, Stats, fmt_latency, fmt_size, make_data, measure, mib_per_sec};

const CUSTOM_ALPHABET_STR: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._";

fn run_pair<F1, F2>(cfg: &Config, label: &str, size: usize, mut own_fn: F1, mut ext_fn: F2)
where
    F1: FnMut(),
    F2: FnMut(),
{
    if !cfg.matches(label, size) {
        return;
    }
    if !cfg.bench_mode {
        own_fn();
        ext_fn();
        return;
    }
    let own = measure(&mut own_fn);
    let ext = measure(&mut ext_fn);
    print_row(label, size, &own, &ext);
}

fn print_separator(cfg: &Config) {
    if cfg.bench_mode {
        println!(
            "|------------------------------|---------|--------------------------------------|--------------------------------------|-----------------|"
        );
    }
}

fn print_row(label: &str, size: usize, own: &Stats, ext: &Stats) {
    let own_mib = mib_per_sec(size, own.median_ns);
    let ext_mib = mib_per_sec(size, ext.median_ns);
    let ratio = own.median_ns / ext.median_ns;
    println!(
        "| {:<28} | {:>7} | {} ({:>7.1} MiB/s, +-{:>4.1}%) | {} ({:>7.1} MiB/s, +-{:>4.1}%) | \
         {:>14.2}x |",
        label,
        fmt_size(size),
        fmt_latency(own.median_ns),
        own_mib,
        own.mad_pct,
        fmt_latency(ext.median_ns),
        ext_mib,
        ext.mad_pct,
        ratio,
    );
}

fn bench_slices(cfg: &Config) {
    let all_sizes: &[usize] = if cfg.bench_mode {
        &[16, 32, 36, 64, 256, 1024, 16 * 1024, 1024 * 1024]
    } else {
        &[16, 32, 36, 64]
    };

    // 1. Engine::STANDARD encode_slice (baid64 -> &str; base64 -> usize)
    for &size in all_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::STANDARD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut own_out = vec![0u8; enc_len];
        let mut ext_out = vec![0u8; enc_len];

        let s1 = OwnEngine::STANDARD
            .encode_slice(&raw, &mut own_out)
            .expect("slice fits encoded output");
        let n2 = EXT_STANDARD
            .encode_slice(&raw, &mut ext_out)
            .expect("slice fits encoded output");
        assert_eq!(s1.as_bytes(), &ext_out[..n2]);

        run_pair(
            cfg,
            "encode_slice (STD)",
            size,
            || {
                let res = OwnEngine::STANDARD
                    .encode_slice(black_box(&raw), black_box(&mut own_out))
                    .expect("encode_slice succeeds");
                black_box(res);
            },
            || {
                let n = EXT_STANDARD
                    .encode_slice(black_box(&raw), black_box(&mut ext_out))
                    .expect("encode_slice succeeds");
                black_box(n);
            },
        );
    }

    print_separator(cfg);

    // 2. Engine::STANDARD encode_slice -> &str (UTF-8 validation parity)
    let utf8_sizes: &[usize] = if cfg.bench_mode {
        &[16, 32, 64, 256, 1024, 16 * 1024, 1024 * 1024]
    } else {
        &[16, 32, 64]
    };
    for &size in utf8_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::STANDARD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut own_out = vec![0u8; enc_len];
        let mut ext_out = vec![0u8; enc_len];

        run_pair(
            cfg,
            "encode_slice -> &str",
            size,
            || {
                let res = OwnEngine::STANDARD
                    .encode_slice(black_box(&raw), black_box(&mut own_out))
                    .expect("encode_slice succeeds");
                black_box(res);
            },
            || {
                let n = EXT_STANDARD
                    .encode_slice(black_box(&raw), black_box(&mut ext_out))
                    .expect("encode_slice succeeds");
                let s = str::from_utf8(&ext_out[..n]).expect("valid ASCII Base64");
                black_box(s);
            },
        );
    }

    print_separator(cfg);

    // 3. Engine::STANDARD decode_slice
    for &size in all_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::STANDARD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut enc_buf = vec![0u8; enc_len];
        let enc_len_written = OwnEngine::STANDARD
            .encode_slice(&raw, &mut enc_buf)
            .expect("encode_slice succeeds")
            .len();
        let enc_bytes = &enc_buf[..enc_len_written];

        let dec_cap = base64::decoded_len_estimate(enc_bytes.len());
        let mut own_out = vec![0u8; dec_cap];
        let mut ext_out = vec![0u8; dec_cap];

        let d1 = OwnEngine::STANDARD
            .decode_slice(enc_bytes, &mut own_out)
            .expect("decode_slice succeeds");
        let n2 = EXT_STANDARD
            .decode_slice(enc_bytes, &mut ext_out)
            .expect("decode_slice succeeds");
        assert_eq!(d1, &ext_out[..n2]);
        assert_eq!(d1, raw.as_slice());

        run_pair(
            cfg,
            "decode_slice (STD)",
            size,
            || {
                let res = OwnEngine::STANDARD
                    .decode_slice(black_box(enc_bytes), black_box(&mut own_out))
                    .expect("decode_slice succeeds");
                black_box(res.len());
            },
            || {
                let n = EXT_STANDARD
                    .decode_slice(black_box(enc_bytes), black_box(&mut ext_out))
                    .expect("decode_slice succeeds");
                black_box(n);
            },
        );
    }
}

fn bench_alphabets_and_display(cfg: &Config) {
    let custom_sizes: &[usize] = if cfg.bench_mode {
        &[32, 64, 1024]
    } else {
        &[32, 64]
    };

    print_separator(cfg);

    // 4. STANDARD_NO_PAD & URL_SAFE_NO_PAD encode_slice & decode_slice
    for &size in custom_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::STANDARD_NO_PAD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut own_out = vec![0u8; enc_len];
        let mut ext_out = vec![0u8; enc_len];

        let ext_n = EXT_STANDARD_NO_PAD
            .encode_slice(&raw, &mut ext_out)
            .expect("encode_slice succeeds");
        let own_s = OwnEngine::STANDARD_NO_PAD
            .encode_slice(&raw, &mut own_out)
            .expect("encode_slice succeeds");
        assert_eq!(own_s.as_bytes(), &ext_out[..ext_n]);

        run_pair(
            cfg,
            "encode_slice (STD_NO_PAD)",
            size,
            || {
                let s = OwnEngine::STANDARD_NO_PAD
                    .encode_slice(black_box(&raw), black_box(&mut own_out))
                    .expect("encode_slice succeeds");
                black_box(s);
            },
            || {
                let n = EXT_STANDARD_NO_PAD
                    .encode_slice(black_box(&raw), black_box(&mut ext_out))
                    .expect("encode_slice succeeds");
                black_box(n);
            },
        );

        let enc_bytes = ext_out[..ext_n].to_vec();
        let dec_cap = base64::decoded_len_estimate(enc_bytes.len());
        let mut own_dec = vec![0u8; dec_cap];
        let mut ext_dec = vec![0u8; dec_cap];

        run_pair(
            cfg,
            "decode_slice (STD_NO_PAD)",
            size,
            || {
                let d = OwnEngine::STANDARD_NO_PAD
                    .decode_slice(black_box(&enc_bytes), black_box(&mut own_dec))
                    .expect("decode_slice succeeds");
                black_box(d.len());
            },
            || {
                let n = EXT_STANDARD_NO_PAD
                    .decode_slice(black_box(&enc_bytes), black_box(&mut ext_dec))
                    .expect("decode_slice succeeds");
                black_box(n);
            },
        );
    }

    print_separator(cfg);

    for &size in custom_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::URL_SAFE_NO_PAD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut own_out = vec![0u8; enc_len];
        let mut ext_out = vec![0u8; enc_len];

        let ext_n = EXT_URL_SAFE_NO_PAD
            .encode_slice(&raw, &mut ext_out)
            .expect("encode_slice succeeds");
        let own_s = OwnEngine::URL_SAFE_NO_PAD
            .encode_slice(&raw, &mut own_out)
            .expect("encode_slice succeeds");
        assert_eq!(own_s.as_bytes(), &ext_out[..ext_n]);

        run_pair(
            cfg,
            "encode_slice (URL_NO_PAD)",
            size,
            || {
                let s = OwnEngine::URL_SAFE_NO_PAD
                    .encode_slice(black_box(&raw), black_box(&mut own_out))
                    .expect("encode_slice succeeds");
                black_box(s);
            },
            || {
                let n = EXT_URL_SAFE_NO_PAD
                    .encode_slice(black_box(&raw), black_box(&mut ext_out))
                    .expect("encode_slice succeeds");
                black_box(n);
            },
        );

        let enc_bytes = ext_out[..ext_n].to_vec();
        let dec_cap = base64::decoded_len_estimate(enc_bytes.len());
        let mut own_dec = vec![0u8; dec_cap];
        let mut ext_dec = vec![0u8; dec_cap];

        run_pair(
            cfg,
            "decode_slice (URL_NO_PAD)",
            size,
            || {
                let d = OwnEngine::URL_SAFE_NO_PAD
                    .decode_slice(black_box(&enc_bytes), black_box(&mut own_dec))
                    .expect("decode_slice succeeds");
                black_box(d.len());
            },
            || {
                let n = EXT_URL_SAFE_NO_PAD
                    .decode_slice(black_box(&enc_bytes), black_box(&mut ext_dec))
                    .expect("decode_slice succeeds");
                black_box(n);
            },
        );
    }

    print_separator(cfg);

    // 5. Custom Alphabet::new + unpadded Engine
    let own_custom_alpha =
        OwnAlphabet::new(CUSTOM_ALPHABET_STR).expect("valid custom Base64 alphabet");
    let own_custom_engine = OwnEngine::new(own_custom_alpha, OwnPadding::Unpadded);
    let ext_custom_alpha =
        ExtAlphabet::new(CUSTOM_ALPHABET_STR).expect("valid custom Base64 alphabet");
    let ext_custom_engine = GeneralPurpose::new(&ext_custom_alpha, NO_PAD);

    run_pair(
        cfg,
        "Alphabet+Engine::new",
        64,
        || {
            let alpha = OwnAlphabet::new(black_box(CUSTOM_ALPHABET_STR))
                .expect("valid custom Base64 alphabet");
            let engine = OwnEngine::new(alpha, OwnPadding::Unpadded);
            black_box(engine);
        },
        || {
            let alpha = ExtAlphabet::new(black_box(CUSTOM_ALPHABET_STR))
                .expect("valid custom Base64 alphabet");
            let engine = GeneralPurpose::new(&alpha, NO_PAD);
            black_box(engine);
        },
    );

    for &size in custom_sizes {
        let raw = make_data(size);
        let enc_len = own_custom_engine
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut own_out = vec![0u8; enc_len];
        let mut ext_out = vec![0u8; enc_len];

        let ext_n = ext_custom_engine
            .encode_slice(&raw, &mut ext_out)
            .expect("encode_slice succeeds");
        let own_s = own_custom_engine
            .encode_slice(&raw, &mut own_out)
            .expect("encode_slice succeeds");
        assert_eq!(own_s.as_bytes(), &ext_out[..ext_n]);

        run_pair(
            cfg,
            "encode_slice (CUSTOM)",
            size,
            || {
                let s = own_custom_engine
                    .encode_slice(black_box(&raw), black_box(&mut own_out))
                    .expect("encode_slice succeeds");
                black_box(s);
            },
            || {
                let n = ext_custom_engine
                    .encode_slice(black_box(&raw), black_box(&mut ext_out))
                    .expect("encode_slice succeeds");
                black_box(n);
            },
        );

        let enc_bytes = ext_out[..ext_n].to_vec();
        let dec_cap = base64::decoded_len_estimate(enc_bytes.len());
        let mut own_dec = vec![0u8; dec_cap];
        let mut ext_dec = vec![0u8; dec_cap];

        let d1 = own_custom_engine
            .decode_slice(&enc_bytes, &mut own_dec)
            .expect("decode_slice succeeds");
        let n2 = ext_custom_engine
            .decode_slice(&enc_bytes, &mut ext_dec)
            .expect("decode_slice succeeds");
        assert_eq!(d1, &ext_dec[..n2]);
        assert_eq!(d1, raw.as_slice());

        run_pair(
            cfg,
            "decode_slice (CUSTOM)",
            size,
            || {
                let d = own_custom_engine
                    .decode_slice(black_box(&enc_bytes), black_box(&mut own_dec))
                    .expect("decode_slice succeeds");
                black_box(d.len());
            },
            || {
                let n = ext_custom_engine
                    .decode_slice(black_box(&enc_bytes), black_box(&mut ext_dec))
                    .expect("decode_slice succeeds");
                black_box(n);
            },
        );
    }

    print_separator(cfg);

    // 6. Display formatting (zero-allocation into fmt::Write sink)
    let display_sizes: &[usize] = if cfg.bench_mode {
        &[32, 256, 1024, 16 * 1024]
    } else {
        &[32, 256]
    };
    for &size in display_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::STANDARD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut own_sink = SinkBuf::with_capacity(enc_len);
        let mut ext_sink = SinkBuf::with_capacity(enc_len);

        write!(&mut own_sink, "{}", own_b64::display(&raw)).expect("fmt write succeeds");
        write!(&mut ext_sink, "{}", ExtDisplay::new(&raw, &EXT_STANDARD))
            .expect("fmt write succeeds");
        assert_eq!(own_sink.buf, ext_sink.buf);

        run_pair(
            cfg,
            "Display (fmt::Write)",
            size,
            || {
                own_sink.clear();
                write!(&mut own_sink, "{}", own_b64::display(black_box(&raw)))
                    .expect("fmt write succeeds");
                black_box(own_sink.buf.len());
            },
            || {
                ext_sink.clear();
                write!(&mut ext_sink, "{}", ExtDisplay::new(black_box(&raw), &EXT_STANDARD))
                    .expect("fmt write succeeds");
                black_box(ext_sink.buf.len());
            },
        );
    }
}

#[cfg(feature = "alloc")]
fn bench_alloc(cfg: &Config) {
    let alloc_sizes: &[usize] = if cfg.bench_mode {
        &[32, 256, 1024, 16 * 1024, 1024 * 1024]
    } else {
        &[32, 256]
    };

    print_separator(cfg);

    for &size in alloc_sizes {
        let raw = make_data(size);
        let encoded = own_b64::encode(&raw);
        assert_eq!(encoded, EXT_STANDARD.encode(&raw));
        assert_eq!(own_b64::decode(&encoded).expect("decode succeeds"), raw.as_slice());

        run_pair(
            cfg,
            "encode -> String",
            size,
            || {
                let s = own_b64::encode(black_box(&raw));
                black_box(s);
            },
            || {
                let s = EXT_STANDARD.encode(black_box(&raw));
                black_box(s);
            },
        );

        run_pair(
            cfg,
            "decode -> Vec<u8>",
            size,
            || {
                let v = own_b64::decode(black_box(&encoded)).expect("decode succeeds");
                black_box(v);
            },
            || {
                let v = EXT_STANDARD
                    .decode(black_box(&encoded))
                    .expect("decode succeeds");
                black_box(v);
            },
        );
    }

    let url_alloc_sizes: &[usize] = &[32, 256];
    for &size in url_alloc_sizes {
        let raw = make_data(size);
        let encoded_url = own_b64::encode_url(&raw);
        assert_eq!(encoded_url, EXT_URL_SAFE_NO_PAD.encode(&raw));
        assert_eq!(own_b64::decode_url(&encoded_url).expect("decode_url succeeds"), raw.as_slice());

        run_pair(
            cfg,
            "encode_url -> String",
            size,
            || {
                let s = own_b64::encode_url(black_box(&raw));
                black_box(s);
            },
            || {
                let s = EXT_URL_SAFE_NO_PAD.encode(black_box(&raw));
                black_box(s);
            },
        );

        run_pair(
            cfg,
            "decode_url -> Vec<u8>",
            size,
            || {
                let v = own_b64::decode_url(black_box(&encoded_url)).expect("decode_url succeeds");
                black_box(v);
            },
            || {
                let v = EXT_URL_SAFE_NO_PAD
                    .decode(black_box(&encoded_url))
                    .expect("decode succeeds");
                black_box(v);
            },
        );
    }
}

#[cfg(feature = "amplify_io")]
fn bench_streaming_io(cfg: &Config) {
    let io_sizes: &[usize] = if cfg.bench_mode {
        &[32, 1024, 16 * 1024, 1024 * 1024]
    } else {
        &[32, 256]
    };

    print_separator(cfg);

    for &size in io_sizes {
        let raw = make_data(size);
        let enc_len = OwnEngine::STANDARD
            .encoded_len(size)
            .expect("encoded length fits in usize");
        let mut enc_vec = vec![0u8; enc_len];
        let enc_written = OwnEngine::STANDARD
            .encode_slice(&raw, &mut enc_vec)
            .expect("encode_slice succeeds")
            .len();
        enc_vec.truncate(enc_written);
        let enc_bytes = enc_vec.as_slice();

        let mut own_enc_buf = vec![0u8; enc_len];
        let mut ext_enc_buf = vec![0u8; enc_len];

        // 1. Slice -> Writer encode
        {
            let mut w = AmplifyCursor::new(own_enc_buf.as_mut_slice());
            let n1 = OwnEngine::STANDARD
                .encode_to(raw.as_slice(), &mut w)
                .expect("encode_to succeeds");
            let n2 = {
                let mut c = StdCursor::new(ext_enc_buf.as_mut_slice());
                let mut ew = EncoderWriter::new(&mut c, &EXT_STANDARD);
                ew.write_all(raw.as_slice()).expect("write_all succeeds");
                ew.finish().expect("finish succeeds").position() as usize
            };
            assert_eq!(&own_enc_buf[..n1], &ext_enc_buf[..n2]);
        }

        run_pair(
            cfg,
            "encode_to (Writer)",
            size,
            || {
                let mut writer = AmplifyCursor::new(own_enc_buf.as_mut_slice());
                let n = OwnEngine::STANDARD
                    .encode_to(black_box(raw.as_slice()), &mut writer)
                    .expect("encode_to succeeds");
                black_box(n);
            },
            || {
                let mut cursor = StdCursor::new(ext_enc_buf.as_mut_slice());
                let mut enc_writer = EncoderWriter::new(&mut cursor, &EXT_STANDARD);
                enc_writer
                    .write_all(black_box(raw.as_slice()))
                    .expect("write_all succeeds");
                let cursor_ref = enc_writer.finish().expect("finish succeeds");
                black_box(cursor_ref.position());
            },
        );

        // 2. Slice -> Writer decode
        let mut own_dec_buf = vec![0u8; size];
        let mut ext_dec_cursor_buf = vec![0u8; size];
        {
            let mut w = AmplifyCursor::new(own_dec_buf.as_mut_slice());
            let n1 = OwnEngine::STANDARD
                .decode_to(enc_bytes, &mut w)
                .expect("decode_to succeeds");
            assert_eq!(&own_dec_buf[..n1], raw.as_slice());
        }

        run_pair(
            cfg,
            "decode_to (Writer)",
            size,
            || {
                let mut writer = AmplifyCursor::new(own_dec_buf.as_mut_slice());
                let n = OwnEngine::STANDARD
                    .decode_to(black_box(enc_bytes), &mut writer)
                    .expect("decode_to succeeds");
                black_box(n);
            },
            || {
                let mut dec_reader = DecoderReader::new(black_box(enc_bytes), &EXT_STANDARD);
                let mut writer = StdCursor::new(ext_dec_cursor_buf.as_mut_slice());
                let n = io::copy(&mut dec_reader, &mut writer).expect("io::copy succeeds");
                black_box(n);
            },
        );

        // 3. Reader -> Writer encode
        run_pair(
            cfg,
            "encode_reader (R->W)",
            size,
            || {
                let mut reader = AmplifyCursor::new(black_box(raw.as_slice()));
                let mut writer = AmplifyCursor::new(own_enc_buf.as_mut_slice());
                let n = OwnEngine::STANDARD
                    .encode_reader(&mut reader, &mut writer)
                    .expect("encode_reader succeeds");
                black_box(n);
            },
            || {
                let mut reader = StdCursor::new(black_box(raw.as_slice()));
                let mut cursor = StdCursor::new(ext_enc_buf.as_mut_slice());
                let mut enc_writer = EncoderWriter::new(&mut cursor, &EXT_STANDARD);
                let n = io::copy(&mut reader, &mut enc_writer).expect("io::copy succeeds");
                let _ = enc_writer.finish().expect("finish succeeds");
                black_box(n);
            },
        );

        // 4. Reader -> Writer decode
        let mut ext_dec_vec = Vec::with_capacity(size);
        run_pair(
            cfg,
            "decode_reader (R->W)",
            size,
            || {
                let mut reader = AmplifyCursor::new(black_box(enc_bytes));
                let mut writer = AmplifyCursor::new(own_dec_buf.as_mut_slice());
                let n = OwnEngine::STANDARD
                    .decode_reader(&mut reader, &mut writer)
                    .expect("decode_reader succeeds");
                black_box(n);
            },
            || {
                ext_dec_vec.clear();
                let mut dec_reader = DecoderReader::new(black_box(enc_bytes), &EXT_STANDARD);
                let n = dec_reader
                    .read_to_end(&mut ext_dec_vec)
                    .expect("read_to_end succeeds");
                black_box(n);
            },
        );
    }
}

fn main() {
    let cfg = Config::from_args();
    if cfg.list_only {
        return;
    }

    if cfg.bench_mode {
        println!(
            "=== Benchmark: baid64::base64 ({}) vs ::base64 0.23.1 (alloc = {}, amplify_io = {}) \
             ===\n",
            env!("CARGO_PKG_VERSION"),
            cfg!(feature = "alloc"),
            cfg!(feature = "amplify_io"),
        );
        println!(
            "| Operation                    | Size    | baid64::base64                       | \
             ::base64 0.23.1                      | Ratio (own/ext) |"
        );
        print_separator(&cfg);
    }

    bench_slices(&cfg);
    bench_alphabets_and_display(&cfg);

    #[cfg(feature = "alloc")]
    bench_alloc(&cfg);

    #[cfg(feature = "amplify_io")]
    bench_streaming_io(&cfg);

    if cfg.bench_mode && !cfg!(feature = "amplify_io") {
        println!(
            "\nNote: pass `--all-features` (`cargo bench --bench base64 --all-features`) to \
             include `amplify_io` streaming benchmarks."
        );
    }
}
