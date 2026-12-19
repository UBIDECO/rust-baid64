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

#![allow(dead_code)]

use std::env;
#[cfg(not(any(miri, target_arch = "wasm32")))]
use std::time::{Duration, Instant};

pub struct Config {
    pub bench_mode: bool,
    pub list_only: bool,
    pub filter: Option<String>,
}

impl Config {
    pub fn from_args() -> Self {
        let mut bench_mode = false;
        let mut list_only = false;
        let mut filter = None;

        for arg in env::args().skip(1) {
            match arg.as_str() {
                "--bench" => bench_mode = true,
                "--list" => list_only = true,
                s if s.starts_with('-') => {}
                _ => filter = Some(arg),
            }
        }

        if cfg!(any(miri, target_arch = "wasm32")) {
            bench_mode = false;
        }

        Self {
            bench_mode,
            list_only,
            filter,
        }
    }

    pub fn matches(&self, label: &str, size: usize) -> bool {
        let Some(ref pat) = self.filter else {
            return true;
        };
        let full = format!("{label} {}", fmt_size(size));
        full.contains(pat.as_str())
    }
}

pub struct Stats {
    pub median_ns: f64,
    pub mad_pct: f64,
}

#[cfg(not(any(miri, target_arch = "wasm32")))]
pub fn measure<F: FnMut()>(mut f: F) -> Stats {
    let start = Instant::now();
    let mut iters = 1u64;
    loop {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        let elapsed = t0.elapsed();
        if elapsed >= Duration::from_millis(3) || iters >= 1_000_000 {
            let ns_per_iter = (elapsed.as_nanos() as f64) / (iters as f64);
            let target = (3_000_000.0 / ns_per_iter.max(1.0)) as u64;
            iters = target.clamp(1, 2_000_000);
            break;
        }
        iters = iters.saturating_mul(4);
        if start.elapsed() > Duration::from_millis(80) {
            break;
        }
    }

    for _ in 0..2 {
        for _ in 0..iters {
            f();
        }
    }

    const SAMPLES: usize = 25;
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        let ns = (t0.elapsed().as_nanos() as f64) / (iters as f64);
        samples.push(ns);
    }
    samples.sort_by(f64::total_cmp);
    let median_ns = samples[SAMPLES / 2];

    let mut devs: Vec<f64> = samples.iter().map(|x| (x - median_ns).abs()).collect();
    devs.sort_by(f64::total_cmp);
    let mad = devs[SAMPLES / 2];
    let mad_pct = if median_ns > 0.0 {
        (mad / median_ns) * 100.0
    } else {
        0.0
    };
    Stats { median_ns, mad_pct }
}

#[cfg(any(miri, target_arch = "wasm32"))]
pub fn measure<F: FnMut()>(mut f: F) -> Stats {
    f();
    Stats {
        median_ns: 1.0,
        mad_pct: 0.0,
    }
}

pub fn make_data(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ (len as u64);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        })
        .collect()
}

pub fn make_array<const N: usize>(seed: u64) -> [u8; N] {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ seed ^ (N as u64);
    let mut out = [0u8; N];
    for byte in &mut out {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state & 0xFF) as u8;
    }
    out
}

pub fn mib_per_sec(bytes: usize, ns: f64) -> f64 {
    if ns <= 0.0 {
        return 0.0;
    }
    ((bytes as f64) / (1024.0 * 1024.0)) / (ns * 1e-9)
}

pub fn fmt_size(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{} MiB", bytes / (1024 * 1024))
    } else if bytes >= 1024 {
        format!("{} KiB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

pub fn fmt_latency(ns: f64) -> String {
    if ns >= 10_000.0 {
        format!("{:>8.2} us", ns / 1_000.0)
    } else {
        format!("{:>8.2} ns", ns)
    }
}

pub struct SinkBuf {
    pub buf: Vec<u8>,
}

impl SinkBuf {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn clear(&mut self) { self.buf.clear(); }

    pub fn as_str(&self) -> &str {
        str::from_utf8(&self.buf).expect("SinkBuf only receives valid UTF-8")
    }
}

impl std::fmt::Write for SinkBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }
}
