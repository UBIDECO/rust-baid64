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

//! Compact, const-friendly, and auditable RFC 4648 Base64 encoding and
//! decoding.
//!
//! Provides compile-time validated [`Alphabet`]s, configurable [`Padding`]
//! modes, and zero-allocation slice primitives ([`Engine::encode_slice`],
//! [`Engine::decode_slice`], [`Engine::decoded_len`], [`Engine::display`]).
#![cfg_attr(
    feature = "amplify_io",
    doc = "With the `amplify_io` feature enabled, zero-allocation streaming I/O helpers \
           ([`Engine::encode_to`], [`Engine::encode_reader`], [`Engine::decode_to`], \
           [`Engine::decode_reader`]) are available."
)]
#![cfg_attr(
    not(feature = "amplify_io"),
    doc = "Enabling the `amplify_io` feature adds zero-allocation streaming I/O helpers \
           (`Engine::encode_to`, `Engine::encode_reader`, `Engine::decode_to`, \
           `Engine::decode_reader`)."
)]
#![cfg_attr(
    feature = "alloc",
    doc = "With the `alloc` feature enabled, allocating helpers ([`encode`], [`decode`], \
           [`encode_url`], [`decode_url`], [`Engine::encode`], [`Engine::decode`]) are also \
           available."
)]
#![cfg_attr(
    not(feature = "alloc"),
    doc = "Enabling the `alloc` feature adds allocating helpers (`encode`, `decode`, \
           `encode_url`, `decode_url`, `Engine::encode`, `Engine::decode`)."
)]
//!
//! All decoders strictly enforce canonical RFC 4648 §3.5 encoding by rejecting
//! non-zero trailing bits in 2- and 3-character final quanta.
//!
//! # Example
//!
//! ```
//! use baid64::base64::{self, Engine};
//!
//! let mut enc = [0u8; 16];
//! let s = Engine::STANDARD
//!     .encode_slice(b"light work.", &mut enc)
//!     .unwrap();
//! assert_eq!(s, "bGlnaHQgd29yay4=");
//!
//! let mut dec = [0u8; 16];
//! let raw = Engine::STANDARD
//!     .decode_slice(s.as_bytes(), &mut dec)
//!     .unwrap();
//! assert_eq!(raw, b"light work.");
//!
//! let mut url = [0u8; 4];
//! assert_eq!(
//!     Engine::URL_SAFE_NO_PAD
//!         .encode_slice(&[0xFB, 0xFF, 0xFE], &mut url)
//!         .unwrap(),
//!     "-__-"
//! );
//! assert_eq!(base64::display(b"light work.").to_string(), "bGlnaHQgd29yay4=");
//! ```

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::fmt::{self, Display, Formatter};

use amplify_derive::{Display, Error, From};
#[cfg(feature = "amplify_io")]
use amplify_io::traits::{Read, Write};
#[cfg(feature = "amplify_io")]
use amplify_io::{ErrorKind, IoError, IoResult};

#[cfg(feature = "amplify_io")]
use crate::io::read_chunk;

/// Standard RFC 4648 §4 64-character Base64 alphabet (`A-Za-z0-9+/`).
pub const STANDARD_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// URL- and filename-safe RFC 4648 §5 64-character Base64 alphabet
/// (`A-Za-z0-9-_`).
pub const URL_SAFE_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Standard Base64 padding byte (`'='`).
pub const PAD_BYTE: u8 = b'=';

const INVALID: u8 = 0xFF;

/// Errors occurring when constructing a custom Base64 [`Alphabet`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error)]
#[display(doc_comments)]
pub enum AlphabetError {
    /// alphabet must be 64 bytes long, but got {0}.
    InvalidLength(usize),

    /// byte {0:#04x} is not a printable non-whitespace ASCII character.
    NonGraphicAscii(u8),

    /// padding character `=` cannot be part of a Base64 alphabet.
    ReservedPaddingByte,

    /// duplicate byte {0:#04x} in Base64 alphabet.
    DuplicateByte(u8),
}

/// Validated 64-character ASCII lookup tables for Base64 encoding and decoding.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Alphabet {
    encode: [u8; 64],
    decode: [u8; 256],
}

impl Alphabet {
    /// Standard RFC 4648 §4 Base64 alphabet (`+` and `/`).
    pub const STANDARD: Self = match Self::new(STANDARD_ALPHABET) {
        Ok(alphabet) => alphabet,
        Err(_) => panic!("invalid standard Base64 alphabet"),
    };

    /// URL-safe RFC 4648 §5 Base64 alphabet (`-` and `_`).
    pub const URL_SAFE: Self = match Self::new(URL_SAFE_ALPHABET) {
        Ok(alphabet) => alphabet,
        Err(_) => panic!("invalid URL-safe Base64 alphabet"),
    };

    /// Builds a validated [`Alphabet`] from a 64-character ASCII string.
    ///
    /// # Errors
    ///
    /// Returns [`AlphabetError`] if `chars` is not 64 bytes long, contains
    /// whitespace or non-printable ASCII, includes `'='`, or repeats any byte.
    pub const fn new(chars: &str) -> Result<Self, AlphabetError> {
        let bytes = chars.as_bytes();
        if bytes.len() != 64 {
            return Err(AlphabetError::InvalidLength(bytes.len()));
        }

        let mut encode = [0u8; 64];
        let mut decode = [INVALID; 256];
        let mut idx: u8 = 0;
        while idx < 64 {
            let b = bytes[idx as usize];
            if !b.is_ascii_graphic() {
                return Err(AlphabetError::NonGraphicAscii(b));
            }
            if b == PAD_BYTE {
                return Err(AlphabetError::ReservedPaddingByte);
            }
            if decode[b as usize] != INVALID {
                return Err(AlphabetError::DuplicateByte(b));
            }
            encode[idx as usize] = b;
            decode[b as usize] = idx;
            idx += 1;
        }

        Ok(Self { encode, decode })
    }

    /// Returns the 64-byte encoding alphabet table.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] { &self.encode }

    /// Returns the 64-character encoding alphabet as a `&str`.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        match core::str::from_utf8(&self.encode) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        }
    }

    #[inline]
    const fn decode_symbol(&self, byte: u8, offset: usize) -> Result<u8, DecodeError> {
        let val = self.decode[byte as usize];
        if val == INVALID {
            if byte == PAD_BYTE {
                Err(DecodeError::InvalidPadding)
            } else {
                Err(DecodeError::InvalidByte { offset, byte })
            }
        } else {
            Ok(val)
        }
    }
}

/// Padding policy used by a Base64 [`Engine`].
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub enum Padding {
    /// Emits `'='` padding on encode and requires 4-byte padded quanta on
    /// decode.
    #[default]
    Padded,

    /// Omits `'='` padding on encode and rejects `'='` on decode.
    Unpadded,

    /// Omits `'='` padding on encode and accepts both canonically padded and
    /// unpadded inputs on decode.
    Optional,
}

/// Error returned when an output slice is too small to hold Base64-encoded
/// bytes.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error)]
#[display("output slice is too small for Base64 encoding")]
pub struct EncodeSliceError;

/// Errors occurring during Base64 decoding.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error)]
#[display(doc_comments)]
pub enum DecodeError {
    /// invalid Base64 byte {byte:#04x} at offset {offset}.
    InvalidByte {
        /// Zero-based byte offset in the encoded input.
        offset: usize,
        /// Offending input byte.
        byte: u8,
    },

    /// invalid Base64 input length {0}.
    InvalidLength(usize),

    /// invalid Base64 padding.
    InvalidPadding,

    /// non-canonical trailing bits in final Base64 character at offset
    /// {offset}.
    TrailingBits {
        /// Zero-based byte offset of the non-canonical final character.
        offset: usize,
    },
}

/// Errors occurring when decoding Base64 into a caller-provided slice.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum DecodeSliceError {
    /// invalid Base64 input.
    #[from]
    #[display(inner)]
    Decode(DecodeError),

    /// output slice is too small for decoded Base64 data.
    OutputSliceTooSmall,
}

/// Errors occurring during streaming Base64 decoding over `amplify_io` streams.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
#[derive(Clone, Eq, PartialEq, Hash, Debug, Display, Error, From)]
#[display(inner)]
pub enum DecodeIoError {
    /// Invalid Base64 input data.
    #[from]
    Decode(DecodeError),

    /// Stream I/O error.
    #[from]
    Io(IoError),
}

#[cfg(feature = "amplify_io")]
const fn adjust_decode_error(err: DecodeError, offset_base: usize) -> DecodeError {
    match err {
        DecodeError::InvalidByte { offset, byte } => DecodeError::InvalidByte {
            offset: offset_base.saturating_add(offset),
            byte,
        },
        DecodeError::TrailingBits { offset } => DecodeError::TrailingBits {
            offset: offset_base.saturating_add(offset),
        },
        other => other,
    }
}

/// Configurable, zero-state RFC 4648 Base64 codec engine.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Engine {
    alphabet: Alphabet,
    padding: Padding,
}

impl Default for Engine {
    fn default() -> Self { Self::STANDARD }
}

#[inline]
const fn pack4(s0: u8, s1: u8, s2: u8, s3: u8) -> [u8; 3] {
    let n = ((s0 as u32) << 18) | ((s1 as u32) << 12) | ((s2 as u32) << 6) | (s3 as u32);
    let [_, b0, b1, b2] = n.to_be_bytes();
    [b0, b1, b2]
}

impl Engine {
    /// Standard RFC 4648 §4 engine with `'='` padding.
    pub const STANDARD: Self = Self::new(Alphabet::STANDARD, Padding::Padded);

    /// Standard RFC 4648 §4 engine without `'='` padding.
    pub const STANDARD_NO_PAD: Self = Self::new(Alphabet::STANDARD, Padding::Unpadded);

    /// URL-safe RFC 4648 §5 engine with `'='` padding.
    pub const URL_SAFE: Self = Self::new(Alphabet::URL_SAFE, Padding::Padded);

    /// URL-safe RFC 4648 §5 engine without `'='` padding.
    pub const URL_SAFE_NO_PAD: Self = Self::new(Alphabet::URL_SAFE, Padding::Unpadded);

    /// Constructs a Base64 [`Engine`] from an [`Alphabet`] and [`Padding`]
    /// mode.
    #[must_use]
    pub const fn new(alphabet: Alphabet, padding: Padding) -> Self { Self { alphabet, padding } }

    /// Returns the [`Alphabet`] used by this engine.
    #[must_use]
    pub const fn alphabet(&self) -> &Alphabet { &self.alphabet }

    /// Returns the [`Padding`] mode used by this engine.
    #[must_use]
    pub const fn padding(&self) -> Padding { self.padding }

    /// Computes the exact Base64 character length for `raw_len` input bytes, or
    /// `None` on `usize` overflow.
    #[must_use]
    pub const fn encoded_len(&self, raw_len: usize) -> Option<usize> {
        if matches!(self.padding, Padding::Padded) {
            raw_len.div_ceil(3).checked_mul(4)
        } else {
            let Some(full) = (raw_len / 3).checked_mul(4) else {
                return None;
            };
            let tail = match raw_len % 3 {
                0 => 0,
                1 => 2,
                _ => 3,
            };
            full.checked_add(tail)
        }
    }

    /// Computes the maximum decoded byte length for `enc_len` Base64 bytes.
    #[must_use]
    pub const fn max_decoded_len(enc_len: usize) -> usize {
        let tail = match enc_len % 4 {
            0 | 1 => 0,
            2 => 1,
            _ => 2,
        };
        (enc_len / 4) * 3 + tail
    }

    /// Encodes `input` into `output`, returning the written ASCII subslice as a
    /// `&str`.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeSliceError`] if `output` is shorter than
    /// [`Self::encoded_len`].
    pub const fn encode_slice<'o>(
        &self,
        input: &[u8],
        output: &'o mut [u8],
    ) -> Result<&'o str, EncodeSliceError> {
        let Some(out_len) = self.encoded_len(input.len()) else {
            return Err(EncodeSliceError);
        };
        if output.len() < out_len {
            return Err(EncodeSliceError);
        }

        let enc = &self.alphabet.encode;
        let mut i = 0;
        let mut o = 0;

        while i + 3 <= input.len() {
            let n = u32::from_be_bytes([0, input[i], input[i + 1], input[i + 2]]);
            output[o] = enc[((n >> 18) & 0x3F) as usize];
            output[o + 1] = enc[((n >> 12) & 0x3F) as usize];
            output[o + 2] = enc[((n >> 6) & 0x3F) as usize];
            output[o + 3] = enc[(n & 0x3F) as usize];
            i += 3;
            o += 4;
        }

        let rem = input.len() - i;
        if rem == 1 {
            let n = u32::from_be_bytes([0, input[i], 0, 0]);
            output[o] = enc[((n >> 18) & 0x3F) as usize];
            output[o + 1] = enc[((n >> 12) & 0x3F) as usize];
            if matches!(self.padding, Padding::Padded) {
                output[o + 2] = PAD_BYTE;
                output[o + 3] = PAD_BYTE;
            }
        } else if rem == 2 {
            let n = u32::from_be_bytes([0, input[i], input[i + 1], 0]);
            output[o] = enc[((n >> 18) & 0x3F) as usize];
            output[o + 1] = enc[((n >> 12) & 0x3F) as usize];
            output[o + 2] = enc[((n >> 6) & 0x3F) as usize];
            if matches!(self.padding, Padding::Padded) {
                output[o + 3] = PAD_BYTE;
            }
        }

        match core::str::from_utf8(output.split_at(out_len).0) {
            Ok(s) => Ok(s),
            Err(_) => unreachable!(),
        }
    }

    /// Encodes `input` into a newly allocated [`String`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[must_use]
    pub fn encode(&self, input: impl AsRef<[u8]>) -> String {
        let bytes = input.as_ref();
        let out_len = self
            .encoded_len(bytes.len())
            .expect("Base64 encoded length overflows usize");
        let mut buf = vec![0u8; out_len];
        self.encode_slice(bytes, &mut buf)
            .expect("buffer is exact encoded length");
        String::from_utf8(buf).expect("Base64 alphabet is valid ASCII")
    }

    /// Wraps `data` in a zero-allocation [`Base64Display`] formatter using this
    /// engine.
    pub const fn display<'a>(&self, data: &'a [u8]) -> Base64Display<'a> {
        Base64Display {
            engine: *self,
            data,
        }
    }

    const fn decode_core(
        &self,
        input: &[u8],
        mut output: Option<&mut [u8]>,
    ) -> Result<usize, DecodeSliceError> {
        let len = input.len();
        if len == 0 {
            return Ok(0);
        }

        if (matches!(self.padding, Padding::Padded) && !len.is_multiple_of(4)) || len % 4 == 1 {
            return Err(DecodeSliceError::Decode(DecodeError::InvalidLength(len)));
        }

        let last = ((len - 1) / 4) * 4;
        let tail_len = len - last;
        let pad_len = if !matches!(self.padding, Padding::Unpadded) &&
            tail_len == 4 &&
            input[last + 3] == PAD_BYTE
        {
            if input[last + 2] == PAD_BYTE { 2 } else { 1 }
        } else {
            0
        };

        let tail_chars = tail_len - pad_len;
        let out_len = (last / 4) * 3 + (tail_chars - 1);
        let fits = match &output {
            Some(buf) => buf.len() >= out_len,
            None => true,
        };

        macro_rules! sym {
            ($idx:expr) => {
                match self.alphabet.decode_symbol(input[$idx], $idx) {
                    Ok(v) => v,
                    Err(e) => return Err(DecodeSliceError::Decode(e)),
                }
            };
        }

        let mut i = 0;
        let mut o = 0;
        while i < last {
            let [b0, b1, b2] = pack4(sym!(i), sym!(i + 1), sym!(i + 2), sym!(i + 3));
            if fits && let Some(ref mut buf) = output {
                buf[o] = b0;
                buf[o + 1] = b1;
                buf[o + 2] = b2;
                o += 3;
            }
            i += 4;
        }

        let (s0, s1) = (sym!(last), sym!(last + 1));
        if tail_chars == 2 {
            if s1 & 0x0F != 0 {
                return Err(DecodeSliceError::Decode(DecodeError::TrailingBits {
                    offset: last + 1,
                }));
            }
            if fits && let Some(ref mut buf) = output {
                buf[o] = (s0 << 2) | (s1 >> 4);
            }
        } else if tail_chars == 3 {
            let s2 = sym!(last + 2);
            if s2 & 0x03 != 0 {
                return Err(DecodeSliceError::Decode(DecodeError::TrailingBits {
                    offset: last + 2,
                }));
            }
            if fits && let Some(ref mut buf) = output {
                buf[o] = (s0 << 2) | (s1 >> 4);
                buf[o + 1] = (s1 << 4) | (s2 >> 2);
            }
        } else {
            let [b0, b1, b2] = pack4(s0, s1, sym!(last + 2), sym!(last + 3));
            if fits && let Some(ref mut buf) = output {
                buf[o] = b0;
                buf[o + 1] = b1;
                buf[o + 2] = b2;
            }
        }

        if !fits {
            return Err(DecodeSliceError::OutputSliceTooSmall);
        }

        Ok(out_len)
    }

    /// Validates `input` as canonical Base64 and returns its exact decoded byte
    /// length.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `input` contains invalid characters, invalid
    /// length or padding, or non-canonical trailing bits.
    pub const fn decoded_len(&self, input: &[u8]) -> Result<usize, DecodeError> {
        match self.decode_core(input, None) {
            Ok(len) => Ok(len),
            Err(DecodeSliceError::Decode(err)) => Err(err),
            Err(DecodeSliceError::OutputSliceTooSmall) => unreachable!(),
        }
    }

    /// Decodes Base64 `input` into `output`, returning the written byte
    /// subslice.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeSliceError::Decode`] if `input` is malformed or
    /// non-canonical, or [`DecodeSliceError::OutputSliceTooSmall`] if `input`
    /// is valid Base64 whose decoded representation exceeds `output.len()`.
    pub const fn decode_slice<'o>(
        &self,
        input: &[u8],
        output: &'o mut [u8],
    ) -> Result<&'o [u8], DecodeSliceError> {
        match self.decode_core(input, Some(output)) {
            Ok(out_len) => Ok(output.split_at(out_len).0),
            Err(err) => Err(err),
        }
    }

    /// Streams Base64-encoded bytes for `input` directly into `writer` without
    /// heap allocation, returning the number of ASCII bytes written.
    ///
    /// # Errors
    ///
    /// Returns an [`IoError`] if `writer` fails or if the encoded length
    /// overflows `usize`.
    #[cfg(feature = "amplify_io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
    pub fn encode_to<W: Write>(&self, input: &[u8], writer: &mut W) -> IoResult<usize> {
        if self.encoded_len(input.len()).is_none() {
            return Err(IoError::from_kind(ErrorKind::InvalidInput));
        }
        let mut buf = [0u8; 128];
        let mut written = 0usize;
        for chunk in input.chunks(96) {
            let s = self
                .encode_slice(chunk, &mut buf)
                .expect("96 bytes always fit in 128 Base64 characters");
            writer.write_all(s.as_bytes())?;
            written += s.len();
        }
        Ok(written)
    }

    /// Streams raw bytes from `reader`, Base64-encodes them on a fixed stack
    /// buffer, and writes the ASCII output to `writer`, returning the number of
    /// encoded bytes written.
    ///
    /// # Errors
    ///
    /// Propagates any [`IoError`] returned by `reader` or `writer`.
    #[cfg(feature = "amplify_io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
    pub fn encode_reader<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> IoResult<usize> {
        let mut encoder = StreamEncoder::new(*self);
        let mut chunk = [0u8; 96];
        loop {
            let n = read_chunk(reader, &mut chunk)?;
            if n == 0 {
                break;
            }
            encoder.feed(&chunk[..n], writer)?;
        }
        encoder.finish(writer)
    }

    /// Validates Base64 `input` and streams the decoded bytes directly into
    /// `writer` using a fixed stack buffer, returning the number of decoded
    /// bytes written.
    ///
    /// Syntax and canonical trailing bits are verified across `input` before
    /// writing any bytes to `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeIoError::Decode`] if `input` is invalid Base64, or
    /// [`DecodeIoError::Io`] if writing to `writer` fails.
    #[cfg(feature = "amplify_io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
    pub fn decode_to<W: Write>(
        &self,
        input: &[u8],
        writer: &mut W,
    ) -> Result<usize, DecodeIoError> {
        let _ = self.decoded_len(input)?;
        let mut decoder = StreamDecoder::new(*self);
        decoder.feed(input, writer)?;
        decoder.finish(writer)
    }

    /// Streams Base64-encoded bytes from `reader`, decodes them on a fixed
    /// stack buffer, and writes raw bytes to `writer`, returning the number of
    /// decoded bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeIoError::Decode`] if the Base64 stream is malformed, or
    /// [`DecodeIoError::Io`] if reading or writing fails.
    #[cfg(feature = "amplify_io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
    pub fn decode_reader<R: Read, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<usize, DecodeIoError> {
        let mut decoder = StreamDecoder::new(*self);
        let mut chunk = [0u8; 128];
        loop {
            let n = read_chunk(reader, &mut chunk)?;
            if n == 0 {
                break;
            }
            decoder.feed(&chunk[..n], writer)?;
        }
        decoder.finish(writer)
    }

    /// Decodes Base64 `input` into a newly allocated [`Vec<u8>`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `input` contains invalid characters, invalid
    /// length or padding, or non-canonical trailing bits.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn decode(&self, input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
        let bytes = input.as_ref();
        let out_len = self.decoded_len(bytes)?;
        let mut buf = vec![0u8; out_len];
        match self.decode_slice(bytes, &mut buf) {
            Ok(_) => Ok(buf),
            Err(_) => unreachable!("input validated and sized via decoded_len"),
        }
    }
}

#[cfg(feature = "amplify_io")]
struct StreamEncoder {
    engine: Engine,
    in_buf: [u8; 96],
    fill: usize,
    written: usize,
}

#[cfg(feature = "amplify_io")]
impl StreamEncoder {
    const fn new(engine: Engine) -> Self {
        Self {
            engine,
            in_buf: [0u8; 96],
            fill: 0,
            written: 0,
        }
    }

    fn feed<W: Write>(&mut self, mut chunk: &[u8], writer: &mut W) -> IoResult<()> {
        let mut out_buf = [0u8; 128];
        while !chunk.is_empty() {
            let take = chunk.len().min(self.in_buf.len() - self.fill);
            self.in_buf[self.fill..self.fill + take].copy_from_slice(&chunk[..take]);
            self.fill += take;
            chunk = &chunk[take..];

            if self.fill == self.in_buf.len() {
                let s = self
                    .engine
                    .encode_slice(&self.in_buf, &mut out_buf)
                    .expect("96 bytes always fit in 128 Base64 characters");
                writer.write_all(s.as_bytes())?;
                self.written = self
                    .written
                    .checked_add(s.len())
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                self.fill = 0;
            }
        }
        Ok(())
    }

    fn finish<W: Write>(self, writer: &mut W) -> IoResult<usize> {
        if self.fill > 0 {
            let mut out_buf = [0u8; 128];
            let s = self
                .engine
                .encode_slice(&self.in_buf[..self.fill], &mut out_buf)
                .expect("<= 96 bytes always fit in 128 Base64 characters");
            writer.write_all(s.as_bytes())?;
            return self
                .written
                .checked_add(s.len())
                .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput));
        }
        Ok(self.written)
    }
}

#[cfg(feature = "amplify_io")]
struct StreamDecoder {
    engine: Engine,
    interior: Engine,
    buf: [u8; 132],
    fill: usize,
    total_in: usize,
    total_out: usize,
}

#[cfg(feature = "amplify_io")]
impl StreamDecoder {
    const fn new(engine: Engine) -> Self {
        Self {
            engine,
            interior: Engine::new(engine.alphabet, Padding::Unpadded),
            buf: [0u8; 132],
            fill: 0,
            total_in: 0,
            total_out: 0,
        }
    }

    fn feed<W: Write>(&mut self, mut chunk: &[u8], writer: &mut W) -> Result<(), DecodeIoError> {
        let mut out_buf = [0u8; 96];
        while !chunk.is_empty() {
            let take = chunk.len().min(self.buf.len() - self.fill);
            self.buf[self.fill..self.fill + take].copy_from_slice(&chunk[..take]);
            self.fill += take;
            chunk = &chunk[take..];

            if self.total_in.checked_add(self.fill).is_none() {
                return Err(IoError::from_kind(ErrorKind::InvalidInput).into());
            }

            if self.fill > 4 {
                let ready = ((self.fill - 1) / 4) * 4;
                let decoded = match self.interior.decode_slice(&self.buf[..ready], &mut out_buf) {
                    Ok(slice) => slice,
                    Err(DecodeSliceError::Decode(err)) => {
                        return Err(adjust_decode_error(err, self.total_in).into());
                    }
                    Err(DecodeSliceError::OutputSliceTooSmall) => {
                        unreachable!("128 Base64 chars always decode to 96 bytes")
                    }
                };
                let next_out = self
                    .total_out
                    .checked_add(decoded.len())
                    .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
                writer.write_all(decoded)?;
                self.total_out = next_out;
                self.buf.copy_within(ready..self.fill, 0);
                self.fill -= ready;
                self.total_in += ready;
            }
        }
        Ok(())
    }

    fn finish<W: Write>(self, writer: &mut W) -> Result<usize, DecodeIoError> {
        if self.total_in == 0 && self.fill == 0 {
            return Ok(0);
        }
        let total_len = self
            .total_in
            .checked_add(self.fill)
            .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
        if (matches!(self.engine.padding, Padding::Padded) && !total_len.is_multiple_of(4)) ||
            total_len % 4 == 1
        {
            return Err(DecodeError::InvalidLength(total_len).into());
        }

        let mut out_buf = [0u8; 3];
        let decoded = match self
            .engine
            .decode_slice(&self.buf[..self.fill], &mut out_buf)
        {
            Ok(slice) => slice,
            Err(DecodeSliceError::Decode(err)) => {
                return Err(adjust_decode_error(err, self.total_in).into());
            }
            Err(DecodeSliceError::OutputSliceTooSmall) => {
                unreachable!("<= 4 Base64 chars always decode to <= 3 bytes")
            }
        };
        let next_out = self
            .total_out
            .checked_add(decoded.len())
            .ok_or_else(|| IoError::from_kind(ErrorKind::InvalidInput))?;
        writer.write_all(decoded)?;
        Ok(next_out)
    }
}

/// Zero-allocation [`Display`] adapter for formatting byte slices as Base64.
#[must_use]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Base64Display<'a> {
    engine: Engine,
    data: &'a [u8],
}

impl Display for Base64Display<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // 96 raw bytes = 32 triplets = 128 Base64 characters with no interior
        // padding.
        let mut buf = [0u8; 128];
        for chunk in self.data.chunks(96) {
            let s = self
                .engine
                .encode_slice(chunk, &mut buf)
                .expect("96 bytes always fit in 128 Base64 characters");
            f.write_str(s)?;
        }
        Ok(())
    }
}

/// Encodes `input` using the standard RFC 4648 §4 padded Base64 engine.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[must_use]
pub fn encode(input: impl AsRef<[u8]>) -> String { Engine::STANDARD.encode(input) }

/// Decodes `input` using the standard RFC 4648 §4 padded Base64 engine.
///
/// # Errors
///
/// Returns [`DecodeError`] if `input` is not valid padded RFC 4648 Base64.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn decode(input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
    Engine::STANDARD.decode(input)
}

/// Encodes `input` using the URL-safe unpadded RFC 4648 §5 Base64 engine.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[must_use]
pub fn encode_url(input: impl AsRef<[u8]>) -> String { Engine::URL_SAFE_NO_PAD.encode(input) }

/// Decodes `input` using the URL-safe unpadded RFC 4648 §5 Base64 engine.
///
/// # Errors
///
/// Returns [`DecodeError`] if `input` is not valid unpadded URL-safe Base64.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn decode_url(input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
    Engine::URL_SAFE_NO_PAD.decode(input)
}

/// Wraps `data` in a zero-allocation [`Base64Display`] formatter using
/// [`Engine::STANDARD`].
pub const fn display(data: &[u8]) -> Base64Display<'_> { Engine::STANDARD.display(data) }

#[cfg(test)]
mod tests {
    use core::fmt::Write;

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    use super::*;

    struct StackStr<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> StackStr<N> {
        const fn new() -> Self {
            Self {
                buf: [0; N],
                len: 0,
            }
        }

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).expect("valid UTF-8")
        }
    }

    impl<const N: usize> Write for StackStr<N> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let bytes = s.as_bytes();
            if bytes.len() > N - self.len {
                return Err(fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            Ok(())
        }
    }

    fn format_display<const N: usize>(value: impl Display) -> StackStr<N> {
        let mut out = StackStr::new();
        write!(&mut out, "{value}").expect("stack buffer fits formatted output");
        out
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn rfc4648_vectors() {
        let vectors: &[(&[u8], &str, &str)] = &[
            (b"", "", ""),
            (b"f", "Zg==", "Zg"),
            (b"fo", "Zm8=", "Zm8"),
            (b"foo", "Zm9v", "Zm9v"),
            (b"foob", "Zm9vYg==", "Zm9vYg"),
            (b"fooba", "Zm9vYmE=", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy", "Zm9vYmFy"),
        ];

        let opt = Engine::new(Alphabet::STANDARD, Padding::Optional);
        let mut enc_buf = [0u8; 16];
        let mut dec_buf = [0u8; 16];

        for &(raw, padded, unpadded) in vectors {
            assert_eq!(Engine::STANDARD.encode_slice(raw, &mut enc_buf), Ok(padded));
            assert_eq!(format_display::<16>(display(raw)).as_str(), padded);
            assert_eq!(Engine::STANDARD_NO_PAD.encode_slice(raw, &mut enc_buf), Ok(unpadded));
            assert_eq!(
                format_display::<16>(Engine::STANDARD_NO_PAD.display(raw)).as_str(),
                unpadded
            );

            assert_eq!(Engine::STANDARD.decode_slice(padded.as_bytes(), &mut dec_buf), Ok(raw));
            assert_eq!(
                Engine::STANDARD_NO_PAD.decode_slice(unpadded.as_bytes(), &mut dec_buf),
                Ok(raw)
            );
            assert_eq!(opt.decode_slice(padded.as_bytes(), &mut dec_buf), Ok(raw));
            assert_eq!(opt.decode_slice(unpadded.as_bytes(), &mut dec_buf), Ok(raw));
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn url_safe_and_streaming_display() {
        let data = [0xFB, 0xFF, 0xBF, 0xFE];
        let mut enc_buf = [0u8; 16];
        let mut dec_buf = [0u8; 16];

        assert_eq!(Engine::STANDARD.encode_slice(&data, &mut enc_buf), Ok("+/+//g=="));
        assert_eq!(Engine::URL_SAFE_NO_PAD.encode_slice(&data, &mut enc_buf), Ok("-_-__g"));
        assert_eq!(Engine::STANDARD.decode_slice(b"+/+//g==", &mut dec_buf), Ok(data.as_slice()));
        assert_eq!(
            Engine::URL_SAFE_NO_PAD.decode_slice(b"-_-__g", &mut dec_buf),
            Ok(data.as_slice())
        );
        assert_eq!(Engine::URL_SAFE.encode_slice(&data, &mut enc_buf), Ok("-_-__g=="));
        assert_eq!(Engine::URL_SAFE.decode_slice(b"-_-__g==", &mut dec_buf), Ok(data.as_slice()));

        // Exercise multi-chunk Base64Display (chunk boundary at 96 bytes) and
        // round-trip across every remainder class without heap allocation.
        let mut raw_buf = [0u8; 260];
        let mut std_buf = [0u8; 512];
        let mut url_buf = [0u8; 512];
        let mut round_buf = [0u8; 260];

        for len in 0..=260 {
            for (i, slot) in raw_buf[..len].iter_mut().enumerate() {
                *slot = u8::try_from((i * 37 + 11) & 0xFF).expect("masked to u8");
            }
            let input = &raw_buf[..len];
            let std_enc = Engine::STANDARD
                .encode_slice(input, &mut std_buf)
                .expect("fits");
            let url_enc = Engine::URL_SAFE_NO_PAD
                .encode_slice(input, &mut url_buf)
                .expect("fits");

            assert_eq!(format_display::<512>(display(input)).as_str(), std_enc);
            assert_eq!(
                format_display::<512>(Engine::URL_SAFE_NO_PAD.display(input)).as_str(),
                url_enc
            );
            assert_eq!(
                Engine::STANDARD.decode_slice(std_enc.as_bytes(), &mut round_buf),
                Ok(input)
            );
            assert_eq!(
                Engine::URL_SAFE_NO_PAD.decode_slice(url_enc.as_bytes(), &mut round_buf),
                Ok(input)
            );
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn const_codec_and_alphabet_validation() {
        const CONST_ENC: [u8; 8] = {
            let mut buf = [0u8; 8];
            match Engine::STANDARD.encode_slice(b"Rust!", &mut buf) {
                Ok(_) => buf,
                Err(_) => panic!("encode failed"),
            }
        };
        const CONST_DEC: [u8; 5] = {
            let mut out = [0u8; 5];
            match Engine::STANDARD.decode_slice(&CONST_ENC, &mut out) {
                Ok(_) => out,
                Err(_) => panic!("decode failed"),
            }
        };
        assert_eq!(&CONST_ENC, b"UnVzdCE=");
        assert_eq!(&CONST_DEC, b"Rust!");
        assert_eq!(Alphabet::STANDARD.as_str(), STANDARD_ALPHABET);
        assert_eq!(Alphabet::URL_SAFE.as_bytes(), URL_SAFE_ALPHABET.as_bytes());
        assert_eq!(Engine::default(), Engine::STANDARD);
        assert_eq!(Engine::STANDARD.alphabet(), &Alphabet::STANDARD);
        assert_eq!(Engine::STANDARD.padding(), Padding::Padded);
        assert_eq!(Padding::default(), Padding::Padded);
        assert!(Padding::Padded < Padding::Unpadded && Padding::Unpadded < Padding::Optional);

        // Runtime custom alphabet construction and round-trip.
        let custom = Alphabet::new(crate::BAID64_ALPHABET).expect("valid custom alphabet");
        assert_eq!(custom.as_str(), crate::BAID64_ALPHABET);
        assert_eq!(custom.as_bytes(), crate::BAID64_ALPHABET.as_bytes());
        let custom_engine = Engine::new(custom, Padding::Optional);
        let mut custom_enc = [0u8; 8];
        let mut custom_dec = [0u8; 4];
        let enc_s = custom_engine
            .encode_slice(&[0xFB, 0xFF, 0xFE], &mut custom_enc)
            .expect("fits");
        assert_eq!(enc_s, "_~~_");
        assert_eq!(
            custom_engine.decode_slice(enc_s.as_bytes(), &mut custom_dec),
            Ok([0xFB, 0xFF, 0xFE].as_slice())
        );

        // Overflow and length helpers across all padding modes.
        assert_eq!(Engine::STANDARD.encoded_len(usize::MAX), None);
        assert_eq!(Engine::STANDARD_NO_PAD.encoded_len(usize::MAX), None);
        assert_eq!(custom_engine.encoded_len(usize::MAX), None);
        assert_eq!(Engine::max_decoded_len(0), 0);
        assert_eq!(Engine::max_decoded_len(1), 0);
        assert_eq!(Engine::max_decoded_len(2), 1);
        assert_eq!(Engine::max_decoded_len(3), 2);
        assert_eq!(Engine::max_decoded_len(4), 3);
        assert_eq!(Engine::max_decoded_len(6), 4);
        assert_eq!(Engine::max_decoded_len(7), 5);
        assert_eq!(Engine::STANDARD.decoded_len(b""), Ok(0));
        assert_eq!(Engine::STANDARD.decoded_len(b"Zg=="), Ok(1));
        assert_eq!(Engine::STANDARD.decoded_len(b"Zm8="), Ok(2));
        assert_eq!(Engine::STANDARD.decoded_len(b"Zm9v"), Ok(3));
        assert_eq!(Engine::STANDARD.decoded_len(b"A"), Err(DecodeError::InvalidLength(1)));

        assert_eq!(Alphabet::new(""), Err(AlphabetError::InvalidLength(0)));
        assert_eq!(Alphabet::new("short"), Err(AlphabetError::InvalidLength(5)));
        assert_eq!(Alphabet::new(&STANDARD_ALPHABET[..63]), Err(AlphabetError::InvalidLength(63)));
        let mut with_space = [0u8; 64];
        with_space.copy_from_slice(STANDARD_ALPHABET.as_bytes());
        with_space[63] = b' ';
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_space).expect("ascii")),
            Err(AlphabetError::NonGraphicAscii(b' '))
        );
        with_space[63] = 0x7F;
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_space).expect("ascii")),
            Err(AlphabetError::NonGraphicAscii(0x7F))
        );
        // 62 ASCII chars + 2-byte UTF-8 'é' (0xC3, 0xA9) = 64 bytes total.
        let non_ascii_64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789é";
        assert_eq!(non_ascii_64.len(), 64);
        assert_eq!(Alphabet::new(non_ascii_64), Err(AlphabetError::NonGraphicAscii(0xC3)));

        let mut with_pad = [0u8; 64];
        with_pad.copy_from_slice(STANDARD_ALPHABET.as_bytes());
        with_pad[0] = b'=';
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_pad).expect("ascii")),
            Err(AlphabetError::ReservedPaddingByte)
        );
        let mut with_dup = [0u8; 64];
        with_dup.copy_from_slice(STANDARD_ALPHABET.as_bytes());
        with_dup[63] = b'A';
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_dup).expect("ascii")),
            Err(AlphabetError::DuplicateByte(b'A'))
        );

        for err in [
            AlphabetError::InvalidLength(5),
            AlphabetError::NonGraphicAscii(b' '),
            AlphabetError::ReservedPaddingByte,
            AlphabetError::DuplicateByte(b'A'),
        ] {
            let as_err: &dyn core::error::Error = &err;
            assert!(!format_display::<96>(as_err).as_str().is_empty());
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn strict_rejection_and_slice_bounds() {
        let opt = Engine::new(Alphabet::STANDARD, Padding::Optional);
        let mut out = [0u8; 16];
        let decode_std = |s: &str| {
            let mut buf = [0u8; 16];
            Engine::STANDARD
                .decode_slice(s.as_bytes(), &mut buf)
                .map(|b| b.len())
        };
        let decode_nopad = |s: &str| {
            let mut buf = [0u8; 16];
            Engine::STANDARD_NO_PAD
                .decode_slice(s.as_bytes(), &mut buf)
                .map(|b| b.len())
        };
        let decode_opt = |s: &str| {
            let mut buf = [0u8; 16];
            opt.decode_slice(s.as_bytes(), &mut buf).map(|b| b.len())
        };

        assert_eq!(decode_std("Zm9v"), Ok(3));
        assert_eq!(decode_nopad("Zm9v"), Ok(3));
        assert_eq!(decode_opt("Zm9v"), Ok(3));

        // Invalid lengths
        assert_eq!(decode_std("A"), Err(DecodeSliceError::Decode(DecodeError::InvalidLength(1))));
        assert_eq!(decode_std("Zg"), Err(DecodeSliceError::Decode(DecodeError::InvalidLength(2))));
        assert_eq!(decode_std("Zm8"), Err(DecodeSliceError::Decode(DecodeError::InvalidLength(3))));
        assert_eq!(decode_nopad("A"), Err(DecodeSliceError::Decode(DecodeError::InvalidLength(1))));
        assert_eq!(
            decode_nopad("Zm9vA"),
            Err(DecodeSliceError::Decode(DecodeError::InvalidLength(5)))
        );
        assert_eq!(decode_opt("A"), Err(DecodeSliceError::Decode(DecodeError::InvalidLength(1))));

        // Malformed padding
        for bad_pad in ["====", "A===", "=AAA", "A=AA", "AB=A", "Zg==Zm9v"] {
            assert_eq!(
                decode_std(bad_pad),
                Err(DecodeSliceError::Decode(DecodeError::InvalidPadding)),
                "input: {bad_pad}"
            );
            assert_eq!(
                decode_opt(bad_pad),
                Err(DecodeSliceError::Decode(DecodeError::InvalidPadding)),
                "input: {bad_pad}"
            );
        }
        assert_eq!(decode_opt("Zg="), Err(DecodeSliceError::Decode(DecodeError::InvalidPadding)));
        assert_eq!(
            decode_opt("Zm9v=="),
            Err(DecodeSliceError::Decode(DecodeError::InvalidPadding))
        );
        assert_eq!(
            decode_nopad("Zg=="),
            Err(DecodeSliceError::Decode(DecodeError::InvalidPadding))
        );
        assert_eq!(
            decode_nopad("Zm8="),
            Err(DecodeSliceError::Decode(DecodeError::InvalidPadding))
        );

        // Invalid characters with exact offsets
        assert_eq!(
            Engine::STANDARD.decode_slice(b"Zm$v", &mut out),
            Err(DecodeSliceError::Decode(DecodeError::InvalidByte {
                offset: 2,
                byte: b'$'
            }))
        );
        assert_eq!(
            Engine::STANDARD.decode_slice(b"!===", &mut out),
            Err(DecodeSliceError::Decode(DecodeError::InvalidByte {
                offset: 0,
                byte: b'!'
            }))
        );

        // Non-canonical trailing bits (RFC 4648 §3.5)
        assert_eq!(
            decode_std("Zh=="),
            Err(DecodeSliceError::Decode(DecodeError::TrailingBits { offset: 1 }))
        );
        assert_eq!(
            decode_nopad("Zh"),
            Err(DecodeSliceError::Decode(DecodeError::TrailingBits { offset: 1 }))
        );
        assert_eq!(
            decode_std("Zm9="),
            Err(DecodeSliceError::Decode(DecodeError::TrailingBits { offset: 2 }))
        );
        assert_eq!(
            decode_nopad("Zm9"),
            Err(DecodeSliceError::Decode(DecodeError::TrailingBits { offset: 2 }))
        );

        // Slice bounds checks
        let mut tiny_enc = [0u8; 3];
        assert_eq!(Engine::STANDARD.encode_slice(b"f", &mut tiny_enc), Err(EncodeSliceError));
        assert_eq!(
            format_display::<64>(&EncodeSliceError).as_str(),
            "output slice is too small for Base64 encoding"
        );
        let _: &dyn core::error::Error = &EncodeSliceError;

        let mut tiny_dec = [0xAAu8; 2];
        assert_eq!(
            Engine::STANDARD.decode_slice(b"Zm9v", &mut tiny_dec),
            Err(DecodeSliceError::OutputSliceTooSmall)
        );
        assert_eq!(tiny_dec, [0xAAu8; 2], "output slice untouched on overflow");

        // Invalid input still reports DecodeError even when output slice is too
        // small.
        assert_eq!(
            Engine::STANDARD.decode_slice(b"Zm$vYmFy", &mut tiny_dec),
            Err(DecodeSliceError::Decode(DecodeError::InvalidByte {
                offset: 2,
                byte: b'$'
            }))
        );

        // Display formatter propagates fmt::Error when sink overflows.
        let mut tiny_fmt = StackStr::<2>::new();
        assert_eq!(write!(&mut tiny_fmt, "{}", display(b"foo")), Err(fmt::Error));

        // Error Display / core::error::Error implementations across all
        // variants.
        for dec_err in [
            DecodeError::InvalidByte {
                offset: 1,
                byte: b'?',
            },
            DecodeError::InvalidLength(5),
            DecodeError::InvalidPadding,
            DecodeError::TrailingBits { offset: 2 },
        ] {
            let slice_err = DecodeSliceError::from(dec_err);
            let as_err: &dyn core::error::Error = &slice_err;
            assert_eq!(
                format_display::<96>(as_err).as_str(),
                format_display::<96>(&dec_err).as_str()
            );
        }
        let small_err: &dyn core::error::Error = &DecodeSliceError::OutputSliceTooSmall;
        assert_eq!(
            format_display::<96>(small_err).as_str(),
            "output slice is too small for decoded Base64 data."
        );
    }

    #[cfg(feature = "amplify_io")]
    struct PartialReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        interrupt_next: bool,
    }

    #[cfg(feature = "amplify_io")]
    impl<'a> PartialReader<'a> {
        const fn new(data: &'a [u8], step: usize) -> Self {
            Self {
                data,
                pos: 0,
                step,
                interrupt_next: true,
            }
        }
    }

    #[cfg(feature = "amplify_io")]
    impl Read for PartialReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
            if self.interrupt_next {
                self.interrupt_next = false;
                return Err(IoError::from_kind(ErrorKind::Interrupted));
            }
            self.interrupt_next = true;
            if buf.is_empty() || self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[cfg(feature = "amplify_io")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn streaming_io() {
        use amplify_io::Cursor;

        // Multi-chunk streaming encode/decode with 1-byte partial + interrupted
        // reads.
        let mut raw_buf = [0u8; 260];
        let mut expected_buf = [0u8; 512];
        let mut dec_expected_buf = [0u8; 260];

        let opt_engine = Engine::new(Alphabet::STANDARD, Padding::Optional);

        for len in [0usize, 1, 2, 3, 4, 95, 96, 97, 192, 193, 260] {
            for (i, slot) in raw_buf[..len].iter_mut().enumerate() {
                *slot = u8::try_from((i * 43 + 7) & 0xFF).expect("masked to u8");
            }
            let raw = &raw_buf[..len];

            for engine in [
                Engine::STANDARD,
                Engine::STANDARD_NO_PAD,
                Engine::URL_SAFE,
                Engine::URL_SAFE_NO_PAD,
                opt_engine,
            ] {
                let expected = engine
                    .encode_slice(raw, &mut expected_buf)
                    .expect("stack buffer fits");

                // encode_to & decode_to
                let mut enc_cur = Cursor::new([0u8; 512]);
                let n = engine.encode_to(raw, &mut enc_cur).expect("encode_to");
                assert_eq!(n, expected.len());
                assert_eq!(&enc_cur.get_ref()[..n], expected.as_bytes());

                let mut dec_cur = Cursor::new([0u8; 260]);
                let dn = engine
                    .decode_to(expected.as_bytes(), &mut dec_cur)
                    .expect("decode_to");
                assert_eq!(dn, raw.len());
                assert_eq!(&dec_cur.get_ref()[..dn], raw);
                assert_eq!(engine.decoded_len(expected.as_bytes()), Ok(raw.len()));

                // encode_reader & decode_reader with 1-byte reads + Interrupted
                let mut r_raw = PartialReader::new(raw, 1);
                let mut enc_cur2 = Cursor::new([0u8; 512]);
                let n2 = engine
                    .encode_reader(&mut r_raw, &mut enc_cur2)
                    .expect("encode_reader");
                assert_eq!(n2, expected.len());
                assert_eq!(&enc_cur2.get_ref()[..n2], expected.as_bytes());

                let mut r_enc = PartialReader::new(expected.as_bytes(), 1);
                let mut dec_cur2 = Cursor::new([0u8; 260]);
                let dn2 = engine
                    .decode_reader(&mut r_enc, &mut dec_cur2)
                    .expect("decode_reader");
                assert_eq!(dn2, raw.len());
                assert_eq!(&dec_cur2.get_ref()[..dn2], raw);

                // Compare decode_slice consistency
                assert_eq!(
                    engine
                        .decode_slice(expected.as_bytes(), &mut dec_expected_buf)
                        .expect("decode_slice"),
                    raw
                );
            }

            // Optional padding engine also accepts padded Base64 streams.
            let std_padded = Engine::STANDARD
                .encode_slice(raw, &mut expected_buf)
                .expect("fits");
            let mut opt_cur = Cursor::new([0u8; 260]);
            let opt_n = opt_engine
                .decode_to(std_padded.as_bytes(), &mut opt_cur)
                .expect("opt decode_to padded");
            assert_eq!(&opt_cur.get_ref()[..opt_n], raw);
            let mut opt_cur2 = Cursor::new([0u8; 260]);
            let opt_n2 = opt_engine
                .decode_reader(&mut PartialReader::new(std_padded.as_bytes(), 3), &mut opt_cur2)
                .expect("opt decode_reader padded");
            assert_eq!(&opt_cur2.get_ref()[..opt_n2], raw);
        }

        // decode_to validates input before writing any bytes to writer.
        let mut untouched = Cursor::new([0xAAu8; 16]);
        assert_eq!(
            Engine::STANDARD.decode_to(b"Zm9vZm$v", &mut untouched),
            Err(DecodeIoError::Decode(DecodeError::InvalidByte {
                offset: 6,
                byte: b'$'
            }))
        );
        assert_eq!(untouched.position(), 0);
        assert_eq!(*untouched.get_ref(), [0xAAu8; 16]);
        assert_eq!(Engine::STANDARD.decode_to(b"Zm9v", &mut untouched), Ok(3));
        assert_eq!(&untouched.get_ref()[..3], b"foo");

        // Streaming DecodeError parity & derived Display / Error traits.
        let mut sink = Cursor::new([0u8; 64]);
        let bad_byte = Engine::STANDARD
            .decode_reader(&mut PartialReader::new(b"Zm9vZm$v", 1), &mut sink)
            .expect_err("must reject invalid byte");
        assert_eq!(
            bad_byte,
            DecodeIoError::Decode(DecodeError::InvalidByte {
                offset: 6,
                byte: b'$'
            })
        );
        let as_err: &dyn core::error::Error = &bad_byte;
        assert_eq!(format_display::<64>(as_err).as_str(), "invalid Base64 byte 0x24 at offset 6.");

        let bad_pad = Engine::STANDARD
            .decode_reader(&mut PartialReader::new(b"Zg==Zm9v", 1), &mut sink)
            .expect_err("must reject interior padding");
        assert_eq!(bad_pad, DecodeIoError::Decode(DecodeError::InvalidPadding));

        let bad_len = Engine::STANDARD
            .decode_reader(&mut PartialReader::new(b"Zm9vZg", 1), &mut sink)
            .expect_err("must reject unpadded in padded mode");
        assert_eq!(bad_len, DecodeIoError::Decode(DecodeError::InvalidLength(6)));

        let bad_tail = Engine::URL_SAFE_NO_PAD
            .decode_reader(&mut PartialReader::new(b"Zm9vZh", 1), &mut sink)
            .expect_err("must reject trailing bits");
        assert_eq!(bad_tail, DecodeIoError::Decode(DecodeError::TrailingBits { offset: 5 }));

        // Interior chunk invalid byte exercises adjust_decode_error in
        // StreamDecoder::feed.
        let bad_interior = Engine::STANDARD
            .decode_reader(&mut PartialReader::new(b"Zm9vZm$vYmFy", 12), &mut sink)
            .expect_err("must reject interior invalid byte");
        assert_eq!(
            bad_interior,
            DecodeIoError::Decode(DecodeError::InvalidByte {
                offset: 6,
                byte: b'$'
            })
        );

        // Failing Read / Write propagation and StreamEncoder overflow guards.
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> IoResult<usize> {
                Err(IoError::from_kind(ErrorKind::BrokenPipe))
            }
        }

        let mut short_out = [0u8; 16];
        assert_eq!(
            Engine::STANDARD
                .encode_to(b"foobar", &mut &mut short_out[..2])
                .expect_err("encode_to write fail")
                .kind(),
            ErrorKind::WriteZero
        );
        assert_eq!(
            Engine::STANDARD
                .encode_reader(&mut FailingReader, &mut sink)
                .expect_err("encode_reader read fail")
                .kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(
            Engine::STANDARD
                .encode_reader(&mut PartialReader::new(&[0u8; 100], 96), &mut &mut short_out[..10])
                .expect_err("encode_reader feed write fail")
                .kind(),
            ErrorKind::WriteZero
        );
        assert_eq!(
            Engine::STANDARD
                .encode_reader(&mut PartialReader::new(b"foo", 3), &mut &mut short_out[..1])
                .expect_err("encode_reader finish write fail")
                .kind(),
            ErrorKind::WriteZero
        );

        // Direct overflow guard checks on StreamEncoder::written.
        let mut overflow_feed = StreamEncoder {
            engine: Engine::STANDARD,
            in_buf: [0u8; 96],
            fill: 95,
            written: usize::MAX - 10,
        };
        let mut big_sink = Cursor::new([0u8; 512]);
        assert_eq!(
            overflow_feed
                .feed(&[0u8], &mut big_sink)
                .expect_err("written overflow in feed")
                .kind(),
            ErrorKind::InvalidInput
        );
        let overflow_finish = StreamEncoder {
            engine: Engine::STANDARD,
            in_buf: [0u8; 96],
            fill: 3,
            written: usize::MAX - 2,
        };
        assert_eq!(
            overflow_finish
                .finish(&mut big_sink)
                .expect_err("written overflow in finish")
                .kind(),
            ErrorKind::InvalidInput
        );

        // Direct overflow and wraparound-bypass guard checks on StreamDecoder.
        let mut dec_in_overflow_feed = StreamDecoder {
            engine: Engine::STANDARD,
            interior: Engine::STANDARD_NO_PAD,
            buf: [b'A'; 132],
            fill: 4,
            total_in: usize::MAX - 4,
            total_out: 0,
        };
        assert!(matches!(
            dec_in_overflow_feed.feed(b"A", &mut big_sink),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
        ));
        let mut dec_out_overflow_feed = StreamDecoder {
            engine: Engine::STANDARD,
            interior: Engine::STANDARD_NO_PAD,
            buf: [b'A'; 132],
            fill: 4,
            total_in: 0,
            total_out: usize::MAX - 2,
        };
        assert!(matches!(
            dec_out_overflow_feed.feed(b"A", &mut big_sink),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
        ));
        // `total_in + fill == usize::MAX + 1` must fail with InvalidInput
        // rather than wrapping `total_len` to 0 and skipping final-quantum
        // validation.
        let dec_wrap_zero_finish = StreamDecoder {
            engine: Engine::STANDARD,
            interior: Engine::STANDARD_NO_PAD,
            buf: {
                let mut b = [b'!'; 132];
                b[..4].copy_from_slice(b"!!!!");
                b
            },
            fill: 4,
            total_in: usize::MAX - 3,
            total_out: 0,
        };
        assert!(matches!(
            dec_wrap_zero_finish.finish(&mut big_sink),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
        ));
        let dec_out_overflow_finish = StreamDecoder {
            engine: Engine::STANDARD,
            interior: Engine::STANDARD_NO_PAD,
            buf: [b'A'; 132],
            fill: 4,
            total_in: 0,
            total_out: usize::MAX - 2,
        };
        assert!(matches!(
            dec_out_overflow_finish.finish(&mut big_sink),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::InvalidInput
        ));
        assert_eq!(
            adjust_decode_error(
                DecodeError::InvalidByte {
                    offset: 10,
                    byte: b'!'
                },
                usize::MAX - 5
            ),
            DecodeError::InvalidByte {
                offset: usize::MAX,
                byte: b'!'
            }
        );
        assert_eq!(
            adjust_decode_error(DecodeError::TrailingBits { offset: 10 }, usize::MAX - 5),
            DecodeError::TrailingBits { offset: usize::MAX }
        );

        // decode_to & decode_reader write failures in both feed (> 4 chars) and
        // finish (<= 4 chars).
        assert!(matches!(
            Engine::STANDARD.decode_to(b"Zm9vYmFy", &mut &mut short_out[..1]),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::WriteZero
        ));
        assert!(matches!(
            Engine::STANDARD.decode_to(b"Zm9v", &mut &mut short_out[..1]),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::WriteZero
        ));
        let io_dec_err = Engine::STANDARD
            .decode_reader(&mut FailingReader, &mut sink)
            .expect_err("decode_reader read fail");
        assert!(
            matches!(io_dec_err, DecodeIoError::Io(ref e) if e.kind() == ErrorKind::BrokenPipe)
        );
        let as_io_err: &dyn core::error::Error = &io_dec_err;
        assert!(!format_display::<96>(as_io_err).as_str().is_empty());

        assert!(matches!(
            Engine::STANDARD.decode_reader(
                &mut PartialReader::new(b"Zm9vYmFy", 8),
                &mut &mut short_out[..1]
            ),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::WriteZero
        ));
        assert!(matches!(
            Engine::STANDARD.decode_reader(
                &mut PartialReader::new(b"Zm9v", 4),
                &mut &mut short_out[..1]
            ),
            Err(DecodeIoError::Io(ref e)) if e.kind() == ErrorKind::WriteZero
        ));
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn alloc_helpers() {
        let data = [0xFB, 0xFF, 0xBF, 0xFE];
        assert_eq!(encode(data), "+/+//g==");
        assert_eq!(encode_url(data), "-_-__g");
        assert_eq!(decode("+/+//g==").expect("valid standard"), data);
        assert_eq!(decode_url("-_-__g").expect("valid url-safe"), data);
        assert_eq!(Engine::URL_SAFE.encode(data), "-_-__g==");
        assert_eq!(
            Engine::URL_SAFE
                .decode("-_-__g==")
                .expect("valid url-safe padded"),
            data
        );

        for len in 0..=260 {
            let input: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 11) & 0xFF).expect("masked to u8"))
                .collect();
            let std_enc = encode(&input);
            let url_enc = encode_url(&input);
            assert_eq!(decode(&std_enc).expect("std round-trip"), input);
            assert_eq!(decode_url(&url_enc).expect("url round-trip"), input);
        }

        assert_eq!(
            decode("Zm$v"),
            Err(DecodeError::InvalidByte {
                offset: 2,
                byte: b'$'
            })
        );
        assert_eq!(decode("Zg"), Err(DecodeError::InvalidLength(2)));
        assert_eq!(decode_url("Zg=="), Err(DecodeError::InvalidPadding));
        assert_eq!(decode_url("Zh"), Err(DecodeError::TrailingBits { offset: 1 }));

        // Exact-size allocation without over-allocating `max_decoded_len`.
        let one_byte = decode("Zg==").expect("1-byte padded decode");
        assert_eq!(one_byte, b"f");
        assert_eq!(one_byte.capacity(), 1);
        let empty = decode("").expect("empty decode");
        assert_eq!(empty.capacity(), 0);
    }
}
