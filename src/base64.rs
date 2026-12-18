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
//! [`Engine::decode_slice`], [`Engine::display`]).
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
use core::error::Error;
use core::fmt::{self, Display, Formatter};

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
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum AlphabetError {
    /// alphabet must be 64 bytes long, but got `{0}`.
    InvalidLength(usize),

    /// byte `{0:#04x}` is not a printable non-whitespace ASCII character.
    NonGraphicAscii(u8),

    /// padding character `=` cannot be part of a Base64 alphabet.
    ReservedPaddingByte,

    /// duplicate byte `{0:#04x}` in Base64 alphabet.
    DuplicateByte(u8),
}

impl Display for AlphabetError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => write!(f, "alphabet must be 64 bytes long, but got {len}"),
            Self::NonGraphicAscii(b) => {
                write!(f, "byte {b:#04x} is not a printable non-whitespace ASCII character")
            }
            Self::ReservedPaddingByte => {
                f.write_str("padding character `=` cannot be part of a Base64 alphabet")
            }
            Self::DuplicateByte(b) => write!(f, "duplicate byte {b:#04x} in Base64 alphabet"),
        }
    }
}

impl Error for AlphabetError {}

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
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct EncodeSliceError;

impl Display for EncodeSliceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("output slice is too small for Base64 encoding")
    }
}

impl Error for EncodeSliceError {}

/// Errors occurring during Base64 decoding.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum DecodeError {
    /// invalid Base64 byte `{byte:#04x}` at offset `{offset}`.
    InvalidByte {
        /// Zero-based byte offset in the encoded input.
        offset: usize,
        /// Offending input byte.
        byte: u8,
    },

    /// invalid Base64 input length `{0}`.
    InvalidLength(usize),

    /// invalid Base64 padding.
    InvalidPadding,

    /// non-canonical trailing bits in final Base64 character at offset
    /// `{offset}`.
    TrailingBits {
        /// Zero-based byte offset of the non-canonical final character.
        offset: usize,
    },
}

impl Display for DecodeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidByte { offset, byte } => {
                write!(f, "invalid Base64 byte {byte:#04x} at offset {offset}")
            }
            Self::InvalidLength(len) => write!(f, "invalid Base64 input length {len}"),
            Self::InvalidPadding => f.write_str("invalid Base64 padding"),
            Self::TrailingBits { offset } => {
                write!(
                    f,
                    "non-canonical trailing bits in final Base64 character at offset {offset}"
                )
            }
        }
    }
}

impl Error for DecodeError {}

/// Errors occurring when decoding Base64 into a caller-provided slice.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum DecodeSliceError {
    /// invalid Base64 input.
    Decode(DecodeError),

    /// output slice is too small for decoded Base64 data.
    OutputSliceTooSmall,
}

impl Display for DecodeSliceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(err) => Display::fmt(err, f),
            Self::OutputSliceTooSmall => {
                f.write_str("output slice is too small for decoded Base64 data")
            }
        }
    }
}

impl Error for DecodeSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(err) => Some(err),
            Self::OutputSliceTooSmall => None,
        }
    }
}

impl From<DecodeError> for DecodeSliceError {
    fn from(err: DecodeError) -> Self { Self::Decode(err) }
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
        let len = input.len();
        if len == 0 {
            return Ok(output.split_at(0).0);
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
        let fits = output.len() >= out_len;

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
            if fits {
                output[o] = b0;
                output[o + 1] = b1;
                output[o + 2] = b2;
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
            if fits {
                output[o] = (s0 << 2) | (s1 >> 4);
            }
        } else if tail_chars == 3 {
            let s2 = sym!(last + 2);
            if s2 & 0x03 != 0 {
                return Err(DecodeSliceError::Decode(DecodeError::TrailingBits {
                    offset: last + 2,
                }));
            }
            if fits {
                output[o] = (s0 << 2) | (s1 >> 4);
                output[o + 1] = (s1 << 4) | (s2 >> 2);
            }
        } else {
            let [b0, b1, b2] = pack4(s0, s1, sym!(last + 2), sym!(last + 3));
            if fits {
                output[o] = b0;
                output[o + 1] = b1;
                output[o + 2] = b2;
            }
        }

        if !fits {
            return Err(DecodeSliceError::OutputSliceTooSmall);
        }

        Ok(output.split_at(out_len).0)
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
        let mut buf = vec![0u8; Self::max_decoded_len(bytes.len())];
        let written = match self.decode_slice(bytes, &mut buf) {
            Ok(slice) => slice.len(),
            Err(DecodeSliceError::Decode(err)) => return Err(err),
            Err(DecodeSliceError::OutputSliceTooSmall) => {
                unreachable!("buffer sized via max_decoded_len")
            }
        };
        buf.truncate(written);
        Ok(buf)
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
            let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
            self.buf
                .get_mut(self.len..end)
                .ok_or(fmt::Error)?
                .copy_from_slice(bytes);
            self.len = end;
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

        assert_eq!(Alphabet::new("short"), Err(AlphabetError::InvalidLength(5)));
        let mut with_space = [0u8; 64];
        with_space.copy_from_slice(STANDARD_ALPHABET.as_bytes());
        with_space[63] = b' ';
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_space).expect("ascii")),
            Err(AlphabetError::NonGraphicAscii(b' '))
        );
        let mut with_pad = [0u8; 64];
        with_pad.copy_from_slice(STANDARD_ALPHABET.as_bytes());
        with_pad[63] = b'=';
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
    }
}
