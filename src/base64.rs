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
//! modes, zero-allocation slice primitives ([`Engine::encode_slice`],
//! [`Engine::decode_slice`], [`Engine::display`]), and allocating helpers
//! ([`encode`], [`decode`], [`encode_url`], [`decode_url`]).
//!
//! All decoders strictly enforce canonical RFC 4648 §3.5 encoding by rejecting
//! non-zero trailing bits in 2- and 3-character final quanta.
//!
//! # Example
//!
//! ```
//! use baid64::base64::{self, Engine};
//!
//! assert_eq!(base64::encode(b"light work."), "bGlnaHQgd29yay4=");
//! assert_eq!(base64::decode("bGlnaHQgd29yay4=").unwrap(), b"light work.");
//! assert_eq!(Engine::URL_SAFE_NO_PAD.encode([0xFB, 0xFF, 0xFE]), "-__-");
//! ```

use core::fmt::{self, Display, Formatter};

use amplify::{Display, Error, From};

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
#[must_use]
pub fn encode(input: impl AsRef<[u8]>) -> String { Engine::STANDARD.encode(input) }

/// Decodes `input` using the standard RFC 4648 §4 padded Base64 engine.
///
/// # Errors
///
/// Returns [`DecodeError`] if `input` is not valid padded RFC 4648 Base64.
pub fn decode(input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
    Engine::STANDARD.decode(input)
}

/// Encodes `input` using the URL-safe unpadded RFC 4648 §5 Base64 engine.
#[must_use]
pub fn encode_url(input: impl AsRef<[u8]>) -> String { Engine::URL_SAFE_NO_PAD.encode(input) }

/// Decodes `input` using the URL-safe unpadded RFC 4648 §5 Base64 engine.
///
/// # Errors
///
/// Returns [`DecodeError`] if `input` is not valid unpadded URL-safe Base64.
pub fn decode_url(input: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
    Engine::URL_SAFE_NO_PAD.decode(input)
}

/// Wraps `data` in a zero-allocation [`Base64Display`] formatter using
/// [`Engine::STANDARD`].
pub const fn display(data: &[u8]) -> Base64Display<'_> { Engine::STANDARD.display(data) }

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    use super::*;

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

        for &(raw, padded, unpadded) in vectors {
            assert_eq!(encode(raw), padded);
            assert_eq!(display(raw).to_string(), padded);
            assert_eq!(Engine::STANDARD_NO_PAD.encode(raw), unpadded);
            assert_eq!(Engine::STANDARD_NO_PAD.display(raw).to_string(), unpadded);

            assert_eq!(decode(padded).expect("valid padded"), raw);
            assert_eq!(
                Engine::STANDARD_NO_PAD
                    .decode(unpadded)
                    .expect("valid unpadded"),
                raw
            );
            assert_eq!(opt.decode(padded).expect("optional padded"), raw);
            assert_eq!(opt.decode(unpadded).expect("optional unpadded"), raw);
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn url_safe_and_streaming_display() {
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

        // Exercise multi-chunk Base64Display (chunk boundary at 96 bytes) and
        // round-trip across every remainder class.
        for len in 0..=260 {
            let input: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 11) & 0xFF).expect("masked to u8"))
                .collect();
            let std_enc = encode(&input);
            let url_enc = encode_url(&input);

            assert_eq!(display(&input).to_string(), std_enc);
            assert_eq!(Engine::URL_SAFE_NO_PAD.display(&input).to_string(), url_enc);
            assert_eq!(decode(&std_enc).expect("std round-trip"), input);
            assert_eq!(decode_url(&url_enc).expect("url round-trip"), input);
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
        let mut with_space = STANDARD_ALPHABET.as_bytes().to_vec();
        with_space[63] = b' ';
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_space).expect("ascii")),
            Err(AlphabetError::NonGraphicAscii(b' '))
        );
        let mut with_pad = STANDARD_ALPHABET.as_bytes().to_vec();
        with_pad[63] = b'=';
        assert_eq!(
            Alphabet::new(core::str::from_utf8(&with_pad).expect("ascii")),
            Err(AlphabetError::ReservedPaddingByte)
        );
        let mut with_dup = STANDARD_ALPHABET.as_bytes().to_vec();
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

        // Invalid lengths
        assert_eq!(decode("A"), Err(DecodeError::InvalidLength(1)));
        assert_eq!(decode("Zg"), Err(DecodeError::InvalidLength(2)));
        assert_eq!(decode("Zm8"), Err(DecodeError::InvalidLength(3)));
        assert_eq!(Engine::STANDARD_NO_PAD.decode("A"), Err(DecodeError::InvalidLength(1)));
        assert_eq!(Engine::STANDARD_NO_PAD.decode("Zm9vA"), Err(DecodeError::InvalidLength(5)));
        assert_eq!(opt.decode("A"), Err(DecodeError::InvalidLength(1)));

        // Malformed padding
        for bad_pad in ["====", "A===", "=AAA", "A=AA", "AB=A", "Zg==Zm9v"] {
            assert_eq!(decode(bad_pad), Err(DecodeError::InvalidPadding), "input: {bad_pad}");
            assert_eq!(opt.decode(bad_pad), Err(DecodeError::InvalidPadding), "input: {bad_pad}");
        }
        assert_eq!(opt.decode("Zg="), Err(DecodeError::InvalidPadding));
        assert_eq!(opt.decode("Zm9v=="), Err(DecodeError::InvalidPadding));
        assert_eq!(Engine::STANDARD_NO_PAD.decode("Zg=="), Err(DecodeError::InvalidPadding));
        assert_eq!(Engine::STANDARD_NO_PAD.decode("Zm8="), Err(DecodeError::InvalidPadding));

        // Invalid characters with exact offsets
        assert_eq!(
            decode("Zm$v"),
            Err(DecodeError::InvalidByte {
                offset: 2,
                byte: b'$'
            })
        );
        assert_eq!(
            decode("!==="),
            Err(DecodeError::InvalidByte {
                offset: 0,
                byte: b'!'
            })
        );

        // Non-canonical trailing bits (RFC 4648 §3.5)
        assert_eq!(decode("Zh=="), Err(DecodeError::TrailingBits { offset: 1 }));
        assert_eq!(
            Engine::STANDARD_NO_PAD.decode("Zh"),
            Err(DecodeError::TrailingBits { offset: 1 })
        );
        assert_eq!(decode("Zm9="), Err(DecodeError::TrailingBits { offset: 2 }));
        assert_eq!(
            Engine::STANDARD_NO_PAD.decode("Zm9"),
            Err(DecodeError::TrailingBits { offset: 2 })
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
}
