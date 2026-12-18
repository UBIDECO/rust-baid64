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

//! URL- and chunking-safe Base64 encoding for fixed-size identifiers, extended
//! with human-readable identifiers (HRI) and mnemonic checksums.

#[cfg(feature = "alloc")]
use alloc::borrow::ToOwned;
#[cfg(feature = "alloc")]
use alloc::string::{String, ToString};
use core::error::Error;
use core::fmt::{self, Display, Formatter};

use amplify_str::{AsciiError, AsciiPrintable, AsciiStr, astr};
use cypherhash::{Sha256, sha256};

use crate::base64::{Alphabet, DecodeError, DecodeSliceError, Engine, Padding};
use crate::mnemonic::{self, WordTriple};

/// Minimum allowed byte length for a Baid64 identifier payload.
pub const ID_MIN_LEN: usize = 4;

/// Maximum allowed byte length for a Baid64 identifier payload.
pub const ID_MAX_LEN: usize = u16::MAX as usize;

/// Maximum allowed byte length for a human-readable identifier (HRI).
pub const HRI_MAX_LEN: usize = 16;

const ALPHABET_ASCII: AsciiStr<'static, AsciiPrintable> =
    astr!("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_~", AsciiPrintable);

/// URL- and chunking-safe 64-character Base64 alphabet used by Baid64.
pub const BAID64_ALPHABET: &str = ALPHABET_ASCII.as_str();

/// Validated Base64 [`Alphabet`] for Baid64 identifiers.
pub const ALPHABET: Alphabet = match Alphabet::new(BAID64_ALPHABET) {
    Ok(alphabet) => alphabet,
    Err(_) => panic!("invalid Baid64 alphabet"),
};

/// Unpadded Base64 [`Engine`] configured with [`ALPHABET`].
pub const ENGINE: Engine = Engine::new(ALPHABET, Padding::Unpadded);

// Compile-time proof that structural delimiters never collide with the Base64
// alphabet.
const _: () = {
    let bytes = BAID64_ALPHABET.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        assert!(
            !matches!(bytes[i], b':' | b'#' | b'-' | b' '),
            "Baid64 alphabet must not contain structural delimiters or whitespace"
        );
        i += 1;
    }
};

const fn encoded_b64_len(raw_len: usize) -> usize {
    match ENGINE.encoded_len(raw_len) {
        Some(len) => len,
        None => panic!("Baid64 encoded length overflow"),
    }
}

const fn max_baid64_str_len(payload_len: usize) -> usize {
    let max_b64 = encoded_b64_len(payload_len + 4);
    HRI_MAX_LEN + 1 + max_b64 * 2 + 128
}

/// Checks whether `hri` is a valid Baid64 human-readable identifier.
///
/// A valid HRI must:
/// - be between `1` and [`HRI_MAX_LEN`] bytes long;
/// - consist exclusively of printable non-whitespace ASCII characters
///   (`0x21..=0x7E`);
/// - not contain `'#'` (reserved for separating the mnemonic checksum);
/// - not start or end with `':'` (reserved for separating the HRI from the
///   payload).
#[must_use]
pub const fn is_valid_hri(hri: &str) -> bool {
    if hri.is_empty() || hri.len() > HRI_MAX_LEN {
        return false;
    }
    if AsciiStr::<AsciiPrintable>::try_from_str(hri).is_err() {
        return false;
    }
    let bytes = hri.as_bytes();
    if matches!(bytes.first(), Some(b':')) || matches!(bytes.last(), Some(b':')) {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b' ' | b'#') {
            return false;
        }
        i += 1;
    }
    true
}

const fn check<const LEN: usize>(hri: &str, payload: &[u8; LEN]) -> [u8; 4] {
    let key = sha256(hri.as_bytes());
    let mut sha = Sha256::new();
    sha.update(&key);
    sha.update(payload);
    let [c0, c1, c2, c3, ..] = sha.finalize();
    [c0, c1, c2, c3]
}

/// Trait for formatting fixed-size byte-array identifiers as Baid64 strings.
pub trait DisplayBaid64<const LEN: usize = 32> {
    /// Human-readable identifier prefix and checksum domain tag.
    const HRI: &'static str;
    /// Whether to split the Base64 payload into hyphen-separated chunks by
    /// default.
    const CHUNKING: bool;
    /// Whether to prepend `HRI:` when formatting with default flags.
    const PREFIX: bool;
    /// Whether to append the 4-byte checksum directly to the binary payload
    /// before Base64 encoding.
    const EMBED_CHECKSUM: bool;
    /// Whether to append the `#mnemonic` checksum suffix when formatting with
    /// default flags.
    const MNEMONIC: bool;
    /// Character length of the first Base64 chunk when [`Self::CHUNKING`] is
    /// enabled.
    const CHUNK_FIRST: usize = 8;
    /// Character length of each subsequent Base64 chunk when [`Self::CHUNKING`]
    /// is enabled.
    const CHUNK_LEN: usize = 7;

    /// Returns the raw fixed-size identifier payload bytes.
    fn to_baid64_payload(&self) -> [u8; LEN];

    /// Formats the identifier as a Baid64 [`String`] using the trait's default
    /// display settings.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    fn to_baid64_string(&self) -> String { self.display_baid64().to_string() }

    /// Computes and returns the three-word mnemonic checksum [`WordTriple`] for
    /// this identifier without heap allocation.
    fn baid64_mnemonic(&self) -> WordTriple {
        WordTriple::encode(check(Self::HRI, &self.to_baid64_payload()))
    }

    /// Computes and returns the three-word mnemonic checksum string for this
    /// identifier.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    fn to_baid64_mnemonic(&self) -> String { self.display_baid64().mnemonic().to_owned() }

    /// Constructs a [`Baid64Display`] wrapper configured with this type's
    /// constants.
    fn display_baid64(&self) -> Baid64Display<LEN> {
        const {
            assert!(
                LEN >= ID_MIN_LEN && LEN <= ID_MAX_LEN,
                "Baid64 id payload length must be within ID_MIN_LEN..=ID_MAX_LEN"
            );
        }
        Baid64Display::with(
            Self::HRI,
            self.to_baid64_payload(),
            Self::CHUNKING,
            Self::CHUNK_FIRST,
            Self::CHUNK_LEN,
            Self::PREFIX,
            Self::MNEMONIC,
            Self::EMBED_CHECKSUM,
        )
    }

    /// Formats the identifier directly into `f` using [`Baid64Display`].
    ///
    /// # Errors
    ///
    /// Propagates any formatting error returned by `f`.
    fn fmt_baid64(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.display_baid64(), f)
    }
}

/// Errors occurring during Baid64 string parsing.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Baid64ParseError {
    /// input length `{len}` exceeds maximum allowed Baid64 length `{max}`.
    InputTooLong {
        /// Actual byte length of the input string.
        len: usize,
        /// Maximum permitted byte length for this identifier size.
        max: usize,
    },

    /// invalid ASCII character in Baid64 string.
    Ascii(AsciiError),

    /// invalid human-readable prefix of length `{found_len}` (`{expected}` is
    /// expected).
    InvalidHri {
        /// Expected HRI prefix defined by the target type.
        expected: &'static str,
        /// Byte length of the unexpected HRI prefix found before `':'`.
        found_len: usize,
    },

    /// invalid chunking hyphen in Baid64 string at offset `{offset}`.
    InvalidChunking {
        /// Zero-based byte offset of the malformed hyphen in the input string.
        offset: usize,
    },

    /// invalid decoded payload length `{actual}` bytes (expected `{expected}`
    /// bytes, with optional 4-byte embedded checksum).
    InvalidLen {
        /// Expected raw payload byte length (`LEN`).
        expected: usize,
        /// Actual decoded byte length before checksum validation.
        actual: usize,
    },

    /// invalid checksum value - expected `{expected:#x}` while found
    /// `{found:#x}`.
    InvalidChecksum {
        /// Expected 32-bit little-endian checksum computed from HRI and
        /// payload.
        expected: u32,
        /// Checksum value found in the parsed string.
        found: u32,
    },

    /// invalid mnemonic checksum length of `{len}` bytes (expected `4` bytes).
    InvalidMnemonicLen {
        /// Decoded byte length of the mnemonic checksum suffix.
        len: usize,
    },

    /// invalid mnemonic checksum encoding.
    InvalidMnemonic(mnemonic::DecodeError),

    /// invalid Base64 payload encoding.
    Base64(DecodeError),

    /// Baid64 payload failed type-specific validation.
    InvalidPayload,
}

impl Display for Baid64ParseError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong { len, max } => {
                write!(f, "input length {len} exceeds maximum allowed Baid64 length {max}")
            }
            Self::Ascii(err) => Display::fmt(err, f),
            Self::InvalidHri {
                expected,
                found_len,
            } => {
                write!(
                    f,
                    "invalid human-readable prefix of length {found_len} ({expected} is expected)"
                )
            }
            Self::InvalidChunking { offset } => {
                write!(f, "invalid chunking hyphen in Baid64 string at offset {offset}")
            }
            Self::InvalidLen { expected, actual } => {
                write!(
                    f,
                    "invalid decoded payload length {actual} bytes (expected {expected} or {} \
                     bytes)",
                    expected + 4
                )
            }
            Self::InvalidChecksum { expected, found } => {
                write!(f, "invalid checksum value - expected {expected:#x} while found {found:#x}")
            }
            Self::InvalidMnemonicLen { len } => {
                write!(f, "invalid mnemonic checksum length of {len} bytes (expected 4 bytes)")
            }
            Self::InvalidMnemonic(err) => Display::fmt(err, f),
            Self::Base64(err) => Display::fmt(err, f),
            Self::InvalidPayload => f.write_str("Baid64 payload failed type-specific validation"),
        }
    }
}

impl Error for Baid64ParseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ascii(err) => Some(err),
            Self::InvalidMnemonic(err) => Some(err),
            Self::Base64(err) => Some(err),
            _ => None,
        }
    }
}

impl From<AsciiError> for Baid64ParseError {
    fn from(err: AsciiError) -> Self { Self::Ascii(err) }
}

impl From<mnemonic::DecodeError> for Baid64ParseError {
    fn from(err: mnemonic::DecodeError) -> Self { Self::InvalidMnemonic(err) }
}

impl From<DecodeError> for Baid64ParseError {
    fn from(err: DecodeError) -> Self { Self::Base64(err) }
}

fn decode_mnemonic_checksum(sfx: &str) -> Result<[u8; 4], Baid64ParseError> {
    let mut out = [0u8; 4];
    let decoded = match mnemonic::decode_slice(sfx.as_bytes(), &mut out) {
        Ok(slice) => slice,
        Err(mnemonic::DecodeSliceError::Decode(err)) => {
            return Err(Baid64ParseError::InvalidMnemonic(err));
        }
        Err(mnemonic::DecodeSliceError::OutputSliceTooSmall) => {
            let len = mnemonic::decoded_len(sfx.as_bytes())?;
            return Err(Baid64ParseError::InvalidMnemonicLen { len });
        }
    };
    if decoded.len() != 4 {
        return Err(Baid64ParseError::InvalidMnemonicLen { len: decoded.len() });
    }
    Ok(out)
}

fn verify_checksum(found: Option<[u8; 4]>, expected: u32) -> Result<(), Baid64ParseError> {
    if let Some(bytes) = found {
        let actual = u32::from_le_bytes(bytes);
        if actual != expected {
            return Err(Baid64ParseError::InvalidChecksum {
                expected,
                found: actual,
            });
        }
    }
    Ok(())
}

fn adjust_decode_error(err: DecodeError, quantum_start: usize) -> DecodeError {
    match err {
        DecodeError::InvalidByte { offset, byte } => DecodeError::InvalidByte {
            offset: quantum_start + offset,
            byte,
        },
        DecodeError::TrailingBits { offset } => DecodeError::TrailingBits {
            offset: quantum_start + offset,
        },
        other => other,
    }
}

/// Trait for parsing fixed-size identifiers from Baid64 string representations.
pub trait FromBaid64Str<const LEN: usize = 32>
where
    Self: DisplayBaid64<LEN> + TryFrom<[u8; LEN]>,
    <Self as TryFrom<[u8; LEN]>>::Error: Error,
{
    /// Parses `s` as a Baid64-encoded identifier, validating any present HRI
    /// prefix, chunking separators, embedded checksum, and mnemonic checksum.
    ///
    /// # Errors
    ///
    /// Returns [`Baid64ParseError`] if `s` exceeds the maximum length, contains
    /// non-printable ASCII characters, has a mismatched HRI, malformed chunk
    /// hyphens, invalid Base64 or mnemonic encoding, invalid byte length,
    /// mismatched checksum, or fails `Self::try_from`.
    fn from_baid64_str(s: &str) -> Result<Self, Baid64ParseError> {
        const {
            assert!(
                LEN >= ID_MIN_LEN && LEN <= ID_MAX_LEN,
                "Baid64 id payload length must be within ID_MIN_LEN..=ID_MAX_LEN"
            );
            assert!(is_valid_hri(Self::HRI), "invalid Baid64 HRI");
            assert!(
                !Self::CHUNKING || (Self::CHUNK_FIRST > 0 && Self::CHUNK_LEN > 0),
                "Baid64 chunk sizes must be non-zero when chunking is enabled"
            );
        }

        let max_len = const { max_baid64_str_len(LEN) };
        if s.len() > max_len {
            return Err(Baid64ParseError::InputTooLong {
                len: s.len(),
                max: max_len,
            });
        }

        // Reject control characters, ANSI escape sequences, and non-ASCII
        // bytes.
        AsciiStr::<AsciiPrintable>::try_from_str(s)?;

        let (s, sfx) = match s.split_once('#') {
            Some((rest, sfx)) => (rest, Some(sfx)),
            None => (s, None),
        };

        let (body_offset, body) = if let Some((hri, rest)) = s.rsplit_once(':') {
            if hri != Self::HRI {
                return Err(Baid64ParseError::InvalidHri {
                    expected: Self::HRI,
                    found_len: hri.len(),
                });
            }
            (hri.len() + 1, rest)
        } else {
            (0, s)
        };

        let mnemonic_checksum = sfx.map(decode_mnemonic_checksum).transpose()?;

        let body_bytes = body.as_bytes();
        if body_bytes.first() == Some(&b'-') {
            return Err(Baid64ParseError::InvalidChunking {
                offset: body_offset,
            });
        }
        if let Some(pos) = body_bytes.windows(2).position(|w| w == b"--") {
            return Err(Baid64ParseError::InvalidChunking {
                offset: body_offset + pos + 1,
            });
        }
        if body_bytes.last() == Some(&b'-') {
            return Err(Baid64ParseError::InvalidChunking {
                offset: body_offset + body_bytes.len() - 1,
            });
        }

        let stripped_len = body_bytes.iter().filter(|&&b| b != b'-').count();
        if stripped_len == 0 {
            return Err(Baid64ParseError::InvalidLen {
                expected: LEN,
                actual: 0,
            });
        }
        if stripped_len % 4 == 1 {
            return Err(Baid64ParseError::Base64(DecodeError::InvalidLength(stripped_len)));
        }

        let mut payload = [0u8; LEN];
        let mut embedded_buf = [0u8; 4];
        let mut total_dec = 0usize;

        let mut q = [0u8; 4];
        let mut q_len = 0usize;
        let mut quantum_start = 0usize;
        let mut dec3 = [0u8; 3];

        for &b in body_bytes {
            if b == b'-' {
                continue;
            }
            q[q_len] = b;
            q_len += 1;
            if q_len == 4 {
                let decoded = ENGINE
                    .decode_slice(&q, &mut dec3)
                    .map_err(|err| match err {
                        DecodeSliceError::Decode(e) => {
                            Baid64ParseError::Base64(adjust_decode_error(e, quantum_start))
                        }
                        DecodeSliceError::OutputSliceTooSmall => {
                            unreachable!("4 Base64 chars always decode to 3 bytes")
                        }
                    })?;
                for &byte in decoded {
                    if total_dec < LEN {
                        payload[total_dec] = byte;
                    } else if total_dec < LEN + 4 {
                        embedded_buf[total_dec - LEN] = byte;
                    }
                    total_dec += 1;
                }
                quantum_start += 4;
                q_len = 0;
            }
        }

        if q_len > 0 {
            let decoded = ENGINE
                .decode_slice(&q[..q_len], &mut dec3)
                .map_err(|err| match err {
                    DecodeSliceError::Decode(e) => {
                        Baid64ParseError::Base64(adjust_decode_error(e, quantum_start))
                    }
                    DecodeSliceError::OutputSliceTooSmall => {
                        unreachable!("2 or 3 Base64 chars always decode to <= 2 bytes")
                    }
                })?;
            for &byte in decoded {
                if total_dec < LEN {
                    payload[total_dec] = byte;
                } else if total_dec < LEN + 4 {
                    embedded_buf[total_dec - LEN] = byte;
                }
                total_dec += 1;
            }
        }

        if total_dec != LEN && total_dec != LEN + 4 {
            return Err(Baid64ParseError::InvalidLen {
                expected: LEN,
                actual: total_dec,
            });
        }

        let embedded_checksum = (total_dec == LEN + 4).then_some(embedded_buf);

        let expected = u32::from_le_bytes(check(Self::HRI, &payload));
        verify_checksum(embedded_checksum, expected)?;
        verify_checksum(mnemonic_checksum, expected)?;

        Self::try_from(payload).map_err(|_| Baid64ParseError::InvalidPayload)
    }
}

/// Configurable formatter wrapper for Baid64-encoded payloads.
#[must_use]
#[allow(clippy::struct_excessive_bools)]
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct Baid64Display<const LEN: usize = 32> {
    hri: &'static str,
    chunking: bool,
    chunk_first: usize,
    chunk_len: usize,
    mnemonic: WordTriple,
    prefix: bool,
    suffix: bool,
    embed_checksum: bool,
    checksum: [u8; 4],
    payload: [u8; LEN],
}

impl<const LEN: usize> Baid64Display<LEN> {
    /// Constructs a [`Baid64Display`] with explicit formatting parameters.
    ///
    /// # Panics
    ///
    /// Panics if `hri` violates [`is_valid_hri`] or if `chunking` is enabled
    /// with a zero `chunk_first` or `chunk_len`. Fails at compile time if `LEN`
    /// is outside <code>[ID_MIN_LEN]..=[ID_MAX_LEN]</code>.
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub const fn with(
        hri: &'static str,
        payload: [u8; LEN],
        chunking: bool,
        chunk_first: usize,
        chunk_len: usize,
        prefix: bool,
        suffix: bool,
        embed_checksum: bool,
    ) -> Self {
        const {
            assert!(
                LEN >= ID_MIN_LEN && LEN <= ID_MAX_LEN,
                "Baid64 id payload length must be within ID_MIN_LEN..=ID_MAX_LEN"
            );
        }
        assert!(
            is_valid_hri(hri),
            "invalid Baid64 HRI: must be 1..=16 printable non-whitespace ASCII bytes without `#` \
             or leading/trailing `:`"
        );
        assert!(
            !chunking || (chunk_first > 0 && chunk_len > 0),
            "Baid64 chunk sizes must be non-zero when chunking is enabled"
        );

        let checksum = check(hri, &payload);
        let mnemonic = WordTriple::encode(checksum);

        Self {
            hri,
            chunking,
            chunk_first,
            chunk_len,
            mnemonic,
            prefix,
            suffix,
            embed_checksum,
            checksum,
            payload,
        }
    }

    /// Constructs a minimal [`Baid64Display`] with prefix, chunking, mnemonic,
    /// and embedded checksum disabled (defaulting chunk sizes to `8` and `7`).
    pub const fn new(hri: &'static str, payload: [u8; LEN]) -> Self {
        Self::with(hri, payload, false, 8, 7, false, false, false)
    }

    /// Enables printing the `hri:` prefix by default.
    pub const fn use_hri(mut self) -> Self {
        self.prefix = true;
        self
    }

    /// Enables hyphen-separated chunking of the Base64 payload.
    ///
    /// # Panics
    ///
    /// Panics if `chunk_first` or `chunk_len` was configured to `0`.
    pub const fn use_chunking(mut self) -> Self {
        assert!(
            self.chunk_first > 0 && self.chunk_len > 0,
            "Baid64 chunk sizes must be non-zero when chunking is enabled"
        );
        self.chunking = true;
        self
    }

    /// Enables hyphen-separated chunking with custom first and subsequent chunk
    /// lengths.
    ///
    /// # Panics
    ///
    /// Panics if `chunk_first` or `chunk_len` is `0`.
    pub const fn use_chunking_with(mut self, chunk_first: usize, chunk_len: usize) -> Self {
        assert!(
            chunk_first > 0 && chunk_len > 0,
            "Baid64 chunk sizes must be non-zero when chunking is enabled"
        );
        self.chunking = true;
        self.chunk_first = chunk_first;
        self.chunk_len = chunk_len;
        self
    }

    /// Enables printing the `#mnemonic` checksum suffix by default.
    pub const fn use_mnemonic(mut self) -> Self {
        self.suffix = true;
        self
    }

    /// Enables embedding the 4-byte checksum inside the Base64-encoded payload.
    pub const fn embed_checksum(mut self) -> Self {
        self.embed_checksum = true;
        self
    }

    /// Returns the human-readable identifier (HRI) associated with this value.
    #[must_use]
    pub const fn human_identifier(&self) -> &'static str { self.hri }

    /// Returns the three-word mnemonic checksum string.
    #[must_use]
    pub const fn mnemonic(&self) -> &str { self.mnemonic.as_str() }

    /// Returns the stack-allocated three-word mnemonic checksum.
    pub const fn mnemonic_triple(&self) -> WordTriple { self.mnemonic }

    /// Returns the raw 4-byte checksum.
    #[must_use]
    pub const fn checksum(&self) -> [u8; 4] { self.checksum }

    /// Returns the raw identifier payload bytes.
    #[must_use]
    pub const fn payload(&self) -> [u8; LEN] { self.payload }
}

struct ChunkedWriter<'a, 'b> {
    f: &'a mut Formatter<'b>,
    chunking: bool,
    rem_in_chunk: usize,
    chunk_len: usize,
}

impl<'a, 'b> ChunkedWriter<'a, 'b> {
    fn new(f: &'a mut Formatter<'b>, chunking: bool, chunk_first: usize, chunk_len: usize) -> Self {
        let first = if chunk_first > 0 {
            chunk_first
        } else {
            chunk_len
        };
        Self {
            f,
            chunking: chunking && chunk_len > 0,
            rem_in_chunk: first,
            chunk_len,
        }
    }

    fn write_b64(&mut self, mut s: &str) -> fmt::Result {
        if !self.chunking {
            return self.f.write_str(s);
        }
        while !s.is_empty() {
            if self.rem_in_chunk == 0 {
                self.f.write_str("-")?;
                self.rem_in_chunk = self.chunk_len;
            }
            let take = s.len().min(self.rem_in_chunk);
            let (head, tail) = s.split_at(take);
            self.f.write_str(head)?;
            self.rem_in_chunk -= take;
            s = tail;
        }
        Ok(())
    }
}

impl<const LEN: usize> Display for Baid64Display<LEN> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.prefix != f.sign_minus() {
            write!(f, "{}:", self.hri)?;
        }

        let mut writer = ChunkedWriter::new(f, self.chunking, self.chunk_first, self.chunk_len);
        let mut enc_buf = [0u8; 128];
        let full_triplets = (LEN / 3) * 3;
        for chunk in self.payload[..full_triplets].chunks(96) {
            let s = ENGINE
                .encode_slice(chunk, &mut enc_buf)
                .expect("96 bytes always fit in 128 Base64 characters");
            writer.write_b64(s)?;
        }

        let rem = LEN - full_triplets;
        let mut tail = [0u8; 6];
        tail[..rem].copy_from_slice(&self.payload[full_triplets..]);
        let tail_len = if self.embed_checksum {
            tail[rem..rem + 4].copy_from_slice(&self.checksum);
            rem + 4
        } else {
            rem
        };
        if tail_len > 0 {
            let s = ENGINE
                .encode_slice(&tail[..tail_len], &mut enc_buf)
                .expect("up to 6 bytes always fit in 8 Base64 characters");
            writer.write_b64(s)?;
        }

        if self.suffix != f.alternate() {
            write!(f, "#{}", self.mnemonic)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::fmt::Write;
    use core::str::FromStr;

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

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestBaid64 {
        payload: [u8; 32],
    }

    impl From<[u8; 32]> for TestBaid64 {
        fn from(payload: [u8; 32]) -> Self { Self { payload } }
    }

    impl DisplayBaid64<32> for TestBaid64 {
        const HRI: &'static str = "testHRI";
        const CHUNKING: bool = false;
        const PREFIX: bool = true;
        const EMBED_CHECKSUM: bool = true;
        const MNEMONIC: bool = true;

        fn to_baid64_payload(&self) -> [u8; 32] { self.payload }
    }

    impl FromBaid64Str for TestBaid64 {}

    impl Display for TestBaid64 {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { self.fmt_baid64(f) }
    }

    impl FromStr for TestBaid64 {
        type Err = Baid64ParseError;

        fn from_str(s: &str) -> Result<Self, Self::Err> { Self::from_baid64_str(s) }
    }

    #[derive(Debug)]
    struct ZeroPayloadError;

    impl Display for ZeroPayloadError {
        fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
            f.write_str("all-zero payload is forbidden")
        }
    }

    impl Error for ZeroPayloadError {}

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct NonZeroId([u8; 8]);

    impl DisplayBaid64<8> for NonZeroId {
        const HRI: &'static str = "rgb:sch";
        const CHUNKING: bool = true;
        const PREFIX: bool = true;
        const EMBED_CHECKSUM: bool = false;
        const MNEMONIC: bool = true;
        const CHUNK_FIRST: usize = 4;
        const CHUNK_LEN: usize = 4;

        fn to_baid64_payload(&self) -> [u8; 8] { self.0 }
    }

    impl TryFrom<[u8; 8]> for NonZeroId {
        type Error = ZeroPayloadError;

        fn try_from(value: [u8; 8]) -> Result<Self, Self::Error> {
            if value == [0u8; 8] {
                Err(ZeroPayloadError)
            } else {
                Ok(Self(value))
            }
        }
    }

    impl FromBaid64Str<8> for NonZeroId {}

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct LargeId([u8; 128]);

    impl From<[u8; 128]> for LargeId {
        fn from(value: [u8; 128]) -> Self { Self(value) }
    }

    impl DisplayBaid64<128> for LargeId {
        const HRI: &'static str = "large";
        const CHUNKING: bool = true;
        const PREFIX: bool = true;
        const EMBED_CHECKSUM: bool = true;
        const MNEMONIC: bool = true;

        fn to_baid64_payload(&self) -> [u8; 128] { self.0 }
    }

    impl FromBaid64Str<128> for LargeId {}

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_check_function() {
        let hri = "testHRI";
        let payload: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).expect("index fits u8"));

        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&sha256(hri.as_bytes()));
        combined[32..].copy_from_slice(&payload);
        let sha_result = sha256(&combined);
        let expected = [sha_result[0], sha_result[1], sha_result[2], sha_result[3]];
        assert_eq!(expected, [0xBD, 0x8E, 0x9F, 0xE9]);

        let result = check(hri, &payload);
        assert_eq!(result, expected, "Checksum does not match expected value");
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_is_valid_hri() {
        assert!(is_valid_hri("testHRI"));
        assert!(is_valid_hri("codex"));
        assert!(is_valid_hri("rgb:sch"));
        assert!(is_valid_hri("0123456789abcdef"));

        assert!(!is_valid_hri(""));
        assert!(!is_valid_hri("0123456789abcdef0"));
        assert!(!is_valid_hri("bad hri"));
        assert!(!is_valid_hri("bad#hri"));
        assert!(!is_valid_hri(":leading"));
        assert!(!is_valid_hri("trailing:"));
        assert!(!is_valid_hri("bad\nhri"));
        assert!(!is_valid_hri("bad\x1bhri"));
        assert!(!is_valid_hri("nönascii"));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_baid64_display_and_builders() {
        let hri = "testHRI";
        let payload: [u8; 32] = [1; 32];
        let display = Baid64Display::new(hri, payload)
            .use_hri()
            .use_chunking()
            .use_mnemonic()
            .embed_checksum();

        assert_eq!(display.human_identifier(), hri);
        assert_eq!(display.payload(), payload);
        assert!(display.chunking);
        assert!(display.prefix);
        assert!(display.suffix);
        assert!(display.embed_checksum);

        let expected_checksum = check(hri, &payload);
        assert_eq!(display.checksum(), expected_checksum);

        let expected_mnemonic = WordTriple::encode(expected_checksum);
        assert_eq!(display.mnemonic(), expected_mnemonic.as_str());
        assert_eq!(display.mnemonic_triple(), expected_mnemonic);

        let obj = TestBaid64 { payload };
        assert_eq!(obj.baid64_mnemonic(), expected_mnemonic);

        const CONST_DISPLAY: Baid64Display<32> = Baid64Display::new("testHRI", [1; 32])
            .use_hri()
            .use_chunking()
            .use_mnemonic()
            .embed_checksum();
        assert_eq!(CONST_DISPLAY, display);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_baid64_display_fmt_and_flags() {
        let hri = "testHRI";
        let payload: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
        let display = Baid64Display::with(hri, payload, false, 8, 7, true, true, true);

        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&payload);
        raw[4..].copy_from_slice(&display.checksum);
        let mut enc_buf = [0u8; 16];
        let encoded_str = ENGINE.encode_slice(&raw, &mut enc_buf).expect("fits");

        let mut expected_full = StackStr::<64>::new();
        write!(&mut expected_full, "{hri}:{encoded_str}#{}", display.mnemonic).expect("fits");

        assert_eq!(format_display::<64>(display).as_str(), expected_full.as_str());

        // Minus flag toggles prefix; alternate flag toggles mnemonic suffix.
        let mut minus_buf = StackStr::<64>::new();
        write!(&mut minus_buf, "{display:-}").expect("fits");
        let mut expected_minus = StackStr::<64>::new();
        write!(&mut expected_minus, "{encoded_str}#{}", display.mnemonic).expect("fits");
        assert_eq!(minus_buf.as_str(), expected_minus.as_str());

        let mut alt_buf = StackStr::<64>::new();
        write!(&mut alt_buf, "{display:#}").expect("fits");
        let mut expected_alt = StackStr::<64>::new();
        write!(&mut expected_alt, "{hri}:{encoded_str}").expect("fits");
        assert_eq!(alt_buf.as_str(), expected_alt.as_str());

        let mut both_buf = StackStr::<64>::new();
        write!(&mut both_buf, "{display:-#}").expect("fits");
        assert_eq!(both_buf.as_str(), encoded_str);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_from_baid64_str() {
        let hri = "testHRI";
        let payload: [u8; 32] = [2; 32];
        let checksum = check(hri, &payload);
        let mnemonic_triple = WordTriple::encode(checksum);

        let mut encoded_payload = [0u8; 36];
        encoded_payload[..32].copy_from_slice(&payload);
        encoded_payload[32..].copy_from_slice(&checksum);

        let mut enc_buf = [0u8; 64];
        let mut enc_no_csum_buf = [0u8; 64];
        let encoded_str = ENGINE
            .encode_slice(&encoded_payload, &mut enc_buf)
            .expect("fits");
        let encoded_str_without_checksum = ENGINE
            .encode_slice(&payload, &mut enc_no_csum_buf)
            .expect("fits");

        let mut baid64_str = StackStr::<128>::new();
        write!(&mut baid64_str, "{hri}:{encoded_str}#{mnemonic_triple}").expect("fits");
        let parsed = TestBaid64::from_baid64_str(baid64_str.as_str())
            .expect("Failed to parse Baid64 string");
        assert_eq!(parsed.payload, payload);

        // Incorrect HRI
        let mut bad_hri_str = StackStr::<128>::new();
        write!(&mut bad_hri_str, "wrongHRI:{encoded_str}#{mnemonic_triple}").expect("fits");
        match TestBaid64::from_baid64_str(bad_hri_str.as_str()) {
            Err(Baid64ParseError::InvalidHri {
                expected,
                found_len,
            }) => {
                assert_eq!(expected, "testHRI");
                assert_eq!(found_len, "wrongHRI".len());
            }
            other => panic!("Expected InvalidHri error, got {other:?}"),
        }

        // Incorrect mnemonic checksum without embedded checksum
        let bad_checksum = [0x00, 0x00, 0x00, 0x00];
        let bad_mnemonic = WordTriple::encode(bad_checksum);
        let mut bad_baid64_str = StackStr::<128>::new();
        write!(&mut bad_baid64_str, "{hri}:{encoded_str_without_checksum}#{bad_mnemonic}")
            .expect("fits");
        match TestBaid64::from_baid64_str(bad_baid64_str.as_str()) {
            Err(Baid64ParseError::InvalidChecksum { expected, found }) => {
                assert_eq!(u32::from_le_bytes(checksum), expected);
                assert_eq!(u32::from_le_bytes(bad_checksum), found);
            }
            other => panic!("Expected InvalidChecksum error, got {other:?}"),
        }

        // Invalid Base64 length (len % 4 == 1)
        let mut invalid_base64_str = StackStr::<128>::new();
        write!(&mut invalid_base64_str, "{hri}:invalidbase64#{mnemonic_triple}").expect("fits");
        assert!(matches!(
            TestBaid64::from_baid64_str(invalid_base64_str.as_str()),
            Err(Baid64ParseError::Base64(DecodeError::InvalidLength(13)))
        ));

        // Missing HRI
        let mut missing_hri_str = StackStr::<128>::new();
        write!(&mut missing_hri_str, "{encoded_str}#{mnemonic_triple}").expect("fits");
        let parsed = TestBaid64::from_baid64_str(missing_hri_str.as_str())
            .expect("Failed to parse without HRI");
        assert_eq!(parsed.payload, payload);

        // Missing both checksums
        let mut no_checksum_str = StackStr::<128>::new();
        write!(&mut no_checksum_str, "{hri}:{encoded_str_without_checksum}").expect("fits");
        let parsed = TestBaid64::from_baid64_str(no_checksum_str.as_str())
            .expect("Failed to parse without checksum");
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_dual_checksum_security() {
        let test_obj = TestBaid64 {
            payload: [0x42; 32],
        };
        let valid = format_display::<128>(test_obj.display_baid64());
        let (before_hash, valid_mnemo) = valid.as_str().split_once('#').expect("has mnemonic");

        // Valid embedded checksum + forged mnemonic checksum must fail.
        let bad_mnemonic = WordTriple::encode([0x00, 0x00, 0x00, 0x00]);
        let mut forged_mnemonic = StackStr::<128>::new();
        write!(&mut forged_mnemonic, "{before_hash}#{bad_mnemonic}").expect("fits");
        assert!(matches!(
            TestBaid64::from_baid64_str(forged_mnemonic.as_str()),
            Err(Baid64ParseError::InvalidChecksum { .. })
        ));

        // Forged embedded checksum + valid mnemonic checksum must also fail.
        let mut raw_bad_emb = [0u8; 36];
        raw_bad_emb[..32].copy_from_slice(&test_obj.payload);
        raw_bad_emb[32..].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        let mut bad_emb_buf = [0u8; 64];
        let bad_emb_b64 = ENGINE
            .encode_slice(&raw_bad_emb, &mut bad_emb_buf)
            .expect("fits");
        let mut forged_embedded = StackStr::<128>::new();
        write!(&mut forged_embedded, "testHRI:{bad_emb_b64}#{valid_mnemo}").expect("fits");
        assert!(matches!(
            TestBaid64::from_baid64_str(forged_embedded.as_str()),
            Err(Baid64ParseError::InvalidChecksum { .. })
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_encode_decode_round_trip() {
        let payload: [u8; 32] = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0,
            0xF0, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
            0xDD, 0xEE, 0xFF, 0x00,
        ];

        let test_obj = TestBaid64 { payload };
        let baid64_str = format_display::<128>(&test_obj);
        let decoded_obj: TestBaid64 = baid64_str
            .as_str()
            .parse()
            .expect("Failed to decode Baid64 string");
        assert_eq!(test_obj, decoded_obj);

        // Large (> 64 bytes) stack-streamed round-trip with chunking, prefix,
        // embedded checksum, and mnemonic.
        let large = LargeId(core::array::from_fn(|i| u8::try_from(i).expect("fits u8")));
        let large_str = format_display::<512>(large.display_baid64());
        let decoded_large =
            LargeId::from_baid64_str(large_str.as_str()).expect("Failed to decode 128-byte Baid64");
        assert_eq!(large, decoded_large);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_baid64_display_chunking_and_short_payloads() {
        let hri = "testHRI";
        let payload: [u8; 32] = [3; 32];
        let display = Baid64Display::with(hri, payload, true, 8, 7, true, true, true);

        let mut encoded_payload = [0u8; 36];
        encoded_payload[..32].copy_from_slice(&payload);
        encoded_payload[32..].copy_from_slice(&display.checksum);
        let mut enc_buf = [0u8; 64];
        let encoded_str = ENGINE
            .encode_slice(&encoded_payload, &mut enc_buf)
            .expect("fits");

        let mut expected = StackStr::<128>::new();
        write!(&mut expected, "{hri}:{}", &encoded_str[..8]).expect("fits");
        for chunk in encoded_str.as_bytes()[8..].chunks(7) {
            expected.write_str("-").expect("fits");
            expected
                .write_str(core::str::from_utf8(chunk).expect("valid ASCII"))
                .expect("fits");
        }
        write!(&mut expected, "#{}", display.mnemonic).expect("fits");

        assert_eq!(format_display::<128>(display).as_str(), expected.as_str());
        let parsed =
            TestBaid64::from_baid64_str(expected.as_str()).expect("chunked string must parse");
        assert_eq!(parsed.payload, payload);

        // Short payload (6 Base64 chars < chunk_first = 8) must format cleanly
        // without panicking.
        let short = Baid64Display::new("short", [0xDE, 0xAD, 0xBE, 0xEF]).use_chunking();
        assert_eq!(format_display::<32>(short).as_str(), "3q2_7w");

        // Exact boundary payload (8 Base64 chars == chunk_first = 8) must not
        // emit trailing '-'.
        let exact = Baid64Display::new("exact", [1, 2, 3, 4, 5, 6]).use_chunking();
        assert_eq!(format_display::<32>(exact).as_str(), "AQIDBAUG");

        // Custom chunk sizes via `use_chunking_with`.
        let custom = Baid64Display::new("custom", [1, 2, 3, 4, 5, 6]).use_chunking_with(4, 2);
        assert_eq!(format_display::<32>(custom).as_str(), "AQID-BA-UG");
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_colon_hri_and_payload_validation() {
        let id = NonZeroId([1, 2, 3, 4, 5, 6, 7, 8]);
        let s = format_display::<64>(id.display_baid64());
        assert!(s.as_str().starts_with("rgb:sch:"));
        assert_eq!(NonZeroId::from_baid64_str(s.as_str()).expect("valid NonZeroId"), id);

        // Colon inside mnemonic suffix must fail as InvalidMnemonic, not
        // InvalidHri.
        let mut enc_buf = [0u8; 32];
        let id_b64 = ENGINE.encode_slice(&id.0, &mut enc_buf).expect("fits");
        let mut bad_mnemo_colon = StackStr::<64>::new();
        write!(&mut bad_mnemo_colon, "rgb:sch:{id_b64}#bad:mnemonic").expect("fits");
        assert!(matches!(
            NonZeroId::from_baid64_str(bad_mnemo_colon.as_str()),
            Err(Baid64ParseError::InvalidMnemonic(_))
        ));

        // Domain validation error from TryFrom<[u8; LEN]>.
        let mut zero_b64_buf = [0u8; 32];
        let zero_b64 = ENGINE
            .encode_slice(&[0u8; 8], &mut zero_b64_buf)
            .expect("fits");
        let mut zero_str = StackStr::<64>::new();
        write!(&mut zero_str, "rgb:sch:{zero_b64}").expect("fits");
        assert_eq!(
            NonZeroId::from_baid64_str(zero_str.as_str()),
            Err(Baid64ParseError::InvalidPayload)
        );
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_hardened_parser_rejections() {
        let payload = [0xAB; 32];
        let mut b64_buf = [0u8; 64];
        let b64 = ENGINE.encode_slice(&payload, &mut b64_buf).expect("fits");

        // Malformed chunking hyphens
        let mut lead_hyphen = StackStr::<64>::new();
        write!(&mut lead_hyphen, "-{b64}").expect("fits");
        let mut trail_hyphen = StackStr::<64>::new();
        write!(&mut trail_hyphen, "{b64}-").expect("fits");
        let mut double_hyphen = StackStr::<64>::new();
        write!(&mut double_hyphen, "{}--{}", &b64[..8], &b64[8..]).expect("fits");

        for (malformed, expected_offset) in [
            (lead_hyphen.as_str(), 0),
            (trail_hyphen.as_str(), b64.len()),
            (double_hyphen.as_str(), 9),
            ("-", 0),
        ] {
            assert_eq!(
                TestBaid64::from_baid64_str(malformed),
                Err(Baid64ParseError::InvalidChunking {
                    offset: expected_offset
                }),
                "expected InvalidChunking for {malformed}"
            );
        }

        // Control characters, ANSI escape injection, and non-ASCII UTF-8
        let mut ansi = StackStr::<64>::new();
        write!(&mut ansi, "\x1b[31mtestHRI:{b64}").expect("fits");
        let mut newline = StackStr::<64>::new();
        writeln!(&mut newline, "testHRI:{b64}").expect("fits");
        let mut nul = StackStr::<64>::new();
        write!(&mut nul, "testHRI:{b64}\0").expect("fits");
        let mut non_ascii = StackStr::<64>::new();
        write!(&mut non_ascii, "téstHRI:{b64}").expect("fits");

        for non_printable in [ansi.as_str(), newline.as_str(), nul.as_str(), non_ascii.as_str()] {
            let err = TestBaid64::from_baid64_str(non_printable).expect_err("must reject");
            assert!(matches!(err, Baid64ParseError::Ascii(_)), "unexpected error: {err:?}");
            assert!(!format_display::<128>(err).as_str().contains('\x1b'));
        }

        // Overlong input DoS protection
        let huge_bytes = [b'A'; 10_000];
        let huge = core::str::from_utf8(&huge_bytes).expect("valid ASCII");
        assert!(matches!(
            TestBaid64::from_baid64_str(huge),
            Err(Baid64ParseError::InputTooLong { len: 10_000, .. })
        ));

        // Mnemonic underflow (< 4 bytes), overflow (> 4 bytes), and
        // non-canonical separators/remainders.
        let mut short_mnemo_buf = [0u8; 32];
        let short_mnemo =
            mnemonic::encode_slice(&[0x01, 0x02], &mut short_mnemo_buf).expect("fits");
        let mut long_mnemo_buf = [0u8; 64];
        let long_mnemo =
            mnemonic::encode_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06], &mut long_mnemo_buf)
                .expect("fits");

        let mut empty_mnemo = StackStr::<64>::new();
        write!(&mut empty_mnemo, "{b64}#").expect("fits");
        assert_eq!(
            TestBaid64::from_baid64_str(empty_mnemo.as_str()),
            Err(Baid64ParseError::InvalidMnemonicLen { len: 0 })
        );

        let mut short_mnemo_input = StackStr::<128>::new();
        write!(&mut short_mnemo_input, "{b64}#{short_mnemo}").expect("fits");
        assert_eq!(
            TestBaid64::from_baid64_str(short_mnemo_input.as_str()),
            Err(Baid64ParseError::InvalidMnemonicLen { len: 2 })
        );

        let mut long_mnemo_input = StackStr::<128>::new();
        write!(&mut long_mnemo_input, "{b64}#{long_mnemo}").expect("fits");
        assert_eq!(
            TestBaid64::from_baid64_str(long_mnemo_input.as_str()),
            Err(Baid64ParseError::InvalidMnemonicLen { len: 6 })
        );

        for bad_mnemo in [
            "academy:acrobat:active",
            "-academy-acrobat-active",
            "academy-acrobat-active-",
            "academy--acrobat-active",
            "academy acrobat active",
            "zoom-zoom-yes",
        ] {
            let mut input = StackStr::<128>::new();
            write!(&mut input, "{b64}#{bad_mnemo}").expect("fits");
            assert!(
                matches!(
                    TestBaid64::from_baid64_str(input.as_str()),
                    Err(Baid64ParseError::InvalidMnemonic(_))
                ),
                "expected InvalidMnemonic for {bad_mnemo}"
            );
        }

        // Base64 padding `=` and wrong payload byte length must be rejected.
        let mut padded = StackStr::<64>::new();
        write!(&mut padded, "{b64}=").expect("fits");
        assert!(matches!(
            TestBaid64::from_baid64_str(padded.as_str()),
            Err(Baid64ParseError::Base64(DecodeError::InvalidPadding))
        ));
        let mut wrong_len_buf = [0u8; 32];
        let wrong_len_b64 = ENGINE
            .encode_slice(&[0x55u8; 20], &mut wrong_len_buf)
            .expect("fits");
        assert_eq!(
            TestBaid64::from_baid64_str(wrong_len_b64),
            Err(Baid64ParseError::InvalidLen {
                expected: 32,
                actual: 20
            })
        );

        // Non-canonical trailing bits in final Base64 character must be
        // rejected. 32 bytes = 256 bits -> 43 Base64 chars (258 bits, 2
        // trailing bits must be 0). Changing the last character from 'A'
        // (0b000000) to 'B' (0b000001) sets a non-zero trailing bit.
        let mut zero_b64_buf = [0u8; 64];
        let zero_b64 = ENGINE
            .encode_slice(&[0u8; 32], &mut zero_b64_buf)
            .expect("fits");
        let mut non_canonical = StackStr::<64>::new();
        write!(&mut non_canonical, "{}B", &zero_b64[..zero_b64.len() - 1]).expect("fits");
        assert!(matches!(
            TestBaid64::from_baid64_str(non_canonical.as_str()),
            Err(Baid64ParseError::Base64(DecodeError::TrailingBits { offset: 42 }))
        ));
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_alloc_helpers() {
        let obj = TestBaid64 { payload: [1; 32] };
        let expected_mnemo = mnemonic::to_string(check("testHRI", &obj.payload));
        assert_eq!(obj.to_baid64_mnemonic(), expected_mnemo);
        assert_eq!(obj.to_baid64_string(), format_display::<128>(&obj).as_str());

        let large = LargeId(core::array::from_fn(|i| u8::try_from(i).expect("fits u8")));
        let large_str = large.to_baid64_string();
        assert_eq!(LargeId::from_baid64_str(&large_str).expect("valid"), large);
    }
}
