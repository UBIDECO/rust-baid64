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

#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

//! URL- and chunking-safe Base64 encoding for fixed-size identifiers, extended
//! with human-readable identifiers (HRI) and mnemonic checksums.
//!
//! Baid64 uses the 64-character alphabet [`BAID64_ALPHABET`] (`A-Za-z0-9_~`),
//! avoiding `-`, `:`, `#`, and `=` so identifiers can be chunked with `-`,
//! prefixed with `hri:`, and suffixed with `#mnemonic` without ambiguity.
//!
//! # Formatting Flags
//!
//! [`Baid64Display`] honors standard [`Formatter`] flags:
//! - `{}` uses the configured prefix and mnemonic settings;
//! - `{:-}` inverts whether the `hri:` prefix is emitted;
//! - `{:#}` inverts whether the `#mnemonic` checksum suffix is emitted;
//! - `{:-#}` inverts both.
//!
//! # Example
//!
//! ```
//! use core::fmt::{self, Display, Formatter};
//! use core::str::FromStr;
//!
//! use baid64::{Baid64ParseError, DisplayBaid64, FromBaid64Str};
//!
//! #[derive(Copy, Clone, Eq, PartialEq, Debug)]
//! struct ContractId([u8; 32]);
//!
//! impl DisplayBaid64 for ContractId {
//!     const HRI: &'static str = "contract";
//!     const CHUNKING: bool = true;
//!     const PREFIX: bool = true;
//!     const EMBED_CHECKSUM: bool = false;
//!     const MNEMONIC: bool = true;
//!
//!     fn to_baid64_payload(&self) -> [u8; 32] { self.0 }
//! }
//!
//! impl From<[u8; 32]> for ContractId {
//!     fn from(value: [u8; 32]) -> Self { Self(value) }
//! }
//!
//! impl FromBaid64Str for ContractId {}
//!
//! impl Display for ContractId {
//!     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { self.fmt_baid64(f) }
//! }
//!
//! impl FromStr for ContractId {
//!     type Err = Baid64ParseError;
//!     fn from_str(s: &str) -> Result<Self, Self::Err> { Self::from_baid64_str(s) }
//! }
//!
//! let id = ContractId([0x42; 32]);
//! let encoded = id.to_string();
//! assert!(encoded.starts_with("contract:"));
//! assert_eq!(encoded.parse::<ContractId>().unwrap(), id);
//! ```

/// Re-export of the underlying `base64` crate.
pub extern crate base64;

use core::error::Error;
use core::fmt::{self, Display, Formatter};
use std::io;

use amplify::ascii::{AsciiError, AsciiPrintable, AsciiStr, astr};
use amplify::io::ConfinedWriter;
use amplify::{Display, Error, From};
use base64::alphabet::Alphabet;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::NO_PAD;
use base64::{DecodeSliceError, Engine};
use sha2::{Digest, Sha256};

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

const ALPHABET: Alphabet = match Alphabet::new(BAID64_ALPHABET) {
    Ok(alphabet) => alphabet,
    Err(_) => panic!("invalid Baid64 alphabet"),
};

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

static ENGINE: GeneralPurpose = GeneralPurpose::new(&ALPHABET, NO_PAD);

/// Maximum payload length handled entirely on the stack without heap
/// allocation.
const STACK_MAX_PAYLOAD_LEN: usize = 64;
const STACK_RAW_BUF_LEN: usize = STACK_MAX_PAYLOAD_LEN + 4;
const STACK_ENC_BUF_LEN: usize = encoded_b64_len(STACK_RAW_BUF_LEN);
const STACK_CLEAN_BUF_LEN: usize = max_baid64_str_len(STACK_MAX_PAYLOAD_LEN);
const STACK_DEC_BUF_LEN: usize = STACK_CLEAN_BUF_LEN.div_ceil(4) * 3;

const fn encoded_b64_len(raw_len: usize) -> usize { (raw_len * 4).div_ceil(3) }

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

fn check<const LEN: usize>(hri: &str, payload: &[u8; LEN]) -> [u8; 4] {
    let key = Sha256::digest(hri.as_bytes());
    let mut sha = Sha256::new_with_prefix(key);
    sha.update(payload);
    let [c0, c1, c2, c3, ..]: [u8; 32] = sha.finalize().into();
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
    fn to_baid64_string(&self) -> String { self.display_baid64().to_string() }

    /// Computes and returns the three-word mnemonic checksum string for this
    /// identifier.
    fn to_baid64_mnemonic(&self) -> String { self.display_baid64().mnemonic }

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
#[derive(Debug, Display, Error, From)]
#[display(doc_comments)]
pub enum Baid64ParseError {
    /// input length {len} exceeds maximum allowed Baid64 length {max}.
    InputTooLong {
        /// Actual byte length of the input string.
        len: usize,
        /// Maximum permitted byte length for this identifier size.
        max: usize,
    },

    /// invalid ASCII character in Baid64 string.
    #[from]
    #[display(inner)]
    Ascii(AsciiError),

    /// invalid human-readable prefix in {0} ({1} is expected).
    InvalidHri(String, &'static str),

    /// invalid chunking hyphens in {0}.
    InvalidChunking(String),

    /// invalid length of identifier {0}.
    InvalidLen(String),

    /// invalid checksum value in {0} - expected {1:#x} while found {2:#x}.
    InvalidChecksum(String, u32, u32),

    /// invalid length of mnemonic in {0}.
    InvalidMnemonicLen(String),

    /// invalid mnemonic checksum encoding.
    #[from]
    #[display(inner)]
    InvalidMnemonic(mnemonic::Error),

    /// invalid Base64 payload encoding.
    #[from]
    #[display(inner)]
    Base64(base64::DecodeError),

    /// invalid Baid64 payload - {0}
    InvalidPayload(String),
}

fn decode_mnemonic_checksum(sfx: &str, orig: &str) -> Result<[u8; 4], Baid64ParseError> {
    let mut writer = ConfinedWriter::<io::Cursor<[u8; 4]>, 4, 4>::new(io::Cursor::new([0u8; 4]));
    match mnemonic::decode(sfx, &mut writer) {
        Ok(_) => {}
        Err(mnemonic::Error::Io(_)) => {
            return Err(Baid64ParseError::InvalidMnemonicLen(orig.to_owned()));
        }
        Err(err) => return Err(Baid64ParseError::InvalidMnemonic(err)),
    }
    let cursor = writer
        .try_release()
        .map_err(|_| Baid64ParseError::InvalidMnemonicLen(orig.to_owned()))?;
    Ok(cursor.into_inner())
}

fn verify_checksum(
    found: Option<[u8; 4]>,
    expected: u32,
    orig: &str,
) -> Result<(), Baid64ParseError> {
    if let Some(bytes) = found {
        let actual = u32::from_le_bytes(bytes);
        if actual != expected {
            return Err(Baid64ParseError::InvalidChecksum(orig.to_owned(), expected, actual));
        }
    }
    Ok(())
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

        // Reject control characters, ANSI escape sequences, and non-ASCII bytes
        // before copying any substring into error values.
        AsciiStr::<AsciiPrintable>::try_from_str(s)?;

        let orig = s;

        let (s, sfx) = match s.split_once('#') {
            Some((rest, sfx)) => (rest, Some(sfx)),
            None => (s, None),
        };

        let s = if let Some((hri, rest)) = s.rsplit_once(':') {
            if hri != Self::HRI {
                return Err(Baid64ParseError::InvalidHri(orig.to_owned(), Self::HRI));
            }
            rest
        } else {
            s
        };

        let mnemonic_checksum = sfx
            .map(|sfx| decode_mnemonic_checksum(sfx, orig))
            .transpose()?;

        let mut stack_clean = [0u8; STACK_CLEAN_BUF_LEN];
        let heap_clean: Vec<u8>;
        let b64_bytes: &[u8] = if s.contains('-') {
            if s.starts_with('-') || s.ends_with('-') || s.contains("--") {
                return Err(Baid64ParseError::InvalidChunking(orig.to_owned()));
            }
            if s.len() <= STACK_CLEAN_BUF_LEN {
                let mut len = 0;
                for &b in s.as_bytes() {
                    if b != b'-' {
                        stack_clean[len] = b;
                        len += 1;
                    }
                }
                &stack_clean[..len]
            } else {
                heap_clean = s.bytes().filter(|&b| b != b'-').collect();
                &heap_clean
            }
        } else {
            s.as_bytes()
        };

        let mut stack_dec = [0u8; STACK_DEC_BUF_LEN];
        let heap_dec: Vec<u8>;
        let data: &[u8] = if LEN <= STACK_MAX_PAYLOAD_LEN && b64_bytes.len() <= STACK_CLEAN_BUF_LEN
        {
            match ENGINE.decode_slice(b64_bytes, &mut stack_dec) {
                Ok(written) => &stack_dec[..written],
                Err(DecodeSliceError::DecodeError(err)) => {
                    return Err(Baid64ParseError::Base64(err));
                }
                Err(DecodeSliceError::OutputSliceTooSmall) => {
                    return Err(Baid64ParseError::InvalidLen(orig.to_owned()));
                }
            }
        } else {
            heap_dec = ENGINE.decode(b64_bytes)?;
            &heap_dec
        };

        if data.len() != LEN && data.len() != LEN + 4 {
            return Err(Baid64ParseError::InvalidLen(orig.to_owned()));
        }

        let mut payload = [0u8; LEN];
        payload.copy_from_slice(&data[..LEN]);

        let embedded_checksum = if let [c0, c1, c2, c3] = data[LEN..] {
            Some([c0, c1, c2, c3])
        } else {
            None
        };

        let expected = u32::from_le_bytes(check(Self::HRI, &payload));
        verify_checksum(embedded_checksum, expected, orig)?;
        verify_checksum(mnemonic_checksum, expected, orig)?;

        Self::try_from(payload).map_err(|e| Baid64ParseError::InvalidPayload(e.to_string()))
    }
}

/// Configurable formatter wrapper for Baid64-encoded payloads.
#[must_use]
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct Baid64Display<const LEN: usize = 32> {
    hri: &'static str,
    chunking: bool,
    chunk_first: usize,
    chunk_len: usize,
    mnemonic: String,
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
    pub fn with(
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
            "invalid Baid64 HRI `{hri}`: must be 1..={HRI_MAX_LEN} printable non-whitespace ASCII \
             bytes without `#` or leading/trailing `:`"
        );
        assert!(
            !chunking || (chunk_first > 0 && chunk_len > 0),
            "Baid64 chunk sizes must be non-zero when chunking is enabled"
        );

        let checksum = check(hri, &payload);
        let mnemonic = mnemonic::to_string(checksum);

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
    pub fn new(hri: &'static str, payload: [u8; LEN]) -> Self {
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

    /// Returns the raw 4-byte checksum.
    #[must_use]
    pub const fn checksum(&self) -> [u8; 4] { self.checksum }

    /// Returns the raw identifier payload bytes.
    #[must_use]
    pub const fn payload(&self) -> [u8; LEN] { self.payload }
}

impl<const LEN: usize> Display for Baid64Display<LEN> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if self.prefix != f.sign_minus() {
            write!(f, "{}:", self.hri)?;
        }

        let mut enc_buf = [0u8; STACK_ENC_BUF_LEN];
        let heap_str: String;
        let s: &str = if LEN <= STACK_MAX_PAYLOAD_LEN {
            let mut raw = [0u8; STACK_RAW_BUF_LEN];
            raw[..LEN].copy_from_slice(&self.payload);
            let raw_len = if self.embed_checksum {
                raw[LEN..LEN + 4].copy_from_slice(&self.checksum);
                LEN + 4
            } else {
                LEN
            };
            let enc_len = ENGINE
                .encode_slice(&raw[..raw_len], &mut enc_buf)
                .expect("stack buffer is sized for LEN <= STACK_MAX_PAYLOAD_LEN");
            core::str::from_utf8(&enc_buf[..enc_len]).expect("Baid64 alphabet is valid ASCII")
        } else {
            let mut raw = Vec::with_capacity(LEN + usize::from(self.embed_checksum) * 4);
            raw.extend_from_slice(&self.payload);
            if self.embed_checksum {
                raw.extend_from_slice(&self.checksum);
            }
            heap_str = ENGINE.encode(raw);
            &heap_str
        };

        if self.chunking && self.chunk_len > 0 {
            let first_len = if self.chunk_first > 0 {
                self.chunk_first
            } else {
                self.chunk_len
            };
            if let Some((first, mut rest)) = s.split_at_checked(first_len) {
                f.write_str(first)?;
                while !rest.is_empty() {
                    let (chunk, rem) = rest.split_at_checked(self.chunk_len).unwrap_or((rest, ""));
                    write!(f, "-{chunk}")?;
                    rest = rem;
                }
            } else {
                f.write_str(s)?;
            }
        } else {
            f.write_str(s)?;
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

    #[derive(Debug, Clone, PartialEq, Eq, From)]
    struct TestBaid64 {
        payload: [u8; 32],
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

    #[derive(Debug, Display, Error)]
    #[display("all-zero payload is forbidden")]
    struct ZeroPayloadError;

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

    #[derive(Debug, Clone, PartialEq, Eq, From)]
    struct LargeId([u8; 128]);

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

        let key = Sha256::digest(hri.as_bytes());
        let mut sha = Sha256::new_with_prefix(key);
        sha.update(payload);
        let sha_result = sha.finalize();
        let expected = [sha_result[0], sha_result[1], sha_result[2], sha_result[3]];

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

        let expected_mnemonic = mnemonic::to_string(expected_checksum);
        assert_eq!(display.mnemonic(), expected_mnemonic);

        let obj = TestBaid64 { payload };
        assert_eq!(obj.to_baid64_mnemonic(), expected_mnemonic);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_baid64_display_fmt_and_flags() {
        let hri = "testHRI";
        let payload: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];
        let display = Baid64Display::with(hri, payload, false, 8, 7, true, true, true);

        let mut encoded_payload = payload.to_vec();
        encoded_payload.extend(display.checksum);
        let encoded_str = ENGINE.encode(encoded_payload);
        let expected_full = format!("{hri}:{encoded_str}#{}", display.mnemonic);

        let mut formatted = String::new();
        write!(&mut formatted, "{display}").expect("in-memory formatting cannot fail");
        assert_eq!(formatted, expected_full);
        assert_eq!(display.to_string(), expected_full);

        // Minus flag toggles prefix; alternate flag toggles mnemonic suffix.
        assert_eq!(format!("{display:-}"), format!("{encoded_str}#{}", display.mnemonic));
        assert_eq!(format!("{display:#}"), format!("{hri}:{encoded_str}"));
        assert_eq!(format!("{display:-#}"), encoded_str);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_from_baid64_str() {
        let hri = "testHRI";
        let payload: [u8; 32] = [2; 32];
        let checksum = check(hri, &payload);
        let mnemonic_str = mnemonic::to_string(checksum);

        let mut encoded_payload = payload.to_vec();
        encoded_payload.extend(checksum);
        let encoded_str = ENGINE.encode(&encoded_payload);
        let encoded_str_without_checksum = ENGINE.encode(payload);

        let baid64_str = format!("{hri}:{encoded_str}#{mnemonic_str}");
        let parsed =
            TestBaid64::from_baid64_str(&baid64_str).expect("Failed to parse Baid64 string");
        assert_eq!(parsed.payload, payload);

        // Incorrect HRI
        let bad_hri_str = format!("wrongHRI:{encoded_str}#{mnemonic_str}");
        match TestBaid64::from_baid64_str(&bad_hri_str) {
            Err(Baid64ParseError::InvalidHri(orig, expected)) => {
                assert_eq!(orig, bad_hri_str);
                assert_eq!(expected, "testHRI");
            }
            other => panic!("Expected InvalidHri error, got {other:?}"),
        }

        // Incorrect mnemonic checksum without embedded checksum
        let bad_checksum = [0x00, 0x00, 0x00, 0x00];
        let bad_mnemonic = mnemonic::to_string(bad_checksum);
        let bad_baid64_str = format!("{hri}:{encoded_str_without_checksum}#{bad_mnemonic}");
        match TestBaid64::from_baid64_str(&bad_baid64_str) {
            Err(Baid64ParseError::InvalidChecksum(orig, expected, found)) => {
                assert_eq!(orig, bad_baid64_str);
                assert_eq!(u32::from_le_bytes(checksum), expected);
                assert_eq!(u32::from_le_bytes(bad_checksum), found);
            }
            other => panic!("Expected InvalidChecksum error, got {other:?}"),
        }

        // Invalid Base64 length (len % 4 == 1)
        let invalid_base64_str = format!("{hri}:invalidbase64#{mnemonic_str}");
        assert!(matches!(
            TestBaid64::from_baid64_str(&invalid_base64_str),
            Err(Baid64ParseError::Base64(_))
        ));

        // Missing HRI
        let missing_hri_str = format!("{encoded_str}#{mnemonic_str}");
        let parsed =
            TestBaid64::from_baid64_str(&missing_hri_str).expect("Failed to parse without HRI");
        assert_eq!(parsed.payload, payload);

        // Missing both checksums
        let no_checksum_str = format!("{hri}:{encoded_str_without_checksum}");
        let parsed = TestBaid64::from_baid64_str(&no_checksum_str)
            .expect("Failed to parse without checksum");
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_dual_checksum_security() {
        let test_obj = TestBaid64 {
            payload: [0x42; 32],
        };
        let valid = test_obj.to_baid64_string();
        let (before_hash, valid_mnemo) = valid.split_once('#').expect("has mnemonic");

        // Valid embedded checksum + forged mnemonic checksum must fail.
        let bad_mnemonic = mnemonic::to_string([0x00, 0x00, 0x00, 0x00]);
        let forged_mnemonic = format!("{before_hash}#{bad_mnemonic}");
        assert!(matches!(
            TestBaid64::from_baid64_str(&forged_mnemonic),
            Err(Baid64ParseError::InvalidChecksum(..))
        ));

        // Forged embedded checksum + valid mnemonic checksum must also fail.
        let mut raw_bad_emb = test_obj.payload.to_vec();
        raw_bad_emb.extend([0xFF, 0xFF, 0xFF, 0xFF]);
        let forged_embedded = format!("testHRI:{}#{valid_mnemo}", ENGINE.encode(raw_bad_emb));
        assert!(matches!(
            TestBaid64::from_baid64_str(&forged_embedded),
            Err(Baid64ParseError::InvalidChecksum(..))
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
        let baid64_str = test_obj.to_string();
        let decoded_obj: TestBaid64 = baid64_str.parse().expect("Failed to decode Baid64 string");
        assert_eq!(test_obj, decoded_obj);

        // Large (> 64 bytes) heap-fallback round-trip with chunking, prefix,
        // embedded checksum, and mnemonic.
        let large = LargeId(core::array::from_fn(|i| u8::try_from(i).expect("fits u8")));
        let large_str = large.to_baid64_string();
        let decoded_large =
            LargeId::from_baid64_str(&large_str).expect("Failed to decode 128-byte Baid64");
        assert_eq!(large, decoded_large);
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_baid64_display_chunking_and_short_payloads() {
        let hri = "testHRI";
        let payload: [u8; 32] = [3; 32];
        let display = Baid64Display::with(hri, payload, true, 8, 7, true, true, true);

        let mut encoded_payload = payload.to_vec();
        encoded_payload.extend(display.checksum);
        let encoded_str = ENGINE.encode(&encoded_payload);

        let mut expected = format!("{hri}:");
        expected.push_str(&encoded_str[..8]);
        for chunk in encoded_str.as_bytes()[8..].chunks(7) {
            expected.push('-');
            expected.push_str(core::str::from_utf8(chunk).expect("valid ASCII"));
        }
        expected.push('#');
        expected.push_str(&display.mnemonic);

        assert_eq!(display.to_string(), expected);
        let parsed = TestBaid64::from_baid64_str(&expected).expect("chunked string must parse");
        assert_eq!(parsed.payload, payload);

        // Short payload (6 Base64 chars < chunk_first = 8) must format cleanly
        // without panicking.
        let short = Baid64Display::new("short", [0xDE, 0xAD, 0xBE, 0xEF]).use_chunking();
        assert_eq!(short.to_string(), "3q2_7w");

        // Exact boundary payload (8 Base64 chars == chunk_first = 8) must not
        // emit trailing '-'.
        let exact = Baid64Display::new("exact", [1, 2, 3, 4, 5, 6]).use_chunking();
        assert_eq!(exact.to_string(), "AQIDBAUG");

        // Custom chunk sizes via `use_chunking_with`.
        let custom = Baid64Display::new("custom", [1, 2, 3, 4, 5, 6]).use_chunking_with(4, 2);
        assert_eq!(custom.to_string(), "AQID-BA-UG");
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_colon_hri_and_payload_validation() {
        let id = NonZeroId([1, 2, 3, 4, 5, 6, 7, 8]);
        let s = id.to_baid64_string();
        assert!(s.starts_with("rgb:sch:"));
        assert_eq!(NonZeroId::from_baid64_str(&s).expect("valid NonZeroId"), id);

        // Colon inside mnemonic suffix must fail as InvalidMnemonic, not
        // InvalidHri.
        let bad_mnemo_colon = format!("rgb:sch:{}#bad:mnemonic", ENGINE.encode(id.0));
        assert!(matches!(
            NonZeroId::from_baid64_str(&bad_mnemo_colon),
            Err(Baid64ParseError::InvalidMnemonic(_))
        ));

        // Domain validation error from TryFrom<[u8; LEN]>.
        let zero_str = format!("rgb:sch:{}", ENGINE.encode([0u8; 8]));
        assert!(matches!(
            NonZeroId::from_baid64_str(&zero_str),
            Err(Baid64ParseError::InvalidPayload(_))
        ));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_hardened_parser_rejections() {
        let payload = [0xAB; 32];
        let b64 = ENGINE.encode(payload);

        // Malformed chunking hyphens
        for malformed in [
            format!("-{b64}"),
            format!("{b64}-"),
            format!("{}--{}", &b64[..8], &b64[8..]),
            "-".to_owned(),
        ] {
            assert!(
                matches!(
                    TestBaid64::from_baid64_str(&malformed),
                    Err(Baid64ParseError::InvalidChunking(_))
                ),
                "expected InvalidChunking for {malformed}"
            );
        }

        // Control characters, ANSI escape injection, and non-ASCII UTF-8
        for non_printable in [
            format!("\x1b[31mtestHRI:{b64}"),
            format!("testHRI:{b64}\n"),
            format!("testHRI:{b64}\0"),
            format!("téstHRI:{b64}"),
        ] {
            let err = TestBaid64::from_baid64_str(&non_printable).expect_err("must reject");
            assert!(matches!(err, Baid64ParseError::Ascii(_)), "unexpected error: {err:?}");
            assert!(!err.to_string().contains('\x1b'));
        }

        // Overlong input DoS protection
        let huge = "A".repeat(10_000);
        assert!(matches!(
            TestBaid64::from_baid64_str(&huge),
            Err(Baid64ParseError::InputTooLong { len: 10_000, .. })
        ));

        // Mnemonic underflow (< 4 bytes) and overflow (> 4 bytes)
        let short_mnemo = mnemonic::to_string([0x01, 0x02]);
        let long_mnemo = mnemonic::to_string([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        assert!(matches!(
            TestBaid64::from_baid64_str(&format!("{b64}#")),
            Err(Baid64ParseError::InvalidMnemonicLen(_))
        ));
        assert!(matches!(
            TestBaid64::from_baid64_str(&format!("{b64}#{short_mnemo}")),
            Err(Baid64ParseError::InvalidMnemonicLen(_))
        ));
        assert!(matches!(
            TestBaid64::from_baid64_str(&format!("{b64}#{long_mnemo}")),
            Err(Baid64ParseError::InvalidMnemonicLen(_))
        ));

        // Base64 padding `=` and wrong payload byte length must be rejected.
        assert!(matches!(
            TestBaid64::from_baid64_str(&format!("{b64}=")),
            Err(Baid64ParseError::Base64(_))
        ));
        let wrong_len_b64 = ENGINE.encode([0x55u8; 20]);
        assert!(matches!(
            TestBaid64::from_baid64_str(&wrong_len_b64),
            Err(Baid64ParseError::InvalidLen(_))
        ));

        // Non-canonical trailing bits in final Base64 character must be
        // rejected. 32 bytes = 256 bits -> 43 Base64 chars (258 bits, 2
        // trailing bits must be 0). Changing the last character from 'A'
        // (0b000000) to 'B' (0b000001) sets a non-zero trailing bit.
        let zero_b64 = ENGINE.encode([0u8; 32]);
        let mut non_canonical = zero_b64[..zero_b64.len() - 1].to_owned();
        non_canonical.push('B');
        assert!(matches!(
            TestBaid64::from_baid64_str(&non_canonical),
            Err(Baid64ParseError::Base64(_))
        ));
    }
}
