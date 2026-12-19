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
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

//! URL- and chunking-safe Base64 encoding for fixed-size identifiers, extended
//! with human-readable identifiers (HRI) and mnemonic checksums, alongside
//! compact, auditable RFC 4648 [`base64`] and phonetic [`mnemonic`]
//! implementations.
//!
//! This crate is `#![no_std]` and strictly `no-alloc` by default. Enable the
//! `amplify_io` feature for zero-allocation streaming `Read`/`Write` helpers,
//! `alloc` for `String`/`Vec`-returning convenience helpers, or `std` to enable
//! standard-library support in dependencies.
//!
//! Baid64 ([`baid64`]) uses the 64-character alphabet [`BAID64_ALPHABET`]
//! (`A-Za-z0-9_~`), avoiding `-`, `:`, `#`, and `=` so identifiers can be
//! chunked with `-`, prefixed with `hri:`, and suffixed with `#mnemonic`
//! without ambiguity.
//!
//! # Formatting Flags
//!
//! [`Baid64Display`] honors standard [`core::fmt::Formatter`] flags:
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

#[cfg(feature = "alloc")]
extern crate alloc;
/// Re-export of the optional `amplify_io` dependency.
#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
pub extern crate amplify_io;

#[cfg(feature = "amplify_io")]
mod io {
    use amplify_io::traits::Read;
    use amplify_io::{ErrorKind, IoError, IoResult, StaticIoError};

    pub(crate) fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> IoResult<usize> {
        loop {
            match reader.read(buf) {
                Ok(n) if n > buf.len() => {
                    static OVERREPORT: StaticIoError = StaticIoError::new(
                        ErrorKind::InvalidData,
                        "inner reader reported more bytes than requested buffer slice",
                    );
                    return Err(IoError::from_static(&OVERREPORT));
                }
                Ok(n) => return Ok(n),
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

pub mod baid64;
pub mod base64;
pub mod mnemonic;

#[cfg(feature = "amplify_io")]
#[cfg_attr(docsrs, doc(cfg(feature = "amplify_io")))]
pub use baid64::Baid64IoError;
pub use baid64::{
    BAID64_ALPHABET, Baid64Display, Baid64ParseError, DisplayBaid64, FromBaid64Str, HRI_MAX_LEN,
    ID_MAX_LEN, ID_MIN_LEN, is_valid_hri,
};

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    use super::*;

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn root_reexports_and_bounds() {
        assert_eq!(ID_MIN_LEN, 4);
        assert_eq!(ID_MAX_LEN, usize::from(u16::MAX));
        assert_eq!(HRI_MAX_LEN, 16);
        assert_eq!(BAID64_ALPHABET.len(), 64);
        assert!(is_valid_hri("contract"));
        assert!(!is_valid_hri(""));
    }

    #[cfg(feature = "amplify_io")]
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn read_chunk_handles_interrupted_overreport_and_errors() {
        use amplify_io::traits::Read;
        use amplify_io::{ErrorKind, IoError, IoResult};

        struct ScriptedReader {
            step: u8,
        }

        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
                self.step += 1;
                match self.step {
                    1 | 2 => Err(IoError::from_kind(ErrorKind::Interrupted)),
                    3 => {
                        buf[..2].copy_from_slice(b"ok");
                        Ok(2)
                    }
                    _ => Ok(0),
                }
            }
        }

        struct OverreportingReader;

        impl Read for OverreportingReader {
            fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> { Ok(buf.len() + 1) }
        }

        struct FailingReader;

        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> IoResult<usize> {
                Err(IoError::from_kind(ErrorKind::BrokenPipe))
            }
        }

        let mut buf = [0u8; 4];
        let mut scripted = ScriptedReader { step: 0 };
        assert_eq!(io::read_chunk(&mut scripted, &mut buf).expect("retries Interrupted"), 2);
        assert_eq!(&buf[..2], b"ok");
        assert_eq!(io::read_chunk(&mut scripted, &mut buf).expect("eof"), 0);

        let over_err = io::read_chunk(&mut OverreportingReader, &mut buf)
            .expect_err("must reject overreporting reader");
        assert_eq!(over_err.kind(), ErrorKind::InvalidData);
        let over_empty = io::read_chunk(&mut OverreportingReader, &mut [])
            .expect_err("must reject overreporting on empty slice");
        assert_eq!(over_empty.kind(), ErrorKind::InvalidData);

        let io_err =
            io::read_chunk(&mut FailingReader, &mut buf).expect_err("must propagate IoError");
        assert_eq!(io_err.kind(), ErrorKind::BrokenPipe);
    }
}
