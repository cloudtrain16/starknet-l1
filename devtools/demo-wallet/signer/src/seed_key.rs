//! The signing key of an account made in the wallet, from a seed the browser drew: random bytes
//! of the scheme's seed length, kept in the browser's storage. Today's transaction format
//! needs nothing more: the account's address is its key's hash, and its first transfer in
//! creates its record.

use std::fmt;

use ledger_core::{SignatureScheme, SigningKey};
use zeroize::Zeroizing;

use crate::hex_bytes::{HexError, from_hex_capped};

/// Why a seed gives no key. It never carries the seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedKeyError {
    /// The seed is not `0x` hex of at most the scheme's seed length.
    Hex(HexError),
    /// The seed is `found` bytes long, and `scheme` takes `expected`.
    Length {
        scheme: &'static str,
        expected: usize,
        found: usize,
    },
}

impl fmt::Display for SeedKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hex(error) => write!(formatter, "the seed: {error}"),
            Self::Length {
                scheme,
                expected,
                found,
            } => write!(
                formatter,
                "a {scheme} seed is {expected} bytes, and this one is {found}"
            ),
        }
    }
}

impl std::error::Error for SeedKeyError {}

/// The key of `scheme` that `seed_hex` gives: `0x` and exactly the scheme's seed length in
/// hex. The decoded seed is wiped when this returns; `seed_hex` is the caller's, and in the
/// browser it is a JavaScript string, which nothing can wipe.
///
/// # Errors
///
/// [`SeedKeyError::Hex`] for what is not such hex, including a seed longer than the scheme's
/// ([`HexError::TooLong`]); [`SeedKeyError::Length`] for a shorter seed.
pub fn key_from_seed_hex(
    scheme: SignatureScheme,
    seed_hex: &str,
) -> Result<SigningKey, SeedKeyError> {
    let expected = scheme.seed_bytes();
    let seed = Zeroizing::new(from_hex_capped(seed_hex, expected).map_err(SeedKeyError::Hex)?);
    let length_error = SeedKeyError::Length {
        scheme: scheme.name(),
        expected,
        found: seed.len(),
    };
    if seed.len() != expected {
        return Err(length_error);
    }
    SigningKey::from_seed(scheme, &seed).map_err(|_| length_error)
}

#[cfg(test)]
#[path = "seed_key_test.rs"]
mod seed_key_test;
