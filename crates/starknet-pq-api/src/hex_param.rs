//! Hex strings as the API reads and writes them: `0x`, then lowercase hex digits, two per byte.
//! Nothing else is accepted: no missing prefix, no uppercase digit, no odd length.

use core::fmt;

use serde::Serializer;
use serde::de::{Deserialize, Deserializer, Error as _};
use starknet_pq_p2p::hash::{Address, BlockHash, DIGEST_LEN, Digest, TxHash};

/// The prefix of every hex string.
pub const HEX_PREFIX: &str = "0x";

/// Why a string is not the hex of some bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HexError {
    /// It does not start with `0x`.
    MissingPrefix,
    /// It has an odd number of digits after the prefix.
    OddLength,
    /// The character at `index`, counted after the prefix, is not one of `0-9a-f`.
    NotLowercaseHex { index: usize },
    /// It encodes `found` bytes where exactly `expected` are needed.
    WrongLength { expected: usize, found: usize },
    /// It encodes more than `max_bytes` bytes.
    TooLong { max_bytes: usize },
}

impl fmt::Display for HexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => write!(formatter, "hex must start with 0x"),
            Self::OddLength => write!(formatter, "hex must have two digits per byte"),
            Self::NotLowercaseHex { index } => write!(
                formatter,
                "character {index} after 0x is not a lowercase hex digit"
            ),
            Self::WrongLength { expected, found } => {
                write!(formatter, "expected {expected} bytes of hex, got {found}")
            }
            Self::TooLong { max_bytes } => {
                write!(formatter, "more than {max_bytes} bytes of hex")
            }
        }
    }
}

impl std::error::Error for HexError {}

/// `bytes` as `0x` and lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(HEX_PREFIX.len() + 2 * bytes.len());
    hex.push_str(HEX_PREFIX);
    for byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

const fn digit_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The bytes `hex` encodes, at most `max_bytes` of them. The length is checked before any
/// byte is decoded, so a long string costs nothing.
///
/// # Errors
///
/// See [`HexError`].
pub fn from_hex(hex: &str, max_bytes: usize) -> Result<Vec<u8>, HexError> {
    let digits = hex
        .strip_prefix(HEX_PREFIX)
        .ok_or(HexError::MissingPrefix)?
        .as_bytes();
    if digits.len() % 2 != 0 {
        return Err(HexError::OddLength);
    }
    if digits.len() / 2 > max_bytes {
        return Err(HexError::TooLong { max_bytes });
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for (pair_index, pair) in digits.as_chunks::<2>().0.iter().enumerate() {
        let [high, low] = *pair;
        let high = digit_value(high).ok_or(HexError::NotLowercaseHex {
            index: 2 * pair_index,
        })?;
        let low = digit_value(low).ok_or(HexError::NotLowercaseHex {
            index: 2 * pair_index + 1,
        })?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

/// The 32 bytes `hex` encodes: a hash or an address.
///
/// # Errors
///
/// See [`HexError`]; [`HexError::WrongLength`] for any other number of bytes.
pub fn digest_from_hex(hex: &str) -> Result<Digest, HexError> {
    let digits = hex
        .strip_prefix(HEX_PREFIX)
        .ok_or(HexError::MissingPrefix)?;
    if digits.len() % 2 != 0 {
        return Err(HexError::OddLength);
    }
    if digits.len() != 2 * DIGEST_LEN {
        return Err(HexError::WrongLength {
            expected: DIGEST_LEN,
            found: digits.len() / 2,
        });
    }
    let bytes = from_hex(hex, DIGEST_LEN)?;
    let mut digest = [0u8; DIGEST_LEN];
    digest.copy_from_slice(&bytes);
    Ok(Digest(digest))
}

/// Writes a block hash as its hex, for a `serialize_with`.
///
/// # Errors
///
/// The serializer's.
pub fn serialize_block_hash<S: Serializer>(
    block_hash: &BlockHash,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&to_hex(block_hash.as_bytes()))
}

/// A hash or an address as a method's parameter: 32 bytes, read from their hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestParam(pub Digest);

impl DigestParam {
    pub const fn address(self) -> Address {
        Address(self.0)
    }

    pub const fn tx_hash(self) -> TxHash {
        TxHash(self.0)
    }

    pub const fn block_hash(self) -> BlockHash {
        BlockHash(self.0)
    }
}

impl<'de> Deserialize<'de> for DigestParam {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(deserializer)?;
        digest_from_hex(&hex).map(Self).map_err(D::Error::custom)
    }
}

#[cfg(test)]
#[path = "hex_param_test.rs"]
mod hex_param_test;
