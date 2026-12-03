//! `0x`-prefixed hex, the node API's form for hashes, addresses and byte strings.

use std::fmt;

use ledger_core::{Address, DIGEST_LEN, Digest};

/// Why a string is not the hex the wallet expects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexError {
    /// The string does not start with `0x`.
    MissingPrefix,
    /// The string has an odd number of hex digits, `num_digits`.
    OddLength { num_digits: usize },
    /// The character at byte `position`, counted after `0x`, is not a hex digit.
    NotHex { position: usize },
    /// The bytes are `found` long where `expected` are needed.
    WrongLength { expected: usize, found: usize },
    /// The hex writes more than `max_bytes` bytes: refused before anything is allocated.
    TooLong { max_bytes: usize },
}

impl fmt::Display for HexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => write!(formatter, "the hex does not start with 0x"),
            Self::OddLength { num_digits } => {
                write!(
                    formatter,
                    "the hex has an odd number of digits, {num_digits}"
                )
            }
            Self::NotHex { position } => {
                write!(
                    formatter,
                    "the hex has a non-hex character at position {position}"
                )
            }
            Self::WrongLength { expected, found } => {
                write!(formatter, "the hex is {found} bytes long, not {expected}")
            }
            Self::TooLong { max_bytes } => {
                write!(formatter, "the hex is longer than {max_bytes} bytes")
            }
        }
    }
}

impl std::error::Error for HexError {}

/// `bytes` as `0x` and two lowercase hex digits per byte.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 + 2 * bytes.len());
    text.push_str("0x");
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// The bytes `text` writes as `0x` and hex digits, in either case.
///
/// # Errors
///
/// [`HexError::MissingPrefix`], [`HexError::OddLength`] or [`HexError::NotHex`].
pub fn from_hex(text: &str) -> Result<Vec<u8>, HexError> {
    let digits = text.strip_prefix("0x").ok_or(HexError::MissingPrefix)?;
    if let Some(position) = digits.bytes().position(|byte| !byte.is_ascii_hexdigit()) {
        return Err(HexError::NotHex { position });
    }
    if digits.len() % 2 != 0 {
        return Err(HexError::OddLength {
            num_digits: digits.len(),
        });
    }
    // The length is even, so the pairs cover every digit.
    let (pairs, _) = digits.as_bytes().as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|[high, low]| (hex_value(*high) << 4) | hex_value(*low))
        .collect();
    Ok(bytes)
}

/// The bytes `text` writes, refused unread when it writes more than `max_bytes` bytes, so input
/// from outside (the node, a pasted transaction) never sizes an allocation.
///
/// # Errors
///
/// [`HexError::TooLong`] first, then what [`from_hex`] refuses.
pub fn from_hex_capped(text: &str, max_bytes: usize) -> Result<Vec<u8>, HexError> {
    let max_chars = max_bytes.saturating_mul(2).saturating_add(2);
    if text.len() > max_chars {
        return Err(HexError::TooLong { max_bytes });
    }
    from_hex(text)
}

/// The address `text` writes as `0x` and 64 hex digits.
///
/// # Errors
///
/// What [`from_hex`] refuses, and [`HexError::WrongLength`] for other than 32 bytes.
pub fn parse_address(text: &str) -> Result<Address, HexError> {
    let bytes = from_hex_capped(text, DIGEST_LEN)?;
    let digest: [u8; DIGEST_LEN] =
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| HexError::WrongLength {
                expected: DIGEST_LEN,
                found: bytes.len(),
            })?;
    Ok(Address(Digest(digest)))
}

/// The value of one ASCII hex digit, which the caller has checked.
fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => digit - b'A' + 10,
    }
}

#[cfg(test)]
#[path = "hex_bytes_test.rs"]
mod hex_bytes_test;
