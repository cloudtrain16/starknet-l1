//! Amounts as the node API writes them: decimal strings of a `u128`, since a JavaScript number
//! holds integers exactly only up to 2^53.

use std::fmt;

/// Why a string is not an amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmountError {
    /// The string is empty.
    Empty,
    /// The string has a character that is not an ASCII digit, at byte `position`: a sign, a
    /// space, a decimal point.
    NotADigit { position: usize },
    /// The string starts with a `0` and has more digits: not the canonical form.
    LeadingZero,
    /// The number does not fit a `u128`.
    TooLarge,
}

impl fmt::Display for AmountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "the amount is empty"),
            Self::NotADigit { position } => {
                write!(
                    formatter,
                    "the amount has a non-digit at position {position}"
                )
            }
            Self::LeadingZero => write!(formatter, "the amount has a leading zero"),
            Self::TooLarge => write!(formatter, "the amount does not fit 128 bits"),
        }
    }
}

impl std::error::Error for AmountError {}

/// The amount `text` writes in canonical decimal: ASCII digits only, no sign, no leading zero
/// unless the amount is `0`, at most `u128::MAX`.
///
/// # Errors
///
/// The first rule `text` breaks, as an [`AmountError`].
pub fn parse_amount(text: &str) -> Result<u128, AmountError> {
    if text.is_empty() {
        return Err(AmountError::Empty);
    }
    if let Some(position) = text.bytes().position(|byte| !byte.is_ascii_digit()) {
        return Err(AmountError::NotADigit { position });
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(AmountError::LeadingZero);
    }
    text.parse::<u128>().map_err(|_| AmountError::TooLarge)
}

#[cfg(test)]
#[path = "decimal_amount_test.rs"]
mod decimal_amount_test;
