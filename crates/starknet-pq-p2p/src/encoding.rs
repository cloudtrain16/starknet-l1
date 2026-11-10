//! Canonical byte encoding for everything hashed or sent over the wire.
//!
//! Integers are little-endian and fixed-width. A list is its `u32` length followed by its
//! items, and every list has a cap chosen by the caller, checked before anything is allocated.
//! Decoding rejects trailing bytes, so each value has exactly one encoding.

use core::fmt;

use crate::hash::{BatchHash, BlockHash, DIGEST_LEN, Digest, ProofDigest, StateRoot};

/// Why bytes failed to decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ended before a value was complete.
    UnexpectedEnd {
        /// Bytes the next read needed.
        needed: usize,
        /// Bytes that were left.
        remaining: usize,
    },
    /// A list (`what`) declared `count` items, above `max`.
    TooMany {
        what: &'static str,
        count: usize,
        max: usize,
    },
    /// An enum tag byte with no meaning for the type.
    UnknownTag { type_name: &'static str, tag: u8 },
    /// A value decoded but `count` bytes followed it.
    TrailingBytes { count: usize },
    /// A field (`what`) holds a value the type forbids.
    Invalid { what: &'static str },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd { needed, remaining } => {
                write!(
                    formatter,
                    "input ended: needed {needed} bytes, {remaining} left"
                )
            }
            Self::TooMany { what, count, max } => {
                write!(formatter, "{what}: {count} items, at most {max} allowed")
            }
            Self::UnknownTag { type_name, tag } => {
                write!(formatter, "unknown tag {tag} for {type_name}")
            }
            Self::TrailingBytes { count } => write!(formatter, "{count} trailing bytes"),
            Self::Invalid { what } => write!(formatter, "invalid value for {what}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A cursor over bytes being decoded. Every read checks the remaining length first.
#[derive(Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// Bytes not yet read.
    pub const fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    /// The next `len` bytes, or [`DecodeError::UnexpectedEnd`] if fewer remain.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let remaining = self.remaining();
        if len > remaining {
            return Err(DecodeError::UnexpectedEnd {
                needed: len,
                remaining,
            });
        }
        let start = self.position;
        self.position += len;
        Ok(&self.bytes[start..self.position])
    }

    /// The next `N` bytes as an array.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let bytes = self.read_bytes(N)?;
        let mut array = [0u8; N];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, DecodeError> {
        self.read_array().map(u16::from_le_bytes)
    }

    pub fn read_u32(&mut self) -> Result<u32, DecodeError> {
        self.read_array().map(u32::from_le_bytes)
    }

    pub fn read_u64(&mut self) -> Result<u64, DecodeError> {
        self.read_array().map(u64::from_le_bytes)
    }

    pub fn read_u128(&mut self) -> Result<u128, DecodeError> {
        self.read_array().map(u128::from_le_bytes)
    }

    /// A list length for `what`, rejected above `max` before any item is read.
    pub fn read_len(&mut self, what: &'static str, max: usize) -> Result<usize, DecodeError> {
        let count = usize::try_from(self.read_u32()?).map_err(|_| DecodeError::TooMany {
            what,
            count: usize::MAX,
            max,
        })?;
        if count > max {
            return Err(DecodeError::TooMany { what, count, max });
        }
        Ok(count)
    }

    /// Fails with [`DecodeError::TrailingBytes`] unless every byte was read.
    pub fn finish(&self) -> Result<(), DecodeError> {
        match self.remaining() {
            0 => Ok(()),
            count => Err(DecodeError::TrailingBytes { count }),
        }
    }
}

/// Writes the canonical encoding.
pub trait Encode {
    fn encode_to(&self, out: &mut Vec<u8>);

    /// The encoding as a fresh vector.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_to(&mut out);
        out
    }
}

/// Reads the canonical encoding.
pub trait Decode: Sized {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError>;

    /// Decodes exactly `bytes`: trailing bytes are an error.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        let value = Self::decode_from(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }
}

macro_rules! encode_integer {
    ($($int:ty => $read:ident),* $(,)?) => {
        $(
            impl Encode for $int {
                fn encode_to(&self, out: &mut Vec<u8>) {
                    out.extend_from_slice(&self.to_le_bytes());
                }
            }

            impl Decode for $int {
                fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
                    reader.$read()
                }
            }
        )*
    };
}

encode_integer!(u8 => read_u8, u16 => read_u16, u32 => read_u32, u64 => read_u64, u128 => read_u128);

impl Encode for Digest {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Digest {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_array::<DIGEST_LEN>().map(Self)
    }
}

macro_rules! encode_digest_newtype {
    ($($name:ident),* $(,)?) => {
        $(
            impl Encode for $name {
                fn encode_to(&self, out: &mut Vec<u8>) {
                    self.0.encode_to(out);
                }
            }

            impl Decode for $name {
                fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
                    Digest::decode_from(reader).map(Self)
                }
            }
        )*
    };
}

encode_digest_newtype!(BatchHash, BlockHash, StateRoot, ProofDigest);

/// Writes `items` as a list: `u32` count, then each item.
pub fn encode_list<T: Encode>(items: &[T], out: &mut Vec<u8>) {
    let count = u32::try_from(items.len()).expect("lists are capped far below u32::MAX");
    count.encode_to(out);
    for item in items {
        item.encode_to(out);
    }
}

/// Reads a list named `what` of at most `max` items.
pub fn decode_list<T: Decode>(
    reader: &mut Reader<'_>,
    what: &'static str,
    max: usize,
) -> Result<Vec<T>, DecodeError> {
    let count = reader.read_len(what, max)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        items.push(T::decode_from(reader)?);
    }
    Ok(items)
}

/// Writes `bytes` with a `u32` length prefix.
pub fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    let len = u32::try_from(bytes.len()).expect("byte strings are capped far below u32::MAX");
    len.encode_to(out);
    out.extend_from_slice(bytes);
}

/// Reads a length-prefixed byte string named `what` of at most `max` bytes.
pub fn decode_bytes(
    reader: &mut Reader<'_>,
    what: &'static str,
    max: usize,
) -> Result<Vec<u8>, DecodeError> {
    let len = reader.read_len(what, max)?;
    Ok(reader.read_bytes(len)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_little_endian_fixed_width() {
        assert_eq!(0x0102u16.encode(), [0x02, 0x01]);
        assert_eq!(0x01020304u32.encode(), [4, 3, 2, 1]);
        assert_eq!(1u64.encode().len(), 8);
        assert_eq!(1u128.encode().len(), 16);
        assert_eq!(u32::decode(&[4, 3, 2, 1]), Ok(0x01020304));
    }

    #[test]
    fn truncated_input_reports_needed_and_remaining() {
        assert_eq!(
            u64::decode(&[1, 2, 3]),
            Err(DecodeError::UnexpectedEnd {
                needed: 8,
                remaining: 3
            })
        );
        assert_eq!(
            Digest::decode(&[0; 31]),
            Err(DecodeError::UnexpectedEnd {
                needed: 32,
                remaining: 31
            })
        );
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        assert_eq!(
            u8::decode(&[1, 2]),
            Err(DecodeError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn list_round_trips_and_rejects_oversized_count() {
        let items = vec![7u32, 8, 9];
        let mut out = Vec::new();
        encode_list(&items, &mut out);
        assert_eq!(out, [3, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0]);
        let mut reader = Reader::new(&out);
        assert_eq!(decode_list::<u32>(&mut reader, "items", 3), Ok(items));
        assert_eq!(reader.finish(), Ok(()));

        let mut reader = Reader::new(&out);
        assert_eq!(
            decode_list::<u32>(&mut reader, "items", 2),
            Err(DecodeError::TooMany {
                what: "items",
                count: 3,
                max: 2
            })
        );
    }

    #[test]
    fn oversized_count_is_rejected_before_reading_items() {
        // A count of u32::MAX with no items behind it must fail on the cap, not on the end.
        let bytes = u32::MAX.encode();
        let mut reader = Reader::new(&bytes);
        assert_eq!(
            decode_list::<u32>(&mut reader, "items", 10),
            Err(DecodeError::TooMany {
                what: "items",
                count: u32::MAX as usize,
                max: 10
            })
        );
    }

    #[test]
    fn byte_string_round_trips_and_caps() {
        let mut out = Vec::new();
        encode_bytes(b"abc", &mut out);
        assert_eq!(out, [3, 0, 0, 0, b'a', b'b', b'c']);
        let mut reader = Reader::new(&out);
        assert_eq!(decode_bytes(&mut reader, "bytes", 3), Ok(b"abc".to_vec()));
        let mut reader = Reader::new(&out);
        assert_eq!(
            decode_bytes(&mut reader, "bytes", 2),
            Err(DecodeError::TooMany {
                what: "bytes",
                count: 3,
                max: 2
            })
        );
    }

    #[test]
    fn digest_newtypes_round_trip() {
        let hash = BatchHash::from([9u8; DIGEST_LEN]);
        assert_eq!(BatchHash::decode(&hash.encode()), Ok(hash));
        let root = StateRoot::from([1u8; DIGEST_LEN]);
        assert_eq!(StateRoot::decode(&root.encode()), Ok(root));
    }

    #[test]
    fn errors_display() {
        assert_eq!(
            DecodeError::TooMany {
                what: "ids",
                count: 5,
                max: 4
            }
            .to_string(),
            "ids: 5 items, at most 4 allowed"
        );
        assert_eq!(
            DecodeError::UnknownTag {
                type_name: "Role",
                tag: 9
            }
            .to_string(),
            "unknown tag 9 for Role"
        );
    }
}
