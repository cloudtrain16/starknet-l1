//! The hash `H` as the peer protocol uses it, and the hash-sized identifiers.
//!
//! The hash, its digest and the identifiers of accounts and transactions are the ledger
//! crate's, so that every party computes the same values. The hash function is a placeholder
//! (BLAKE2s-256) until the protocol's is decided; everything here hashes through
//! [`ledger_hash`], so the choice is the ledger crate's alone.

use core::fmt;

pub use ledger_core::{Address, DIGEST_LEN, Digest, DomainTag, MAX_DOMAIN_TAG_LEN, TxHash};
use ledger_core::{Decode, DecodeError, Encode, LedgerHash, LedgerHasher, Reader};

/// `H(domain, parts[0] || parts[1] || …)`: the ledger hash of the parts, one after the other.
pub fn ledger_hash(domain: DomainTag, parts: &[&[u8]]) -> Digest {
    LedgerHasher::hash(domain, &parts.concat())
}

/// Defines a `Digest` newtype with the derives and conversions every identifier shares.
macro_rules! digest_newtype {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
        pub struct $name(pub Digest);

        impl $name {
            /// The identifier's raw bytes.
            pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
                self.0.as_bytes()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl From<[u8; DIGEST_LEN]> for $name {
            fn from(bytes: [u8; DIGEST_LEN]) -> Self {
                Self(Digest(bytes))
            }
        }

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
    };
}

digest_newtype!(
    /// A block hash: `H` over the block header.
    BlockHash
);
digest_newtype!(
    /// `H` over a transaction's authorization bytes. With the transaction hash, it keys the
    /// invalid-signature verdicts.
    AuthorizationDigest
);

#[cfg(test)]
#[path = "hash_test.rs"]
mod tests;
