//! The ledger hash `H` (original design §7.6) as the peer protocol uses it, and the hash-sized identifiers.
//!
//! `H(tag, data)` is BLAKE2s-256 over `len(tag) as u32 LE || tag || data`, the same preimage
//! layout as the ledger's own hash, so a batch hash computed here equals the one the ledger
//! computes once the two crates share one implementation.

use core::fmt;

use blake2::Digest as _;

/// Length in bytes of a ledger hash output.
pub const DIGEST_LEN: usize = 32;

/// Longest domain tag, in bytes.
pub const MAX_DOMAIN_TAG_LEN: usize = 255;

/// Output of the ledger hash. Prints as 64 lowercase hex digits, no prefix.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Digest(pub [u8; DIGEST_LEN]);

impl Digest {
    /// The digest's raw bytes.
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Digest({self})")
    }
}

/// A domain-separation tag: one per use of the ledger hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainTag(&'static str);

impl DomainTag {
    /// Creates a tag. A tag longer than [`MAX_DOMAIN_TAG_LEN`] bytes fails to compile when
    /// built in a `const` context, as every protocol tag is.
    pub const fn new(tag: &'static str) -> Self {
        assert!(
            tag.len() <= MAX_DOMAIN_TAG_LEN,
            "domain tag longer than MAX_DOMAIN_TAG_LEN"
        );
        Self(tag)
    }

    /// The tag's text.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// `H(domain, parts[0] || parts[1] || …)`: the domain prefix, then every part in order.
pub fn ledger_hash(domain: DomainTag, parts: &[&[u8]]) -> Digest {
    let tag = domain.as_str().as_bytes();
    let tag_len = u32::try_from(tag.len()).expect("DomainTag::new caps tags at 255 bytes");
    let mut hasher = blake2::Blake2s256::new();
    hasher.update(tag_len.to_le_bytes());
    hasher.update(tag);
    for part in parts {
        hasher.update(part);
    }
    Digest(hasher.finalize().into())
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
    };
}

digest_newtype!(
    /// A batch hash: `H` over the batch output, never over its proof (original design Definition 4).
    BatchHash
);
digest_newtype!(
    /// A block hash: `H` over the block header.
    BlockHash
);
digest_newtype!(
    /// The root of the ledger state after some block.
    StateRoot
);
digest_newtype!(
    /// `H` over a proof's bytes. With the batch hash, it keys the invalid-proof verdicts.
    ProofDigest
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_256_known_answer_rfc7693_appendix_b() {
        // RFC 7693 Appendix B: BLAKE2s-256("abc").
        let expected = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";
        let digest = Digest(blake2::Blake2s256::digest(b"abc").into());
        assert_eq!(digest.to_string(), expected);
    }

    #[test]
    fn ledger_hash_prefixes_tag_length_and_tag() {
        let tag = DomainTag::new("SNPQ/TEST/v0");
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&12u32.to_le_bytes());
        preimage.extend_from_slice(b"SNPQ/TEST/v0");
        preimage.extend_from_slice(b"hello");
        preimage.extend_from_slice(b" world");
        let expected = Digest(blake2::Blake2s256::digest(&preimage).into());
        assert_eq!(ledger_hash(tag, &[b"hello", b" world"]), expected);
    }

    #[test]
    fn different_tags_give_different_hashes() {
        let data: &[&[u8]] = &[b"same"];
        assert_ne!(
            ledger_hash(DomainTag::new("SNPQ/A/v0"), data),
            ledger_hash(DomainTag::new("SNPQ/B/v0"), data)
        );
        let empty = ledger_hash(DomainTag::new("SNPQ/A/v0"), &[]);
        assert_eq!(empty.to_string().len(), 64);
    }

    #[test]
    fn newtypes_display_as_hex_and_debug_with_name() {
        let hash = BatchHash::from([0xab; DIGEST_LEN]);
        assert_eq!(hash.to_string(), "ab".repeat(32));
        assert_eq!(
            format!("{hash:?}"),
            format!("BatchHash({})", "ab".repeat(32))
        );
        assert_eq!(hash.as_bytes(), &[0xab; DIGEST_LEN]);
    }
}
