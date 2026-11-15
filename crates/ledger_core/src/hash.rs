//! The ledger hash `H` behind a trait, with BLAKE2s-256 as its only implementation.
//!
//! Every use of the hash has its own [`DomainTag`], written before the data. The preimage of
//! `H(tag, data)` is exactly:
//!
//! 1. the tag's length in bytes (of its UTF-8 encoding), as a 4-byte little-endian integer;
//! 2. the tag's bytes;
//! 3. the data.
//!
//! BLAKE2s personalization would be the natural alternative, but the in-circuit BLAKE2s of the
//! proving stack fixes its parameter block, so a prefix is the only form a circuit can
//! reproduce.

use core::fmt;

use blake2::Digest as _;

/// Length in bytes of a ledger hash output.
pub const DIGEST_LEN: usize = 32;

/// Longest allowed domain tag, in bytes.
pub const MAX_DOMAIN_TAG_LEN: usize = 255;

/// Output of the ledger hash. Prints as 64 lowercase hex digits with no prefix; `Debug` wraps
/// that as `Digest(<hex>)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Digest(pub [u8; DIGEST_LEN]);

impl Digest {
    /// The digest's raw bytes.
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }
}

/// 64 lowercase hex digits, no `0x` prefix.
impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// `Digest(<hex>)`, with the hex as in `Display`.
impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Digest({self})")
    }
}

/// A domain-separation tag: one per use of the ledger hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainTag(&'static str);

impl DomainTag {
    /// Creates a tag.
    ///
    /// # Panics
    ///
    /// If `tag` is longer than [`MAX_DOMAIN_TAG_LEN`] bytes. A tag built in a `const` context,
    /// as every protocol tag is, turns this into a compile error; a tag built at run time panics.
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

/// The bytes the ledger hash writes before the data of `H(domain, data)`: the tag's length in
/// bytes (of its UTF-8 encoding) as a 4-byte little-endian integer, then the tag's bytes. Code
/// that rebuilds a ledger hash preimage, such as a circuit, prepends exactly these.
pub fn domain_prefix(domain: DomainTag) -> Vec<u8> {
    let (tag_len, tag) = domain_prefix_parts(domain);
    [tag_len.as_slice(), tag].concat()
}

/// The two parts of [`domain_prefix`]: the tag's length as 4 little-endian bytes, and the tag's
/// bytes. The hash writes them one after the other, so hashing allocates nothing.
fn domain_prefix_parts(domain: DomainTag) -> ([u8; 4], &'static [u8]) {
    let tag = domain.as_str().as_bytes();
    let tag_len = u32::try_from(tag.len()).expect("DomainTag::new caps tags at 255 bytes");
    (tag_len.to_le_bytes(), tag)
}

/// A domain-separated hash function.
pub trait LedgerHash {
    /// Hashes `data` under `domain`. The preimage is [`domain_prefix`] of `domain`, then `data`.
    fn hash(domain: DomainTag, data: &[u8]) -> Digest;
}

/// BLAKE2s with a 256-bit output, unkeyed and without salt or personalization (RFC 7693).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blake2s256;

impl LedgerHash for Blake2s256 {
    fn hash(domain: DomainTag, data: &[u8]) -> Digest {
        let (tag_len, tag) = domain_prefix_parts(domain);
        let mut hasher = blake2::Blake2s256::new();
        hasher.update(tag_len);
        hasher.update(tag);
        hasher.update(data);
        Digest(hasher.finalize().into())
    }
}

/// The ledger hash `H` used throughout the protocol.
///
/// The hash choice is still open, so protocol code should hash through this alias and the
/// [`LedgerHash`] trait, not name [`Blake2s256`] directly: then swapping the hash means a new
/// [`LedgerHash`] implementation and repointing this alias. Nothing enforces that; code that
/// names `Blake2s256` would not move with the alias. Outputs stay [`DIGEST_LEN`] bytes unless
/// [`Digest`] changes too.
pub type LedgerHasher = Blake2s256;

#[cfg(test)]
#[path = "hash_test.rs"]
mod hash_test;
