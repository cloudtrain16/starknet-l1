//! The values of an authorization proof that the peer protocol fixes (design §8): the tag
//! that names a proof's format, the most bytes a proof takes, and the entries a proof is of,
//! with the digest of a list of them.
//!
//! The protocol crate does not know how a proof is made or checked. The prover workspace makes
//! proofs of these formats; the node's side of fast sync is not built yet.

use ledger_core::{DIGEST_LEN, Digest, DomainTag, KeyHash, LedgerHash, LedgerHasher, TxHash};

/// Longest proof, in bytes. The standard format's proof is 173,300 bytes (design §8.1).
pub const MAX_AUTHORIZATION_PROOF_BYTES: usize = 256 * 1024;

/// The format tag of the standard proof (design §8.1): `AuthorizationProofConfig::STANDARD` of
/// the prover workspace.
pub const STANDARD_PROOF_FORMAT: u8 = 0;

/// Domain tag of the digest of a list of entries (design §8.1).
pub const AUTHORIZATION_LIST_TAG: DomainTag = DomainTag::new("SNPQ/AUTHORIZATION-LIST/v0");

/// Bytes one entry adds to the digest's preimage: the transaction ID, then the key hash.
pub const AUTHORIZATION_ENTRY_BYTES: usize = 2 * DIGEST_LEN;

/// What a proof states of one signature (design §8.1): a key with hash `key_hash` signed the
/// transaction `tx_id`. The key hash is the one an account's definition holds in the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationEntry {
    pub tx_id: TxHash,
    pub key_hash: KeyHash,
}

impl AuthorizationEntry {
    /// The entry's preimage bytes: the transaction ID's 32 bytes, then the key hash's 32.
    pub fn to_bytes(&self) -> [u8; AUTHORIZATION_ENTRY_BYTES] {
        let mut bytes = [0; AUTHORIZATION_ENTRY_BYTES];
        bytes[..DIGEST_LEN].copy_from_slice(self.tx_id.as_bytes());
        bytes[DIGEST_LEN..].copy_from_slice(self.key_hash.as_bytes());
        bytes
    }
}

/// H([`AUTHORIZATION_LIST_TAG`], `tx_id_1 || key_hash_1 || … || tx_id_n || key_hash_n`), over
/// `entries` in order: the output of a proof's leaf over them (design §8.1). Every entry is
/// [`AUTHORIZATION_ENTRY_BYTES`] long, so the concatenation fixes the list.
pub fn authorization_list_hash(entries: &[AuthorizationEntry]) -> Digest {
    let preimage: Vec<u8> = entries
        .iter()
        .flat_map(AuthorizationEntry::to_bytes)
        .collect();
    LedgerHasher::hash(AUTHORIZATION_LIST_TAG, &preimage)
}

#[cfg(test)]
#[path = "authorization_proof_test.rs"]
mod authorization_proof_test;
