//! The statement of an authorization proof: an ordered list of transactions, each named by its
//! hash and its sender, and the one digest that stands for the list.
//!
//! The proof's single public output is [`authorization_list_hash`] of the list. A verifier holds
//! the transaction bodies, computes each hash and reads each sender natively, and recomputes the
//! digest; the circuit never sees a body.

use ledger_core::{Address, DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher, TxHash};

/// Domain tag of an authorization list's digest.
pub const AUTHORIZATION_LIST_TAG: DomainTag = DomainTag::new("SNPQ/AUTHORIZATION-LIST/v0");

/// Bytes one entry adds to the digest's preimage: the transaction hash, then the sender.
pub const TX_SENDER_BYTES: usize = 2 * DIGEST_LEN;

/// A transaction as an authorization proof names it: its hash, which its signature signs, and
/// its sender, the address the signing key must hash to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxSender {
    pub tx_hash: TxHash,
    pub sender: Address,
}

impl TxSender {
    /// The entry's preimage bytes: the transaction hash's 32 bytes, then the sender's 32.
    pub fn to_bytes(&self) -> [u8; TX_SENDER_BYTES] {
        let mut bytes = [0; TX_SENDER_BYTES];
        bytes[..DIGEST_LEN].copy_from_slice(self.tx_hash.as_bytes());
        bytes[DIGEST_LEN..].copy_from_slice(self.sender.as_bytes());
        bytes
    }
}

/// H([`AUTHORIZATION_LIST_TAG`], `tx_hash_1 || sender_1 || … || tx_hash_n || sender_n`), over
/// `tx_senders` in order. Every entry is [`TX_SENDER_BYTES`] long, so the concatenation fixes the
/// list.
pub fn authorization_list_hash(tx_senders: &[TxSender]) -> Digest {
    let preimage: Vec<u8> = tx_senders.iter().flat_map(TxSender::to_bytes).collect();
    LedgerHasher::hash(AUTHORIZATION_LIST_TAG, &preimage)
}

#[cfg(test)]
#[path = "authorization_list_test.rs"]
mod authorization_list_test;
