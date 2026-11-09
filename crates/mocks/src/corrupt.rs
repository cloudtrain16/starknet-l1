//! Transactions whose authorization is broken in exactly one way, for negative tests of admission
//! and of the batch statement. The body is never touched, so the transaction hash stays the same.

use ledger_core::{SIGNATURE_BYTES, Signature, Transaction};

/// Flips one bit of the signature's challenge hash, which any value decodes as: the signature
/// stays well-formed and fails verification.
pub fn with_tampered_signature(mut tx: Transaction) -> Transaction {
    let mut bytes = *tx.authorization.signature.as_bytes();
    bytes[0] ^= 1;
    tx.authorization.signature = Signature::from_bytes(bytes);
    tx
}

/// Replaces the signature with all-ones bytes, which no ML-DSA-44 signature encodes: every
/// response coefficient decodes past its bound.
pub fn with_malformed_signature(mut tx: Transaction) -> Transaction {
    tx.authorization.signature = Signature::from_bytes([0xff; SIGNATURE_BYTES]);
    tx
}

/// Replaces the authorization with `other`'s, by another account: the key is not the sender's.
///
/// # Panics
///
/// If `other` has the same sender: its key would be the sender's, so the result would not be
/// broken in the named way.
pub fn with_authorization_of(mut tx: Transaction, other: &Transaction) -> Transaction {
    assert_ne!(
        tx.body.sender, other.body.sender,
        "other must be another account's transaction"
    );
    tx.authorization = other.authorization.clone();
    tx
}

#[cfg(test)]
#[path = "corrupt_test.rs"]
mod corrupt_test;
