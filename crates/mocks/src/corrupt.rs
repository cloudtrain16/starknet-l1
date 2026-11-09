//! Transactions whose authorization is broken in exactly one way, for negative tests of admission
//! and of the batch statement. The body is never touched, so the transaction hash stays the same.

use ledger_core::{Authorization, Signature, SignatureScheme, Transaction};

/// Flips one bit of the signature's first byte: ML-DSA's challenge hash or SLH-DSA's randomizer,
/// either of which any value decodes as. The signature stays well-formed and fails verification.
pub fn with_tampered_signature(mut tx: Transaction) -> Transaction {
    tx.authorization = with_signature_bytes(&tx.authorization, |bytes| bytes[0] ^= 1);
    tx
}

/// Replaces an ML-DSA-44 signature with all-ones bytes, which no ML-DSA-44 signature encodes:
/// every response coefficient decodes past its bound.
///
/// # Panics
///
/// If the authorization is not ML-DSA-44: every SLH-DSA byte string of the right length decodes,
/// so no SLH-DSA signature is malformed.
pub fn with_malformed_signature(mut tx: Transaction) -> Transaction {
    assert_eq!(
        tx.authorization.scheme(),
        SignatureScheme::MlDsa44,
        "only ML-DSA-44 signatures can be malformed"
    );
    tx.authorization = with_signature_bytes(&tx.authorization, |bytes| bytes.fill(0xff));
    tx
}

/// `authorization` with its signature bytes changed by `change`, which keeps their length.
fn with_signature_bytes(
    authorization: &Authorization,
    change: impl FnOnce(&mut Vec<u8>),
) -> Authorization {
    let mut bytes = authorization.signature().as_bytes().to_vec();
    change(&mut bytes);
    let signature =
        Signature::new(authorization.scheme(), &bytes).expect("the change keeps the length");
    Authorization::new(authorization.public_key().clone(), signature)
        .expect("the key and the signature keep their scheme")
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
