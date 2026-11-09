use fakes::FakeTxGenerator;
use ledger_core::{Address, AuthorizationError, Digest, Transaction};

use crate::corrupt::{with_authorization_of, with_malformed_signature, with_tampered_signature};

#[test]
fn test_tampered_signature_fails_verification_with_the_body_unchanged() {
    let tx = valid_tx(1);
    let tampered = with_tampered_signature(tx.clone());
    assert_eq!(tampered.body, tx.body);
    assert_eq!(
        tampered.authorization.public_key,
        tx.authorization.public_key
    );
    assert_eq!(verify(&tampered), Err(AuthorizationError::InvalidSignature));
}

#[test]
fn test_malformed_signature_does_not_decode() {
    let tx = valid_tx(2);
    let malformed = with_malformed_signature(tx.clone());
    assert_eq!(malformed.body, tx.body);
    assert_eq!(
        verify(&malformed),
        Err(AuthorizationError::MalformedSignature)
    );
}

#[test]
fn test_authorization_of_another_account_is_a_key_mismatch() {
    let tx = valid_tx(3);
    let other = valid_tx(4);
    let swapped = with_authorization_of(tx.clone(), &other);
    assert_eq!(swapped.body, tx.body);
    assert_eq!(
        verify(&swapped),
        Err(AuthorizationError::KeyMismatch {
            key_address: other.body.sender
        })
    );
}

#[test]
#[should_panic(expected = "other must be another account's transaction")]
fn test_authorization_of_the_same_sender_panics() {
    let tx = valid_tx(5);
    let _ = with_authorization_of(tx.clone(), &tx);
}

fn valid_tx(seed: u64) -> Transaction {
    let tx = FakeTxGenerator::new(seed, Address(Digest([0xa9; 32])))
        .transaction()
        .expect("signs")
        .transaction;
    assert_eq!(verify(&tx), Ok(()));
    tx
}

fn verify(tx: &Transaction) -> Result<(), AuthorizationError> {
    tx.authorization
        .verify_tx(&tx.body.sender, &tx.body.tx_hash())
}
