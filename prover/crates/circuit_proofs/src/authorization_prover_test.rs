//! The prover refuses every list it cannot prove, naming the transaction at fault, before it
//! builds a circuit.

use fakes::FakeTxGenerator;
use ledger_core::{Authorization, AuthorizationError, Signature, SignatureScheme, Transaction};

use crate::authorization_prover::{ProveError, check_authorizations};

#[test]
fn test_empty_list_is_refused() {
    assert_eq!(check_authorizations(&[]), Err(ProveError::Empty));
}

#[test]
fn test_signed_transactions_pass() {
    assert_eq!(
        check_authorizations(&signed(SignatureScheme::SlhBlake2s128s, 2)),
        Ok(())
    );
}

#[test]
fn test_a_signature_of_another_scheme_is_refused() {
    let mut transactions = signed(SignatureScheme::SlhBlake2s128s, 1);
    transactions.extend(signed(SignatureScheme::MlDsa44, 1));
    assert_eq!(
        check_authorizations(&transactions),
        Err(ProveError::UnsupportedScheme {
            tx_index: 1,
            scheme: SignatureScheme::MlDsa44,
        })
    );
}

#[test]
fn test_a_tampered_signature_is_refused() {
    let mut transactions = signed(SignatureScheme::SlhBlake2s128s, 2);
    let authorization = &transactions[1].authorization;
    let mut signature_bytes = authorization.signature().as_bytes().to_vec();
    signature_bytes[100] ^= 1;
    transactions[1].authorization = Authorization::new(
        authorization.public_key().clone(),
        Signature::new(SignatureScheme::SlhBlake2s128s, &signature_bytes).expect("same length"),
    )
    .expect("same scheme");
    assert_eq!(
        check_authorizations(&transactions),
        Err(ProveError::Unauthorized {
            tx_index: 1,
            error: AuthorizationError::InvalidSignature,
        })
    );
}

#[test]
fn test_a_key_that_is_not_the_senders_is_refused() {
    // The second transaction carries the first's authorization: a valid signature by a key
    // whose address is the first sender.
    let mut transactions = signed(SignatureScheme::SlhBlake2s128s, 2);
    transactions[1].authorization = transactions[0].authorization.clone();
    assert_eq!(
        check_authorizations(&transactions),
        Err(ProveError::Unauthorized {
            tx_index: 1,
            error: AuthorizationError::KeyMismatch {
                key_address: transactions[0].body.sender,
            },
        })
    );
}

/// `count` transactions of `scheme`, each from a fresh account and signed by it.
fn signed(scheme: SignatureScheme, count: usize) -> Vec<Transaction> {
    let mut generator = FakeTxGenerator::with_scheme(3, scheme);
    (0..count)
        .map(|_| generator.transaction().expect("signs").transaction)
        .collect()
}
