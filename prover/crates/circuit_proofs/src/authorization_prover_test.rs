//! The prover refuses every list it cannot prove, naming the signature at fault, before it
//! builds a circuit.

use fakes::FakeTxGenerator;
use ledger_core::{Authorization, AuthorizationError, Signature, SignatureScheme};

use crate::authorization_prover::{ProveError, check_signatures};
use crate::tx_signature::TxSignature;

#[test]
fn test_empty_list_is_refused() {
    assert_eq!(check_signatures(&[]), Err(ProveError::Empty));
}

#[test]
fn test_valid_signatures_pass() {
    assert_eq!(
        check_signatures(&signed(SignatureScheme::SlhBlake2s128s, 2)),
        Ok(())
    );
}

#[test]
fn test_a_signature_of_another_scheme_is_refused() {
    let mut signatures = signed(SignatureScheme::SlhBlake2s128s, 1);
    signatures.extend(signed(SignatureScheme::SlhDsaSha2_128s, 1));
    assert_eq!(
        check_signatures(&signatures),
        Err(ProveError::UnsupportedScheme {
            signature_index: 1,
            scheme: SignatureScheme::SlhDsaSha2_128s,
        })
    );
}

#[test]
fn test_a_tampered_signature_is_refused() {
    let mut signatures = signed(SignatureScheme::SlhBlake2s128s, 2);
    let authorization = &signatures[1].authorization;
    let mut signature_bytes = authorization.signature().as_bytes().to_vec();
    signature_bytes[100] ^= 1;
    signatures[1].authorization = Authorization::new(
        authorization.public_key().clone(),
        Signature::new(SignatureScheme::SlhBlake2s128s, &signature_bytes).expect("same length"),
    )
    .expect("same scheme");
    assert_eq!(
        check_signatures(&signatures),
        Err(ProveError::InvalidSignature {
            signature_index: 1,
            error: AuthorizationError::InvalidSignature,
        })
    );
}

#[test]
fn test_a_signature_on_another_transaction_is_refused() {
    // The second signature is given the first's transaction ID, which its key did not sign.
    let mut signatures = signed(SignatureScheme::SlhBlake2s128s, 2);
    signatures[1].tx_id = signatures[0].tx_id;
    assert_eq!(
        check_signatures(&signatures),
        Err(ProveError::InvalidSignature {
            signature_index: 1,
            error: AuthorizationError::InvalidSignature,
        })
    );
}

#[test]
fn test_two_keys_may_sign_one_transaction() {
    // One entry per signature: a second key's signature on the same transaction is another
    // entry, as for an account whose definition has two keys.
    let mut generator = FakeTxGenerator::with_scheme(3, SignatureScheme::SlhBlake2s128s);
    let (first, second) = (generator.account(), generator.account());
    let body = generator.body(first.address());
    let signatures = [
        TxSignature::of_transaction(&first.sign(body.clone()).expect("signs")),
        TxSignature::of_transaction(&second.sign(body).expect("signs")),
    ];
    assert_eq!(check_signatures(&signatures), Ok(()));
    assert_eq!(signatures[0].tx_id, signatures[1].tx_id);
    assert_eq!(
        signatures.map(|signature| signature.entry().key_hash),
        [
            first.signing_key().public_key().key_hash(),
            second.signing_key().public_key().key_hash()
        ]
    );
}

/// The signatures of `count` transactions of `scheme`, each from a fresh account and signed by
/// it.
fn signed(scheme: SignatureScheme, count: usize) -> Vec<TxSignature> {
    let mut generator = FakeTxGenerator::with_scheme(3, scheme);
    (0..count)
        .map(|_| TxSignature::of_transaction(&generator.transaction().expect("signs").transaction))
        .collect()
}
