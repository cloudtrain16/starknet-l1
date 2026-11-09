use ledger_core::{
    Address, Amount, AuthorizationError, Digest, Nonce, SchemeLengthError, SignatureScheme,
    SigningKey, Transfers, TxBody,
};

use crate::FakeAccount;

#[test]
fn test_account_is_the_key_from_its_seed() {
    for scheme in SignatureScheme::ALL {
        let seed = vec![4; scheme.seed_bytes()];
        let account = FakeAccount::from_seed(scheme, &seed).expect("the scheme's length");
        let key = SigningKey::from_seed(scheme, &seed).expect("the scheme's length");
        assert_eq!(account.scheme(), scheme);
        assert_eq!(account.address(), key.address());
        assert_eq!(account.signing_key().public_key(), key.public_key());
    }
}

#[test]
fn test_seed_of_the_wrong_length_is_rejected() {
    assert_eq!(
        FakeAccount::from_seed(SignatureScheme::SlhDsaSha2_128s, &[4; 32]).map(|_| ()),
        Err(SchemeLengthError {
            scheme: SignatureScheme::SlhDsaSha2_128s,
            expected: 48,
            len: 32
        })
    );
}

#[test]
fn test_signed_body_is_authorized_for_its_sender() {
    let account = account();
    let transaction = account.sign(body(account.address())).expect("signs");
    assert_eq!(transaction.body, body(account.address()));
    assert_eq!(
        transaction
            .authorization
            .verify_tx(&account.address(), &transaction.body.tx_hash()),
        Ok(())
    );
}

#[test]
fn test_body_of_another_sender_is_signed_but_not_authorized() {
    let account = account();
    let other = Address(Digest([0x77; 32]));
    let transaction = account.sign(body(other)).expect("signs");
    assert_eq!(
        transaction
            .authorization
            .verify_tx(&other, &transaction.body.tx_hash()),
        Err(AuthorizationError::KeyMismatch {
            key_address: account.address()
        })
    );
}

#[test]
fn test_debug_shows_only_the_address() {
    let account = account();
    assert_eq!(
        format!("{account:?}"),
        format!("FakeAccount(ML-DSA-44, address={})", account.address())
    );
}

fn body(sender: Address) -> TxBody {
    TxBody {
        sender,
        nonce: Nonce(0),
        aggregator: Address(Digest([0xa9; 32])),
        fee_agg: Amount(100),
        price: Amount(1),
        transfers: Transfers::new(Vec::new()).expect("empty"),
        definition: None,
    }
}

fn account() -> FakeAccount {
    FakeAccount::from_seed(SignatureScheme::MlDsa44, &[4; 32]).expect("32 bytes")
}
