use ledger_core::{
    Address, Amount, AuthorizationError, Digest, Nonce, SigningKey, Transfers, TxBody,
};

use crate::FakeAccount;

#[test]
fn test_account_is_the_key_from_its_seed() {
    let account = FakeAccount::from_seed(&[4; 32]);
    let key = SigningKey::from_seed(&[4; 32]);
    assert_eq!(account.address(), key.address());
    assert_eq!(account.signing_key().public_key(), key.public_key());
}

#[test]
fn test_signed_body_is_authorized_for_its_sender() {
    let account = FakeAccount::from_seed(&[4; 32]);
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
    let account = FakeAccount::from_seed(&[4; 32]);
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
    let account = FakeAccount::from_seed(&[4; 32]);
    assert_eq!(
        format!("{account:?}"),
        format!("FakeAccount(address={})", account.address())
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
