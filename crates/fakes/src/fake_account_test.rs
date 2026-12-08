use ledger_core::{
    AccountDeclaration, AccountDefinition, Action, ActionBody, Address, Amount, AuthorizationError,
    Digest, LedgerHash, LedgerHasher, NetworkId, Nonce, Salt, SchemeLengthError, SignatureScheme,
    SignerKeyHashes, SignerSet, SigningKey, TransactionVersion, Transfers, TxBody, VerifyError,
};

use crate::{FAKE_SALT_TAG, FakeAccount};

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
fn test_declaration_is_the_keys_single_key_definition_salted_from_the_seed() {
    for scheme in SignatureScheme::ALL {
        let seed = vec![4; scheme.seed_bytes()];
        let account = FakeAccount::from_seed(scheme, &seed).expect("the scheme's length");
        let key_hash = account.signing_key().public_key().key_hash();
        let declaration = AccountDeclaration {
            definition: AccountDefinition::single_key(key_hash),
            salt: Salt(LedgerHasher::hash(FAKE_SALT_TAG, &seed).0),
        };
        assert_eq!(account.declaration(), &declaration);
        assert_eq!(account.definition(), &declaration.definition);
        // The declared account is not the key's account under the default definition.
        assert_ne!(declaration.address(), account.address());
    }
    // Another seed gives another salt, and another key.
    let first =
        FakeAccount::from_seed(SignatureScheme::SlhBlake2s128s, &[4; 48]).expect("48 bytes");
    let other =
        FakeAccount::from_seed(SignatureScheme::SlhBlake2s128s, &[5; 48]).expect("48 bytes");
    assert_ne!(first.declaration().salt, other.declaration().salt);
    assert_ne!(first.definition(), other.definition());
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
fn test_signed_action_is_authorized_for_its_sender() {
    let account = account();
    for nonce in [0, 1] {
        let body = action_body(&account, account.declaration().address(), nonce);
        let transaction = account.sign_action(body.clone()).expect("signs");
        assert_eq!(transaction.action_body(), Some(&body));
        assert_eq!(transaction.num_signatures(), 1);
        assert_eq!(
            transaction.verify_signatures(),
            Ok(SignerKeyHashes {
                owner: Some(account.signing_key().public_key().key_hash()),
                custodian: None,
            })
        );
        assert_eq!(transaction.verify(account.definition()), Ok(()));
    }
}

#[test]
fn test_action_of_another_sender_is_signed_but_not_authorized() {
    let account = account();
    let other =
        FakeAccount::from_seed(SignatureScheme::SlhBlake2s128s, &[5; 48]).expect("48 bytes");
    let not_a_key = VerifyError::NotAnAccountKey {
        key_address: account.address(),
    };
    // The other account's first action: its declaration does not list this account's key,
    // which needs no state to see.
    let first = account
        .sign_action(action_body(&other, other.declaration().address(), 0))
        .expect("signs");
    assert_eq!(first.verify_signatures(), Err(not_a_key));
    assert_eq!(first.verify(other.definition()), Err(not_a_key));
    // A later action of the other account: the signature is this account's key's, and only
    // the other account's definition says the key is not one of its own.
    let later = account
        .sign_action(action_body(&other, other.declaration().address(), 1))
        .expect("signs");
    assert_eq!(
        later.verify_signatures().map(|signers| signers.owner),
        Ok(Some(account.signing_key().public_key().key_hash()))
    );
    assert_eq!(later.verify(other.definition()), Err(not_a_key));
}

#[test]
fn test_debug_shows_only_the_address() {
    let account = account();
    assert_eq!(
        format!("{account:?}"),
        format!(
            "FakeAccount(SLH-BLAKE2s-128s, address={})",
            account.address()
        )
    );
}

fn body(sender: Address) -> TxBody {
    TxBody {
        sender,
        nonce: Nonce(0),
        price: Amount(1),
        priority: Amount(0),
        transfers: Transfers::new(Vec::new()).expect("empty"),
        definition: None,
    }
}

fn account() -> FakeAccount {
    FakeAccount::from_seed(SignatureScheme::SlhBlake2s128s, &[4; 48]).expect("48 bytes")
}

/// An action of `declared`'s account, sent from `sender` at `nonce`, with no transfers: the
/// declaration is `declared`'s at nonce 0.
fn action_body(declared: &FakeAccount, sender: Address, nonce: u64) -> ActionBody {
    ActionBody {
        version: TransactionVersion::V1,
        network: NetworkId(1),
        sender,
        nonce: Nonce(nonce),
        price: Amount(1),
        priority: Amount(0),
        signer_set: SignerSet::Owner,
        declaration: (nonce == 0).then(|| declared.declaration().clone()),
        action: Action::Transfers(Transfers::new(Vec::new()).expect("empty")),
    }
}
