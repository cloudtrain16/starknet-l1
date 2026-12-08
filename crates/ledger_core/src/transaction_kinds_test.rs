use proptest::prelude::*;

use super::*;
use crate::account_definition::{
    AccountDeclaration, AccountDefinition, DefinitionChange, SALT_BYTES, Salt,
};
use crate::account_delays::AccountDelays;
use crate::authorization::{PublicKey, Signature, SignatureScheme, SigningKey};
use crate::encoding::decode_exact;
use crate::hash::{Digest, DomainTag};
use crate::transaction::Transfer;

/// The network the samples are for.
const TEST_NETWORK: NetworkId = NetworkId(9);

fn digest(byte: u8) -> Digest {
    Digest([byte; 32])
}

/// A key of the scheme the devnet runs by default, derived from `seed_byte`.
fn key(seed_byte: u8) -> SigningKey {
    let scheme = SignatureScheme::SlhBlake2s128s;
    SigningKey::from_seed(scheme, &vec![seed_byte; scheme.seed_bytes()])
        .expect("a seed of the scheme's length")
}

/// The definition of a single-key account of `signer`, with no delay, no
/// watchtowers and no guardian.
fn definition_of(signer: &SigningKey) -> AccountDefinition {
    AccountDefinition::new(
        vec![signer.public_key().key_hash()],
        1,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("valid")
}

/// The definition of a single-key account of `signer` whose guardian is `guardian`.
fn definition_with_custodian(signer: &SigningKey, guardian: Address) -> AccountDefinition {
    AccountDefinition::new(
        vec![signer.public_key().key_hash()],
        1,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        Some(guardian),
    )
    .expect("valid")
}

/// The declaration of a single-key account of `signer`, with no delay, no
/// watchtowers and no guardian.
fn declaration_of(signer: &SigningKey) -> AccountDeclaration {
    AccountDeclaration {
        definition: definition_of(signer),
        salt: Salt([0; SALT_BYTES]),
    }
}

fn one_transfer() -> Transfers {
    Transfers::new(vec![Transfer {
        recipient: Address(digest(0x33)),
        amount: Amount(1_000),
    }])
    .expect("one transfer")
}

/// One transfer, no declaration.
fn sample_action_body(sender: Address) -> ActionBody {
    ActionBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        sender,
        nonce: Nonce(7),
        price: Amount(5),
        priority: Amount(3),
        signer_set: SignerSet::Owner,
        declaration: None,
        action: Action::Transfers(one_transfer()),
    }
}

/// The hash of the pending transaction the sample cancel and execute act on.
fn pending_hash() -> TxHash {
    TxHash(digest(0x77))
}

fn sample_cancel_body() -> CancelBody {
    CancelBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending: pending_hash(),
        price: Amount(5),
        priority: Amount(3),
        signed_with_custodian: false,
    }
}

/// The authorization of the transaction under `tx_hash` by `signer` alone.
fn signed_by(signer: &SigningKey, tx_hash: &TxHash) -> AccountAuthorization {
    AccountAuthorization {
        owner: signer.authorize_tx(tx_hash).expect("signs"),
        custody: None,
    }
}

/// The authorization of the transaction under `tx_hash` by `signer`, and the
/// guardian's by `guardian`.
fn co_signed_by(
    signer: &SigningKey,
    guardian: &SigningKey,
    tx_hash: &TxHash,
) -> AccountAuthorization {
    AccountAuthorization {
        owner: signer.authorize_tx(tx_hash).expect("signs"),
        custody: Some(guardian.authorize_tx(tx_hash).expect("signs")),
    }
}

/// The owner's authorization of `body` by `signer`, with no custody authorization.
fn owner_only(signer: &SigningKey, body: &ActionBody) -> AccountAuthorization {
    signed_by(signer, &body.action_hash())
}

/// The owner's authorization of `body` by `signer`, and the guardian's by `guardian`.
fn with_custody_authorization(
    signer: &SigningKey,
    body: &ActionBody,
    guardian: &SigningKey,
) -> AccountAuthorization {
    co_signed_by(signer, guardian, &body.action_hash())
}

/// One signed transaction of each kind, by `key(1)`, in kind order.
fn one_of_each() -> Vec<Transaction> {
    let signer = key(1);
    let action_body = sample_action_body(signer.address());
    let cancel_body = sample_cancel_body();
    vec![
        Transaction::Action {
            authorization: owner_only(&signer, &action_body),
            body: Box::new(action_body),
        },
        Transaction::Cancel {
            authorization: signed_by(&signer, &cancel_body.cancel_hash()),
            body: cancel_body,
        },
        Transaction::Execute {
            body: ExecuteBody {
                version: TransactionVersion::V1,
                network: TEST_NETWORK,
                pending: pending_hash(),
            },
        },
    ]
}

#[test]
fn an_action_body_encodes_its_fields_then_its_declaration_and_action() {
    let sender = Address(digest(0x11));
    let transfers = sample_action_body(sender);
    let mut expected = Vec::new();
    expected.push(1); // Version 1.
    expected.extend(9u64.to_le_bytes()); // The network.
    expected.extend([0x11; 32]);
    expected.extend(7u64.to_le_bytes());
    expected.extend(5u128.to_le_bytes());
    expected.extend(3u128.to_le_bytes());
    expected.push(0); // The signer set: the owner.
    expected.push(0); // No declaration.
    expected.push(0); // Transfers.
    expected.extend(one_transfer().encode());
    assert_eq!(transfers.encode(), expected);
    assert_eq!(transfers.encoded_len(), expected.len());
    assert_eq!(decode_exact::<ActionBody>(&expected), Ok(transfers));

    // The account's first transaction: its declaration, the definition with the salt, and an
    // action in the same transaction.
    let declaration = declaration_of(&key(1));
    let declare = ActionBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        sender,
        nonce: Nonce(0),
        price: Amount(5),
        priority: Amount(3),
        signer_set: SignerSet::Owner,
        declaration: Some(declaration.clone()),
        action: Action::Transfers(one_transfer()),
    };
    let mut expected = Vec::new();
    expected.push(1); // Version 1.
    expected.extend(9u64.to_le_bytes()); // The network.
    expected.extend([0x11; 32]);
    expected.extend(0u64.to_le_bytes());
    expected.extend(5u128.to_le_bytes());
    expected.extend(3u128.to_le_bytes());
    expected.push(0); // The signer set: the owner.
    expected.push(1); // A declaration follows.
    expected.extend(declaration.encode());
    expected.push(0); // Transfers.
    expected.extend(one_transfer().encode());
    assert_eq!(declare.encode(), expected);
    assert_eq!(declare.encoded_len(), expected.len());
    assert!(expected.len() <= MAX_ACTION_BODY_BYTES);
    assert_eq!(decode_exact::<ActionBody>(&expected), Ok(declare));

    // A change of one field.
    let change = DefinitionChange {
        transfer_delay_seconds: Some(60),
        owner_delay_seconds: Some(60),
        ..DefinitionChange::default()
    };
    let change_body = ActionBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        sender,
        nonce: Nonce(7),
        price: Amount(5),
        priority: Amount(3),
        signer_set: SignerSet::Owner,
        declaration: None,
        action: Action::ChangeDefinition(change.clone()),
    };
    let mut expected = Vec::new();
    expected.push(1); // Version 1.
    expected.extend(9u64.to_le_bytes()); // The network.
    expected.extend([0x11; 32]);
    expected.extend(7u64.to_le_bytes());
    expected.extend(5u128.to_le_bytes());
    expected.extend(3u128.to_le_bytes());
    expected.push(0); // The signer set: the owner.
    expected.push(0);
    expected.push(1); // A definition change.
    expected.extend(change.encode());
    assert_eq!(change_body.encode(), expected);
    assert_eq!(change_body.encoded_len(), expected.len());
    assert_eq!(decode_exact::<ActionBody>(&expected), Ok(change_body));

    // An alert: the level alone.
    let alert = ActionBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        sender,
        nonce: Nonce(8),
        price: Amount(5),
        priority: Amount(3),
        signer_set: SignerSet::Owner,
        declaration: None,
        action: Action::Alert(AlertLevel::Medium),
    };
    let mut expected = Vec::new();
    expected.push(1); // Version 1.
    expected.extend(9u64.to_le_bytes()); // The network.
    expected.extend([0x11; 32]);
    expected.extend(8u64.to_le_bytes());
    expected.extend(5u128.to_le_bytes());
    expected.extend(3u128.to_le_bytes());
    expected.push(0); // The signer set: the owner.
    expected.push(0);
    expected.push(2); // An alert.
    expected.push(2); // Medium.
    assert_eq!(alert.encode(), expected);
    assert_eq!(alert.encoded_len(), expected.len());
    assert_eq!(decode_exact::<ActionBody>(&expected), Ok(alert.clone()));
    // Another nonce is another alert, so one cannot be included twice.
    assert_ne!(
        alert.action_hash(),
        ActionBody {
            version: TransactionVersion::V1,
            network: TEST_NETWORK,
            nonce: Nonce(9),
            ..alert
        }
        .action_hash()
    );
}

#[test]
fn an_action_is_one_of_three_and_the_declaration_is_optional() {
    let body = sample_action_body(Address(digest(0x11)));
    let signer_set_byte_at = 1 + 8 + DIGEST_LEN + NONCE_BYTES + 2 * AMOUNT_BYTES;
    let declaration_tag_at = signer_set_byte_at + 1;
    let action_tag_at = declaration_tag_at + 1;
    let mut encoded = body.encode();
    assert_eq!(encoded[action_tag_at], 0);
    encoded[action_tag_at] = 3;
    assert_eq!(
        decode_exact::<ActionBody>(&encoded),
        Err(DecodeError::UnknownTag {
            type_name: "Action",
            tag: 3
        })
    );
    let mut encoded = body.encode();
    assert_eq!(encoded[declaration_tag_at], 0);
    encoded[declaration_tag_at] = 2;
    assert_eq!(
        decode_exact::<ActionBody>(&encoded),
        Err(DecodeError::UnknownTag {
            type_name: "ActionBody.declaration",
            tag: 2
        })
    );
    let mut encoded = body.encode();
    assert_eq!(encoded[signer_set_byte_at], 0);
    encoded[signer_set_byte_at] = 3;
    assert_eq!(
        decode_exact::<ActionBody>(&encoded),
        Err(DecodeError::UnknownTag {
            type_name: "SignerSet",
            tag: 3
        })
    );
    // An alert above the highest level.
    let mut encoded = body.encode();
    encoded.truncate(action_tag_at);
    encoded.push(2);
    encoded.push(MAX_ALERT_LEVEL + 1);
    assert_eq!(
        decode_exact::<ActionBody>(&encoded),
        Err(DecodeError::UnknownTag {
            type_name: "AlertLevel",
            tag: MAX_ALERT_LEVEL + 1
        })
    );
}

#[test]
fn small_bodies_encode_as_their_fields_in_order_at_fixed_sizes() {
    let cancel = sample_cancel_body();
    let mut expected = Vec::new();
    expected.push(1); // Version 1.
    expected.extend(9u64.to_le_bytes()); // The network.
    expected.extend([0x77; 32]);
    expected.extend(5u128.to_le_bytes());
    expected.extend(3u128.to_le_bytes());
    expected.push(0); // Not signed with the custodian.
    assert_eq!(cancel.encode(), expected);
    assert_eq!(expected.len(), CANCEL_BODY_BYTES);
    assert_eq!(CANCEL_BODY_BYTES, 74);
    assert_eq!(decode_exact::<CancelBody>(&expected), Ok(cancel));

    // Signed with the custodian: the last byte, and another hash for both to sign.
    let co_signed = CancelBody {
        signed_with_custodian: true,
        ..cancel
    };
    *expected.last_mut().expect("74 bytes") = 1;
    assert_eq!(co_signed.encode(), expected);
    assert_eq!(decode_exact::<CancelBody>(&expected), Ok(co_signed));
    assert_ne!(co_signed.cancel_hash(), cancel.cancel_hash());
    // Any other byte is not a yes or a no.
    *expected.last_mut().expect("74 bytes") = 2;
    assert_eq!(
        decode_exact::<CancelBody>(&expected),
        Err(DecodeError::UnknownTag {
            type_name: "CancelBody.signed_with_custodian",
            tag: 2
        })
    );

    let execute = ExecuteBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending: pending_hash(),
    };
    let mut expected = vec![1]; // Version 1.
    expected.extend(9u64.to_le_bytes()); // The network.
    expected.extend([0x77; 32]);
    assert_eq!(execute.encode(), expected);
    assert_eq!(EXECUTE_BODY_BYTES, 41);
    assert_eq!(decode_exact::<ExecuteBody>(&expected), Ok(execute));
}

#[test]
fn the_version_is_the_first_byte_of_every_body_and_an_unknown_one_is_rejected() {
    assert_eq!(TransactionVersion::default(), TransactionVersion::V1);
    assert_eq!(TransactionVersion::V1.number(), 1);
    assert_eq!(
        TransactionVersion::from_number(1),
        Some(TransactionVersion::V1)
    );
    // Version 0 is the format whose action body had a flag where this one names its signer
    // set: it is unknown, as a version that was never defined is.
    assert_eq!(TransactionVersion::from_number(0), None);
    assert_eq!(TransactionVersion::from_number(2), None);
    assert_eq!(TransactionVersion::V1.encode(), vec![1]);
    assert_eq!(TransactionVersion::V1.to_string(), "1");

    for unknown_version in [0, 2, u8::MAX] {
        let refused = DecodeError::UnknownTag {
            type_name: "TransactionVersion",
            tag: unknown_version,
        };
        let mut action = sample_action_body(Address(digest(0x11))).encode();
        assert_eq!(action[0], 1);
        action[0] = unknown_version;
        assert_eq!(decode_exact::<ActionBody>(&action), Err(refused.clone()));
        let mut cancel = sample_cancel_body().encode();
        assert_eq!(cancel[0], 1);
        cancel[0] = unknown_version;
        assert_eq!(decode_exact::<CancelBody>(&cancel), Err(refused.clone()));
        let mut execute = ExecuteBody {
            version: TransactionVersion::V1,
            network: TEST_NETWORK,
            pending: pending_hash(),
        }
        .encode();
        assert_eq!(execute[0], 1);
        execute[0] = unknown_version;
        assert_eq!(decode_exact::<ExecuteBody>(&execute), Err(refused.clone()));
        // The same holds inside a transaction, after its kind byte.
        for transaction in one_of_each() {
            let mut encoded = transaction.encode();
            assert_eq!(encoded[1], 1);
            encoded[1] = unknown_version;
            assert_eq!(decode_exact::<Transaction>(&encoded), Err(refused.clone()));
        }
    }
}

#[test]
fn alert_levels_are_numbered_from_none_to_the_highest() {
    assert_eq!(AlertLevel::default(), AlertLevel::None);
    for (number, level) in AlertLevel::ALL.iter().enumerate() {
        let number = u8::try_from(number).expect("few levels");
        assert_eq!(level.number(), number);
        assert_eq!(AlertLevel::from_number(number), Some(*level));
        assert_eq!(level.encode(), vec![number]);
        assert_eq!(decode_exact::<AlertLevel>(&[number]), Ok(*level));
    }
    assert_eq!(AlertLevel::High.number(), MAX_ALERT_LEVEL);
    assert_eq!(AlertLevel::from_number(MAX_ALERT_LEVEL + 1), None);
    assert!(AlertLevel::None < AlertLevel::Low && AlertLevel::Low < AlertLevel::High);
}

#[test]
fn a_transaction_encodes_as_its_kind_byte_then_its_parts() {
    for (kind_byte, transaction) in one_of_each().into_iter().enumerate() {
        let encoded = transaction.encode();
        assert_eq!(encoded[0], u8::try_from(kind_byte).expect("three kinds"));
        let mut expected = Vec::new();
        match &transaction {
            Transaction::Action {
                body,
                authorization,
            } => {
                body.encode_to(&mut expected);
                authorization.encode_to(&mut expected);
            }
            Transaction::Cancel {
                body,
                authorization,
            } => {
                body.encode_to(&mut expected);
                authorization.encode_to(&mut expected);
            }
            Transaction::Execute { body } => body.encode_to(&mut expected),
        }
        assert_eq!(&encoded[1..], &expected[..]);
        assert!(encoded.len() <= Transaction::MAX_ENCODED_BYTES);
        assert_eq!(decode_exact::<Transaction>(&encoded), Ok(transaction));
    }
}

#[test]
fn a_body_of_any_kind_is_its_transaction_without_the_authorization() {
    // The sample action's body is 136 bytes, a cancel's 74 and an execute's 41.
    let body_lengths = [1 + 136, 1 + 74, 1 + 41];
    for (kind_byte, (transaction, body_length)) in
        one_of_each().into_iter().zip(body_lengths).enumerate()
    {
        let body = transaction.body();
        // The transaction's hash covers its body alone.
        assert_eq!(body.tx_hash(), transaction.tx_hash());
        assert_eq!(body.network(), TEST_NETWORK);
        // The kind byte and the body: the transaction's encoding up to its authorization.
        let encoded = body.encode();
        assert_eq!(encoded[0], u8::try_from(kind_byte).expect("three kinds"));
        assert_eq!(encoded.len(), body_length);
        assert_eq!(body.encoded_len(), body_length);
        assert!(encoded.len() <= TransactionBody::MAX_ENCODED_BYTES);
        let transaction_bytes = transaction.encode();
        assert_eq!(&transaction_bytes[..encoded.len()], &encoded[..]);
        assert_eq!(decode_exact::<TransactionBody>(&encoded), Ok(body.clone()));
        assert_eq!(transaction.into_body(), body);
    }
    // The kind byte and the longest action body, of 1,467 bytes.
    assert_eq!(TransactionBody::MAX_ENCODED_BYTES, 1_468);
    // A body of one kind is no body of another, with the same bytes after the kind byte.
    let cancel = TransactionBody::Cancel(sample_cancel_body());
    let mut as_execute = cancel.encode();
    as_execute[0] = 2;
    assert_eq!(
        decode_exact::<TransactionBody>(&as_execute),
        Err(DecodeError::TrailingBytes { num_bytes: 33 })
    );
}

#[test]
fn a_body_of_an_unknown_kind_or_of_another_length_is_rejected() {
    let execute = TransactionBody::Execute(ExecuteBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending: pending_hash(),
    });
    let encoded = execute.encode();
    let mut unknown_kind = encoded.clone();
    unknown_kind[0] = 3;
    assert_eq!(
        decode_exact::<TransactionBody>(&unknown_kind),
        Err(DecodeError::UnknownTag {
            type_name: "TransactionBody",
            tag: 3
        })
    );
    assert_eq!(
        decode_exact::<TransactionBody>(&[]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
    assert_eq!(
        decode_exact::<TransactionBody>(&encoded[..encoded.len() - 1]),
        Err(DecodeError::UnexpectedEnd {
            needed: DIGEST_LEN,
            remaining: DIGEST_LEN - 1
        })
    );
    let mut padded = encoded.clone();
    padded.push(0);
    assert_eq!(
        decode_exact::<TransactionBody>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // What the body of the kind refuses, the body of any kind refuses: an unknown version,
    // and a whole transaction, whose authorization is no part of a body.
    let mut unknown_version = encoded;
    assert_eq!(unknown_version[1], 1);
    unknown_version[1] = 0;
    assert_eq!(
        decode_exact::<TransactionBody>(&unknown_version),
        Err(DecodeError::UnknownTag {
            type_name: "TransactionVersion",
            tag: 0
        })
    );
    let [action, _, _]: [Transaction; 3] = one_of_each().try_into().expect("one of each kind");
    let with_authorization = action.encode();
    let num_authorization_bytes = with_authorization.len() - action.body().encoded_len();
    assert_eq!(
        decode_exact::<TransactionBody>(&with_authorization),
        Err(DecodeError::TrailingBytes {
            num_bytes: num_authorization_bytes
        })
    );
}

#[test]
fn an_action_authorization_is_the_owners_then_the_custodians() {
    let signer = key(1);
    let guardian = key(2);
    let body = sample_action_body(signer.address());
    let authorization = with_custody_authorization(&signer, &body, &guardian);
    let mut expected = authorization.owner.encode();
    expected.push(1);
    expected.extend(
        authorization
            .custody
            .as_ref()
            .expect("a custody authorization")
            .encode(),
    );
    assert_eq!(authorization.encode(), expected);
    assert!(expected.len() <= MAX_ACCOUNT_AUTHORIZATION_BYTES);
    assert_eq!(
        decode_exact::<AccountAuthorization>(&expected),
        Ok(authorization)
    );

    let alone = owner_only(&signer, &body);
    let mut expected = alone.owner.encode();
    expected.push(0);
    assert_eq!(alone.encode(), expected);
    assert_eq!(decode_exact::<AccountAuthorization>(&expected), Ok(alone));

    let mut unknown = signer
        .authorize_tx(&body.action_hash())
        .expect("signs")
        .encode();
    unknown.push(2);
    assert_eq!(
        decode_exact::<AccountAuthorization>(&unknown),
        Err(DecodeError::UnknownTag {
            type_name: "AccountAuthorization.custody",
            tag: 2
        })
    );
}

#[test]
fn the_custody_authorization_verifies_against_the_definitions_custodian() {
    let signer = key(1);
    let guardian = key(2);
    let body = ActionBody {
        signer_set: SignerSet::Both,
        ..sample_action_body(signer.address())
    };
    let mut flagged = Vec::new();
    flagged.push(1); // Version 1.
    flagged.extend(9u64.to_le_bytes()); // The network.
    flagged.extend(signer.address().encode());
    flagged.extend(7u64.to_le_bytes());
    flagged.extend(5u128.to_le_bytes());
    flagged.extend(3u128.to_le_bytes());
    flagged.extend([1]); // The signer set: both.
    flagged.push(0); // No declaration.
    flagged.push(0); // Transfers.
    flagged.extend(one_transfer().encode());
    assert_eq!(body.encode(), flagged);
    let authorization = with_custody_authorization(&signer, &body, &guardian);
    let transaction = Transaction::Action {
        body: Box::new(body.clone()),
        authorization: authorization.clone(),
    };
    assert_eq!(
        transaction.verify(&definition_with_custodian(&signer, guardian.address())),
        Ok(())
    );
    assert_eq!(
        decode_exact::<Transaction>(&transaction.encode()),
        Ok(transaction.clone())
    );

    // The definition names another custodian.
    let other = key(3);
    assert_eq!(
        transaction.verify(&definition_with_custodian(&signer, other.address())),
        Err(VerifyError::Authorization(
            AuthorizationError::KeyMismatch {
                key_address: guardian.address()
            }
        ))
    );
    // The definition names no custodian.
    assert_eq!(
        transaction.verify(&definition_of(&signer)),
        Err(VerifyError::NoGuardian)
    );
    // Not signed with the custodian: the custodian, if any, plays no part.
    let alone_body = sample_action_body(signer.address());
    let alone = Transaction::Action {
        authorization: owner_only(&signer, &alone_body),
        body: Box::new(alone_body.clone()),
    };
    assert_eq!(
        alone.verify(&definition_with_custodian(&signer, guardian.address())),
        Ok(())
    );
    assert_eq!(alone.verify(&definition_of(&signer)), Ok(()));

    // The body and the authorization disagree: the custody authorization stripped from a
    // body that says it is there, and one added to a body that says it is not. Neither
    // verifies, and neither decodes.
    let mismatch = Err(DecodeError::Invalid {
        type_name: "Transaction",
        reason: "an action carries a custody authorization exactly when its signer set is both",
    });
    let stripped = Transaction::Action {
        body: Box::new(body.clone()),
        authorization: owner_only(&signer, &body),
    };
    assert_eq!(
        stripped.verify(&definition_with_custodian(&signer, guardian.address())),
        Err(VerifyError::SignerSetMismatch {
            signer_set: SignerSet::Both,
            custody_authorization_present: false
        })
    );
    assert_eq!(decode_exact::<Transaction>(&stripped.encode()), mismatch);
    let added = Transaction::Action {
        authorization: with_custody_authorization(&signer, &alone_body, &guardian),
        body: Box::new(alone_body),
    };
    assert_eq!(
        added.verify(&definition_with_custodian(&signer, guardian.address())),
        Err(VerifyError::SignerSetMismatch {
            signer_set: SignerSet::Owner,
            custody_authorization_present: true
        })
    );
    assert_eq!(decode_exact::<Transaction>(&added.encode()), mismatch);

    // The owner's authorization by the guardian's key, with the guardian's right.
    let forged = Transaction::Action {
        body: Box::new(body.clone()),
        authorization: AccountAuthorization {
            owner: guardian.authorize_tx(&body.action_hash()).expect("signs"),
            ..authorization
        },
    };
    assert_eq!(
        forged.verify(&definition_with_custodian(&signer, guardian.address())),
        Err(VerifyError::NotAnAccountKey {
            key_address: guardian.address()
        })
    );
}

#[test]
fn every_kind_verifies_its_signer_and_refuses_another_key() {
    let signer = key(1);
    for transaction in one_of_each() {
        assert_eq!(
            transaction.verify(&definition_of(&signer)),
            Ok(()),
            "{transaction:?}"
        );
    }
    // A cancel is verified for the pending transaction's sender, which the caller supplies.
    let forger = key(2);
    let cancel_body = sample_cancel_body();
    let forged = Transaction::Cancel {
        authorization: signed_by(&forger, &cancel_body.cancel_hash()),
        body: cancel_body,
    };
    assert_eq!(
        forged.verify(&definition_of(&signer)),
        Err(VerifyError::NotAnAccountKey {
            key_address: forger.address()
        })
    );
    assert_eq!(forged.verify(&definition_of(&forger)), Ok(()));
}

#[test]
fn a_cancel_carries_the_custodians_authorization_exactly_when_its_body_says_so() {
    let signer = key(1);
    let guardian = key(2);
    let guarded = definition_with_custodian(&signer, guardian.address());
    let body = CancelBody {
        signed_with_custodian: true,
        ..sample_cancel_body()
    };
    let hash = body.cancel_hash();
    let co_signed = Transaction::Cancel {
        body,
        authorization: co_signed_by(&signer, &guardian, &hash),
    };
    assert_eq!(co_signed.verify(&guarded), Ok(()));
    assert_eq!(
        decode_exact::<Transaction>(&co_signed.encode()),
        Ok(co_signed.clone())
    );
    // The definition names another custodian, or none.
    assert_eq!(
        co_signed.verify(&definition_with_custodian(&signer, key(3).address())),
        Err(VerifyError::Authorization(
            AuthorizationError::KeyMismatch {
                key_address: guardian.address()
            }
        ))
    );
    assert_eq!(
        co_signed.verify(&definition_of(&signer)),
        Err(VerifyError::NoGuardian)
    );

    // The account's keys alone, on a body that says so: the custodian plays no part.
    let alone_body = sample_cancel_body();
    let alone = Transaction::Cancel {
        body: alone_body,
        authorization: signed_by(&signer, &alone_body.cancel_hash()),
    };
    assert_eq!(alone.verify(&guarded), Ok(()));

    // The body and the authorization disagree: neither verifies, and neither decodes.
    let mismatch = Err(DecodeError::Invalid {
        type_name: "Transaction",
        reason: "a cancel carries a custody authorization exactly when its body says so",
    });
    let stripped = Transaction::Cancel {
        body,
        authorization: signed_by(&signer, &hash),
    };
    assert_eq!(
        stripped.verify(&guarded),
        Err(VerifyError::CustodyMismatch {
            signed_with_custodian: true,
            authorization_present: false
        })
    );
    assert_eq!(decode_exact::<Transaction>(&stripped.encode()), mismatch);
    let added = Transaction::Cancel {
        body: alone_body,
        authorization: co_signed_by(&signer, &guardian, &alone_body.cancel_hash()),
    };
    assert_eq!(
        added.verify(&guarded),
        Err(VerifyError::CustodyMismatch {
            signed_with_custodian: false,
            authorization_present: true
        })
    );
    assert_eq!(decode_exact::<Transaction>(&added.encode()), mismatch);

    // The custodian's signature on the hash of the cancel that is not signed with the
    // custodian does not serve the one that is: the two bodies have two hashes.
    let crossed = Transaction::Cancel {
        body,
        authorization: AccountAuthorization {
            owner: signer.authorize_tx(&hash).expect("signs"),
            custody: Some(
                guardian
                    .authorize_tx(&alone_body.cancel_hash())
                    .expect("signs"),
            ),
        },
    };
    assert_eq!(
        crossed.verify(&guarded),
        Err(VerifyError::Authorization(
            AuthorizationError::InvalidSignature
        ))
    );
    // The custodian alone, in the owner's place, cancels nothing.
    let custodian_alone = Transaction::Cancel {
        body,
        authorization: co_signed_by(&guardian, &guardian, &hash),
    };
    assert_eq!(
        custodian_alone.verify(&guarded),
        Err(VerifyError::NotAnAccountKey {
            key_address: guardian.address()
        })
    );
}

/// The first body of the single-key account of `signer`: one transfer, with its declaration.
fn first_action_body(signer: &SigningKey) -> ActionBody {
    let declaration = declaration_of(signer);
    ActionBody {
        nonce: Nonce(0),
        declaration: Some(declaration.clone()),
        ..sample_action_body(declaration.address())
    }
}

#[test]
fn a_body_is_held_to_its_own_rules_before_any_state_or_signature() {
    let signer = key(1);
    let sender = signer.address();
    assert_eq!(sample_action_body(sender).check(), Ok(()));
    let first = first_action_body(&signer);
    assert_eq!(first.check(), Ok(()));

    // A declaration is present exactly at nonce 0.
    assert_eq!(
        ActionBody {
            declaration: None,
            ..first.clone()
        }
        .check(),
        Err(ActionBodyError::NoDeclarationAtNonceZero)
    );
    assert_eq!(
        ActionBody {
            nonce: Nonce(1),
            ..first.clone()
        }
        .check(),
        Err(ActionBodyError::DeclarationAfterNonceZero { nonce: Nonce(1) })
    );

    // The declaration hashes to the sender. Another account's declaration, however valid,
    // declares nothing for this sender: not for the address of the key that signs, and not
    // for an address that differs in one bit.
    let declared = first.sender;
    for other_sender in [sender, Address(digest(0x11)), {
        let mut bytes = *declared.as_bytes();
        bytes[31] ^= 1;
        Address(Digest(bytes))
    }] {
        assert_eq!(
            ActionBody {
                sender: other_sender,
                ..first.clone()
            }
            .check(),
            Err(ActionBodyError::DeclarationNotSenders { declared })
        );
    }
    // The same definition under another salt is another account.
    let mut salted = first.clone();
    salted
        .declaration
        .as_mut()
        .expect("a first body carries its declaration")
        .salt = Salt([1; SALT_BYTES]);
    assert!(matches!(
        salted.check(),
        Err(ActionBodyError::DeclarationNotSenders { declared: other }) if other != declared
    ));

    // An alert is the account's keys' alone, at every level.
    for level in AlertLevel::ALL {
        let alert = ActionBody {
            action: Action::Alert(level),
            ..sample_action_body(sender)
        };
        assert_eq!(alert.check(), Ok(()));
        assert_eq!(
            ActionBody {
                signer_set: SignerSet::Both,
                ..alert
            }
            .check(),
            Err(ActionBodyError::AlertSignedWithCustodian)
        );
    }
    // No action is the guardian's alone yet, whatever it does.
    for action in [
        Action::Transfers(one_transfer()),
        Action::ChangeDefinition(DefinitionChange::default()),
        Action::Alert(AlertLevel::Low),
    ] {
        assert_eq!(
            ActionBody {
                signer_set: SignerSet::Guardian,
                action,
                ..sample_action_body(sender)
            }
            .check(),
            Err(ActionBodyError::GuardianSignerSet)
        );
    }
    // A transfer and a definition change may be signed with the custodian.
    for action in [
        Action::Transfers(one_transfer()),
        Action::ChangeDefinition(DefinitionChange::default()),
    ] {
        for signer_set in [SignerSet::Owner, SignerSet::Both] {
            assert_eq!(
                ActionBody {
                    signer_set,
                    action: action.clone(),
                    ..sample_action_body(sender)
                }
                .check(),
                Ok(())
            );
        }
    }

    // Every transfer moves a positive amount, the last of a list as the first.
    let transfer = |amount: u128| Transfer {
        recipient: Address(digest(0x33)),
        amount: Amount(amount),
    };
    for amounts in [vec![0], vec![1, 0], vec![0, 1], vec![1, 2, 0, 3]] {
        let transfers = Transfers::new(amounts.iter().map(|amount| transfer(*amount)).collect())
            .expect("within the cap");
        assert_eq!(
            ActionBody {
                action: Action::Transfers(transfers),
                ..sample_action_body(sender)
            }
            .check(),
            Err(ActionBodyError::NonPositiveAmount),
            "{amounts:?}"
        );
    }
    for amounts in [vec![], vec![1], vec![u128::MAX, 1]] {
        let transfers = Transfers::new(amounts.iter().map(|amount| transfer(*amount)).collect())
            .expect("within the cap");
        assert_eq!(
            ActionBody {
                action: Action::Transfers(transfers),
                ..sample_action_body(sender)
            }
            .check(),
            Ok(()),
            "{amounts:?}"
        );
    }

    // The declaration comes first: a body that breaks two rules reports that one.
    assert_eq!(
        ActionBody {
            sender,
            signer_set: SignerSet::Both,
            action: Action::Alert(AlertLevel::High),
            ..first
        }
        .check(),
        Err(ActionBodyError::DeclarationNotSenders { declared })
    );
}

#[test]
fn an_action_whose_body_is_invalid_is_authorized_by_nobody() {
    // Signed by the account's key and by its guardian, as the body says: every
    // signature is good, and the body is an alert, which the custodian has no part in.
    let signer = key(1);
    let guardian = key(2);
    let body = ActionBody {
        signer_set: SignerSet::Both,
        action: Action::Alert(AlertLevel::Low),
        ..sample_action_body(signer.address())
    };
    let alert = Transaction::Action {
        authorization: with_custody_authorization(&signer, &body, &guardian),
        body: Box::new(body),
    };
    assert_eq!(
        alert.verify(&definition_with_custodian(&signer, guardian.address())),
        Err(VerifyError::Body(ActionBodyError::AlertSignedWithCustodian))
    );
    // A transfer of no amount, signed by the account's key.
    let body = ActionBody {
        action: Action::Transfers(
            Transfers::new(vec![Transfer {
                recipient: Address(digest(0x33)),
                amount: Amount(0),
            }])
            .expect("one transfer"),
        ),
        ..sample_action_body(signer.address())
    };
    let empty_handed = Transaction::Action {
        authorization: owner_only(&signer, &body),
        body: Box::new(body),
    };
    assert_eq!(
        empty_handed.verify(&definition_of(&signer)),
        Err(VerifyError::Body(ActionBodyError::NonPositiveAmount))
    );
}

#[test]
fn body_errors_display_their_cause() {
    let account = Address(digest(0x11));
    assert_eq!(
        ActionBodyError::NoDeclarationAtNonceZero.to_string(),
        "an action at nonce 0 carries no declaration"
    );
    assert_eq!(
        ActionBodyError::DeclarationAfterNonceZero { nonce: Nonce(7) }.to_string(),
        "an action at nonce 7 carries a declaration"
    );
    assert_eq!(
        ActionBodyError::DeclarationNotSenders { declared: account }.to_string(),
        format!("the declaration is the one of {account}, not of the sender")
    );
    assert_eq!(
        ActionBodyError::AlertSignedWithCustodian.to_string(),
        "an alert that is signed with the custodian"
    );
    assert_eq!(
        ActionBodyError::GuardianSignerSet.to_string(),
        "an action that the guardian alone signs"
    );
    assert_eq!(
        ActionBodyError::NonPositiveAmount.to_string(),
        "a transfer of no amount"
    );
}

#[test]
fn a_declared_account_verifies_under_its_definition() {
    // The account's address is its declaration's hash, never its key's.
    let signer = key(1);
    let declaration = declaration_of(&signer);
    let account = declaration.address();
    assert_ne!(account, signer.address());

    // Its first action carries the declaration.
    let first_body = ActionBody {
        nonce: Nonce(0),
        declaration: Some(declaration.clone()),
        ..sample_action_body(account)
    };
    let first = Transaction::Action {
        authorization: owner_only(&signer, &first_body),
        body: Box::new(first_body.clone()),
    };
    assert_eq!(first.verify(&declaration.definition), Ok(()));
    assert_eq!(
        decode_exact::<Transaction>(&first.encode()),
        Ok(first.clone())
    );
    // Under another definition than the declared one.
    assert_eq!(
        first.verify(&definition_of(&key(2))),
        Err(VerifyError::DefinitionNotDeclared)
    );
    // The same declaration for a sender it does not hash to.
    let stolen_body = ActionBody {
        sender: Address(digest(0x11)),
        ..first_body
    };
    let stolen = Transaction::Action {
        authorization: owner_only(&signer, &stolen_body),
        body: Box::new(stolen_body),
    };
    assert_eq!(
        stolen.verify(&declaration.definition),
        Err(VerifyError::Body(ActionBodyError::DeclarationNotSenders {
            declared: account
        }))
    );

    // A later action and a cancel, under the definition the state holds.
    let later_body = sample_action_body(account);
    let later = Transaction::Action {
        authorization: owner_only(&signer, &later_body),
        body: Box::new(later_body.clone()),
    };
    assert_eq!(later.verify(&declaration.definition), Ok(()));
    let cancel_body = sample_cancel_body();
    let cancel = Transaction::Cancel {
        authorization: signed_by(&signer, &cancel_body.cancel_hash()),
        body: cancel_body,
    };
    assert_eq!(cancel.verify(&declaration.definition), Ok(()));
    // By a key the definition does not hold.
    let forger = key(2);
    let forged = Transaction::Action {
        authorization: owner_only(&forger, &later_body),
        body: Box::new(later_body),
    };
    assert_eq!(
        forged.verify(&declaration.definition),
        Err(VerifyError::NotAnAccountKey {
            key_address: forger.address()
        })
    );
}

#[test]
fn a_definition_that_asks_for_two_signatures_is_refused() {
    let signer = key(1);
    let mut key_hashes = vec![
        signer.public_key().key_hash(),
        key(2).public_key().key_hash(),
    ];
    key_hashes.sort();
    let two_of_two = AccountDefinition::new(
        key_hashes,
        2,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("valid");
    let [action, cancel, execute]: [Transaction; 3] =
        one_of_each().try_into().expect("one of each kind");
    assert_eq!(
        action.verify(&two_of_two),
        Err(VerifyError::ThresholdNotMet { threshold: 2 })
    );
    assert_eq!(
        cancel.verify(&two_of_two),
        Err(VerifyError::ThresholdNotMet { threshold: 2 })
    );
    assert_eq!(execute.verify(&two_of_two), Ok(()));
}

#[test]
fn a_declaration_decodes_exactly_at_nonce_zero() {
    let misplaced = Err(DecodeError::Invalid {
        type_name: "ActionBody",
        reason: "a declaration is present exactly at nonce 0",
    });
    let sender = Address(digest(0x11));
    let first_without = ActionBody {
        nonce: Nonce(0),
        ..sample_action_body(sender)
    };
    assert_eq!(
        decode_exact::<ActionBody>(&first_without.encode()),
        misplaced
    );
    let later_with = ActionBody {
        declaration: Some(declaration_of(&key(1))),
        ..sample_action_body(sender)
    };
    assert_eq!(later_with.nonce, Nonce(7));
    assert_eq!(decode_exact::<ActionBody>(&later_with.encode()), misplaced);
}

#[test]
fn a_signature_for_one_network_is_invalid_on_another() {
    let signer = key(1);
    let other_network = NetworkId(10);

    let body = sample_action_body(signer.address());
    let replayed_body = ActionBody {
        network: other_network,
        ..body.clone()
    };
    let replayed = Transaction::Action {
        authorization: owner_only(&signer, &body),
        body: Box::new(replayed_body),
    };
    assert_eq!(
        replayed.verify(&definition_of(&signer)),
        Err(VerifyError::Authorization(
            AuthorizationError::InvalidSignature
        ))
    );

    let cancel_body = sample_cancel_body();
    let replayed = Transaction::Cancel {
        authorization: signed_by(&signer, &cancel_body.cancel_hash()),
        body: CancelBody {
            network: other_network,
            ..cancel_body
        },
    };
    assert_eq!(
        replayed.verify(&definition_of(&signer)),
        Err(VerifyError::Authorization(
            AuthorizationError::InvalidSignature
        ))
    );
}

#[test]
fn a_signature_on_another_kinds_hash_is_invalid() {
    let signer = key(1);
    let cancel_body = sample_cancel_body();
    let body_as_execute = ExecuteBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending: cancel_body.pending,
    };
    let crossed = Transaction::Cancel {
        authorization: signed_by(&signer, &body_as_execute.execute_hash()),
        body: cancel_body,
    };
    assert_eq!(
        crossed.verify(&definition_of(&signer)),
        Err(VerifyError::Authorization(
            AuthorizationError::InvalidSignature
        ))
    );
}

#[test]
fn the_hash_is_the_bodys_hash_under_the_kinds_tag_and_differs_per_kind() {
    // Each tag and preimage spelled out, independently of the constants and encoders under
    // test, so that a wrong tag string or a wrong byte layout fails here.
    let sender = Address(digest(0x11));
    let action = sample_action_body(sender);
    let mut action_preimage = Vec::new();
    action_preimage.push(1); // Version 1.
    action_preimage.extend(9u64.to_le_bytes()); // The network.
    action_preimage.extend([0x11; 32]);
    action_preimage.extend(7u64.to_le_bytes());
    action_preimage.extend(5u128.to_le_bytes());
    action_preimage.extend(3u128.to_le_bytes());
    action_preimage.push(0); // The signer set: the owner.
    action_preimage.push(0); // No declaration.
    action_preimage.push(0); // Transfers.
    action_preimage.extend(1u32.to_le_bytes());
    action_preimage.extend([0x33; 32]);
    action_preimage.extend(1_000u128.to_le_bytes());
    assert_eq!(
        action.action_hash(),
        TxHash(LedgerHasher::hash(
            DomainTag::new("SNPQ/ACTION/v0"),
            &action_preimage
        ))
    );
    // The signer set is one byte of what every signer signs: the same action under another
    // set has another hash, so a signature for one set serves no other.
    let signer_set_byte_at = 1 + 8 + DIGEST_LEN + NONCE_BYTES + 2 * AMOUNT_BYTES;
    assert_eq!(action_preimage[signer_set_byte_at], 0);
    for (signer_set, byte) in [(SignerSet::Both, 1), (SignerSet::Guardian, 2)] {
        let mut preimage = action_preimage.clone();
        preimage[signer_set_byte_at] = byte;
        let under_the_set = ActionBody {
            signer_set,
            ..action.clone()
        };
        assert_eq!(
            under_the_set.action_hash(),
            TxHash(LedgerHasher::hash(
                DomainTag::new("SNPQ/ACTION/v0"),
                &preimage
            ))
        );
        assert_ne!(under_the_set.action_hash(), action.action_hash());
    }

    let cancel = sample_cancel_body();
    let mut cancel_preimage = Vec::new();
    cancel_preimage.push(1); // Version 1.
    cancel_preimage.extend(9u64.to_le_bytes()); // The network.
    cancel_preimage.extend([0x77; 32]);
    cancel_preimage.extend(5u128.to_le_bytes());
    cancel_preimage.extend(3u128.to_le_bytes());
    cancel_preimage.push(0); // Not signed with the custodian.
    assert_eq!(
        cancel.cancel_hash(),
        TxHash(LedgerHasher::hash(
            DomainTag::new("SNPQ/CANCEL/v0"),
            &cancel_preimage
        ))
    );

    let execute = ExecuteBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending: pending_hash(),
    };
    assert_eq!(
        execute.execute_hash(),
        TxHash(LedgerHasher::hash(
            DomainTag::new("SNPQ/EXECUTE/v0"),
            &[&[1u8][..], &9u64.to_le_bytes()[..], &[0x77; 32][..]].concat()
        ))
    );
    let hashes = [
        action.action_hash(),
        cancel.cancel_hash(),
        execute.execute_hash(),
    ];
    for (index, hash) in hashes.iter().enumerate() {
        for other in &hashes[index + 1..] {
            assert_ne!(hash, other);
        }
    }
    // An execute is the same transaction whoever builds it: its hash is the pending hash alone,
    // and not that hash itself, since a block lists both.
    let built_again = ExecuteBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending: pending_hash(),
    };
    assert_eq!(execute.execute_hash(), built_again.execute_hash());
    assert_ne!(execute.execute_hash(), pending_hash());
    assert_ne!(
        execute.execute_hash(),
        ExecuteBody {
            version: TransactionVersion::V1,
            network: TEST_NETWORK,
            pending: TxHash(digest(0x78)),
        }
        .execute_hash()
    );
}

#[test]
fn the_body_names_the_sender_for_an_action_only() {
    let signer = key(1);
    let [action, cancel, execute]: [Transaction; 3] =
        one_of_each().try_into().expect("one of each kind");
    assert_eq!(action.sender(), Some(signer.address()));
    assert_eq!(cancel.sender(), None);
    assert_eq!(execute.sender(), None);
}

/// The sample action's body, signed with the custodian, and authorized by `signer` and by
/// `guardian` as the guardian.
fn co_signed_action(signer: &SigningKey, guardian: &SigningKey) -> Transaction {
    let body = ActionBody {
        signer_set: SignerSet::Both,
        ..sample_action_body(signer.address())
    };
    Transaction::Action {
        authorization: with_custody_authorization(signer, &body, guardian),
        body: Box::new(body),
    }
}

/// The sample cancel's body, signed with the custodian, and authorized by `signer` and by
/// `guardian` as the guardian.
fn co_signed_cancel(signer: &SigningKey, guardian: &SigningKey) -> Transaction {
    let body = CancelBody {
        signed_with_custodian: true,
        ..sample_cancel_body()
    };
    Transaction::Cancel {
        authorization: co_signed_by(signer, guardian, &body.cancel_hash()),
        body,
    }
}

/// `authorization` with the first byte of its signature flipped: a byte of SLH-DSA's
/// randomizer R, so the signature is of another message.
fn tampered(authorization: &Authorization) -> Authorization {
    let mut signature_bytes = authorization.signature().as_bytes().to_vec();
    signature_bytes[0] ^= 1;
    let signature =
        Signature::new(authorization.scheme(), &signature_bytes).expect("the same length");
    Authorization::new(authorization.public_key().clone(), signature).expect("the same scheme")
}

/// `authorization` with every byte of its signature set to all ones: still a signature
/// encoding, as every byte string of the scheme's length is, of no message.
fn all_ones(authorization: &Authorization) -> Authorization {
    let signature_bytes = vec![0xff; authorization.signature().as_bytes().len()];
    let signature =
        Signature::new(authorization.scheme(), &signature_bytes).expect("the same length");
    Authorization::new(authorization.public_key().clone(), signature).expect("the same scheme")
}

#[test]
fn the_signatures_a_transaction_carries_are_named_per_kind() {
    let signer = key(1);
    let guardian = key(2);
    let owner_key_hash = signer.public_key().key_hash();
    let guardian_key_hash = guardian.public_key().key_hash();
    let [action, cancel, execute]: [Transaction; 3] =
        one_of_each().try_into().expect("one of each kind");
    let owner_alone = SignerKeyHashes {
        owner: Some(owner_key_hash),
        custodian: None,
    };
    let both = SignerKeyHashes {
        owner: Some(owner_key_hash),
        custodian: Some(guardian_key_hash),
    };

    // Signed by the owner alone: one signature, the sole one.
    for transaction in [&action, &cancel] {
        let authorization = transaction
            .account_authorization()
            .expect("an action and a cancel carry one");
        assert_eq!(authorization.owner.public_key().key_hash(), owner_key_hash);
        assert_eq!(authorization.custody, None);
        assert_eq!(transaction.num_signatures(), 1);
        assert_eq!(transaction.sole_signature(), Some(&authorization.owner));
        assert_eq!(transaction.signer_key_hashes(), owner_alone);
    }
    // Co-signed: two signatures, and no sole one.
    for transaction in [
        co_signed_action(&signer, &guardian),
        co_signed_cancel(&signer, &guardian),
    ] {
        let authorization = transaction
            .account_authorization()
            .expect("an action and a cancel carry one");
        assert_eq!(
            authorization
                .custody
                .as_ref()
                .map(|custody| custody.public_key().key_hash()),
            Some(guardian_key_hash)
        );
        assert_eq!(transaction.num_signatures(), 2);
        assert_eq!(transaction.sole_signature(), None);
        assert_eq!(transaction.signer_key_hashes(), both);
    }
    // An execute carries none.
    assert_eq!(execute.account_authorization(), None);
    assert_eq!(execute.num_signatures(), 0);
    assert_eq!(execute.sole_signature(), None);
    assert_eq!(execute.signer_key_hashes(), SignerKeyHashes::default());
    assert_eq!(
        SignerKeyHashes::default(),
        SignerKeyHashes {
            owner: None,
            custodian: None
        }
    );
}

#[test]
fn verifying_the_signatures_gives_the_keys_that_signed() {
    let signer = key(1);
    let guardian = key(2);
    let owner_key_hash = signer.public_key().key_hash();
    let [action, cancel, execute]: [Transaction; 3] =
        one_of_each().try_into().expect("one of each kind");
    for transaction in [&action, &cancel] {
        assert_eq!(
            transaction.verify_signatures(),
            Ok(SignerKeyHashes {
                owner: Some(owner_key_hash),
                custodian: None
            }),
            "{transaction:?}"
        );
    }
    for transaction in [
        co_signed_action(&signer, &guardian),
        co_signed_cancel(&signer, &guardian),
    ] {
        assert_eq!(
            transaction.verify_signatures(),
            Ok(SignerKeyHashes {
                owner: Some(owner_key_hash),
                custodian: Some(guardian.public_key().key_hash())
            }),
            "{transaction:?}"
        );
    }
    // An execute has no signature to verify, and no key.
    assert_eq!(execute.check_signer_keys(), Ok(()));
    assert_eq!(execute.verify_signatures(), Ok(SignerKeyHashes::default()));

    // A first action, by a key its declaration lists.
    let first_body = first_action_body(&signer);
    let first = Transaction::Action {
        authorization: owner_only(&signer, &first_body),
        body: Box::new(first_body),
    };
    assert_eq!(first.check_signer_keys(), Ok(()));
    assert_eq!(
        first.verify_signatures(),
        Ok(SignerKeyHashes {
            owner: Some(owner_key_hash),
            custodian: None
        })
    );
}

#[test]
fn a_signature_that_does_not_verify_is_refused_whichever_it_is() {
    let signer = key(1);
    let guardian = key(2);
    let invalid = Err(VerifyError::Authorization(
        AuthorizationError::InvalidSignature,
    ));
    // The owner's signature tampered with, on each kind that carries one. The keys are as
    // they were, so the check on the keys alone passes: it verifies no signature.
    for transaction in one_of_each()
        .into_iter()
        .take(2)
        .chain([co_signed_action(&signer, &guardian)])
    {
        let mut tampered_owner = transaction.clone();
        tamper_with_owner_signature(&mut tampered_owner);
        assert_eq!(tampered_owner.check_signer_keys(), Ok(()));
        assert_eq!(
            tampered_owner.verify_signatures(),
            invalid,
            "{transaction:?}"
        );
        // What the keys are is not verified: the same keys.
        assert_eq!(
            tampered_owner.signer_key_hashes(),
            transaction.signer_key_hashes()
        );
    }
    // The guardian's signature tampered with.
    let mut tampered_custody = co_signed_action(&signer, &guardian);
    let Transaction::Action { authorization, .. } = &mut tampered_custody else {
        unreachable!("built as an action");
    };
    let custody = authorization.custody.as_mut().expect("a co-signed action");
    *custody = tampered(custody);
    assert_eq!(tampered_custody.check_signer_keys(), Ok(()));
    assert_eq!(tampered_custody.verify_signatures(), invalid);
    // The guardian's signature on the hash of another body: the one not signed with
    // the custodian.
    let alone_body = sample_action_body(signer.address());
    let crossed_body = ActionBody {
        signer_set: SignerSet::Both,
        ..alone_body.clone()
    };
    let crossed = Transaction::Action {
        authorization: AccountAuthorization {
            owner: signer
                .authorize_tx(&crossed_body.action_hash())
                .expect("signs"),
            custody: Some(
                guardian
                    .authorize_tx(&alone_body.action_hash())
                    .expect("signs"),
            ),
        },
        body: Box::new(crossed_body),
    };
    assert_eq!(crossed.verify_signatures(), invalid);
    // Both bad. No byte string of a signature's length is refused as malformed, so all ones
    // is an invalid signature like any other, the owner's or the guardian's.
    let mut all_ones_owner = tampered_custody;
    let Transaction::Action { authorization, .. } = &mut all_ones_owner else {
        unreachable!("built as an action");
    };
    authorization.owner = all_ones(&authorization.owner);
    assert_eq!(all_ones_owner.verify_signatures(), invalid);
    let mut all_ones_custody = co_signed_action(&signer, &guardian);
    let Transaction::Action { authorization, .. } = &mut all_ones_custody else {
        unreachable!("built as an action");
    };
    let custody = authorization.custody.as_mut().expect("a co-signed action");
    *custody = all_ones(custody);
    assert_eq!(all_ones_custody.check_signer_keys(), Ok(()));
    assert_eq!(all_ones_custody.verify_signatures(), invalid);
    tamper_with_owner_signature(&mut all_ones_custody);
    assert_eq!(all_ones_custody.verify_signatures(), invalid);
}

/// Tampers with the owner's signature of `transaction`, an action or a cancel.
fn tamper_with_owner_signature(transaction: &mut Transaction) {
    let (Transaction::Action { authorization, .. } | Transaction::Cancel { authorization, .. }) =
        transaction
    else {
        unreachable!("an action and a cancel carry an authorization");
    };
    authorization.owner = tampered(&authorization.owner);
}

#[test]
fn a_custody_authorization_is_carried_exactly_when_the_body_says_so() {
    let signer = key(1);
    let guardian = key(2);
    let added = Err(VerifyError::CustodyMismatch {
        signed_with_custodian: false,
        authorization_present: true,
    });
    let stripped = Err(VerifyError::CustodyMismatch {
        signed_with_custodian: true,
        authorization_present: false,
    });
    let added_to_owner = Err(VerifyError::SignerSetMismatch {
        signer_set: SignerSet::Owner,
        custody_authorization_present: true,
    });
    let stripped_from_both = Err(VerifyError::SignerSetMismatch {
        signer_set: SignerSet::Both,
        custody_authorization_present: false,
    });
    let guardian_alone = Err(VerifyError::Body(ActionBodyError::GuardianSignerSet));
    // Built in memory, since neither decodes: a custody authorization the body does not
    // announce, and one the body announces and the authorization lacks. Every signature on
    // each is good.
    let alone_body = sample_action_body(signer.address());
    let flagged_body = ActionBody {
        signer_set: SignerSet::Both,
        ..alone_body.clone()
    };
    let cancel_body = sample_cancel_body();
    let flagged_cancel_body = CancelBody {
        signed_with_custodian: true,
        ..cancel_body
    };
    // The guardian alone: no authorization is of that set, with a custody authorization or
    // without one.
    let guardian_body = ActionBody {
        signer_set: SignerSet::Guardian,
        ..alone_body.clone()
    };
    let cases = [
        (
            Transaction::Action {
                authorization: with_custody_authorization(&signer, &alone_body, &guardian),
                body: Box::new(alone_body),
            },
            added_to_owner,
        ),
        (
            Transaction::Action {
                authorization: owner_only(&signer, &flagged_body),
                body: Box::new(flagged_body),
            },
            stripped_from_both,
        ),
        (
            Transaction::Action {
                authorization: owner_only(&signer, &guardian_body),
                body: Box::new(guardian_body.clone()),
            },
            guardian_alone,
        ),
        (
            Transaction::Action {
                authorization: with_custody_authorization(&signer, &guardian_body, &guardian),
                body: Box::new(guardian_body),
            },
            guardian_alone,
        ),
        (
            Transaction::Cancel {
                authorization: co_signed_by(&signer, &guardian, &cancel_body.cancel_hash()),
                body: cancel_body,
            },
            added,
        ),
        (
            Transaction::Cancel {
                authorization: signed_by(&signer, &flagged_cancel_body.cancel_hash()),
                body: flagged_cancel_body,
            },
            stripped,
        ),
    ];
    for (transaction, expected) in cases {
        assert_eq!(transaction.check_signer_keys(), expected, "{transaction:?}");
        assert_eq!(
            transaction.verify_signatures(),
            expected.map(|()| SignerKeyHashes::default()),
            "{transaction:?}"
        );
    }
}

#[test]
fn test_a_body_names_any_signer_set_and_a_transaction_carries_the_owners_or_both() {
    let signer = key(1);
    let guardian = key(2);
    let signer_set_byte_at = 1 + 8 + DIGEST_LEN + NONCE_BYTES + 2 * AMOUNT_BYTES;
    let owner_body = sample_action_body(signer.address());
    for (signer_set, byte) in [
        (SignerSet::Owner, 0),
        (SignerSet::Both, 1),
        (SignerSet::Guardian, 2),
    ] {
        let body = ActionBody {
            signer_set,
            ..owner_body.clone()
        };
        let mut expected = owner_body.encode();
        expected[signer_set_byte_at] = byte;
        assert_eq!(body.encode(), expected);
        assert_eq!(decode_exact::<ActionBody>(&expected), Ok(body.clone()));
        assert_eq!(body.signed_with_custodian(), signer_set == SignerSet::Both);
    }

    // The guardian's alone is a body and no transaction: with the owner's authorization
    // alone or with a custody authorization beside it, it does not decode.
    let guardian_body = ActionBody {
        signer_set: SignerSet::Guardian,
        ..owner_body
    };
    for authorization in [
        owner_only(&signer, &guardian_body),
        with_custody_authorization(&signer, &guardian_body, &guardian),
    ] {
        let transaction = Transaction::Action {
            body: Box::new(guardian_body.clone()),
            authorization,
        };
        assert_eq!(
            decode_exact::<Transaction>(&transaction.encode()),
            Err(DecodeError::Invalid {
                type_name: "Transaction",
                reason: "no action is signed by the guardian alone",
            })
        );
        assert_eq!(
            transaction.verify(&definition_with_custodian(&signer, guardian.address())),
            Err(VerifyError::Body(ActionBodyError::GuardianSignerSet))
        );
    }
}

#[test]
fn a_first_action_is_signed_by_a_key_its_declaration_lists() {
    // The account's first action carries its declaration, the definition its signers are
    // checked against: signed by another key, it is refused on the transaction alone, though
    // the signature itself is good.
    let signer = key(1);
    let forger = key(2);
    let first_body = first_action_body(&signer);
    let forged = Transaction::Action {
        authorization: owner_only(&forger, &first_body),
        body: Box::new(first_body.clone()),
    };
    let not_a_key = Err(VerifyError::NotAnAccountKey {
        key_address: forger.address(),
    });
    assert_eq!(forged.check_signer_keys(), not_a_key);
    assert_eq!(
        forged.verify_signatures(),
        not_a_key.map(|()| SignerKeyHashes::default())
    );
    // The same as verifying it under its own declaration.
    assert_eq!(
        forged.verify(&declaration_of(&signer).definition),
        not_a_key
    );
    // A forger's tampered signature is refused for the key first: the key needs no
    // cryptography.
    let mut tampered_forgery = forged.clone();
    tamper_with_owner_signature(&mut tampered_forgery);
    assert_eq!(tampered_forgery.check_signer_keys(), not_a_key);
    assert_eq!(
        tampered_forgery.verify_signatures(),
        not_a_key.map(|()| SignerKeyHashes::default())
    );

    // A custody authorization the body does not announce is reported before the key.
    let added_custody = Transaction::Action {
        authorization: with_custody_authorization(&forger, &first_body, &forger),
        body: Box::new(first_body),
    };
    assert_eq!(
        added_custody.check_signer_keys(),
        Err(VerifyError::SignerSetMismatch {
            signer_set: SignerSet::Owner,
            custody_authorization_present: true
        })
    );

    // A declaration that asks for two of two keys, one of them the signer's: the key is
    // listed, which is all this checks. That one signature does not meet the threshold is
    // the state's rule, when the action executes.
    let mut key_hashes = vec![
        signer.public_key().key_hash(),
        forger.public_key().key_hash(),
    ];
    key_hashes.sort();
    let two_of_two = AccountDeclaration {
        definition: AccountDefinition::new(
            key_hashes,
            2,
            AccountDelays::without_recovery(0).unwrap(),
            vec![],
            None,
        )
        .expect("valid"),
        salt: Salt([0; SALT_BYTES]),
    };
    let two_of_two_body = ActionBody {
        nonce: Nonce(0),
        declaration: Some(two_of_two.clone()),
        ..sample_action_body(two_of_two.address())
    };
    let one_of_two_signs = Transaction::Action {
        authorization: owner_only(&signer, &two_of_two_body),
        body: Box::new(two_of_two_body),
    };
    assert_eq!(one_of_two_signs.check_signer_keys(), Ok(()));
    assert_eq!(
        one_of_two_signs.verify_signatures(),
        Ok(SignerKeyHashes {
            owner: Some(signer.public_key().key_hash()),
            custodian: None
        })
    );
}

#[test]
fn a_later_action_by_any_key_has_good_signatures() {
    // Whose keys sign a later action, or a cancel, is the state's to say when it executes:
    // the transaction alone names no definition. A good signature by a foreign key verifies,
    // and the key it gives is the forger's, for execution to refuse.
    let signer = key(1);
    let forger = key(2);
    let later_body = sample_action_body(signer.address());
    let cancel_body = sample_cancel_body();
    for forged in [
        Transaction::Action {
            authorization: owner_only(&forger, &later_body),
            body: Box::new(later_body.clone()),
        },
        Transaction::Cancel {
            authorization: signed_by(&forger, &cancel_body.cancel_hash()),
            body: cancel_body,
        },
    ] {
        assert_eq!(forged.check_signer_keys(), Ok(()));
        assert_eq!(
            forged.verify_signatures(),
            Ok(SignerKeyHashes {
                owner: Some(forger.public_key().key_hash()),
                custodian: None
            })
        );
        // Under the signer's definition, it is refused.
        assert_eq!(
            forged.verify(&definition_of(&signer)),
            Err(VerifyError::NotAnAccountKey {
                key_address: forger.address()
            })
        );
    }
}

#[test]
fn the_nonce_the_network_and_the_action_body_are_read_per_kind() {
    let [action, cancel, execute]: [Transaction; 3] =
        one_of_each().try_into().expect("one of each kind");
    assert_eq!(action.nonce(), Some(Nonce(7)));
    assert_eq!(cancel.nonce(), None);
    assert_eq!(execute.nonce(), None);
    for transaction in [&action, &cancel, &execute] {
        assert_eq!(transaction.network(), TEST_NETWORK);
    }
    let Transaction::Action { body, .. } = &action else {
        unreachable!("the first is an action");
    };
    assert_eq!(action.action_body(), Some(body.as_ref()));
    assert_eq!(cancel.action_body(), None);
    assert_eq!(execute.action_body(), None);
    // The same on the bodies alone.
    assert_eq!(action.body().action_body(), Some(body.as_ref()));
    assert_eq!(cancel.body().action_body(), None);
    assert_eq!(execute.body().action_body(), None);
    // A transaction for another network says so.
    let other_network = Transaction::Execute {
        body: ExecuteBody {
            version: TransactionVersion::V1,
            network: NetworkId(10),
            pending: pending_hash(),
        },
    };
    assert_eq!(other_network.network(), NetworkId(10));
}

#[test]
fn an_unknown_kind_byte_is_rejected() {
    let mut encoded = one_of_each()[2].encode();
    encoded[0] = 3;
    assert_eq!(
        decode_exact::<Transaction>(&encoded),
        Err(DecodeError::UnknownTag {
            type_name: "Transaction",
            tag: 3
        })
    );
    assert!(decode_exact::<Transaction>(&[]).is_err());
}

#[test]
fn truncated_and_padded_encodings_are_rejected() {
    // Cut short, the read that does not fit says so. For each kind: the bytes cut off its end,
    // then the read that fails as (bytes needed, bytes left). After the kind byte alone, the
    // version does not fit. An action and a cancel end with their custody tag, after the
    // owner's signature, and an execute with the pending hash.
    let signature_bytes = SignatureScheme::SlhBlake2s128s.signature_bytes();
    let short_ends = [
        [(1, 1, 0), (1 + signature_bytes, signature_bytes, 0)],
        [(1, 1, 0), (1 + signature_bytes, signature_bytes, 0)],
        [(1, DIGEST_LEN, DIGEST_LEN - 1), (DIGEST_LEN, DIGEST_LEN, 0)],
    ];
    for (transaction, short_ends) in one_of_each().into_iter().zip(short_ends) {
        let encoded = transaction.encode();
        assert_eq!(
            decode_exact::<Transaction>(&encoded[..1]),
            Err(DecodeError::UnexpectedEnd {
                needed: 1,
                remaining: 0
            }),
            "the kind byte of {transaction:?}"
        );
        for (num_cut, needed, remaining) in short_ends {
            assert_eq!(
                decode_exact::<Transaction>(&encoded[..encoded.len() - num_cut]),
                Err(DecodeError::UnexpectedEnd { needed, remaining }),
                "{num_cut} bytes cut off {transaction:?}"
            );
        }
        let mut padded = encoded.clone();
        padded.push(0);
        assert_eq!(
            decode_exact::<Transaction>(&padded),
            Err(DecodeError::TrailingBytes { num_bytes: 1 })
        );
    }
}

#[test]
fn verify_errors_display_their_cause() {
    assert_eq!(
        VerifyError::NoGuardian.to_string(),
        "a custody authorization for an account with no guardian"
    );
    assert_eq!(
        VerifyError::from(AuthorizationError::InvalidSignature).to_string(),
        AuthorizationError::InvalidSignature.to_string()
    );
    let account = Address(digest(0x11));
    assert_eq!(
        VerifyError::NotAnAccountKey {
            key_address: account
        }
        .to_string(),
        format!("the key of {account} is not a key of the account's definition")
    );
    assert_eq!(
        VerifyError::ThresholdNotMet { threshold: 2 }.to_string(),
        "the definition asks for 2 signatures and an authorization carries one"
    );
    assert_eq!(
        VerifyError::from(ActionBodyError::DeclarationNotSenders { declared: account }).to_string(),
        format!("the declaration is the one of {account}, not of the sender")
    );
    assert_eq!(
        VerifyError::CustodyMismatch {
            signed_with_custodian: true,
            authorization_present: false
        }
        .to_string(),
        "the body says signed with the custodian: true, and a custody authorization is present: false"
    );
    assert_eq!(
        VerifyError::SignerSetMismatch {
            signer_set: SignerSet::Both,
            custody_authorization_present: false
        }
        .to_string(),
        "the body names the signer set both, and a custody authorization is present: false"
    );
    assert_eq!(
        VerifyError::SignerSetMismatch {
            signer_set: SignerSet::Owner,
            custody_authorization_present: true
        }
        .to_string(),
        "the body names the signer set owner, and a custody authorization is present: true"
    );
    assert_eq!(
        VerifyError::DefinitionNotDeclared.to_string(),
        "the definition is not the one the action declares"
    );
}

fn arb_address() -> impl Strategy<Value = Address> {
    any::<[u8; 32]>().prop_map(|bytes| Address(Digest(bytes)))
}

fn arb_tx_hash() -> impl Strategy<Value = TxHash> {
    any::<[u8; 32]>().prop_map(|bytes| TxHash(Digest(bytes)))
}

fn arb_transfers() -> impl Strategy<Value = Transfers> {
    prop::collection::vec((arb_address(), any::<u128>()), 0..4).prop_map(|transfers| {
        Transfers::new(
            transfers
                .into_iter()
                .map(|(recipient, amount)| Transfer {
                    recipient,
                    amount: Amount(amount),
                })
                .collect(),
        )
        .expect("under 4 transfers")
    })
}

/// An authorization of either scheme whose key and signature are random bytes of the scheme's
/// lengths. It encodes, decodes and names its key like a signed one, and verifies for nothing:
/// for the tests whose subject verifies no signature.
fn arb_authorization() -> impl Strategy<Value = Authorization> {
    prop::sample::select(SignatureScheme::ALL.to_vec())
        .prop_flat_map(|scheme| {
            (
                Just(scheme),
                prop::collection::vec(any::<u8>(), scheme.public_key_bytes()),
                prop::collection::vec(any::<u8>(), scheme.signature_bytes()),
            )
        })
        .prop_map(|(scheme, key_bytes, signature_bytes)| {
            let public_key = PublicKey::new(scheme, &key_bytes).expect("the scheme's key length");
            let signature =
                Signature::new(scheme, &signature_bytes).expect("the scheme's signature length");
            Authorization::new(public_key, signature).expect("one scheme")
        })
}

/// A declaration of one key, with a random key hash and salt and maybe a custodian: enough to
/// vary the encoding. A key hash is any 32 bytes; no key is derived for it.
fn arb_declaration() -> impl Strategy<Value = AccountDeclaration> {
    (
        any::<[u8; 32]>(),
        any::<[u8; SALT_BYTES]>(),
        prop::option::of(arb_address()),
    )
        .prop_map(|(key_hash, salt, guardian)| AccountDeclaration {
            definition: AccountDefinition::new(
                vec![KeyHash(Digest(key_hash))],
                1,
                AccountDelays::without_recovery(0).unwrap(),
                vec![],
                guardian,
            )
            .expect("valid"),
            salt: Salt(salt),
        })
}

/// An action body under any signer set: the guardian's alone has its byte, though no
/// transaction carries it.
fn arb_action_body() -> impl Strategy<Value = ActionBody> {
    arb_action_body_under(SignerSet::ALL.to_vec())
}

/// An action body under a signer set a transaction carries.
fn arb_carried_action_body() -> impl Strategy<Value = ActionBody> {
    arb_action_body_under(vec![SignerSet::Owner, SignerSet::Both])
}

fn arb_action_body_under(signer_sets: Vec<SignerSet>) -> impl Strategy<Value = ActionBody> {
    (
        (
            arb_address(),
            any::<u64>(),
            any::<u128>(),
            any::<u128>(),
            prop::sample::select(signer_sets),
        ),
        prop::option::of(arb_declaration()),
        prop_oneof![
            arb_transfers().prop_map(Action::Transfers),
            (
                prop::option::of(1..=2u8),
                prop::option::of(prop::option::of(arb_address()))
            )
                .prop_map(|(threshold, guardian)| {
                    Action::ChangeDefinition(DefinitionChange {
                        threshold,
                        guardian,
                        ..DefinitionChange::default()
                    })
                }),
            prop::sample::select(AlertLevel::ALL.to_vec()).prop_map(Action::Alert),
        ],
    )
        .prop_map(
            |((sender, nonce, price, priority, signer_set), declaration, action)| ActionBody {
                version: TransactionVersion::V1,
                network: TEST_NETWORK,
                sender,
                nonce: Nonce(if declaration.is_some() {
                    0
                } else {
                    nonce.max(1)
                }),
                price: Amount(price),
                priority: Amount(priority),
                signer_set,
                declaration,
                action,
            },
        )
}

fn arb_cancel_body() -> impl Strategy<Value = CancelBody> {
    (arb_tx_hash(), any::<u128>(), any::<u128>(), any::<bool>()).prop_map(
        |(pending, price, priority, signed_with_custodian)| CancelBody {
            version: TransactionVersion::V1,
            network: TEST_NETWORK,
            pending,
            price: Amount(price),
            priority: Amount(priority),
            signed_with_custodian,
        },
    )
}

fn arb_execute_body() -> impl Strategy<Value = ExecuteBody> {
    arb_tx_hash().prop_map(|pending| ExecuteBody {
        version: TransactionVersion::V1,
        network: TEST_NETWORK,
        pending,
    })
}

/// The encoding of a body of any kind.
fn arb_body_encoding() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        arb_action_body().prop_map(|body| TransactionBody::Action(Box::new(body)).encode()),
        arb_cancel_body().prop_map(|body| TransactionBody::Cancel(body).encode()),
        arb_execute_body().prop_map(|body| TransactionBody::Execute(body).encode()),
    ]
}

/// Byte strings that are mostly not a body's encoding: any bytes at all, and a body's encoding
/// with one byte replaced, cut short, or followed by more bytes.
fn arb_body_like_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..=TransactionBody::MAX_ENCODED_BYTES + 2),
        (
            arb_body_encoding(),
            any::<prop::sample::Index>(),
            any::<u8>()
        )
            .prop_map(|(mut bytes, position, byte)| {
                let position = position.index(bytes.len());
                bytes[position] = byte;
                bytes
            }),
        (arb_body_encoding(), any::<prop::sample::Index>()).prop_map(|(bytes, length)| {
            // Shorter than the encoding: an index is below the length it is taken of.
            bytes[..length.index(bytes.len())].to_vec()
        }),
        (
            arb_body_encoding(),
            prop::collection::vec(any::<u8>(), 1..4)
        )
            .prop_map(|(mut bytes, trailing)| {
                bytes.extend(trailing);
                bytes
            }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn bodies_round_trip(
        action in arb_action_body(),
        cancel in arb_cancel_body(),
        execute in arb_execute_body(),
    ) {
        let encoded = action.encode();
        prop_assert_eq!(encoded.len(), action.encoded_len());
        prop_assert!(encoded.len() <= MAX_ACTION_BODY_BYTES);
        prop_assert_eq!(decode_exact::<ActionBody>(&encoded), Ok(action));
        prop_assert_eq!(decode_exact::<CancelBody>(&cancel.encode()), Ok(cancel));
        prop_assert_eq!(decode_exact::<ExecuteBody>(&execute.encode()), Ok(execute));
    }

    #[test]
    fn bodies_of_any_kind_round_trip(
        action in arb_action_body(),
        cancel in arb_cancel_body(),
        execute in arb_execute_body(),
    ) {
        let hashes = [action.action_hash(), cancel.cancel_hash(), execute.execute_hash()];
        let bodies = [
            TransactionBody::Action(Box::new(action)),
            TransactionBody::Cancel(cancel),
            TransactionBody::Execute(execute),
        ];
        for (body, hash) in bodies.into_iter().zip(hashes) {
            let encoded = body.encode();
            prop_assert_eq!(encoded.len(), body.encoded_len());
            prop_assert!(encoded.len() <= TransactionBody::MAX_ENCODED_BYTES);
            prop_assert_eq!(body.tx_hash(), hash);
            prop_assert_eq!(decode_exact::<TransactionBody>(&encoded), Ok(body));
        }
    }

    /// `check` against the rules written out a second time, on bodies of every shape: with
    /// and without a declaration, for its own account and for another, under every signer
    /// set on every kind of action, and with and without a transfer of nothing.
    #[test]
    fn a_body_passes_its_check_exactly_when_it_keeps_every_rule(
        mut body in arb_action_body(),
        sender_is_the_declared in any::<bool>(),
        transfer_of_nothing in prop::option::of(any::<prop::sample::Index>()),
    ) {
        if sender_is_the_declared && let Some(declaration) = &body.declaration {
            body.sender = declaration.address();
        }
        if let (Some(index), Action::Transfers(transfers)) = (transfer_of_nothing, &body.action)
            && !transfers.is_empty()
        {
            let mut transfers = transfers.as_slice().to_vec();
            let position = index.index(transfers.len());
            transfers[position].amount = Amount(0);
            body.action =
                Action::Transfers(Transfers::new(transfers).expect("as many as before"));
        }
        let declared_for_another = body
            .declaration
            .as_ref()
            .map(AccountDeclaration::address)
            .filter(|declared| *declared != body.sender);
        let expected = if let Some(declared) = declared_for_another {
            Err(ActionBodyError::DeclarationNotSenders { declared })
        } else if body.signer_set == SignerSet::Guardian {
            Err(ActionBodyError::GuardianSignerSet)
        } else {
            match &body.action {
                Action::Alert(_) if body.signer_set == SignerSet::Both => {
                    Err(ActionBodyError::AlertSignedWithCustodian)
                }
                Action::Transfers(transfers)
                    if transfers.as_slice().iter().any(|transfer| transfer.amount == Amount(0)) =>
                {
                    Err(ActionBodyError::NonPositiveAmount)
                }
                _ => Ok(()),
            }
        };
        prop_assert_eq!(body.check(), expected);
        // A body that decodes has its declaration exactly at nonce 0, so the two errors on
        // that are never a decoded body's.
        prop_assert_eq!(decode_exact::<ActionBody>(&body.encode()), Ok(body));
    }

    /// The authorization bytes need not verify for the encoding to round-trip, so they are
    /// random bytes of either scheme: one pair serves every body, the guardian's when
    /// one co-signs.
    #[test]
    fn transactions_round_trip(
        action in arb_carried_action_body(),
        cancel in arb_cancel_body(),
        execute in arb_execute_body(),
        owner in arb_authorization(),
        custody in arb_authorization(),
    ) {
        let authorization_of = |signed_with_custodian: bool| AccountAuthorization {
            owner: owner.clone(),
            custody: signed_with_custodian.then(|| custody.clone()),
        };
        for transaction in [
            Transaction::Action {
                authorization: authorization_of(action.signed_with_custodian()),
                body: Box::new(action),
            },
            Transaction::Cancel {
                authorization: authorization_of(cancel.signed_with_custodian),
                body: cancel,
            },
            Transaction::Execute { body: execute },
        ] {
            let encoded = transaction.encode();
            prop_assert!(encoded.len() <= Transaction::MAX_ENCODED_BYTES);
            prop_assert_eq!(decode_exact::<Transaction>(&encoded), Ok(transaction));
        }
    }

    /// What a transaction's accessors read agrees with its encoding and its body, on bodies of
    /// every shape, with and without the guardian's authorization. No accessor
    /// verifies a signature, so the authorizations are random bytes of either scheme, the
    /// owner's and the guardian's apart.
    #[test]
    fn the_accessors_agree_with_the_encoding_and_the_body(
        action in arb_carried_action_body(),
        cancel in arb_cancel_body(),
        execute in arb_execute_body(),
        owner in arb_authorization(),
        custody in arb_authorization(),
    ) {
        let authorization_of = |signed_with_custodian: bool| AccountAuthorization {
            owner: owner.clone(),
            custody: signed_with_custodian.then(|| custody.clone()),
        };
        for transaction in [
            Transaction::Action {
                authorization: authorization_of(action.signed_with_custodian()),
                body: Box::new(action),
            },
            Transaction::Cancel {
                authorization: authorization_of(cancel.signed_with_custodian),
                body: cancel,
            },
            Transaction::Execute { body: execute },
        ] {
            let body = transaction.body();
            prop_assert_eq!(transaction.encoded_len(), transaction.encode().len());
            prop_assert_eq!(transaction.network(), body.network());
            prop_assert_eq!(transaction.action_body(), body.action_body());
            prop_assert_eq!(
                transaction.nonce(),
                body.action_body().map(|action_body| action_body.nonce)
            );
            let num_custody = transaction
                .account_authorization()
                .map_or(0, |authorization| usize::from(authorization.custody.is_some()));
            let num_signatures = transaction.account_authorization().map_or(0, |_| 1) + num_custody;
            prop_assert_eq!(transaction.num_signatures(), num_signatures);
            prop_assert_eq!(
                transaction.sole_signature(),
                (num_signatures == 1).then_some(&owner)
            );
            prop_assert_eq!(
                transaction.signer_key_hashes(),
                SignerKeyHashes {
                    owner: (num_signatures > 0).then(|| owner.public_key().key_hash()),
                    custodian: (num_signatures == 2).then(|| custody.public_key().key_hash()),
                }
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_024))]

    /// The other half of the round trip: a byte string that decodes as a body is that body's
    /// encoding. So every body has exactly one encoding, and any other byte string is
    /// rejected rather than read as a body.
    #[test]
    fn a_byte_string_is_rejected_or_is_the_encoding_of_the_body_it_decodes_to(
        bytes in arb_body_like_bytes(),
    ) {
        if let Ok(body) = decode_exact::<TransactionBody>(&bytes) {
            prop_assert_eq!(body.encode(), bytes);
        }
    }
}
