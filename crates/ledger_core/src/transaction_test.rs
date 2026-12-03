//! Canonical encoding and hashing of transaction bodies, and transactions with their
//! authorization.
//!
//! The spec of record is this crate's documented encoding (see the `encoding` module) and the
//! hash definition on `tx_hash`. No external spec or reference vectors exist
//! yet, so the expected bytes and preimages below are written out by hand from that
//! documentation, not produced by the code under test, and the domain tags are spelled out.

use crate::authorization::{AuthorizationError, MAX_AUTHORIZATION_BYTES, SignatureScheme};
use crate::transaction::{
    MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TRANSACTION_BYTES, MAX_TX_BODY_BYTES,
    MIN_TX_BODY_BYTES, have_positive_amounts, total_amount,
};
use crate::{
    Address, Amount, DecodeError, Definition, DefinitionError, Digest, DomainTag, Encode,
    LedgerHash, LedgerHasher, Nonce, SignerKeyHashes, SigningKey, Transaction, Transfer, Transfers,
    TxBody, VerifyError, decode_exact,
};
use proptest::prelude::*;

#[test]
fn test_tx_body_encoding_matches_the_spec_layout() {
    assert_eq!(sample_body().encode(), sample_body_expected_bytes());
}

#[test]
fn test_tx_body_without_a_definition_ends_with_a_zero_length() {
    let body = TxBody {
        definition: None,
        ..sample_body()
    };
    let mut expected = sample_body_expected_bytes();
    expected.truncate(expected.len() - 7); // The definition's length and three bytes.
    expected.extend(0u32.to_le_bytes());
    assert_eq!(body.encode(), expected);
    assert_eq!(decode_exact::<TxBody>(&expected), Ok(body));
}

#[test]
fn test_tx_hash_is_the_tagged_hash_of_the_encoding() {
    // The tag is spelled out, not taken from the constant under test.
    let expected = LedgerHasher::hash(DomainTag::new("SNPQ/TX/v0"), &sample_body_expected_bytes());
    assert_eq!(sample_body().tx_hash().0, expected);
}

#[test]
fn test_too_many_transfers_are_rejected_before_reading_them() {
    let mut bytes = sample_body_expected_bytes();
    // The transfer count sits after the sender, nonce and two prices.
    bytes[72..76].copy_from_slice(&17u32.to_le_bytes());
    assert_eq!(
        decode_exact::<TxBody>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "TxBody.transfers",
            len: 17,
            cap: MAX_RECIPIENTS
        })
    );
}

#[test]
fn test_overlong_definition_is_rejected_before_reading_it() {
    let mut bytes = sample_body_expected_bytes();
    let length_at = bytes.len() - 7;
    bytes[length_at..length_at + 4].copy_from_slice(&16_385u32.to_le_bytes());
    assert_eq!(
        decode_exact::<TxBody>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "TxBody.definition",
            len: 16_385,
            cap: MAX_DEFINITION_BYTES
        })
    );
}

#[test]
fn test_trailing_bytes_are_rejected() {
    let mut bytes = sample_body().encode();
    bytes.push(0);
    assert_eq!(
        decode_exact::<TxBody>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    let mut bytes = signed(SignatureScheme::MlDsa44, sample_body()).encode();
    bytes.extend([0, 0]);
    assert_eq!(
        decode_exact::<Transaction>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 2 })
    );
}

#[test]
fn test_definition_must_have_one_to_the_cap_bytes() {
    assert_eq!(Definition::new(Vec::new()), Err(DefinitionError::Empty));
    assert_eq!(
        Definition::new(vec![0; MAX_DEFINITION_BYTES + 1]),
        Err(DefinitionError::OverCap {
            len: MAX_DEFINITION_BYTES + 1
        })
    );
    let at_cap = Definition::new(vec![7; MAX_DEFINITION_BYTES]).expect("at the cap");
    assert_eq!(at_cap.len(), MAX_DEFINITION_BYTES);
    assert!(!at_cap.is_empty());
    assert_eq!(
        DefinitionError::Empty.to_string(),
        "a definition cannot be empty"
    );
    assert_eq!(
        DefinitionError::OverCap { len: 16_385 }.to_string(),
        "a definition of 16385 bytes is above the cap 16384"
    );
}

#[test]
fn test_body_with_every_field_at_its_cap_is_the_longest_and_round_trips() {
    let body = maximal_body();
    let bytes = body.encode();
    assert_eq!(bytes.len(), MAX_TX_BODY_BYTES);
    assert_eq!(body.encoded_len(), MAX_TX_BODY_BYTES);
    assert_eq!(decode_exact::<TxBody>(&bytes), Ok(body));
}

#[test]
fn test_body_sizes_are_written_out() {
    // 32 + 8 + 16 + 16 + 4 + 4, then 16 transfers of 48 bytes and a 16,384-byte definition.
    assert_eq!(MIN_TX_BODY_BYTES, 80);
    assert_eq!(MAX_TX_BODY_BYTES, 80 + 768 + 16_384);
    assert_eq!(minimal_body().encode().len(), MIN_TX_BODY_BYTES);
}

#[test]
fn test_total_transferred_sums_the_amounts_and_reports_overflow() {
    assert_eq!(sample_body().total_transferred(), Some(Amount(1_002)));
    assert_eq!(minimal_body().total_transferred(), Some(Amount(0)));
    let overflowing = TxBody {
        transfers: transfers(vec![(digest(1), Amount(u128::MAX)), (digest(2), Amount(1))]),
        ..sample_body()
    };
    assert_eq!(overflowing.total_transferred(), None);
}

#[test]
fn test_total_amount_sums_a_list_of_transfers_and_reports_overflow() {
    // The sum on a list of transfers alone, which the transaction kinds share.
    let transfers_of = |amounts: &[u128]| -> Vec<Transfer> {
        amounts
            .iter()
            .map(|amount| Transfer {
                recipient: Address(digest(0x33)),
                amount: Amount(*amount),
            })
            .collect()
    };
    assert_eq!(total_amount(&[]), Some(Amount(0)));
    assert_eq!(
        total_amount(&transfers_of(&[1, 2, 999])),
        Some(Amount(1_002))
    );
    assert_eq!(
        total_amount(&transfers_of(&[u128::MAX - 1, 1])),
        Some(Amount(u128::MAX))
    );
    assert_eq!(total_amount(&transfers_of(&[u128::MAX, 1])), None);
    assert_eq!(total_amount(&transfers_of(&[1, u128::MAX, 0])), None);
}

#[test]
fn test_amount_and_nonce_display_their_values() {
    assert_eq!(Amount(1_234).to_string(), "1234");
    assert_eq!(Nonce(42).to_string(), "42");
}

#[test]
fn test_newtypes_deref_to_their_inner_value() {
    assert_eq!(*Amount(9), 9);
    assert_eq!(*Nonce(3), 3);
    assert_eq!(*Address(digest(4)), digest(4));
}

#[test]
fn test_transaction_layout_is_body_then_authorization_and_round_trips() {
    let transaction = signed(SignatureScheme::MlDsa44, sample_body());
    let mut expected = transaction.body.encode();
    expected.extend(transaction.authorization.encode());
    assert_eq!(transaction.encode(), expected);
    assert_eq!(transaction.tx_hash(), transaction.body.tx_hash());
    assert_eq!(decode_exact::<Transaction>(&expected), Ok(transaction));
}

#[test]
fn test_maximum_length_is_the_longest_body_and_the_longest_authorization() {
    assert_eq!(
        MAX_TRANSACTION_BYTES,
        MAX_TX_BODY_BYTES + MAX_AUTHORIZATION_BYTES
    );
    // SLH-DSA's authorization is the longer one.
    let transaction = signed(SignatureScheme::SlhDsaSha2_128s, maximal_body());
    let bytes = transaction.encode();
    assert_eq!(bytes.len(), MAX_TRANSACTION_BYTES);
    assert_eq!(decode_exact::<Transaction>(&bytes), Ok(transaction));
}

#[test]
fn test_every_truncated_transaction_is_an_unexpected_end() {
    let bytes = signed(SignatureScheme::MlDsa44, sample_body()).encode();
    for len in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(matches!(
            decode_exact::<Transaction>(&bytes[..len]),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
    }
}

#[test]
fn test_verify_accepts_the_senders_signature_and_names_each_failure() {
    for scheme in SignatureScheme::ALL {
        let transaction = signed(scheme, sample_body());
        assert_eq!(transaction.verify(), Ok(()), "{scheme}");
    }
    let transaction = signed(SignatureScheme::MlDsa44, sample_body());
    // Another body under the same authorization: the signature is on another hash.
    let mut other_body = transaction.clone();
    other_body.body.priority = Amount(9);
    assert_eq!(
        other_body.verify(),
        Err(AuthorizationError::InvalidSignature)
    );
    // Another sender: the key is not the sender's.
    let mut other_sender = transaction.clone();
    other_sender.body.sender = Address(digest(0x99));
    assert_eq!(
        other_sender.verify(),
        Err(AuthorizationError::KeyMismatch {
            key_address: transaction.body.sender
        })
    );
}

#[test]
fn test_the_stand_ins_read_what_the_account_designs_methods_read() {
    let transaction = signed(SignatureScheme::MlDsa44, sample_body());
    let key_hash = transaction.authorization.public_key().key_hash();
    // Under the default definition the key's hash is the sender's address.
    assert_eq!(Address(key_hash.0), transaction.body.sender);
    assert_eq!(Transaction::MAX_ENCODED_BYTES, MAX_TRANSACTION_BYTES);
    assert_eq!(transaction.sender(), Some(transaction.body.sender));
    assert_eq!(transaction.nonce(), Some(Nonce(7)));
    // The body of 80 bytes, two transfers and three definition bytes, then the authorization:
    // its tag, its key of 1,312 bytes and its signature of 2,420.
    assert_eq!(
        transaction.encoded_len(),
        80 + 2 * 48 + 3 + 1 + 1_312 + 2_420
    );
    assert_eq!(transaction.encoded_len(), 3_912);
    assert_eq!(transaction.encoded_len(), transaction.encode().len());
    assert_eq!(transaction.num_signatures(), 1);
    assert_eq!(
        transaction.sole_signature(),
        Some(&transaction.authorization)
    );
    let owner_alone = SignerKeyHashes {
        owner: Some(key_hash),
        custodian: None,
    };
    assert_eq!(transaction.signer_key_hashes(), owner_alone);
    assert_eq!(transaction.check_signer_keys(), Ok(()));
    assert_eq!(transaction.verify_signatures(), Ok(owner_alone));
    assert_eq!(transaction.body(), transaction.body);
    assert_eq!(transaction.clone().into_body(), transaction.body);

    // What `verify` refuses, `verify_signatures` refuses with the same cause, while the check
    // on the keys alone passes: the key is checked with the signature.
    let mut other_body = transaction.clone();
    other_body.body.priority = Amount(9);
    assert_eq!(other_body.check_signer_keys(), Ok(()));
    assert_eq!(
        other_body.verify_signatures(),
        Err(VerifyError::Authorization(
            AuthorizationError::InvalidSignature
        ))
    );
    let mut other_sender = transaction.clone();
    other_sender.body.sender = Address(digest(0x99));
    assert_eq!(other_sender.check_signer_keys(), Ok(()));
    assert_eq!(
        other_sender.verify_signatures(),
        Err(VerifyError::Authorization(
            AuthorizationError::KeyMismatch {
                key_address: transaction.body.sender
            }
        ))
    );
    // The key that signed is reported unverified, whoever's it is.
    assert_eq!(other_sender.signer_key_hashes(), owner_alone);
}

#[test]
fn test_priority_fee_is_what_the_price_leaves_above_the_base_price_up_to_the_priority() {
    // price 5, priority 3.
    let body = sample_body();
    assert_eq!(body.priority_fee(0), Some(Amount(3)));
    assert_eq!(body.priority_fee(2), Some(Amount(3)));
    assert_eq!(body.priority_fee(3), Some(Amount(2)));
    assert_eq!(body.priority_fee(5), Some(Amount(0)));
    assert_eq!(body.priority_fee(6), None);
}

#[test]
fn test_positive_amounts_rejects_a_zero_transfer() {
    let mut body = sample_body();
    assert!(body.has_positive_amounts());
    body.transfers = transfers(vec![(digest(0x33), Amount(1)), (digest(0x44), Amount(0))]);
    assert!(!body.has_positive_amounts());
    body.transfers = transfers(vec![]);
    assert!(body.has_positive_amounts());

    // The rule on a list of transfers alone, which the transaction kinds share.
    let amounts = |amounts: &[u128]| -> Vec<Transfer> {
        amounts
            .iter()
            .map(|amount| Transfer {
                recipient: Address(digest(0x33)),
                amount: Amount(*amount),
            })
            .collect()
    };
    assert!(have_positive_amounts(&[]));
    assert!(have_positive_amounts(&amounts(&[1, u128::MAX])));
    for with_a_zero in [&[0][..], &[0, 1], &[1, 0], &[1, 0, 1]] {
        assert!(
            !have_positive_amounts(&amounts(with_a_zero)),
            "{with_a_zero:?}"
        );
    }
}

proptest! {
    #[test]
    fn test_tx_body_round_trips(body in arb_body()) {
        prop_assert_eq!(decode_exact::<TxBody>(&body.encode()), Ok(body));
    }

    #[test]
    fn test_encoded_length_agrees_with_the_encoding(body in arb_body()) {
        prop_assert_eq!(body.encoded_len(), body.encode().len());
    }

    #[test]
    fn test_every_strict_prefix_of_a_body_is_an_unexpected_end(
        body in arb_body(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = body.encode();
        let prefix = &bytes[..cut.index(bytes.len())];
        let is_unexpected_end = matches!(
            decode_exact::<TxBody>(prefix),
            Err(DecodeError::UnexpectedEnd { .. })
        );
        prop_assert!(is_unexpected_end);
    }

    #[test]
    fn test_mutated_tx_body_decodes_only_canonically(
        body in arb_body(),
        position in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        // Overwrite one byte of a valid encoding; whatever still decodes must re-encode exactly.
        let mut bytes = body.encode();
        let index = position.index(bytes.len());
        bytes[index] = byte;
        if let Ok(decoded) = decode_exact::<TxBody>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }
}

fn digest(byte: u8) -> Digest {
    Digest([byte; 32])
}

fn transfers(pairs: Vec<(Digest, Amount)>) -> Transfers {
    Transfers::new(
        pairs
            .into_iter()
            .map(|(recipient, amount)| Transfer {
                recipient: Address(recipient),
                amount,
            })
            .collect(),
    )
    .expect("within the cap")
}

fn sample_body() -> TxBody {
    TxBody {
        sender: Address(digest(0x11)),
        nonce: Nonce(7),
        price: Amount(5),
        priority: Amount(3),
        transfers: transfers(vec![
            (digest(0x33), Amount(1_000)),
            (digest(0x44), Amount(2)),
        ]),
        definition: Some(Definition::new(vec![0xd0, 0xd1, 0xd2]).expect("three bytes")),
    }
}

/// [`sample_body`]'s encoding, written out field by field from the documented layout.
fn sample_body_expected_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend([0x11; 32]); // Sender.
    bytes.extend(7u64.to_le_bytes()); // Nonce.
    bytes.extend(5u128.to_le_bytes()); // Price.
    bytes.extend(3u128.to_le_bytes()); // Priority.
    bytes.extend(2u32.to_le_bytes()); // Number of transfers.
    bytes.extend([0x33; 32]);
    bytes.extend(1_000u128.to_le_bytes());
    bytes.extend([0x44; 32]);
    bytes.extend(2u128.to_le_bytes());
    bytes.extend(3u32.to_le_bytes()); // Definition length.
    bytes.extend([0xd0, 0xd1, 0xd2]);
    bytes
}

/// A body with no transfers and no definition.
fn minimal_body() -> TxBody {
    TxBody {
        transfers: Transfers::new(Vec::new()).expect("empty"),
        definition: None,
        ..sample_body()
    }
}

/// A body with every capped field at its cap.
fn maximal_body() -> TxBody {
    TxBody {
        transfers: transfers(
            (0..MAX_RECIPIENTS)
                .map(|index| (digest(u8::try_from(index).expect("< 16")), Amount(1)))
                .collect(),
        ),
        definition: Some(Definition::new(vec![0xee; MAX_DEFINITION_BYTES]).expect("at the cap")),
        ..sample_body()
    }
}

fn arb_digest() -> impl Strategy<Value = Digest> {
    any::<[u8; 32]>().prop_map(Digest)
}

fn arb_transfer() -> impl Strategy<Value = Transfer> {
    (arb_digest(), any::<u128>()).prop_map(|(recipient, amount)| Transfer {
        recipient: Address(recipient),
        amount: Amount(amount),
    })
}

fn arb_body() -> impl Strategy<Value = TxBody> {
    (
        (arb_digest(), any::<u64>()),
        (any::<u128>(), any::<u128>()),
        prop::collection::vec(arb_transfer(), 0..4),
        prop::option::of(prop::collection::vec(any::<u8>(), 1..64)),
    )
        .prop_map(
            |((sender, nonce), (price, priority), transfers, definition)| TxBody {
                sender: Address(sender),
                nonce: Nonce(nonce),
                price: Amount(price),
                priority: Amount(priority),
                transfers: Transfers::new(transfers).expect("< 4 transfers"),
                definition: definition.map(|bytes| Definition::new(bytes).expect("1..64 bytes")),
            },
        )
}

/// `body` with its sender set to a key of `scheme`, signed by that key.
fn signed(scheme: SignatureScheme, body: TxBody) -> Transaction {
    let key = SigningKey::from_seed(scheme, &vec![7; scheme.seed_bytes()])
        .expect("a seed of the scheme's length");
    let body = TxBody {
        sender: key.address(),
        ..body
    };
    let authorization = key.authorize_tx(&body.tx_hash()).expect("signs");
    Transaction {
        body,
        authorization,
    }
}
