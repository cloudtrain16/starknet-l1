use ledger_core::{AccountDefinition, DecodeError, Digest, Encode, KeyHash, TxHash, decode_exact};
use proptest::prelude::*;

use crate::authorization_proof::AuthorizationEntry;
use crate::authorization_record::{
    AuthorizationRecord, DefaultRecordError, KeyBitOutOfRange, KeyBits, RecordError, RecordSigners,
    default_definition_entries, default_definition_record,
};
use crate::transaction::SignatureScheme;
use crate::transaction::test_support::{TEST_SCHEME, transaction};
use crate::tx_execution::Signers;

fn key_hash(byte: u8) -> KeyHash {
    KeyHash(Digest([byte; 32]))
}

/// A definition with the keys `bytes`, which must be increasing, and a threshold of 1.
fn definition(bytes: &[u8]) -> AccountDefinition {
    let key_hashes = bytes.iter().copied().map(key_hash).collect();
    AccountDefinition::new(key_hashes, 1, 0, vec![], None).expect("a valid definition")
}

fn covered(owner_byte: u8, custody_byte: u8) -> AuthorizationRecord {
    AuthorizationRecord::Covered {
        owner_keys: KeyBits::from_byte(owner_byte),
        custody_keys: KeyBits::from_byte(custody_byte),
    }
}

#[test]
fn a_record_is_one_to_three_bytes_by_what_it_says() {
    assert_eq!(AuthorizationRecord::NotCovered.encode(), vec![0]);
    // The second and the third key of the account signed.
    assert_eq!(covered(0b110, 0).encode(), vec![1, 0b110]);
    // With the custodian's first key.
    assert_eq!(covered(0b110, 0b1).encode(), vec![2, 0b110, 0b1]);
    // An execute: covered, and nobody signs it.
    assert_eq!(covered(0, 0).encode(), vec![1, 0]);
}

#[test]
fn encodings_that_are_not_a_record_s_own_are_refused() {
    assert_eq!(
        decode_exact::<AuthorizationRecord>(&[3]),
        Err(DecodeError::UnknownTag {
            type_name: "AuthorizationRecord",
            tag: 3
        })
    );
    // Co-signed by no custodian key is the record of one not co-signed, which has its own
    // encoding.
    assert_eq!(
        decode_exact::<AuthorizationRecord>(&[2, 0b1, 0]),
        Err(DecodeError::Empty {
            type_name: "AuthorizationRecord.custody_keys"
        })
    );
    for truncated in [&[][..], &[1], &[2], &[2, 0b1]] {
        assert!(
            matches!(
                decode_exact::<AuthorizationRecord>(truncated),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "{truncated:?}"
        );
    }
    for extended in [&[0, 0][..], &[1, 0b1, 0], &[2, 0b1, 0b1, 0]] {
        assert_eq!(
            decode_exact::<AuthorizationRecord>(extended),
            Err(DecodeError::TrailingBytes { num_bytes: 1 }),
            "{extended:?}"
        );
    }
}

#[test]
fn bits_name_the_keys_of_a_definition_in_its_order() {
    let three_keys = definition(&[10, 20, 30]);
    assert_eq!(KeyBits::NONE.key_hashes(&three_keys), Ok(vec![]));
    assert_eq!(
        KeyBits::from_byte(0b101).key_hashes(&three_keys),
        Ok(vec![key_hash(10), key_hash(30)])
    );
    assert_eq!(KeyBits::from_byte(0b101).num_keys(), 2);
    // The same bits under another definition are other keys.
    assert_eq!(
        KeyBits::from_byte(0b101).key_hashes(&definition(&[1, 2, 3, 4])),
        Ok(vec![key_hash(1), key_hash(3)])
    );
    // A bit past the last key names no key: the lowest such bit is reported.
    assert_eq!(
        KeyBits::from_byte(0b1_1001).key_hashes(&three_keys),
        Err(KeyBitOutOfRange {
            index: 3,
            num_keys: 3
        })
    );
}

#[test]
fn the_bits_of_signers_are_those_of_keys_of_the_definition_each_once() {
    let three_keys = definition(&[10, 20, 30]);
    assert_eq!(KeyBits::of_signers(&three_keys, &[]), Some(KeyBits::NONE));
    // The order the signers come in does not matter.
    assert_eq!(
        KeyBits::of_signers(&three_keys, &[key_hash(30), key_hash(10)]),
        Some(KeyBits::from_byte(0b101))
    );
    assert_eq!(KeyBits::of_signers(&three_keys, &[key_hash(11)]), None);
    assert_eq!(
        KeyBits::of_signers(&three_keys, &[key_hash(20), key_hash(20)]),
        None
    );
}

#[test]
fn a_record_gives_execution_its_signers_and_the_proof_its_entries_owner_first() {
    let (account, custodian) = (definition(&[10, 20, 30]), definition(&[5, 6]));
    let signers = RecordSigners::of_covered(
        KeyBits::from_byte(0b110),
        KeyBits::from_byte(0b01),
        &account,
        Some(&custodian),
    )
    .expect("keys of the definitions");
    assert_eq!(
        signers.signers(),
        Signers {
            owner: &[key_hash(20), key_hash(30)],
            custodian: &[key_hash(5)],
        }
    );
    let tx_id = TxHash(Digest([7; 32]));
    assert_eq!(
        signers.entries(tx_id).collect::<Vec<_>>(),
        [20, 30, 5].map(|byte| AuthorizationEntry {
            tx_id,
            key_hash: key_hash(byte)
        })
    );
    // An execute has no signers, and so no entries.
    let nobody =
        RecordSigners::of_covered(KeyBits::NONE, KeyBits::NONE, &account, None).expect("no bits");
    assert_eq!(nobody, RecordSigners::default());
    assert_eq!(nobody.entries(tx_id).count(), 0);
}

#[test]
fn a_record_that_names_a_key_no_definition_has_is_refused_with_whose_it_is() {
    let (account, custodian) = (definition(&[10, 20]), definition(&[5]));
    assert_eq!(
        RecordSigners::of_covered(KeyBits::from_byte(0b100), KeyBits::NONE, &account, None),
        Err(RecordError::Owner(KeyBitOutOfRange {
            index: 2,
            num_keys: 2
        }))
    );
    assert_eq!(
        RecordSigners::of_covered(
            KeyBits::from_byte(0b1),
            KeyBits::from_byte(0b10),
            &account,
            Some(&custodian)
        ),
        Err(RecordError::Custodian(KeyBitOutOfRange {
            index: 1,
            num_keys: 1
        }))
    );
    // Custodian bits on a transaction that is not signed with a custodian.
    assert_eq!(
        RecordSigners::of_covered(
            KeyBits::from_byte(0b1),
            KeyBits::from_byte(0b1),
            &account,
            None
        ),
        Err(RecordError::UnexpectedCustodianKeys)
    );
    // With a custodian's definition and no custodian bits the record is taken: that the
    // custodian's threshold is not met is execution's to say.
    assert_eq!(
        RecordSigners::of_covered(
            KeyBits::from_byte(0b1),
            KeyBits::NONE,
            &account,
            Some(&custodian)
        ),
        Ok(RecordSigners {
            owner: vec![key_hash(10)],
            custodian: vec![],
        })
    );
}

/// Any record, as the bytes it is made of.
fn any_record() -> impl Strategy<Value = AuthorizationRecord> {
    prop_oneof![
        Just(AuthorizationRecord::NotCovered),
        (any::<u8>(), any::<u8>())
            .prop_map(|(owner_byte, custody_byte)| covered(owner_byte, custody_byte)),
        any::<u8>().prop_map(|owner_byte| covered(owner_byte, 0)),
    ]
}

proptest! {
    #[test]
    fn any_record_round_trips(record in any_record()) {
        prop_assert_eq!(decode_exact::<AuthorizationRecord>(&record.encode()), Ok(record));
    }

    /// Every byte string is refused or decodes to a record that encodes to the same bytes.
    #[test]
    fn any_bytes_are_refused_or_are_a_record_s_one_encoding(
        bytes in proptest::collection::vec(any::<u8>(), 0..5),
    ) {
        if let Ok(record) = decode_exact::<AuthorizationRecord>(&bytes) {
            prop_assert_eq!(record.encode(), bytes);
        }
    }

    /// The bits of a definition's keys name those keys, and the keys give back the bits.
    #[test]
    fn bits_and_the_keys_they_name_are_each_other_s(num_keys in 1usize..=8, byte in any::<u8>()) {
        let keys: Vec<u8> = (1..=num_keys).map(|index| u8::try_from(index * 10).unwrap()).collect();
        let definition = definition(&keys);
        let bits = KeyBits::from_byte(byte);
        match bits.key_hashes(&definition) {
            Ok(named) => {
                prop_assert_eq!(named.len(), bits.num_keys() as usize);
                prop_assert_eq!(KeyBits::of_signers(&definition, &named), Some(bits));
            }
            Err(error) => {
                prop_assert_eq!(error.num_keys, num_keys);
                prop_assert!(error.index >= num_keys);
                prop_assert!(byte >> num_keys != 0);
            }
        }
    }
}

#[test]
fn a_default_definition_transaction_is_covered_by_its_one_key_when_its_scheme_is_proven() {
    let transaction = transaction(1, 0, 1, 2, 10);
    let record = default_definition_record(&transaction, |scheme| scheme == TEST_SCHEME);
    assert_eq!(record, covered(0b1, 0));
    assert_eq!(
        default_definition_record(&transaction, |scheme| {
            scheme == SignatureScheme::SlhDsaSha2_128s
        }),
        AuthorizationRecord::NotCovered
    );

    // The entry names the account's one key, whose hash is the sender's address.
    assert_eq!(
        default_definition_entries(&transaction.body, record),
        Ok(vec![AuthorizationEntry {
            tx_id: transaction.tx_hash(),
            key_hash: transaction.authorization.public_key().key_hash(),
        }])
    );
    assert_eq!(
        default_definition_entries(&transaction.body, AuthorizationRecord::NotCovered),
        Ok(vec![])
    );
}

#[test]
fn a_covered_record_no_default_definition_account_can_have_gives_no_entries() {
    let body = transaction(1, 0, 1, 2, 10).body;
    let cases = [
        (covered(0, 0), DefaultRecordError::NoKey),
        (
            covered(0b10, 0),
            DefaultRecordError::Record(RecordError::Owner(KeyBitOutOfRange {
                index: 1,
                num_keys: 1,
            })),
        ),
        (
            covered(0b11, 0),
            DefaultRecordError::Record(RecordError::Owner(KeyBitOutOfRange {
                index: 1,
                num_keys: 1,
            })),
        ),
        (
            covered(0b1, 0b1),
            DefaultRecordError::Record(RecordError::UnexpectedCustodianKeys),
        ),
    ];
    for (record, error) in cases {
        assert_eq!(
            default_definition_entries(&body, record),
            Err(error),
            "{record:?}"
        );
    }
}
