use proptest::prelude::*;

use super::*;
use crate::authorization::SigningKey;
use crate::encoding::{OverCapError, decode_exact};
use crate::hash::{Digest, DomainTag};

/// The hash of the ML-DSA-44 public key derived from `seed_byte`.
fn key_hash(seed_byte: u8) -> KeyHash {
    SigningKey::ml_dsa_44(&[seed_byte; 32])
        .public_key()
        .key_hash()
}

/// The key hashes of `seed_bytes`, in the order a definition needs.
fn sorted_key_hashes(seed_bytes: &[u8]) -> Vec<KeyHash> {
    let mut key_hashes: Vec<KeyHash> = seed_bytes.iter().map(|seed| key_hash(*seed)).collect();
    key_hashes.sort();
    key_hashes
}

/// `items` as a list of a change, which holds at most `MAX` of them.
fn bounded<T, const MAX: usize>(items: Vec<T>) -> BoundedVec<T, MAX> {
    BoundedVec::new(items).expect("within the cap")
}

fn address(byte: u8) -> Address {
    Address(Digest([byte; 32]))
}

/// The addresses of `bytes`, sorted.
fn sorted_addresses(bytes: &[u8]) -> Vec<Address> {
    let mut addresses: Vec<Address> = bytes.iter().map(|byte| address(*byte)).collect();
    addresses.sort();
    addresses
}

fn salt(byte: u8) -> Salt {
    Salt([byte; SALT_BYTES])
}

/// One key, threshold 1, no delay, no guardians: a single-key account.
fn single_key() -> AccountDefinition {
    AccountDefinition::new(vec![key_hash(1)], 1, 0, vec![], None).expect("valid")
}

/// The delay of [`guarded`], in seconds.
const GUARDED_DELAY_SECONDS: u64 = 60;

/// Two keys at threshold 2, a delay, two AI guardians and a custody guardian.
fn guarded() -> AccountDefinition {
    AccountDefinition::new(
        sorted_key_hashes(&[1, 2]),
        2,
        GUARDED_DELAY_SECONDS,
        sorted_addresses(&[0xa1, 0xa2]),
        Some(address(0xc1)),
    )
    .expect("valid")
}

/// `definition` declared under `salt_byte`.
fn declared(definition: AccountDefinition, salt_byte: u8) -> AccountDeclaration {
    AccountDeclaration {
        definition,
        salt: salt(salt_byte),
    }
}

#[test]
fn the_fields_are_read_back() {
    let definition = guarded();
    assert_eq!(
        definition.key_hashes(),
        sorted_key_hashes(&[1, 2]).as_slice()
    );
    assert_eq!(definition.threshold(), 2);
    assert_eq!(definition.delay_seconds(), 60);
    assert_eq!(definition.ai_guardians(), sorted_addresses(&[0xa1, 0xa2]));
    assert_eq!(definition.custody_guardian(), Some(address(0xc1)));
    assert_eq!(single_key().custody_guardian(), None);
}

#[test]
fn every_rule_of_the_field_table_is_checked() {
    let valid = |keys: Vec<KeyHash>, threshold: u8, delay: u64, ai: Vec<Address>| {
        AccountDefinition::new(keys, threshold, delay, ai, None)
    };
    let one_key = || vec![key_hash(1)];

    assert_eq!(
        valid(vec![], 1, 0, vec![]),
        Err(AccountDefinitionError::NumKeysOutOfRange { num_keys: 0 })
    );
    let too_many: Vec<u8> = (1..=u8::try_from(MAX_KEYS + 1).expect("small")).collect();
    assert_eq!(
        valid(sorted_key_hashes(&too_many), 1, 0, vec![]),
        Err(AccountDefinitionError::NumKeysOutOfRange {
            num_keys: MAX_KEYS + 1
        })
    );
    let mut unsorted = sorted_key_hashes(&[1, 2]);
    unsorted.reverse();
    assert_eq!(
        valid(unsorted, 1, 0, vec![]),
        Err(AccountDefinitionError::KeysNotSorted)
    );
    assert_eq!(
        valid(vec![key_hash(1), key_hash(1)], 1, 0, vec![]),
        Err(AccountDefinitionError::KeysNotSorted)
    );
    for threshold in [0, 2] {
        assert_eq!(
            valid(one_key(), threshold, 0, vec![]),
            Err(AccountDefinitionError::ThresholdOutOfRange {
                threshold,
                num_keys: 1
            })
        );
    }
    for delay_seconds in [MAX_DELAY_SECONDS + 1, u64::MAX] {
        assert_eq!(
            valid(one_key(), 1, delay_seconds, vec![]),
            Err(AccountDefinitionError::DelayTooLong { delay_seconds })
        );
    }
    // The shortest delay is the network's to set, so the type allows any up to the longest.
    for delay_seconds in [0, 1, 59, 60, MAX_DELAY_SECONDS] {
        assert_eq!(
            valid(one_key(), 1, delay_seconds, vec![])
                .unwrap()
                .delay_seconds(),
            delay_seconds
        );
    }
    assert_eq!(MAX_DELAY_SECONDS, 2_592_000);
    let many: Vec<u8> = (1..=u8::try_from(MAX_GUARDIANS + 1).expect("small")).collect();
    assert_eq!(
        valid(one_key(), 1, 0, sorted_addresses(&many)),
        Err(AccountDefinitionError::TooManyAiGuardians {
            num_guardians: MAX_GUARDIANS + 1
        })
    );
    assert_eq!(
        valid(one_key(), 1, 0, vec![address(2), address(1)]),
        Err(AccountDefinitionError::AiGuardiansNotSorted)
    );
    assert_eq!(
        valid(one_key(), 1, 0, vec![address(1), address(1)]),
        Err(AccountDefinitionError::AiGuardiansNotSorted)
    );
    // The custody guardian may also be an AI guardian.
    assert!(
        AccountDefinition::new(one_key(), 1, 0, sorted_addresses(&[1]), Some(address(1))).is_ok()
    );
}

#[test]
fn the_encoding_is_the_fields_in_order() {
    let definition = guarded();
    let mut expected = Vec::new();
    expected.extend(2u32.to_le_bytes());
    for key in sorted_key_hashes(&[1, 2]) {
        expected.extend(key.encode());
    }
    expected.push(2);
    expected.extend(60u64.to_le_bytes());
    expected.extend(2u32.to_le_bytes());
    for guardian in sorted_addresses(&[0xa1, 0xa2]) {
        expected.extend(guardian.encode());
    }
    expected.push(1);
    expected.extend([0xc1; 32]);
    assert_eq!(definition.encode(), expected);
    assert_eq!(definition.encoded_len(), expected.len());
    assert!(expected.len() <= MAX_ACCOUNT_DEFINITION_BYTES);
    assert_eq!(
        decode_exact::<AccountDefinition>(&expected),
        Ok(definition.clone())
    );

    // No custody guardian: tag byte 0, no address.
    let single = single_key();
    let encoded = single.encode();
    assert_eq!(encoded[encoded.len() - 1], 0);
    assert_eq!(single.encoded_len(), encoded.len());
    assert_eq!(decode_exact::<AccountDefinition>(&encoded), Ok(single));

    // A declaration is the definition then the salt.
    let declaration = declared(definition, 7);
    expected.extend([7; SALT_BYTES]);
    assert_eq!(declaration.encode(), expected);
    assert_eq!(declaration.encoded_len(), expected.len());
    assert!(expected.len() <= MAX_ACCOUNT_DECLARATION_BYTES);
    assert_eq!(
        decode_exact::<AccountDeclaration>(&expected),
        Ok(declaration)
    );
}

#[test]
fn the_fullest_definition_fits_the_cap() {
    let keys: Vec<u8> = (1..=u8::try_from(MAX_KEYS).expect("small")).collect();
    let guardians: Vec<u8> = (1..=u8::try_from(MAX_GUARDIANS).expect("small")).collect();
    let fullest = AccountDefinition::new(
        sorted_key_hashes(&keys),
        u8::try_from(MAX_KEYS).expect("small"),
        MAX_DELAY_SECONDS,
        sorted_addresses(&guardians),
        Some(address(0xc1)),
    )
    .expect("valid");
    assert_eq!(fullest.encode().len(), MAX_ACCOUNT_DEFINITION_BYTES);
    assert_eq!(
        declared(fullest, 0xff).encode().len(),
        MAX_ACCOUNT_DECLARATION_BYTES
    );
}

#[test]
fn a_definition_is_18_bytes_and_32_per_key_hash_or_address() {
    // A key is held as its hash, so the size does not depend on the keys' scheme: the sizes
    // the storage layout gives for the row of `account_configs`.
    let two_of_three = AccountDefinition::new(
        sorted_key_hashes(&[1, 2, 3]),
        2,
        0,
        vec![address(0xa1)],
        None,
    )
    .expect("valid");
    assert_eq!(two_of_three.encode().len(), 146);
    assert_eq!(single_key().encode().len(), 50);
    assert_eq!(MAX_ACCOUNT_DEFINITION_BYTES, 562);
    // A change that sets every field: five presence bytes more than the definition, less the
    // custody guardian's byte, which is its presence byte.
    assert_eq!(MAX_DEFINITION_CHANGE_BYTES, 566);
}

#[test]
fn a_single_key_definition_is_the_one_new_gives_for_one_key_alone() {
    let only_key = key_hash(1);
    let single = AccountDefinition::single_key(only_key);
    assert_eq!(
        AccountDefinition::new(vec![only_key], 1, 0, vec![], None),
        Ok(single.clone())
    );
    assert_eq!(single.key_hashes(), [only_key].as_slice());
    assert_eq!(single.threshold(), 1);
    assert_eq!(single.delay_seconds(), 0);
    assert_eq!(single.ai_guardians(), [].as_slice());
    assert_eq!(single.custody_guardian(), None);
    // The key count, the key hash, the threshold, the delay, the guardian count and the
    // custody guardian's tag.
    let mut expected = 1u32.to_le_bytes().to_vec();
    expected.extend(only_key.as_bytes());
    expected.push(1);
    expected.extend(0u64.to_le_bytes());
    expected.extend(0u32.to_le_bytes());
    expected.push(0);
    assert_eq!(expected.len(), 50);
    assert_eq!(single.encode(), expected);
    assert_eq!(single.encoded_len(), 50);
    // Decoding, which checks every rule `new` checks, gives it back.
    assert_eq!(decode_exact::<AccountDefinition>(&expected), Ok(single));
}

#[test]
fn the_address_is_the_hash_of_the_declaration_under_its_tag() {
    // The tag and the preimage spelled out, independently of the constants and encoders under
    // test: the keys, the threshold, the delay, the AI guardians, the custody guardian, the salt.
    let declaration = declared(guarded(), 7);
    let mut preimage = Vec::new();
    preimage.extend(2u32.to_le_bytes());
    for key_hash in sorted_key_hashes(&[1, 2]) {
        preimage.extend(key_hash.as_bytes());
    }
    preimage.push(2);
    preimage.extend(60u64.to_le_bytes());
    preimage.extend(2u32.to_le_bytes());
    for guardian in sorted_addresses(&[0xa1, 0xa2]) {
        preimage.extend(guardian.as_bytes());
    }
    preimage.push(1);
    preimage.extend([0xc1; 32]);
    preimage.extend([7; SALT_BYTES]);
    assert_eq!(
        declaration.address(),
        Address(LedgerHasher::hash(
            DomainTag::new("SNPQ/ACCOUNT/v0"),
            &preimage
        ))
    );
    // The same definition under another salt is another account.
    assert_ne!(declaration.address(), declared(guarded(), 8).address());
    // Not the default definition's address of its one key, which is the key's hash.
    assert_ne!(declared(single_key(), 0).address(), Address(key_hash(1).0));
}

#[test]
fn decoding_refuses_fields_that_are_not_a_definition() {
    // The bytes of a valid definition, with the keys swapped: not canonical.
    let mut unsorted = guarded().encode();
    let key_bytes = DIGEST_LEN;
    let (first, second) = (4..4 + key_bytes, 4 + key_bytes..4 + 2 * key_bytes);
    let swapped = [&unsorted[second.clone()], &unsorted[first.clone()]].concat();
    unsorted[first.start..second.end].copy_from_slice(&swapped);
    assert_eq!(
        decode_exact::<AccountDefinition>(&unsorted),
        Err(DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason: "the keys are not sorted without repeats",
        })
    );

    // A threshold above the keys.
    let mut over = single_key().encode();
    over[4 + key_bytes] = 2;
    assert_eq!(
        decode_exact::<AccountDefinition>(&over),
        Err(DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason: "the threshold is out of range",
        })
    );

    // A count over the cap is refused before anything is read.
    let mut too_many_keys = single_key().encode();
    too_many_keys[..4].copy_from_slice(&u32::try_from(MAX_KEYS + 1).expect("small").to_le_bytes());
    assert_eq!(
        decode_exact::<AccountDefinition>(&too_many_keys),
        Err(DecodeError::LengthOverCap {
            type_name: "AccountDefinition.key_hashes",
            len: MAX_KEYS as u64 + 1,
            cap: MAX_KEYS,
        })
    );

    // An unknown custody tag.
    let mut unknown_custody = single_key().encode();
    let custody_tag_at = unknown_custody.len() - 1;
    unknown_custody[custody_tag_at] = 2;
    assert_eq!(
        decode_exact::<AccountDefinition>(&unknown_custody),
        Err(DecodeError::UnknownTag {
            type_name: "AccountDefinition.custody_guardian",
            tag: 2,
        })
    );

    // Cut short, the read that does not fit says so: the key count, the first key hash, and
    // the custody guardian's address with none and with all but one of its bytes.
    let encoded = guarded().encode();
    for (cut, needed, remaining) in [
        (0, 4, 0),
        (4, DIGEST_LEN, 0),
        (encoded.len() - DIGEST_LEN, DIGEST_LEN, 0),
        (encoded.len() - 1, DIGEST_LEN, DIGEST_LEN - 1),
    ] {
        assert_eq!(
            decode_exact::<AccountDefinition>(&encoded[..cut]),
            Err(DecodeError::UnexpectedEnd { needed, remaining }),
            "{cut} bytes"
        );
    }
    let mut padded = encoded;
    padded.push(0);
    assert_eq!(
        decode_exact::<AccountDefinition>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

#[test]
fn errors_display_their_rule() {
    assert_eq!(
        AccountDefinitionError::ThresholdOutOfRange {
            threshold: 3,
            num_keys: 2
        }
        .to_string(),
        "threshold 3 is not 1 to the 2 keys"
    );
    assert_eq!(
        AccountDefinitionError::KeysNotSorted.to_string(),
        "the keys are not sorted without repeats"
    );
    assert_eq!(
        DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason: "the delay is too long"
        }
        .to_string(),
        "invalid AccountDefinition: the delay is too long"
    );
}

fn arb_definition() -> impl Strategy<Value = AccountDefinition> {
    (
        prop::collection::btree_set(1..=8u8, 1..=MAX_KEYS),
        prop::collection::btree_set(any::<u8>(), 0..=MAX_GUARDIANS),
        prop::option::of(any::<u8>()),
        prop_oneof![Just(0u64), 1..=MAX_DELAY_SECONDS],
        any::<u8>(),
    )
        .prop_map(
            |(key_seeds, ai_seeds, custody_seed, delay_seconds, threshold_pick)| {
                let keys = sorted_key_hashes(&key_seeds.into_iter().collect::<Vec<_>>());
                let num_keys = u8::try_from(keys.len()).expect("small");
                AccountDefinition::new(
                    keys,
                    1 + threshold_pick % num_keys,
                    delay_seconds,
                    sorted_addresses(&ai_seeds.into_iter().collect::<Vec<_>>()),
                    custody_seed.map(address),
                )
                .expect("built within the rules")
            },
        )
}

fn arb_declaration() -> impl Strategy<Value = AccountDeclaration> {
    (arb_definition(), any::<[u8; SALT_BYTES]>()).prop_map(|(definition, salt)| {
        AccountDeclaration {
            definition,
            salt: Salt(salt),
        }
    })
}

#[test]
fn a_change_replaces_only_the_fields_it_names() {
    let before = guarded();
    let unchanged = before
        .with_change(&DefinitionChange::default())
        .expect("no change is a change");
    assert_eq!(unchanged, before);

    let changed = before
        .with_change(&DefinitionChange {
            key_hashes: Some(bounded(sorted_key_hashes(&[1, 2, 3]))),
            threshold: Some(3),
            delay_seconds: Some(MAX_DELAY_SECONDS),
            ai_guardians: Some(bounded(vec![])),
            custody_guardian: Some(None),
        })
        .expect("valid");
    assert_eq!(
        changed.key_hashes(),
        sorted_key_hashes(&[1, 2, 3]).as_slice()
    );
    assert_eq!(changed.threshold(), 3);
    assert_eq!(changed.delay_seconds(), MAX_DELAY_SECONDS);
    assert!(changed.ai_guardians().is_empty());
    assert_eq!(changed.custody_guardian(), None);

    let custodian_set = before
        .with_change(&DefinitionChange {
            custody_guardian: Some(Some(address(0xc2))),
            ..DefinitionChange::default()
        })
        .expect("valid");
    assert_eq!(custodian_set.custody_guardian(), Some(address(0xc2)));
    assert_eq!(custodian_set.key_hashes(), before.key_hashes());

    // A change whose result breaks a rule is refused: AS-N-05.
    assert_eq!(
        before.with_change(&DefinitionChange {
            key_hashes: Some(bounded(vec![key_hash(1)])),
            ..DefinitionChange::default()
        }),
        Err(AccountDefinitionError::ThresholdOutOfRange {
            threshold: 2,
            num_keys: 1
        })
    );
    assert_eq!(
        before.with_change(&DefinitionChange {
            ai_guardians: Some(bounded(vec![address(2), address(1)])),
            ..DefinitionChange::default()
        }),
        Err(AccountDefinitionError::AiGuardiansNotSorted)
    );
}

#[test]
fn a_change_holds_no_more_keys_or_guardians_than_a_definition() {
    let too_many_keys =
        sorted_key_hashes(&(1..=u8::try_from(MAX_KEYS + 1).expect("small")).collect::<Vec<_>>());
    assert_eq!(
        BoundedVec::<KeyHash, MAX_KEYS>::new(too_many_keys),
        Err(OverCapError {
            len: MAX_KEYS + 1,
            cap: MAX_KEYS
        })
    );
    let too_many_guardians = sorted_addresses(
        &(1..=u8::try_from(MAX_GUARDIANS + 1).expect("small")).collect::<Vec<_>>(),
    );
    assert_eq!(
        BoundedVec::<Address, MAX_GUARDIANS>::new(too_many_guardians),
        Err(OverCapError {
            len: MAX_GUARDIANS + 1,
            cap: MAX_GUARDIANS
        })
    );
}

#[test]
fn a_change_encodes_each_field_behind_a_presence_byte() {
    let change = DefinitionChange {
        key_hashes: None,
        threshold: Some(2),
        delay_seconds: None,
        ai_guardians: Some(bounded(sorted_addresses(&[0xa1]))),
        custody_guardian: Some(Some(address(0xc1))),
    };
    let mut expected = vec![0, 1, 2, 0, 1];
    expected.extend(1u32.to_le_bytes());
    expected.extend([0xa1; 32]);
    expected.push(2);
    expected.extend([0xc1; 32]);
    assert_eq!(change.encode(), expected);
    assert_eq!(change.encoded_len(), expected.len());
    assert_eq!(decode_exact::<DefinitionChange>(&expected), Ok(change));

    assert_eq!(DefinitionChange::default().encode(), vec![0; 5]);
    let cleared = DefinitionChange {
        custody_guardian: Some(None),
        ..DefinitionChange::default()
    };
    assert_eq!(cleared.encode(), vec![0, 0, 0, 0, 1]);
    assert_eq!(
        decode_exact::<DefinitionChange>(&[0, 0, 0, 0, 1]),
        Ok(cleared)
    );

    let fullest = DefinitionChange {
        key_hashes: Some(bounded(sorted_key_hashes(
            &(1..=u8::try_from(MAX_KEYS).expect("small")).collect::<Vec<_>>(),
        ))),
        threshold: Some(1),
        delay_seconds: Some(0),
        ai_guardians: Some(bounded(sorted_addresses(
            &(1..=u8::try_from(MAX_GUARDIANS).expect("small")).collect::<Vec<_>>(),
        ))),
        custody_guardian: Some(Some(address(0xc1))),
    };
    assert_eq!(fullest.encode().len(), MAX_DEFINITION_CHANGE_BYTES);

    for (bytes, type_name) in [
        (vec![2u8], "DefinitionChange.key_hashes"),
        (vec![0, 2], "DefinitionChange.threshold"),
        (vec![0, 0, 2], "DefinitionChange.delay_seconds"),
        (vec![0, 0, 0, 2], "DefinitionChange.ai_guardians"),
        (vec![0, 0, 0, 0, 3], "DefinitionChange.custody_guardian"),
    ] {
        assert_eq!(
            decode_exact::<DefinitionChange>(&bytes),
            Err(DecodeError::UnknownTag {
                type_name,
                tag: bytes[bytes.len() - 1]
            })
        );
    }
    assert!(decode_exact::<DefinitionChange>(&[0, 0, 0, 0]).is_err());
}

fn arb_change() -> impl Strategy<Value = DefinitionChange> {
    (
        prop::option::of(prop::collection::btree_set(1..=8u8, 1..=MAX_KEYS)),
        prop::option::of(1..=u8::try_from(MAX_KEYS).expect("small")),
        prop::option::of(prop_oneof![Just(0u64), 1..=MAX_DELAY_SECONDS]),
        prop::option::of(prop::collection::btree_set(any::<u8>(), 0..=MAX_GUARDIANS)),
        prop::option::of(prop::option::of(any::<u8>())),
    )
        .prop_map(
            |(keys, threshold, delay_seconds, ai_guardians, custody)| DefinitionChange {
                key_hashes: keys.map(|seeds| {
                    bounded(sorted_key_hashes(&seeds.into_iter().collect::<Vec<_>>()))
                }),
                threshold,
                delay_seconds,
                ai_guardians: ai_guardians
                    .map(|seeds| bounded(sorted_addresses(&seeds.into_iter().collect::<Vec<_>>()))),
                custody_guardian: custody.map(|seed| seed.map(address)),
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn definitions_round_trip(definition in arb_definition()) {
        let encoded = definition.encode();
        prop_assert_eq!(encoded.len(), definition.encoded_len());
        prop_assert!(encoded.len() <= MAX_ACCOUNT_DEFINITION_BYTES);
        prop_assert_eq!(decode_exact::<AccountDefinition>(&encoded), Ok(definition));
    }

    #[test]
    fn declarations_round_trip(declaration in arb_declaration()) {
        let encoded = declaration.encode();
        prop_assert_eq!(encoded.len(), declaration.encoded_len());
        prop_assert!(encoded.len() <= MAX_ACCOUNT_DECLARATION_BYTES);
        prop_assert_eq!(decode_exact::<AccountDeclaration>(&encoded), Ok(declaration));
    }

    #[test]
    fn changes_round_trip(change in arb_change()) {
        let encoded = change.encode();
        prop_assert_eq!(encoded.len(), change.encoded_len());
        prop_assert!(encoded.len() <= MAX_DEFINITION_CHANGE_BYTES);
        prop_assert_eq!(decode_exact::<DefinitionChange>(&encoded), Ok(change));
    }

    /// Applying a change and then the change that puts every field back gives the definition
    /// one started with, whenever the forward change is valid.
    #[test]
    fn a_change_can_be_undone_by_a_change(definition in arb_definition(), change in arb_change()) {
        let Ok(changed) = definition.with_change(&change) else {
            return Ok(());
        };
        let back = DefinitionChange {
            key_hashes: Some(bounded(definition.key_hashes().to_vec())),
            threshold: Some(definition.threshold()),
            delay_seconds: Some(definition.delay_seconds()),
            ai_guardians: Some(bounded(definition.ai_guardians().to_vec())),
            custody_guardian: Some(definition.custody_guardian()),
        };
        prop_assert_eq!(changed.with_change(&back), Ok(definition));
    }
}
