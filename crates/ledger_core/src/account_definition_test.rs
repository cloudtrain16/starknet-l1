use proptest::prelude::*;

use super::*;
use crate::account_delays::{AccountDelays, AccountDelaysError, RecoveryDelay};
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::encoding::{OverCapError, decode_exact};
use crate::hash::{Digest, DomainTag};

/// A key hash of `byte` repeated. A definition holds key hashes and never the keys, so any 32
/// bytes stand for a key here and no key is derived.
fn key_hash(byte: u8) -> KeyHash {
    KeyHash(Digest([byte; 32]))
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

/// One key, threshold 1, no delay, no watchtowers or guardian: a single-key account.
fn single_key() -> AccountDefinition {
    AccountDefinition::new(
        vec![key_hash(1)],
        1,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("valid")
}

/// Two keys at threshold 2, a transfer delay of 60 s, an owner delay of 90 s, a recovery delay
/// of 120 s, two watchtowers and a guardian.
fn guarded() -> AccountDefinition {
    AccountDefinition::new(
        sorted_key_hashes(&[1, 2]),
        2,
        AccountDelays::new(60, 90, RecoveryDelay::After(120)).unwrap(),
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
    assert_eq!(definition.transfer_delay_seconds(), 60);
    assert_eq!(definition.owner_delay_seconds(), 90);
    assert_eq!(definition.recovery_delay(), RecoveryDelay::After(120));
    assert_eq!(
        definition.delays(),
        AccountDelays::new(60, 90, RecoveryDelay::After(120)).unwrap()
    );
    assert_eq!(definition.watchtowers(), sorted_addresses(&[0xa1, 0xa2]));
    assert_eq!(definition.guardian(), Some(address(0xc1)));
    assert_eq!(single_key().guardian(), None);
}

#[test]
fn every_rule_of_the_field_table_is_checked() {
    let valid =
        |keys: Vec<KeyHash>, threshold: u8, delay_seconds: u64, watchtowers: Vec<Address>| {
            AccountDefinition::new(
                keys,
                threshold,
                AccountDelays::without_recovery(delay_seconds).unwrap(),
                watchtowers,
                None,
            )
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
    // The delays arrive checked (`AccountDelays::new`), so any up to the ceiling is held as
    // given. The shortest delay is the network's to set.
    for delay_seconds in [0, 1, 59, 60, MAX_DELAY_BOUND_SECONDS] {
        let definition = valid(one_key(), 1, delay_seconds, vec![]).unwrap();
        assert_eq!(definition.transfer_delay_seconds(), delay_seconds);
        assert_eq!(definition.owner_delay_seconds(), delay_seconds);
        assert_eq!(definition.recovery_delay(), RecoveryDelay::Never);
    }
    let many: Vec<u8> = (1..=u8::try_from(MAX_WATCHTOWERS + 1).expect("small")).collect();
    assert_eq!(
        valid(one_key(), 1, 0, sorted_addresses(&many)),
        Err(AccountDefinitionError::TooManyWatchtowers {
            num_watchtowers: MAX_WATCHTOWERS + 1
        })
    );
    assert_eq!(
        valid(one_key(), 1, 0, vec![address(2), address(1)]),
        Err(AccountDefinitionError::WatchtowersNotSorted)
    );
    assert_eq!(
        valid(one_key(), 1, 0, vec![address(1), address(1)]),
        Err(AccountDefinitionError::WatchtowersNotSorted)
    );
    // The guardian may also be a watchtower.
    assert!(
        AccountDefinition::new(
            one_key(),
            1,
            AccountDelays::without_recovery(0).unwrap(),
            sorted_addresses(&[1]),
            Some(address(1))
        )
        .is_ok()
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
    expected.extend(90u64.to_le_bytes());
    expected.push(1);
    expected.extend(120u64.to_le_bytes());
    expected.extend(2u32.to_le_bytes());
    for watchtower in sorted_addresses(&[0xa1, 0xa2]) {
        expected.extend(watchtower.encode());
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

    // No guardian: tag byte 0, no address.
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
    let watchtowers: Vec<u8> = (1..=u8::try_from(MAX_WATCHTOWERS).expect("small")).collect();
    let fullest = AccountDefinition::new(
        sorted_key_hashes(&keys),
        u8::try_from(MAX_KEYS).expect("small"),
        AccountDelays::new(
            MAX_DELAY_BOUND_SECONDS,
            MAX_DELAY_BOUND_SECONDS,
            RecoveryDelay::After(MAX_DELAY_BOUND_SECONDS),
        )
        .unwrap(),
        sorted_addresses(&watchtowers),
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
fn a_definition_is_27_bytes_and_32_per_key_hash_or_address() {
    // A key is held as its hash, so the size does not depend on the keys' scheme: the sizes
    // the storage layout gives for the row of `account_configs`.
    let two_of_three = AccountDefinition::new(
        sorted_key_hashes(&[1, 2, 3]),
        2,
        AccountDelays::without_recovery(0).unwrap(),
        vec![address(0xa1)],
        None,
    )
    .expect("valid");
    assert_eq!(two_of_three.encode().len(), 155);
    assert_eq!(single_key().encode().len(), 59);
    // A recovery delay adds its 8 bytes of seconds.
    assert_eq!(guarded().encode().len(), 27 + 8 + 5 * 32);
    assert_eq!(MAX_ACCOUNT_DEFINITION_BYTES, 579);
    // A change that sets every field: seven presence bytes more than the definition, less
    // the guardian's byte, which is its presence byte.
    assert_eq!(MAX_DEFINITION_CHANGE_BYTES, 585);
}

#[test]
fn a_single_key_definition_is_the_one_new_gives_for_one_key_alone() {
    let only_key = key_hash(1);
    let single = AccountDefinition::single_key(only_key);
    assert_eq!(
        AccountDefinition::new(
            vec![only_key],
            1,
            AccountDelays::without_recovery(0).unwrap(),
            vec![],
            None
        ),
        Ok(single.clone())
    );
    assert_eq!(single.key_hashes(), [only_key].as_slice());
    assert_eq!(single.threshold(), 1);
    assert_eq!(single.delays(), AccountDelays::NONE);
    assert_eq!(single.transfer_delay_seconds(), 0);
    assert_eq!(single.owner_delay_seconds(), 0);
    assert_eq!(single.recovery_delay(), RecoveryDelay::Never);
    assert_eq!(single.watchtowers(), [].as_slice());
    assert_eq!(single.guardian(), None);
    // The key count, the key hash, the threshold, the transfer delay, the owner delay, the
    // recovery delay's tag, the watchtower count and the guardian's tag.
    let mut expected = 1u32.to_le_bytes().to_vec();
    expected.extend(only_key.as_bytes());
    expected.push(1);
    expected.extend(0u64.to_le_bytes());
    expected.extend(0u64.to_le_bytes());
    expected.push(0);
    expected.extend(0u32.to_le_bytes());
    expected.push(0);
    assert_eq!(expected.len(), 59);
    assert_eq!(single.encode(), expected);
    assert_eq!(single.encoded_len(), 59);
    // Decoding, which checks every rule `new` checks, gives it back.
    assert_eq!(decode_exact::<AccountDefinition>(&expected), Ok(single));
}

#[test]
fn the_address_is_the_hash_of_the_declaration_under_its_tag() {
    // The tag and the preimage spelled out, independently of the constants and encoders under
    // test: the keys, the threshold, the three delays, the watchtowers, the guardian, the salt.
    let declaration = declared(guarded(), 7);
    let mut preimage = Vec::new();
    preimage.extend(2u32.to_le_bytes());
    for key_hash in sorted_key_hashes(&[1, 2]) {
        preimage.extend(key_hash.as_bytes());
    }
    preimage.push(2);
    preimage.extend(60u64.to_le_bytes());
    preimage.extend(90u64.to_le_bytes());
    preimage.push(1);
    preimage.extend(120u64.to_le_bytes());
    preimage.extend(2u32.to_le_bytes());
    for watchtower in sorted_addresses(&[0xa1, 0xa2]) {
        preimage.extend(watchtower.as_bytes());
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
    // Every delay is part of the address: definitions that differ in one delay alone are
    // different accounts.
    let with_delays = |delays: AccountDelays| {
        declared(
            AccountDefinition::new(
                sorted_key_hashes(&[1, 2]),
                2,
                delays,
                sorted_addresses(&[0xa1, 0xa2]),
                Some(address(0xc1)),
            )
            .unwrap(),
            7,
        )
        .address()
    };
    let addresses = [
        declaration.address(),
        with_delays(AccountDelays::new(59, 90, RecoveryDelay::After(120)).unwrap()),
        with_delays(AccountDelays::new(60, 91, RecoveryDelay::After(120)).unwrap()),
        with_delays(AccountDelays::new(60, 90, RecoveryDelay::After(121)).unwrap()),
        with_delays(AccountDelays::new(60, 90, RecoveryDelay::Never).unwrap()),
    ];
    let distinct: std::collections::BTreeSet<Address> = addresses.into_iter().collect();
    assert_eq!(distinct.len(), 5);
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
            type_name: "AccountDefinition.guardian",
            tag: 2,
        })
    );

    // The delays are checked as `AccountDelays::new` checks them: a transfer delay above the
    // owner delay. The transfer delay follows the count, the key hash and the threshold.
    let mut transfer_above_owner = single_key().encode();
    transfer_above_owner[4 + key_bytes + 1] = 1;
    assert_eq!(
        decode_exact::<AccountDefinition>(&transfer_above_owner),
        Err(DecodeError::Invalid {
            type_name: "AccountDelays",
            reason: "the transfer delay is above the owner delay",
        })
    );
    // An unknown tag of the recovery delay, which follows the two delays.
    let mut unknown_recovery = single_key().encode();
    unknown_recovery[4 + key_bytes + 1 + 16] = 2;
    assert_eq!(
        decode_exact::<AccountDefinition>(&unknown_recovery),
        Err(DecodeError::UnknownTag {
            type_name: "RecoveryDelay",
            tag: 2,
        })
    );
    // A recovery delay and no guardian: the bytes of the single-key definition with the
    // tag set and eight bytes of seconds put in.
    let mut recovery_without_guardian = single_key().encode();
    recovery_without_guardian[4 + key_bytes + 1 + 16] = 1;
    recovery_without_guardian.splice(
        4 + key_bytes + 1 + 17..4 + key_bytes + 1 + 17,
        0u64.to_le_bytes(),
    );
    assert_eq!(
        decode_exact::<AccountDefinition>(&recovery_without_guardian),
        Err(DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason: "a recovery delay with no guardian",
        })
    );

    // Cut short, the read that does not fit says so: the key count, the first key hash, and
    // the guardian's address with none and with all but one of its bytes.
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
        AccountDefinitionError::Delays(AccountDelaysError::OwnerDelayTooLong {
            owner_delay_seconds: MAX_DELAY_BOUND_SECONDS + 1
        })
        .to_string(),
        AccountDelaysError::OwnerDelayTooLong {
            owner_delay_seconds: MAX_DELAY_BOUND_SECONDS + 1
        }
        .to_string()
    );
    assert_eq!(
        AccountDefinitionError::RecoveryDelayWithoutGuardian {
            recovery_delay_seconds: 120
        }
        .to_string(),
        "recovery delay 120 s with no guardian"
    );
    assert_eq!(
        DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason: "a recovery delay with no guardian"
        }
        .to_string(),
        "invalid AccountDefinition: a recovery delay with no guardian"
    );
}

#[test]
fn test_a_recovery_delay_needs_a_guardian() {
    // The shortest recovery delay there is, with and without a guardian.
    let delays = AccountDelays::new(0, 0, RecoveryDelay::After(0)).unwrap();
    assert_eq!(
        AccountDefinition::new(vec![key_hash(1)], 1, delays, vec![address(1)], None),
        Err(AccountDefinitionError::RecoveryDelayWithoutGuardian {
            recovery_delay_seconds: 0
        })
    );
    let recoverable =
        AccountDefinition::new(vec![key_hash(1)], 1, delays, vec![], Some(address(1))).unwrap();
    assert_eq!(recoverable.recovery_delay(), RecoveryDelay::After(0));
    // A guardian with no recovery delay is an account the guardian cannot recover.
    let unrecoverable = AccountDefinition::new(
        vec![key_hash(1)],
        1,
        AccountDelays::NONE,
        vec![],
        Some(address(1)),
    )
    .unwrap();
    assert_eq!(unrecoverable.recovery_delay(), RecoveryDelay::Never);

    // A change that removes the guardian of an account with a recovery delay is refused,
    // unless it also removes the recovery delay.
    assert_eq!(
        guarded().with_change(&DefinitionChange {
            guardian: Some(None),
            ..DefinitionChange::default()
        }),
        Err(AccountDefinitionError::RecoveryDelayWithoutGuardian {
            recovery_delay_seconds: 120
        })
    );
    let unguarded = guarded()
        .with_change(&DefinitionChange {
            recovery_delay: Some(RecoveryDelay::Never),
            guardian: Some(None),
            ..DefinitionChange::default()
        })
        .unwrap();
    assert_eq!(unguarded.guardian(), None);
    assert_eq!(unguarded.recovery_delay(), RecoveryDelay::Never);
    // And one that gives a recovery delay to an account with no guardian.
    assert_eq!(
        single_key().with_change(&DefinitionChange {
            recovery_delay: Some(RecoveryDelay::After(7)),
            ..DefinitionChange::default()
        }),
        Err(AccountDefinitionError::RecoveryDelayWithoutGuardian {
            recovery_delay_seconds: 7
        })
    );
}

#[test]
fn test_a_change_of_one_delay_is_checked_against_the_delays_it_leaves() {
    // `guarded` has delays of 60 s, 90 s and 120 s.
    let change_of = |transfer: Option<u64>, owner: Option<u64>, recovery: Option<RecoveryDelay>| {
        guarded().with_change(&DefinitionChange {
            transfer_delay_seconds: transfer,
            owner_delay_seconds: owner,
            recovery_delay: recovery,
            ..DefinitionChange::default()
        })
    };
    // The transfer delay alone: up to the owner delay.
    assert_eq!(
        change_of(Some(90), None, None)
            .unwrap()
            .transfer_delay_seconds(),
        90
    );
    assert_eq!(
        change_of(Some(91), None, None),
        Err(AccountDefinitionError::Delays(
            AccountDelaysError::TransferDelayAboveOwnerDelay {
                transfer_delay_seconds: 91,
                owner_delay_seconds: 90
            }
        ))
    );
    // The owner delay alone: from the transfer delay to the recovery delay.
    assert_eq!(
        change_of(None, Some(60), None)
            .unwrap()
            .owner_delay_seconds(),
        60
    );
    assert_eq!(
        change_of(None, Some(59), None),
        Err(AccountDefinitionError::Delays(
            AccountDelaysError::TransferDelayAboveOwnerDelay {
                transfer_delay_seconds: 60,
                owner_delay_seconds: 59
            }
        ))
    );
    assert_eq!(
        change_of(None, Some(120), None)
            .unwrap()
            .owner_delay_seconds(),
        120
    );
    assert_eq!(
        change_of(None, Some(121), None),
        Err(AccountDefinitionError::Delays(
            AccountDelaysError::RecoveryDelayBelowOwnerDelay {
                owner_delay_seconds: 121,
                recovery_delay_seconds: 120
            }
        ))
    );
    // The recovery delay alone: from the owner delay to the ceiling.
    assert_eq!(
        change_of(None, None, Some(RecoveryDelay::After(90)))
            .unwrap()
            .recovery_delay(),
        RecoveryDelay::After(90)
    );
    assert_eq!(
        change_of(None, None, Some(RecoveryDelay::After(89))),
        Err(AccountDefinitionError::Delays(
            AccountDelaysError::RecoveryDelayBelowOwnerDelay {
                owner_delay_seconds: 90,
                recovery_delay_seconds: 89
            }
        ))
    );
    assert_eq!(
        change_of(
            None,
            None,
            Some(RecoveryDelay::After(MAX_DELAY_BOUND_SECONDS))
        )
        .unwrap()
        .recovery_delay(),
        RecoveryDelay::After(MAX_DELAY_BOUND_SECONDS)
    );
    assert_eq!(
        change_of(
            None,
            None,
            Some(RecoveryDelay::After(MAX_DELAY_BOUND_SECONDS + 1))
        ),
        Err(AccountDefinitionError::Delays(
            AccountDelaysError::RecoveryDelayTooLong {
                recovery_delay_seconds: MAX_DELAY_BOUND_SECONDS + 1
            }
        ))
    );
    // The owner delay to the ceiling, with the recovery delay out of its way.
    assert_eq!(
        change_of(
            None,
            Some(MAX_DELAY_BOUND_SECONDS),
            Some(RecoveryDelay::Never)
        )
        .unwrap()
        .owner_delay_seconds(),
        MAX_DELAY_BOUND_SECONDS
    );
    assert_eq!(
        change_of(
            None,
            Some(MAX_DELAY_BOUND_SECONDS + 1),
            Some(RecoveryDelay::Never)
        ),
        Err(AccountDefinitionError::Delays(
            AccountDelaysError::OwnerDelayTooLong {
                owner_delay_seconds: MAX_DELAY_BOUND_SECONDS + 1
            }
        ))
    );
    // The keys come before the delays in the fields' order, so a change that breaks both
    // gets the keys' error.
    assert_eq!(
        guarded().with_change(&DefinitionChange {
            threshold: Some(3),
            transfer_delay_seconds: Some(91),
            ..DefinitionChange::default()
        }),
        Err(AccountDefinitionError::ThresholdOutOfRange {
            threshold: 3,
            num_keys: 2
        })
    );
}

/// Delays within the rules: transfer at most owner, owner at most the ceiling, and the
/// recovery delay never or from the owner delay to the ceiling.
fn arb_delays() -> impl Strategy<Value = AccountDelays> {
    (0..=MAX_DELAY_BOUND_SECONDS)
        .prop_flat_map(|owner_delay_seconds| {
            (
                0..=owner_delay_seconds,
                Just(owner_delay_seconds),
                prop_oneof![
                    Just(RecoveryDelay::Never),
                    (owner_delay_seconds..=MAX_DELAY_BOUND_SECONDS).prop_map(RecoveryDelay::After),
                ],
            )
        })
        .prop_map(
            |(transfer_delay_seconds, owner_delay_seconds, recovery_delay)| {
                AccountDelays::new(transfer_delay_seconds, owner_delay_seconds, recovery_delay)
                    .expect("built within the rules")
            },
        )
}

fn arb_definition() -> impl Strategy<Value = AccountDefinition> {
    (
        prop::collection::btree_set(1..=8u8, 1..=MAX_KEYS),
        prop::collection::btree_set(any::<u8>(), 0..=MAX_WATCHTOWERS),
        prop::option::of(any::<u8>()),
        arb_delays(),
        any::<u8>(),
    )
        .prop_map(
            |(key_seeds, watchtower_seeds, guardian_seed, delays, threshold_pick)| {
                let keys = sorted_key_hashes(&key_seeds.into_iter().collect::<Vec<_>>());
                let num_keys = u8::try_from(keys.len()).expect("small");
                // Only an account with a guardian has a recovery delay.
                let delays = if guardian_seed.is_some() {
                    delays
                } else {
                    AccountDelays::new(
                        delays.transfer_delay_seconds(),
                        delays.owner_delay_seconds(),
                        RecoveryDelay::Never,
                    )
                    .expect("the same delays without the recovery delay")
                };
                AccountDefinition::new(
                    keys,
                    1 + threshold_pick % num_keys,
                    delays,
                    sorted_addresses(&watchtower_seeds.into_iter().collect::<Vec<_>>()),
                    guardian_seed.map(address),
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
            transfer_delay_seconds: Some(MAX_DELAY_BOUND_SECONDS - 1),
            owner_delay_seconds: Some(MAX_DELAY_BOUND_SECONDS),
            recovery_delay: Some(RecoveryDelay::Never),
            watchtowers: Some(bounded(vec![])),
            guardian: Some(None),
        })
        .expect("valid");
    assert_eq!(
        changed.key_hashes(),
        sorted_key_hashes(&[1, 2, 3]).as_slice()
    );
    assert_eq!(changed.threshold(), 3);
    assert_eq!(
        changed.transfer_delay_seconds(),
        MAX_DELAY_BOUND_SECONDS - 1
    );
    assert_eq!(changed.owner_delay_seconds(), MAX_DELAY_BOUND_SECONDS);
    assert_eq!(changed.recovery_delay(), RecoveryDelay::Never);
    assert!(changed.watchtowers().is_empty());
    assert_eq!(changed.guardian(), None);

    let custodian_set = before
        .with_change(&DefinitionChange {
            guardian: Some(Some(address(0xc2))),
            ..DefinitionChange::default()
        })
        .expect("valid");
    assert_eq!(custodian_set.guardian(), Some(address(0xc2)));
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
            watchtowers: Some(bounded(vec![address(2), address(1)])),
            ..DefinitionChange::default()
        }),
        Err(AccountDefinitionError::WatchtowersNotSorted)
    );
}

#[test]
fn a_change_holds_no_more_keys_or_watchtowers_than_a_definition() {
    let too_many_keys =
        sorted_key_hashes(&(1..=u8::try_from(MAX_KEYS + 1).expect("small")).collect::<Vec<_>>());
    assert_eq!(
        BoundedVec::<KeyHash, MAX_KEYS>::new(too_many_keys),
        Err(OverCapError {
            len: MAX_KEYS + 1,
            cap: MAX_KEYS
        })
    );
    let too_many_watchtowers = sorted_addresses(
        &(1..=u8::try_from(MAX_WATCHTOWERS + 1).expect("small")).collect::<Vec<_>>(),
    );
    assert_eq!(
        BoundedVec::<Address, MAX_WATCHTOWERS>::new(too_many_watchtowers),
        Err(OverCapError {
            len: MAX_WATCHTOWERS + 1,
            cap: MAX_WATCHTOWERS
        })
    );
}

#[test]
fn a_change_encodes_each_field_behind_a_presence_byte() {
    let change = DefinitionChange {
        key_hashes: None,
        threshold: Some(2),
        transfer_delay_seconds: None,
        owner_delay_seconds: None,
        recovery_delay: None,
        watchtowers: Some(bounded(sorted_addresses(&[0xa1]))),
        guardian: Some(Some(address(0xc1))),
    };
    let mut expected = vec![0, 1, 2, 0, 0, 0, 1];
    expected.extend(1u32.to_le_bytes());
    expected.extend([0xa1; 32]);
    expected.push(2);
    expected.extend([0xc1; 32]);
    assert_eq!(change.encode(), expected);
    assert_eq!(change.encoded_len(), expected.len());
    assert_eq!(decode_exact::<DefinitionChange>(&expected), Ok(change));

    assert_eq!(DefinitionChange::default().encode(), vec![0; 7]);
    let cleared = DefinitionChange {
        guardian: Some(None),
        ..DefinitionChange::default()
    };
    assert_eq!(cleared.encode(), vec![0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        decode_exact::<DefinitionChange>(&[0, 0, 0, 0, 0, 0, 1]),
        Ok(cleared)
    );

    // The three delays, each behind its presence byte, the recovery delay with its own tag.
    let delays_changed = DefinitionChange {
        transfer_delay_seconds: Some(3),
        owner_delay_seconds: Some(4),
        recovery_delay: Some(RecoveryDelay::After(5)),
        ..DefinitionChange::default()
    };
    let mut expected = vec![0, 0, 1];
    expected.extend(3u64.to_le_bytes());
    expected.push(1);
    expected.extend(4u64.to_le_bytes());
    expected.extend([1, 1]);
    expected.extend(5u64.to_le_bytes());
    expected.extend([0, 0]);
    assert_eq!(delays_changed.encode(), expected);
    assert_eq!(delays_changed.encoded_len(), expected.len());
    assert_eq!(
        decode_exact::<DefinitionChange>(&expected),
        Ok(delays_changed)
    );
    let recovery_removed = DefinitionChange {
        recovery_delay: Some(RecoveryDelay::Never),
        ..DefinitionChange::default()
    };
    assert_eq!(recovery_removed.encode(), vec![0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(
        decode_exact::<DefinitionChange>(&[0, 0, 0, 0, 1, 0, 0, 0]),
        Ok(recovery_removed)
    );

    let fullest = DefinitionChange {
        key_hashes: Some(bounded(sorted_key_hashes(
            &(1..=u8::try_from(MAX_KEYS).expect("small")).collect::<Vec<_>>(),
        ))),
        threshold: Some(1),
        transfer_delay_seconds: Some(0),
        owner_delay_seconds: Some(0),
        recovery_delay: Some(RecoveryDelay::After(0)),
        watchtowers: Some(bounded(sorted_addresses(
            &(1..=u8::try_from(MAX_WATCHTOWERS).expect("small")).collect::<Vec<_>>(),
        ))),
        guardian: Some(Some(address(0xc1))),
    };
    assert_eq!(fullest.encode().len(), MAX_DEFINITION_CHANGE_BYTES);

    for (bytes, type_name) in [
        (vec![2u8], "DefinitionChange.key_hashes"),
        (vec![0, 2], "DefinitionChange.threshold"),
        (vec![0, 0, 2], "DefinitionChange.transfer_delay_seconds"),
        (vec![0, 0, 0, 2], "DefinitionChange.owner_delay_seconds"),
        (vec![0, 0, 0, 0, 2], "DefinitionChange.recovery_delay"),
        (vec![0, 0, 0, 0, 1, 2], "RecoveryDelay"),
        (vec![0, 0, 0, 0, 0, 2], "DefinitionChange.watchtowers"),
        (vec![0, 0, 0, 0, 0, 0, 3], "DefinitionChange.guardian"),
    ] {
        assert_eq!(
            decode_exact::<DefinitionChange>(&bytes),
            Err(DecodeError::UnknownTag {
                type_name,
                tag: bytes[bytes.len() - 1]
            })
        );
    }
    assert_eq!(
        decode_exact::<DefinitionChange>(&[0, 0, 0, 0, 0, 0]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
    assert_eq!(
        decode_exact::<DefinitionChange>(&[0, 0, 0, 0, 0, 0, 0, 0]),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

fn arb_change() -> impl Strategy<Value = DefinitionChange> {
    (
        prop::option::of(prop::collection::btree_set(1..=8u8, 1..=MAX_KEYS)),
        prop::option::of(1..=u8::try_from(MAX_KEYS).expect("small")),
        (
            prop::option::of(prop_oneof![Just(0u64), 1..=MAX_DELAY_BOUND_SECONDS]),
            prop::option::of(prop_oneof![Just(0u64), 1..=MAX_DELAY_BOUND_SECONDS]),
            proptest::option::of(prop_oneof![
                Just(RecoveryDelay::Never),
                any::<u64>().prop_map(RecoveryDelay::After),
            ]),
        ),
        prop::option::of(prop::collection::btree_set(
            any::<u8>(),
            0..=MAX_WATCHTOWERS,
        )),
        prop::option::of(prop::option::of(any::<u8>())),
    )
        .prop_map(
            |(
                keys,
                threshold,
                (transfer_delay_seconds, owner_delay_seconds, recovery_delay),
                watchtowers,
                custody,
            )| DefinitionChange {
                key_hashes: keys.map(|seeds| {
                    bounded(sorted_key_hashes(&seeds.into_iter().collect::<Vec<_>>()))
                }),
                threshold,
                transfer_delay_seconds,
                owner_delay_seconds,
                recovery_delay,
                watchtowers: watchtowers
                    .map(|seeds| bounded(sorted_addresses(&seeds.into_iter().collect::<Vec<_>>()))),
                guardian: custody.map(|seed| seed.map(address)),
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
            transfer_delay_seconds: Some(definition.transfer_delay_seconds()),
            owner_delay_seconds: Some(definition.owner_delay_seconds()),
            recovery_delay: Some(definition.recovery_delay()),
            watchtowers: Some(bounded(definition.watchtowers().to_vec())),
            guardian: Some(definition.guardian()),
        };
        prop_assert_eq!(changed.with_change(&back), Ok(definition));
    }
}
