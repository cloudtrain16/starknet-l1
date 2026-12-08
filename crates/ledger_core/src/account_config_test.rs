use proptest::prelude::*;

use crate::account_config::AccountConfig;
use crate::account_definition::{AccountDefinition, DefinitionChange, MAX_KEYS, MAX_WATCHTOWERS};
use crate::account_delays::{AccountDelays, RecoveryDelay};
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::encoding::{DecodeError, Encode, decode_exact};
use crate::hash::{DIGEST_LEN, Digest};
use crate::pending_change::PendingChange;
use crate::signer_set::SignerSet;
use crate::transaction::{Address, KeyHash};

fn address(byte: u8) -> Address {
    Address(Digest([byte; DIGEST_LEN]))
}

fn key_hash(byte: u8) -> KeyHash {
    KeyHash(Digest([byte; DIGEST_LEN]))
}

/// Two keys at threshold 2, a delay, a watchtower and a guardian.
fn guarded() -> AccountDefinition {
    AccountDefinition::new(
        vec![key_hash(1), key_hash(2)],
        2,
        AccountDelays::without_recovery(3_600).unwrap(),
        vec![address(0xa1)],
        Some(address(0xc1)),
    )
    .unwrap()
}

fn threshold_change() -> PendingChange {
    PendingChange {
        change: DefinitionChange {
            threshold: Some(1),
            ..DefinitionChange::default()
        },
        signer_set: SignerSet::Both,
        requested_at: 1_700_000_000,
    }
}

#[test]
fn test_a_new_config_row_has_nothing_canceled_and_nothing_pending() {
    let config = AccountConfig::new(guarded());
    assert_eq!(config.definition, guarded());
    assert_eq!(config.cancel_count, 0);
    assert_eq!(config.pending_change, None);
}

#[test]
fn test_a_config_row_with_no_pending_change_is_its_definition_the_count_and_a_zero_byte() {
    let config = AccountConfig {
        cancel_count: 5,
        ..AccountConfig::new(guarded())
    };
    let mut expected = guarded().encode();
    expected.extend_from_slice(&5_u64.to_le_bytes());
    expected.push(0);
    let bytes = config.encode();
    assert_eq!(bytes, expected);
    assert_eq!(decode_exact::<AccountConfig>(&bytes), Ok(config));
}

#[test]
fn test_a_pending_change_follows_a_one_byte() {
    let config = AccountConfig {
        definition: guarded(),
        cancel_count: u64::MAX,
        pending_change: Some(threshold_change()),
    };
    let mut expected = guarded().encode();
    expected.extend_from_slice(&u64::MAX.to_le_bytes());
    expected.push(1);
    expected.extend_from_slice(&threshold_change().encode());
    let bytes = config.encode();
    assert_eq!(bytes, expected);
    assert_eq!(decode_exact::<AccountConfig>(&bytes), Ok(config));
}

#[test]
fn test_a_pending_change_byte_that_is_neither_none_nor_some_is_rejected() {
    let mut bytes = AccountConfig::new(guarded()).encode();
    let tag_at = bytes.len() - 1;
    for tag in [2, u8::MAX] {
        bytes[tag_at] = tag;
        assert_eq!(
            decode_exact::<AccountConfig>(&bytes),
            Err(DecodeError::UnknownTag {
                type_name: "AccountConfig.pending_change",
                tag
            })
        );
    }
}

#[test]
fn test_a_row_marked_pending_with_no_change_is_rejected() {
    let mut bytes = AccountConfig::new(guarded()).encode();
    let tag_at = bytes.len() - 1;
    bytes[tag_at] = 1;
    assert_eq!(
        decode_exact::<AccountConfig>(&bytes),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
}

#[test]
fn test_a_truncated_or_padded_config_row_is_rejected() {
    let bytes = AccountConfig {
        pending_change: Some(threshold_change()),
        ..AccountConfig::new(guarded())
    }
    .encode();
    for len in 0..bytes.len() {
        assert!(
            matches!(
                decode_exact::<AccountConfig>(&bytes[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes did not fail as truncated"
        );
    }
    let mut padded = bytes;
    padded.push(0);
    assert_eq!(
        decode_exact::<AccountConfig>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

fn arbitrary_definition() -> impl Strategy<Value = AccountDefinition> {
    (
        proptest::collection::btree_set(any::<u8>(), 1..=MAX_KEYS),
        proptest::collection::btree_set(any::<u8>(), 0..=MAX_WATCHTOWERS),
        proptest::option::of(any::<u8>()),
        0..=MAX_DELAY_BOUND_SECONDS,
        any::<proptest::sample::Index>(),
    )
        .prop_map(|(keys, watchtowers, guardian, delay_seconds, threshold)| {
            let key_hashes: Vec<KeyHash> = keys.into_iter().map(key_hash).collect();
            // Any threshold from one key to all of them.
            let threshold = u8::try_from(1 + threshold.index(key_hashes.len())).unwrap();
            AccountDefinition::new(
                key_hashes,
                threshold,
                AccountDelays::without_recovery(delay_seconds).unwrap(),
                watchtowers.into_iter().map(address).collect(),
                guardian.map(address),
            )
            .unwrap()
        })
}

fn arbitrary_pending_change() -> impl Strategy<Value = PendingChange> {
    (
        proptest::option::of(any::<u8>()),
        (
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(prop_oneof![
                Just(RecoveryDelay::Never),
                any::<u64>().prop_map(RecoveryDelay::After),
            ]),
        ),
        proptest::option::of(proptest::option::of(any::<u8>())),
        proptest::sample::select(SignerSet::ALL.to_vec()),
        any::<u64>(),
    )
        .prop_map(
            |(
                threshold,
                (transfer_delay_seconds, owner_delay_seconds, recovery_delay),
                guardian,
                signer_set,
                requested_at,
            )| PendingChange {
                change: DefinitionChange {
                    threshold,
                    transfer_delay_seconds,
                    owner_delay_seconds,
                    recovery_delay,
                    guardian: guardian.map(|guardian| guardian.map(address)),
                    ..DefinitionChange::default()
                },
                signer_set,
                requested_at,
            },
        )
}

fn arbitrary_config() -> impl Strategy<Value = AccountConfig> {
    (
        arbitrary_definition(),
        any::<u64>(),
        proptest::option::of(arbitrary_pending_change()),
    )
        .prop_map(|(definition, cancel_count, pending_change)| AccountConfig {
            definition,
            cancel_count,
            pending_change,
        })
}

proptest! {
    #[test]
    fn test_every_config_row_round_trips(config in arbitrary_config()) {
        prop_assert_eq!(decode_exact::<AccountConfig>(&config.encode()), Ok(config));
    }

    /// No two byte strings are one config row: bytes that decode are the encoding of what
    /// they decode to.
    #[test]
    fn test_bytes_that_decode_as_a_config_row_are_its_encoding(
        config in arbitrary_config(),
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = config.encode();
        let position = position.index(bytes.len());
        bytes[position] = byte;
        if let Ok(decoded) = decode_exact::<AccountConfig>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }
}
