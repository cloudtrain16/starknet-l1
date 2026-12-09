use proptest::prelude::*;

use crate::account::AccountRecord;
use crate::account_config::{AccountConfig, ConfigInForce, ConfigRowError, PendingNotDue};
use crate::account_definition::{
    AccountDefinition, AccountDefinitionError, DefinitionChange, MAX_KEYS, MAX_WATCHTOWERS,
};
use crate::account_delays::{AccountDelays, RecoveryDelay};
use crate::active_alert::AlertRecordError;
use crate::alert_delays::AlertDelays;
use crate::delay_bounds::{DelayBounds, MAX_DELAY_BOUND_SECONDS};
use crate::delay_params::{DelayParams, TipCaps};
use crate::encoding::{DecodeError, Encode, decode_exact};
use crate::gas::BLOCK_GAS_LIMIT;
use crate::hash::{DIGEST_LEN, Digest};
use crate::pending_change::PendingChange;
use crate::signer_set::SignerSet;
use crate::time_grid::DueTimeOverflow;
use crate::transaction::{Address, Amount, KeyHash};
use crate::transaction_kinds::AlertLevel;
use crate::watchtower_whitelist::WatchtowerWhitelist;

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
    assert_eq!(config.stored_definition_for_display(), &guarded());
    assert_eq!(config.cancel_count(), 0);
    assert_eq!(config.pending_change(), None);
    assert_eq!(config, AccountConfig::from_parts(guarded(), 0, None));
}

#[test]
fn test_a_config_row_with_no_pending_change_is_its_definition_the_count_and_a_zero_byte() {
    let config = AccountConfig::from_parts(guarded(), 5, None);
    let mut expected = guarded().encode();
    expected.extend_from_slice(&5_u64.to_le_bytes());
    expected.push(0);
    let bytes = config.encode();
    assert_eq!(bytes, expected);
    assert_eq!(decode_exact::<AccountConfig>(&bytes), Ok(config));
}

#[test]
fn test_a_pending_change_follows_a_one_byte() {
    let config = AccountConfig::from_parts(guarded(), u64::MAX, Some(threshold_change()));
    assert_eq!(config.cancel_count(), u64::MAX);
    assert_eq!(config.pending_change(), Some(&threshold_change()));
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
    let bytes = AccountConfig::from_parts(guarded(), 0, Some(threshold_change())).encode();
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
        .prop_map(|(definition, cancel_count, pending_change)| {
            AccountConfig::from_parts(definition, cancel_count, pending_change)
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

// The config in force (design 3.6).

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// The grid of the network of these tests, in seconds.
const GRID: u64 = 60;
/// The steps of its alerts: a day, two days and a week.
const STEPS: [u64; 3] = [DAY, 2 * DAY, 7 * DAY];
/// When the pending change of these tests was requested: 30 seconds into a grid cell.
const REQUESTED_AT: u64 = 1_700_000_010;
/// When that change is due if the owner and the guardian signed it: two hours later, rounded
/// up to the grid.
const DUE_OF_BOTH: u64 = 1_700_007_240;
/// When it is due if the owner signed it alone: a day later, rounded up to the grid.
const DUE_OF_OWNER: u64 = 1_700_086_440;
const WATCHTOWER: Address = Address(Digest([0xa1; DIGEST_LEN]));
const OTHER_WATCHTOWER: Address = Address(Digest([0xa2; DIGEST_LEN]));

/// A network whose transfer delays are 2 hours to 7 days, with the steps [`STEPS`].
fn params() -> DelayParams {
    DelayParams::new(
        16,
        DelayBounds::new(2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, GRID).unwrap(),
        AlertDelays::new(&STEPS).unwrap(),
        WatchtowerWhitelist::EMPTY,
        TipCaps {
            max_config_change_tip: Amount(0),
            max_alert_tip: Amount(0),
        },
        BLOCK_GAS_LIMIT,
    )
    .unwrap()
}

/// Two keys at threshold 2, a transfer delay of two hours, an owner delay of a day, a
/// recovery delay of two days, two watchtowers and a guardian.
fn stored() -> AccountDefinition {
    AccountDefinition::new(
        vec![key_hash(1), key_hash(2)],
        2,
        AccountDelays::new(2 * HOUR, DAY, RecoveryDelay::After(2 * DAY)).unwrap(),
        vec![WATCHTOWER, OTHER_WATCHTOWER],
        Some(address(0xc1)),
    )
    .unwrap()
}

/// The stored config with the threshold at 1: what [`threshold_to_one`] gives.
fn changed() -> AccountDefinition {
    AccountDefinition::new(
        vec![key_hash(1), key_hash(2)],
        1,
        AccountDelays::new(2 * HOUR, DAY, RecoveryDelay::After(2 * DAY)).unwrap(),
        vec![WATCHTOWER, OTHER_WATCHTOWER],
        Some(address(0xc1)),
    )
    .unwrap()
}

fn threshold_to_one() -> DefinitionChange {
    DefinitionChange {
        threshold: Some(1),
        ..DefinitionChange::default()
    }
}

/// The row of [`stored`] with [`threshold_to_one`] pending, signed by `signer_set` at
/// [`REQUESTED_AT`], and a cancel count of 4.
fn row(signer_set: SignerSet) -> AccountConfig {
    AccountConfig::from_parts(
        stored(),
        4,
        Some(PendingChange {
            change: threshold_to_one(),
            signer_set,
            requested_at: REQUESTED_AT,
        }),
    )
}

/// The record of a watchtower whose last alert was raised at `alert_raised_at`.
fn alerting(alert_level: AlertLevel, alert_raised_at: u64) -> AccountRecord {
    AccountRecord {
        alert_level,
        alert_raised_at,
        ..AccountRecord::default()
    }
}

/// For a read that must look at no record.
fn no_record_is_read(address: Address) -> AccountRecord {
    panic!("the record of {address} was read")
}

fn not_due(signer_set: SignerSet, own_due_time: u64) -> ConfigInForce {
    ConfigInForce {
        definition: stored(),
        cancel_count: 4,
        pending_change: Some(PendingNotDue {
            signer_set,
            own_due_time,
            spacing_end: DUE_OF_BOTH,
        }),
    }
}

fn due() -> ConfigInForce {
    ConfigInForce {
        definition: changed(),
        cancel_count: 4,
        pending_change: None,
    }
}

#[test]
fn test_a_row_with_an_empty_slot_has_its_stored_config_in_force() {
    let config = AccountConfig::from_parts(stored(), 4, None);
    for timestamp in [0, REQUESTED_AT, u64::MAX] {
        assert_eq!(
            config.in_force(timestamp, &params(), no_record_is_read),
            Ok(ConfigInForce {
                definition: stored(),
                cancel_count: 4,
                pending_change: None,
            })
        );
    }
}

#[test]
fn test_a_pending_change_is_in_force_from_the_block_stamped_at_its_due_time() {
    let quiet = |_| AccountRecord::default();
    // Signed by both, it waits the transfer delay: not due a second before, due at the time.
    let of_both = row(SignerSet::Both);
    assert_eq!(
        of_both.in_force(REQUESTED_AT, &params(), no_record_is_read),
        Ok(not_due(SignerSet::Both, DUE_OF_BOTH))
    );
    assert_eq!(
        of_both.in_force(DUE_OF_BOTH - 1, &params(), no_record_is_read),
        Ok(not_due(SignerSet::Both, DUE_OF_BOTH))
    );
    assert_eq!(of_both.in_force(DUE_OF_BOTH, &params(), quiet), Ok(due()));
    assert_eq!(of_both.in_force(u64::MAX, &params(), quiet), Ok(due()));
    // Signed by the owner alone, it waits the owner delay.
    let of_owner = row(SignerSet::Owner);
    assert_eq!(
        of_owner.in_force(DUE_OF_BOTH, &params(), no_record_is_read),
        Ok(not_due(SignerSet::Owner, DUE_OF_OWNER))
    );
    assert_eq!(
        of_owner.in_force(DUE_OF_OWNER - 1, &params(), no_record_is_read),
        Ok(not_due(SignerSet::Owner, DUE_OF_OWNER))
    );
    assert_eq!(of_owner.in_force(DUE_OF_OWNER, &params(), quiet), Ok(due()));
    // Signed by the guardian alone, it waits the recovery delay: two days, rounded up.
    let of_guardian = row(SignerSet::Guardian);
    let due_of_guardian = 1_700_172_840;
    assert_eq!(
        of_guardian.in_force(due_of_guardian - 1, &params(), no_record_is_read),
        Ok(not_due(SignerSet::Guardian, due_of_guardian))
    );
    assert_eq!(
        of_guardian.in_force(due_of_guardian, &params(), quiet),
        Ok(due())
    );
    // The row is the same whatever is in force: reading writes nothing.
    assert_eq!(of_both, row(SignerSet::Both));
}

#[test]
fn test_a_change_with_no_delay_is_in_force_in_the_block_that_requests_it() {
    let no_delay = AccountDefinition::single_key(key_hash(1));
    let config = AccountConfig::from_parts(
        no_delay.clone(),
        0,
        Some(PendingChange {
            change: DefinitionChange {
                transfer_delay_seconds: Some(HOUR),
                owner_delay_seconds: Some(HOUR),
                ..DefinitionChange::default()
            },
            signer_set: SignerSet::Owner,
            requested_at: REQUESTED_AT,
        }),
    );
    let in_force = config
        .in_force(REQUESTED_AT, &params(), no_record_is_read)
        .unwrap();
    assert_eq!(in_force.definition.transfer_delay_seconds(), HOUR);
    assert_eq!(in_force.pending_change, None);
}

#[test]
fn test_an_alert_raised_before_the_due_time_holds_the_change_until_it_expires() {
    let config = row(SignerSet::Both);
    // A low alert raised a second before the due time expires a day after it was raised,
    // rounded up to the grid.
    let raised_at = DUE_OF_BOTH - 1;
    let expires_at = DUE_OF_BOTH + DAY;
    let records = |watchtower: Address| {
        if watchtower == OTHER_WATCHTOWER {
            alerting(AlertLevel::Low, raised_at)
        } else {
            AccountRecord::default()
        }
    };
    assert_eq!(
        config.in_force(DUE_OF_BOTH, &params(), records),
        Ok(not_due(SignerSet::Both, DUE_OF_BOTH))
    );
    assert_eq!(
        config.in_force(expires_at - 1, &params(), records),
        Ok(not_due(SignerSet::Both, DUE_OF_BOTH))
    );
    // In the block stamped at the expiry the alert is not active, and the change is due.
    assert_eq!(config.in_force(expires_at, &params(), records), Ok(due()));
}

#[test]
fn test_an_alert_raised_at_the_due_time_or_later_holds_nothing() {
    let config = row(SignerSet::Both);
    for raised_at in [DUE_OF_BOTH, DUE_OF_BOTH + 1] {
        let records = |_| alerting(AlertLevel::High, raised_at);
        assert_eq!(
            config.in_force(raised_at, &params(), records),
            Ok(due()),
            "raised at {raised_at}"
        );
    }
}

#[test]
fn test_only_the_watchtowers_of_the_stored_config_hold_a_change() {
    // The pending change names a new watchtower, which is alerting, in place of the stored
    // ones, which are not: it is no watchtower of the account until the change is in force.
    let new_watchtower = address(0xa9);
    let config = AccountConfig::from_parts(
        stored(),
        4,
        Some(PendingChange {
            change: DefinitionChange {
                watchtowers: Some(crate::encoding::BoundedVec::new(vec![new_watchtower]).unwrap()),
                ..DefinitionChange::default()
            },
            signer_set: SignerSet::Both,
            requested_at: REQUESTED_AT,
        }),
    );
    let mut addresses_read = Vec::new();
    let in_force = config
        .in_force(DUE_OF_BOTH, &params(), |watchtower| {
            addresses_read.push(watchtower);
            if watchtower == new_watchtower {
                alerting(AlertLevel::High, REQUESTED_AT)
            } else {
                AccountRecord::default()
            }
        })
        .unwrap();
    assert_eq!(addresses_read, [WATCHTOWER, OTHER_WATCHTOWER]);
    assert_eq!(in_force.definition.watchtowers(), [new_watchtower]);
    assert_eq!(in_force.pending_change, None);
}

#[test]
fn test_watchtower_records_are_read_only_while_an_alert_could_hold_the_change() {
    let config = row(SignerSet::Both);
    let read_window_seconds = 7 * DAY + GRID;
    // The last timestamp inside the window reads both watchtowers.
    let mut num_records_read = 0;
    assert_eq!(
        config.in_force(DUE_OF_BOTH + read_window_seconds - 1, &params(), |_| {
            num_records_read += 1;
            AccountRecord::default()
        }),
        Ok(due())
    );
    assert_eq!(num_records_read, 2);
    // The first one past it reads none: no alert raised before the due time is still active.
    assert_eq!(
        config.in_force(
            DUE_OF_BOTH + read_window_seconds,
            &params(),
            no_record_is_read
        ),
        Ok(due())
    );
    // The longest alert raised latest before the due time is the reason for the bound: a high
    // alert raised a second before it expires a week and less than a grid cell after it.
    let records = |_| alerting(AlertLevel::High, DUE_OF_BOTH - 1);
    let expires_at = DUE_OF_BOTH + 7 * DAY;
    assert!(expires_at < DUE_OF_BOTH + read_window_seconds);
    assert_eq!(
        config.in_force(expires_at - 1, &params(), records),
        Ok(not_due(SignerSet::Both, DUE_OF_BOTH))
    );
    assert_eq!(config.in_force(expires_at, &params(), records), Ok(due()));
}

#[test]
fn test_a_row_no_rule_writes_gives_a_typed_error() {
    // A guardian's change on a config with no recovery delay.
    let without_recovery = AccountConfig::from_parts(
        guarded(),
        0,
        Some(PendingChange {
            change: threshold_to_one(),
            signer_set: SignerSet::Guardian,
            requested_at: REQUESTED_AT,
        }),
    );
    assert_eq!(
        without_recovery.in_force(REQUESTED_AT, &params(), no_record_is_read),
        Err(ConfigRowError::GuardianChangeWithoutRecoveryDelay)
    );
    // A due time past the last timestamp.
    let requested_at = u64::MAX - 2 * HOUR + 1;
    let too_late = AccountConfig::from_parts(
        stored(),
        0,
        Some(PendingChange {
            change: threshold_to_one(),
            signer_set: SignerSet::Both,
            requested_at,
        }),
    );
    assert_eq!(
        too_late.in_force(u64::MAX, &params(), no_record_is_read),
        Err(ConfigRowError::OwnDueTimeOverflow(DueTimeOverflow {
            time: requested_at,
            delay_seconds: 2 * HOUR,
        }))
    );
    // A change that does not apply to the stored config: a threshold above its two keys.
    let does_not_apply = AccountConfig::from_parts(
        stored(),
        0,
        Some(PendingChange {
            change: DefinitionChange {
                threshold: Some(3),
                ..DefinitionChange::default()
            },
            signer_set: SignerSet::Both,
            requested_at: REQUESTED_AT,
        }),
    );
    assert_eq!(
        does_not_apply.in_force(DUE_OF_BOTH, &params(), |_| AccountRecord::default()),
        Err(ConfigRowError::ChangeDoesNotApply(
            AccountDefinitionError::ThresholdOutOfRange {
                threshold: 3,
                num_keys: 2,
            }
        ))
    );
    // A watchtower whose record is at a level that names no step of the network.
    let two_steps = DelayParams::new(
        16,
        *params().delay_bounds(),
        AlertDelays::new(&STEPS[..2]).unwrap(),
        WatchtowerWhitelist::EMPTY,
        params().tip_caps(),
        BLOCK_GAS_LIMIT,
    )
    .unwrap();
    assert_eq!(
        row(SignerSet::Both).in_force(DUE_OF_BOTH, &two_steps, |_| alerting(
            AlertLevel::High,
            REQUESTED_AT
        )),
        Err(ConfigRowError::WatchtowerAlert {
            watchtower: WATCHTOWER,
            error: AlertRecordError::LevelNamesNoStep {
                level: AlertLevel::High
            },
        })
    );
    // A change with no delay, read before its request, whose spacing end is past the last
    // timestamp.
    let requested_at = u64::MAX - HOUR;
    let no_spacing_end = AccountConfig::from_parts(
        AccountDefinition::single_key(key_hash(1)),
        0,
        Some(PendingChange {
            change: DefinitionChange::default(),
            signer_set: SignerSet::Owner,
            requested_at,
        }),
    );
    assert_eq!(
        no_spacing_end.in_force(requested_at - 1, &params(), no_record_is_read),
        Err(ConfigRowError::SpacingEndOverflow(DueTimeOverflow {
            time: requested_at,
            delay_seconds: 2 * HOUR,
        }))
    );
}

#[test]
fn test_a_change_request_folds_the_config_in_force_and_cancels_the_transfers() {
    let new_change = DefinitionChange {
        transfer_delay_seconds: Some(3 * HOUR),
        ..DefinitionChange::default()
    };
    // On a change that is due: the stored config becomes the config in force.
    assert_eq!(
        due().with_change_requested(new_change.clone(), SignerSet::Owner, DUE_OF_BOTH + 5),
        Some(AccountConfig::from_parts(
            changed(),
            5,
            Some(PendingChange {
                change: new_change.clone(),
                signer_set: SignerSet::Owner,
                requested_at: DUE_OF_BOTH + 5,
            })
        ))
    );
    // On a change that is not due: the stored config stays, and the slot is replaced.
    assert_eq!(
        not_due(SignerSet::Owner, DUE_OF_OWNER).with_change_requested(
            new_change.clone(),
            SignerSet::Both,
            DUE_OF_BOTH
        ),
        Some(AccountConfig::from_parts(
            stored(),
            5,
            Some(PendingChange {
                change: new_change.clone(),
                signer_set: SignerSet::Both,
                requested_at: DUE_OF_BOTH,
            })
        ))
    );
    // The largest count that can grow, and the first that cannot.
    let at_count = |cancel_count: u64| ConfigInForce {
        cancel_count,
        ..due()
    };
    assert_eq!(
        at_count(u64::MAX - 1)
            .with_change_requested(new_change.clone(), SignerSet::Both, 0)
            .map(|config| config.cancel_count()),
        Some(u64::MAX)
    );
    assert_eq!(
        at_count(u64::MAX).with_change_requested(new_change, SignerSet::Both, 0),
        None
    );
}

fn arbitrary_alert_record(latest_raised_at: u64) -> impl Strategy<Value = AccountRecord> {
    (
        proptest::sample::select(AlertLevel::ALL.to_vec()),
        0..=latest_raised_at,
    )
        .prop_map(|(alert_level, alert_raised_at)| alerting(alert_level, alert_raised_at))
}

proptest! {
    /// A config that is in force stays in force, whatever alerts the records hold: a change
    /// that is due at a timestamp is due at every later one.
    #[test]
    fn test_a_change_that_is_due_stays_due(
        signer_set in proptest::sample::select(SignerSet::ALL.to_vec()),
        seconds_after_request in 0..=20 * DAY,
        seconds_later in 0..=20 * DAY,
        records in proptest::collection::vec(arbitrary_alert_record(REQUESTED_AT + 20 * DAY), 2),
    ) {
        let config = row(signer_set);
        let record_of = |watchtower: Address| {
            records[usize::from(watchtower == OTHER_WATCHTOWER)].clone()
        };
        let earlier = REQUESTED_AT + seconds_after_request;
        let in_force_earlier = config.in_force(earlier, &params(), record_of).unwrap();
        let in_force_later =
            config.in_force(earlier + seconds_later, &params(), record_of).unwrap();
        if in_force_earlier.pending_change.is_none() {
            prop_assert_eq!(&in_force_later, &due());
        }
        // Whatever is in force is the stored config or the changed one, and the row's count.
        for in_force in [&in_force_earlier, &in_force_later] {
            let expected = if in_force.pending_change.is_none() { changed() } else { stored() };
            prop_assert_eq!(&in_force.definition, &expected);
            prop_assert_eq!(in_force.cancel_count, 4);
        }
    }

    /// The config in force is one for every timestamp of a grid cell, at or after the request
    /// and every alert the records hold: a producer that moves its timestamp inside the cell
    /// moves no config.
    #[test]
    fn test_the_config_in_force_is_one_within_a_grid_cell(
        signer_set in proptest::sample::select(SignerSet::ALL.to_vec()),
        num_cells_after_request in 1..=20 * DAY / GRID,
        seconds_into_cell in proptest::collection::vec(0..GRID, 2),
        records in proptest::collection::vec(arbitrary_alert_record(REQUESTED_AT + GRID), 2),
    ) {
        let config = row(signer_set);
        let record_of = |watchtower: Address| {
            records[usize::from(watchtower == OTHER_WATCHTOWER)].clone()
        };
        // The start of a cell after the one of the request and of every alert.
        let cell_start = (REQUESTED_AT / GRID + 1 + num_cells_after_request) * GRID;
        prop_assert_eq!(
            config.in_force(cell_start + seconds_into_cell[0], &params(), record_of),
            config.in_force(cell_start + seconds_into_cell[1], &params(), record_of)
        );
    }
}
