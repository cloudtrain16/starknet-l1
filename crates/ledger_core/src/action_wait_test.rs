use proptest::prelude::*;

use super::*;
use crate::account_delays::AccountDelays;
use crate::alert_delays::NUM_ALERT_LEVELS;
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::delayed_slots::{DelayedSlot, TakeSlotError};
use crate::hash::{DIGEST_LEN, Digest};
use crate::transaction::KeyHash;

const HOUR: u64 = 60 * 60;
/// The delays of the requirements: 24 hours, 48 hours and 7 days.
const DELAYS: [u64; NUM_ALERT_LEVELS] = [0, 24 * HOUR, 48 * HOUR, 168 * HOUR];
/// The time of the request in the cases below.
const REQUESTED_AT: u64 = 1_800_000_000;

fn alert_delays() -> AlertDelays {
    AlertDelays::new(DELAYS).unwrap()
}

/// A definition with one key and no watchtowers or guardian, whose delay is `delay_seconds`.
fn definition(delay_seconds: u64) -> AccountDefinition {
    AccountDefinition::new(
        vec![KeyHash(Digest([1; DIGEST_LEN]))],
        1,
        AccountDelays::without_recovery(delay_seconds).unwrap(),
        Vec::new(),
        None,
    )
    .unwrap()
}

fn time(seconds: u64) -> NonZeroU64 {
    NonZeroU64::new(seconds).expect("the tests use times above zero")
}

fn any_level() -> impl Strategy<Value = AlertLevel> {
    prop::sample::select(AlertLevel::ALL.to_vec())
}

/// A delay a definition may hold: none, or one up to the longest.
fn any_delay_seconds() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), 1..=MAX_DELAY_BOUND_SECONDS]
}

/// The release point, in hours after the request, of a transfer of an account with a delay of
/// 48 hours whose watchtowers are at `watchtower_levels` when the release executes.
fn release_hours(signed_with_custodian: bool, watchtower_levels: &[AlertLevel]) -> u64 {
    let alert_delay_seconds =
        alert_delays().longest_delay_seconds(watchtower_levels.iter().copied());
    let wait_seconds = action_wait_seconds(
        &definition(48 * HOUR),
        signed_with_custodian,
        alert_delay_seconds,
    );
    let release_point = release_point(time(REQUESTED_AT), wait_seconds).unwrap();
    assert_eq!((release_point - REQUESTED_AT) % HOUR, 0);
    (release_point - REQUESTED_AT) / HOUR
}

/// The six cases of the node storage layout design ("The alert rule in six cases"): an account
/// with a delay of 48 hours, where level 1 is 24 hours and level 3 is 168.
#[test]
fn the_six_alert_cases_have_their_release_points() {
    // No listed watchtower is above level 0 at the release.
    assert_eq!(release_hours(false, &[AlertLevel::None]), 48);
    assert_eq!(release_hours(false, &[]), 48);
    // Level 1 is up: the account's delay is the longer.
    assert_eq!(release_hours(false, &[AlertLevel::Low]), 48);
    // Level 3 is up.
    assert_eq!(release_hours(false, &[AlertLevel::High]), 168);
    // Level 3 is raised at hour 47: the levels are read at the release, so it is the case
    // above, counted from the request and not from the raise.
    assert_eq!(
        release_hours(false, &[AlertLevel::None, AlertLevel::High]),
        168
    );
    // Level 3 was up and a lowering to level 1 took effect at hour 100: the release point
    // falls back to hour 48, which has passed.
    assert_eq!(release_hours(false, &[AlertLevel::Low]), 48);
    // The guardian signed the request, and level 1 is up.
    assert_eq!(release_hours(true, &[AlertLevel::Low]), 24);
    // With no alert, such an action executes at once.
    assert_eq!(release_hours(true, &[AlertLevel::None]), 0);
}

#[test]
fn the_own_delay_is_the_accounts_unless_the_custodian_signed() {
    assert_eq!(own_delay_seconds(&definition(90), false), 90);
    assert_eq!(own_delay_seconds(&definition(90), true), 0);
    assert_eq!(own_delay_seconds(&definition(0), false), 0);
    assert_eq!(own_delay_seconds(&definition(0), true), 0);
}

#[test]
fn an_action_waits_the_longer_delay_and_not_the_sum() {
    assert_eq!(action_wait_seconds(&definition(100), false, 70), 100);
    assert_eq!(action_wait_seconds(&definition(100), false, 250), 250);
    assert_eq!(action_wait_seconds(&definition(100), false, 100), 100);
    // An alert holds an action the guardian signed, which has no delay of its own.
    assert_eq!(action_wait_seconds(&definition(100), true, 70), 70);
    // With neither delay the action executes at once.
    assert_eq!(action_wait_seconds(&definition(0), false, 0), 0);
    assert_eq!(action_wait_seconds(&definition(100), true, 0), 0);
}

#[test]
fn a_canceled_slot_waits_as_if_the_accounts_keys_alone_had_requested() {
    assert_eq!(canceled_slot_wait_seconds(&definition(100), 0), 100);
    assert_eq!(canceled_slot_wait_seconds(&definition(100), 70), 100);
    assert_eq!(canceled_slot_wait_seconds(&definition(100), 250), 250);
    assert_eq!(canceled_slot_wait_seconds(&definition(0), 250), 250);
    assert_eq!(canceled_slot_wait_seconds(&definition(0), 0), 0);
}

#[test]
fn a_lowering_waits_the_delay_of_the_current_level() {
    let alert_delays = alert_delays();
    assert_eq!(
        lowering_wait_seconds(&alert_delays, AlertLevel::High),
        604_800
    );
    assert_eq!(
        lowering_wait_seconds(&alert_delays, AlertLevel::Medium),
        172_800
    );
    assert_eq!(
        lowering_wait_seconds(&alert_delays, AlertLevel::Low),
        86_400
    );
    assert_eq!(lowering_wait_seconds(&alert_delays, AlertLevel::None), 0);
}

/// A sum past the last time is no release point, and not a time that never comes: the request
/// that would have it is invalid.
#[test]
fn a_release_point_that_does_not_fit_is_none() {
    assert_eq!(release_point(time(u64::MAX), 1), None);
    assert_eq!(release_point(time(2), u64::MAX - 1), None);
    // The last time that fits is still a release point.
    assert_eq!(release_point(time(1), u64::MAX - 1), Some(u64::MAX));
}

proptest! {
    #[test]
    fn the_wait_is_the_longer_of_the_two_delays(
        delay_seconds in any_delay_seconds(),
        signed_with_custodian in any::<bool>(),
        watchtower_levels in prop::collection::vec(any_level(), 0..9),
    ) {
        let definition = definition(delay_seconds);
        let alert_delay_seconds = alert_delays().longest_delay_seconds(watchtower_levels);
        let own_delay_seconds = if signed_with_custodian { 0 } else { delay_seconds };
        let wait_seconds =
            action_wait_seconds(&definition, signed_with_custodian, alert_delay_seconds);
        prop_assert_eq!(wait_seconds, own_delay_seconds.max(alert_delay_seconds));
        // The bound of the storage design: no action waits longer than the longer of its own
        // delay and the delay of the highest level, whatever a watchtower does.
        let longest_wait_seconds = longest_action_wait_seconds(&definition, &alert_delays());
        prop_assert_eq!(longest_wait_seconds, delay_seconds.max(DELAYS[NUM_ALERT_LEVELS - 1]));
        prop_assert!(wait_seconds <= longest_wait_seconds);
        // The guardian's signature never lengthens a wait, and never shortens the
        // time a canceled slot stays taken.
        prop_assert!(wait_seconds <= action_wait_seconds(&definition, false, alert_delay_seconds));
        prop_assert_eq!(
            canceled_slot_wait_seconds(&definition, alert_delay_seconds),
            delay_seconds.max(alert_delay_seconds)
        );
    }

    #[test]
    fn the_release_point_is_the_sum_when_it_fits(
        requested_at in 1u64..=u64::MAX,
        wait_seconds in any::<u64>(),
    ) {
        let sum = u128::from(requested_at) + u128::from(wait_seconds);
        prop_assert_eq!(
            release_point(time(requested_at), wait_seconds).map(u128::from),
            Some(sum).filter(|sum| *sum <= u128::from(u64::MAX))
        );
    }

    /// A release and a canceled slot ask the same question of a request's time: the two must
    /// agree at every second and at the ends. Where the sum does not fit, the slot reports it
    /// rather than answer.
    #[test]
    fn a_canceled_slot_is_free_exactly_from_its_actions_release_point(
        requested_at in prop_oneof![1u64..10_000, (u64::MAX - 10_000)..=u64::MAX],
        wait_seconds in prop_oneof![0u64..10_000, (u64::MAX - 10_000)..=u64::MAX],
        now in prop_oneof![0u64..20_000, (u64::MAX - 10_000)..=u64::MAX],
    ) {
        let slot = DelayedSlot::Canceled { requested_at: time(requested_at) };
        let expected = release_point(time(requested_at), wait_seconds)
            .map(|release_point| now >= release_point)
            .ok_or(TakeSlotError::FreeTimeOverflow);
        prop_assert_eq!(slot.is_free(now, wait_seconds), expected);
    }
}
