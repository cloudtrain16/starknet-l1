use proptest::prelude::*;

use super::*;
use crate::account_definition::{MAX_DELAY_SECONDS, MIN_DELAY_SECONDS};
use crate::alert_delays::NUM_ALERT_LEVELS;
use crate::delayed_slots::DelayedSlot;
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

/// A definition with one key and no guardians, whose delay is `delay_seconds`.
fn definition(delay_seconds: u64) -> AccountDefinition {
    AccountDefinition::new(
        vec![KeyHash(Digest([1; DIGEST_LEN]))],
        1,
        delay_seconds,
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

/// A delay a definition may hold: none, or one within the bounds.
fn any_delay_seconds() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), MIN_DELAY_SECONDS..=MAX_DELAY_SECONDS]
}

/// The release point, in hours after the request, of a transfer of an account with a delay of
/// 48 hours whose AI guardians are at `guardian_levels` when the release executes.
fn release_hours(signed_with_custodian: bool, guardian_levels: &[AlertLevel]) -> u64 {
    let alert_delay_seconds = alert_delays().longest_delay_seconds(guardian_levels.iter().copied());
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
    // No listed guardian is above level 0 at the release.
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
    let wait_seconds = action_wait_seconds(&definition(48 * HOUR), false, DELAYS[1]);
    assert!(is_due(
        time(REQUESTED_AT),
        wait_seconds,
        REQUESTED_AT + 100 * HOUR
    ));
    // The custody guardian signed the request, and level 1 is up.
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
    // An alert holds an action the custody guardian signed, which has no delay of its own.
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

#[test]
fn an_action_is_due_from_its_release_point_on() {
    assert_eq!(release_point(time(1_000), 500), Some(1_500));
    assert!(!is_due(time(1_000), 500, 0));
    assert!(!is_due(time(1_000), 500, 1_499));
    assert!(is_due(time(1_000), 500, 1_500));
    assert!(is_due(time(1_000), 500, 1_501));
    assert!(is_due(time(1_000), 500, u64::MAX));
    // With no wait it is due in the block of its request.
    assert_eq!(release_point(time(1_000), 0), Some(1_000));
    assert!(is_due(time(1_000), 0, 1_000));
    assert!(!is_due(time(1_000), 0, 999));
}

#[test]
fn a_release_point_that_overflows_never_comes() {
    assert_eq!(release_point(time(u64::MAX), 1), None);
    assert_eq!(release_point(time(2), u64::MAX - 1), None);
    assert!(!is_due(time(u64::MAX), 1, u64::MAX));
    assert!(!is_due(time(2), u64::MAX - 1, u64::MAX));
    // The last time that fits is still a release point.
    assert_eq!(release_point(time(1), u64::MAX - 1), Some(u64::MAX));
    assert!(is_due(time(1), u64::MAX - 1, u64::MAX));
    assert!(!is_due(time(1), u64::MAX - 1, u64::MAX - 1));
}

proptest! {
    #[test]
    fn the_wait_is_the_longer_of_the_two_delays(
        delay_seconds in any_delay_seconds(),
        signed_with_custodian in any::<bool>(),
        guardian_levels in prop::collection::vec(any_level(), 0..9),
    ) {
        let definition = definition(delay_seconds);
        let alert_delay_seconds = alert_delays().longest_delay_seconds(guardian_levels);
        let own_delay_seconds = if signed_with_custodian { 0 } else { delay_seconds };
        let wait_seconds =
            action_wait_seconds(&definition, signed_with_custodian, alert_delay_seconds);
        prop_assert_eq!(wait_seconds, own_delay_seconds.max(alert_delay_seconds));
        // The bound of the storage design: no action waits longer than the longer of its own
        // delay and the delay of the highest level, whatever a guardian does.
        prop_assert!(wait_seconds <= delay_seconds.max(DELAYS[NUM_ALERT_LEVELS - 1]));
        // The custody guardian's signature never lengthens a wait, and never shortens the
        // time a canceled slot stays taken.
        prop_assert!(wait_seconds <= action_wait_seconds(&definition, false, alert_delay_seconds));
        prop_assert_eq!(
            canceled_slot_wait_seconds(&definition, alert_delay_seconds),
            delay_seconds.max(alert_delay_seconds)
        );
    }

    #[test]
    fn an_action_is_due_exactly_from_its_release_point(
        requested_at in 1u64..=u64::MAX,
        wait_seconds in any::<u64>(),
        now in any::<u64>(),
    ) {
        let expected = u128::from(now) >= u128::from(requested_at) + u128::from(wait_seconds);
        prop_assert_eq!(is_due(time(requested_at), wait_seconds, now), expected);
        prop_assert_eq!(
            release_point(time(requested_at), wait_seconds).map(u128::from),
            Some(u128::from(requested_at) + u128::from(wait_seconds))
                .filter(|sum| *sum <= u128::from(u64::MAX))
        );
    }

    /// A release and a canceled slot ask the same question of a request's time: the two must
    /// agree at every second, the ends and the overflow included.
    #[test]
    fn a_canceled_slot_is_free_exactly_when_its_action_would_have_been_due(
        requested_at in prop_oneof![1u64..10_000, (u64::MAX - 10_000)..=u64::MAX],
        wait_seconds in prop_oneof![0u64..10_000, (u64::MAX - 10_000)..=u64::MAX],
        now in prop_oneof![0u64..20_000, (u64::MAX - 10_000)..=u64::MAX],
    ) {
        let slot = DelayedSlot::Canceled { requested_at: time(requested_at) };
        prop_assert_eq!(
            slot.is_free(now, wait_seconds),
            is_due(time(requested_at), wait_seconds, now)
        );
    }
}
