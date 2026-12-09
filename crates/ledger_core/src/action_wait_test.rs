use proptest::prelude::*;

use crate::account_definition::AccountDefinition;
use crate::account_delays::{AccountDelays, RecoveryDelay};
use crate::action_wait::{
    change_delay_seconds, longest_transfer_wait_seconds, transfer_wait_seconds,
};
use crate::alert_delays::AlertDelays;
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::hash::{DIGEST_LEN, Digest};
use crate::signer_set::SignerSet;
use crate::transaction::{Address, KeyHash};

const HOUR: u64 = 60 * 60;

/// A definition with one key and a guardian, whose delays are these, in hours.
fn definition(
    transfer_delay_hours: u64,
    owner_delay_hours: u64,
    recovery_delay_hours: Option<u64>,
) -> AccountDefinition {
    let recovery_delay = recovery_delay_hours.map_or(RecoveryDelay::Never, |hours| {
        RecoveryDelay::After(hours * HOUR)
    });
    AccountDefinition::new(
        vec![KeyHash(Digest([1; DIGEST_LEN]))],
        1,
        AccountDelays::new(
            transfer_delay_hours * HOUR,
            owner_delay_hours * HOUR,
            recovery_delay,
        )
        .unwrap(),
        Vec::new(),
        Some(Address(Digest([9; DIGEST_LEN]))),
    )
    .unwrap()
}

#[test]
fn test_a_transfer_waits_the_longer_of_its_delay_and_the_active_step_never_their_sum() {
    let two_days = definition(48, 48, None);
    // No alert is active: the account's own delay.
    assert_eq!(transfer_wait_seconds(&two_days, 0), 48 * HOUR);
    // A shorter step changes nothing, an equal one neither, a longer one is the wait.
    assert_eq!(transfer_wait_seconds(&two_days, 24 * HOUR), 48 * HOUR);
    assert_eq!(transfer_wait_seconds(&two_days, 48 * HOUR), 48 * HOUR);
    assert_eq!(
        transfer_wait_seconds(&two_days, 48 * HOUR + 1),
        48 * HOUR + 1
    );
    assert_eq!(transfer_wait_seconds(&two_days, 168 * HOUR), 168 * HOUR);
    // An account with no delay pays in its block unless an alert is active.
    let no_delay = AccountDefinition::single_key(KeyHash(Digest([1; DIGEST_LEN])));
    assert_eq!(transfer_wait_seconds(&no_delay, 0), 0);
    assert_eq!(transfer_wait_seconds(&no_delay, 1), 1);
}

#[test]
fn test_the_longest_wait_of_a_transfer_counts_the_longest_step_of_the_network() {
    let alert_delays = AlertDelays::new(&[24 * HOUR, 48 * HOUR, 168 * HOUR]).unwrap();
    assert_eq!(
        longest_transfer_wait_seconds(&definition(48, 48, None), &alert_delays),
        168 * HOUR
    );
    assert_eq!(
        longest_transfer_wait_seconds(&definition(200, 200, None), &alert_delays),
        200 * HOUR
    );
    // On a network with no step, the account's delay alone.
    assert_eq!(
        longest_transfer_wait_seconds(&definition(48, 48, None), &AlertDelays::NO_STEPS),
        48 * HOUR
    );
}

#[test]
fn test_the_delay_of_a_change_is_the_one_of_its_signer_set() {
    let with_recovery = definition(24, 72, Some(240));
    assert_eq!(
        change_delay_seconds(&with_recovery, SignerSet::Both),
        Some(24 * HOUR)
    );
    assert_eq!(
        change_delay_seconds(&with_recovery, SignerSet::Owner),
        Some(72 * HOUR)
    );
    assert_eq!(
        change_delay_seconds(&with_recovery, SignerSet::Guardian),
        Some(240 * HOUR)
    );
    // A recovery delay of "never" gives the guardian alone no delay at all, and is not a
    // delay of 0.
    let without_recovery = definition(24, 72, None);
    assert_eq!(
        change_delay_seconds(&without_recovery, SignerSet::Guardian),
        None
    );
    assert_eq!(
        change_delay_seconds(&without_recovery, SignerSet::Owner),
        Some(72 * HOUR)
    );
}

proptest! {
    /// The wait of a transfer is at least the account's delay and at least the active step,
    /// equals one of them, and is never above the longest wait the request was checked
    /// against, whatever step of the network's table is active.
    #[test]
    fn test_the_wait_of_a_transfer_is_within_its_longest(
        transfer_delay_seconds in 0..=MAX_DELAY_BOUND_SECONDS,
        mut step_seconds in prop::collection::btree_set(1..=MAX_DELAY_BOUND_SECONDS, 0..=3),
        active_step_index in 0usize..3,
    ) {
        let steps: Vec<u64> = std::mem::take(&mut step_seconds).into_iter().collect();
        let alert_delays = AlertDelays::new(&steps).unwrap();
        let definition = AccountDefinition::new(
            vec![KeyHash(Digest([1; DIGEST_LEN]))],
            1,
            AccountDelays::without_recovery(transfer_delay_seconds).unwrap(),
            Vec::new(),
            None,
        )
        .unwrap();
        let active_step_seconds = steps.get(active_step_index).copied().unwrap_or(0);
        let wait_seconds = transfer_wait_seconds(&definition, active_step_seconds);
        prop_assert_eq!(wait_seconds, transfer_delay_seconds.max(active_step_seconds));
        prop_assert!(wait_seconds <= longest_transfer_wait_seconds(&definition, &alert_delays));
    }
}
