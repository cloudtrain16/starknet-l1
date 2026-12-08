use proptest::prelude::*;

use crate::delay_bounds::{DelayBounds, DelayBoundsError, MAX_DELAY_BOUND_SECONDS};

const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

/// The values of a production network: 2 hours to 7 days, 365 days twice, a minute.
const PRODUCTION: [u64; 5] = [2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, 60];

fn bounds_of(values: [u64; 5]) -> Result<DelayBounds, DelayBoundsError> {
    let [
        min_transfer,
        max_transfer,
        max_owner,
        max_recovery,
        time_grid,
    ] = values;
    DelayBounds::new(
        min_transfer,
        max_transfer,
        max_owner,
        max_recovery,
        time_grid,
    )
}

#[test]
fn test_the_bounds_of_a_production_network_read_back() {
    assert_eq!(MAX_DELAY_BOUND_SECONDS, 31_536_000);
    let bounds = bounds_of(PRODUCTION).unwrap();
    assert_eq!(bounds.min_transfer_delay_seconds(), 7_200);
    assert_eq!(bounds.max_transfer_delay_seconds(), 604_800);
    assert_eq!(bounds.max_owner_delay_seconds(), 31_536_000);
    assert_eq!(bounds.max_recovery_delay_seconds(), 31_536_000);
    assert_eq!(bounds.time_grid().seconds(), 60);
}

#[test]
fn test_a_devnet_may_set_every_bound_and_the_grid_to_one_second() {
    let bounds = bounds_of([1, 1, 1, 1, 1]).unwrap();
    assert_eq!(bounds.min_transfer_delay_seconds(), 1);
    assert_eq!(bounds.max_recovery_delay_seconds(), 1);
    assert_eq!(bounds.time_grid().seconds(), 1);
}

#[test]
fn test_the_shortest_transfer_delay_is_one_second_to_the_longest() {
    bounds_of([1, 7 * DAY, 365 * DAY, 365 * DAY, 1]).unwrap();
    assert_eq!(
        bounds_of([0, 7 * DAY, 365 * DAY, 365 * DAY, 1]),
        Err(DelayBoundsError::MinTransferDelayOutOfRange {
            min_transfer_delay_seconds: 0,
            max_transfer_delay_seconds: 7 * DAY,
        })
    );
    bounds_of([7 * DAY, 7 * DAY, 365 * DAY, 365 * DAY, 60]).unwrap();
    assert_eq!(
        bounds_of([7 * DAY + 1, 7 * DAY, 365 * DAY, 365 * DAY, 60]),
        Err(DelayBoundsError::MinTransferDelayOutOfRange {
            min_transfer_delay_seconds: 7 * DAY + 1,
            max_transfer_delay_seconds: 7 * DAY,
        })
    );
}

#[test]
fn test_the_longest_transfer_delay_is_at_most_the_longest_owner_delay() {
    bounds_of([2 * HOUR, 30 * DAY, 30 * DAY, 365 * DAY, 60]).unwrap();
    assert_eq!(
        bounds_of([2 * HOUR, 30 * DAY + 1, 30 * DAY, 365 * DAY, 60]),
        Err(DelayBoundsError::MaxTransferDelayAboveOwnerDelay {
            max_transfer_delay_seconds: 30 * DAY + 1,
            max_owner_delay_seconds: 30 * DAY,
        })
    );
}

#[test]
fn test_the_longest_owner_delay_is_at_most_the_longest_recovery_delay() {
    bounds_of([2 * HOUR, 7 * DAY, 60 * DAY, 60 * DAY, 60]).unwrap();
    assert_eq!(
        bounds_of([2 * HOUR, 7 * DAY, 60 * DAY + 1, 60 * DAY, 60]),
        Err(DelayBoundsError::MaxOwnerDelayAboveRecoveryDelay {
            max_owner_delay_seconds: 60 * DAY + 1,
            max_recovery_delay_seconds: 60 * DAY,
        })
    );
}

#[test]
fn test_the_longest_recovery_delay_is_at_most_365_days() {
    bounds_of([2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, 60]).unwrap();
    assert_eq!(
        bounds_of([2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY + 1, 60]),
        Err(DelayBoundsError::MaxRecoveryDelayAboveCeiling {
            max_recovery_delay_seconds: 365 * DAY + 1,
        })
    );
    // The ceiling holds the others under it: all four at the ceiling are bounds, and with
    // all four one past it the first rule they break is the ceiling's.
    bounds_of([365 * DAY, 365 * DAY, 365 * DAY, 365 * DAY, 60]).unwrap();
    assert_eq!(
        bounds_of([
            365 * DAY + 1,
            365 * DAY + 1,
            365 * DAY + 1,
            365 * DAY + 1,
            60
        ]),
        Err(DelayBoundsError::MaxRecoveryDelayAboveCeiling {
            max_recovery_delay_seconds: 365 * DAY + 1,
        })
    );
}

#[test]
fn test_the_time_grid_is_one_second_to_the_shortest_transfer_delay() {
    bounds_of([2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, 1]).unwrap();
    assert_eq!(
        bounds_of([2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, 0]),
        Err(DelayBoundsError::TimeGridOutOfRange {
            time_grid_seconds: 0,
            min_transfer_delay_seconds: 2 * HOUR,
        })
    );
    bounds_of([2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, 2 * HOUR]).unwrap();
    assert_eq!(
        bounds_of([2 * HOUR, 7 * DAY, 365 * DAY, 365 * DAY, 2 * HOUR + 1]),
        Err(DelayBoundsError::TimeGridOutOfRange {
            time_grid_seconds: 2 * HOUR + 1,
            min_transfer_delay_seconds: 2 * HOUR,
        })
    );
}

#[test]
fn test_values_that_break_several_rules_get_the_error_of_the_first() {
    // Each case breaks one rule and every rule after it that it can, so a check moved ahead
    // of an earlier one fails here.
    let ceiling = MAX_DELAY_BOUND_SECONDS;
    assert_eq!(
        bounds_of([0, 10, 5, 3, 0]),
        Err(DelayBoundsError::MinTransferDelayOutOfRange {
            min_transfer_delay_seconds: 0,
            max_transfer_delay_seconds: 10,
        })
    );
    assert_eq!(
        bounds_of([5, 10, 5, 3, 0]),
        Err(DelayBoundsError::MaxTransferDelayAboveOwnerDelay {
            max_transfer_delay_seconds: 10,
            max_owner_delay_seconds: 5,
        })
    );
    assert_eq!(
        bounds_of([5, 10, ceiling + 2, ceiling + 1, 0]),
        Err(DelayBoundsError::MaxOwnerDelayAboveRecoveryDelay {
            max_owner_delay_seconds: ceiling + 2,
            max_recovery_delay_seconds: ceiling + 1,
        })
    );
    assert_eq!(
        bounds_of([5, 10, 20, ceiling + 1, 0]),
        Err(DelayBoundsError::MaxRecoveryDelayAboveCeiling {
            max_recovery_delay_seconds: ceiling + 1,
        })
    );
}

#[test]
fn test_each_error_says_what_is_wrong() {
    assert_eq!(
        bounds_of([0, 10, 20, 30, 1]).unwrap_err().to_string(),
        "shortest transfer delay 0 s is not 1 to the longest, 10 s"
    );
    assert_eq!(
        bounds_of([5, 21, 20, 30, 1]).unwrap_err().to_string(),
        "longest transfer delay 21 s is above the longest owner delay, 20 s"
    );
    assert_eq!(
        bounds_of([5, 10, 31, 30, 1]).unwrap_err().to_string(),
        "longest owner delay 31 s is above the longest recovery delay, 30 s"
    );
    assert_eq!(
        bounds_of([5, 10, 20, 31_536_001, 1])
            .unwrap_err()
            .to_string(),
        "longest recovery delay 31536001 s is above 31536000 s, the longest any network allows"
    );
    assert_eq!(
        bounds_of([5, 10, 20, 30, 6]).unwrap_err().to_string(),
        "time grid 6 s is not 1 to the shortest transfer delay, 5 s"
    );
}

proptest! {
    /// Values are bounds exactly when they are in the one order the type promises, and the
    /// bounds read back as given.
    #[test]
    fn test_values_are_bounds_exactly_when_they_are_in_order_under_the_ceiling(
        values in proptest::array::uniform5(prop_oneof![
            0..=4_u64,
            0..=2 * MAX_DELAY_BOUND_SECONDS,
            Just(MAX_DELAY_BOUND_SECONDS),
            Just(MAX_DELAY_BOUND_SECONDS + 1),
            any::<u64>(),
        ]),
    ) {
        let [min_transfer, max_transfer, max_owner, max_recovery, time_grid] = values;
        let in_order = 1 <= time_grid
            && time_grid <= min_transfer
            && min_transfer <= max_transfer
            && max_transfer <= max_owner
            && max_owner <= max_recovery
            && max_recovery <= MAX_DELAY_BOUND_SECONDS;
        match bounds_of(values) {
            Ok(bounds) => {
                prop_assert!(in_order);
                prop_assert_eq!(
                    [
                        bounds.min_transfer_delay_seconds(),
                        bounds.max_transfer_delay_seconds(),
                        bounds.max_owner_delay_seconds(),
                        bounds.max_recovery_delay_seconds(),
                        bounds.time_grid().seconds(),
                    ],
                    values
                );
            }
            Err(_) => prop_assert!(!in_order),
        }
    }

    /// Every five values in order under the ceiling are bounds, and read back as given. The
    /// property above draws such values rarely; this one draws nothing else.
    #[test]
    fn test_values_in_order_under_the_ceiling_are_bounds(
        mut in_order_values in proptest::array::uniform5(prop_oneof![
            1..=4_u64,
            1..=MAX_DELAY_BOUND_SECONDS,
            Just(MAX_DELAY_BOUND_SECONDS),
        ]),
    ) {
        in_order_values.sort_unstable();
        let [time_grid, min_transfer, max_transfer, max_owner, max_recovery] = in_order_values;
        let bounds = bounds_of([min_transfer, max_transfer, max_owner, max_recovery, time_grid]);
        prop_assert_eq!(
            bounds.map(|bounds| [
                bounds.time_grid().seconds(),
                bounds.min_transfer_delay_seconds(),
                bounds.max_transfer_delay_seconds(),
                bounds.max_owner_delay_seconds(),
                bounds.max_recovery_delay_seconds(),
            ]),
            Ok(in_order_values)
        );
    }
}
