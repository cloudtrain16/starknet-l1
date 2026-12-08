use proptest::prelude::*;

use super::*;
use crate::account_delays::AccountDelays;
use crate::hash::{DIGEST_LEN, Digest};
use crate::transaction::KeyHash;

fn alert_delays() -> AlertDelays {
    AlertDelays::new([0, 86_400, 172_800, 604_800]).unwrap()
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

#[test]
fn the_parameters_are_read_back() {
    let params = DelayParams::new(16, 60, alert_delays()).unwrap();
    assert_eq!(params.max_pending_transfers(), 16);
    assert_eq!(params.min_delay_seconds(), 60);
    assert_eq!(params.alert_delays(), &alert_delays());
}

#[test]
fn a_network_allows_one_pending_transfer_up_to_what_the_row_holds() {
    for max_pending_transfers in [0, 256, usize::MAX] {
        assert_eq!(
            DelayParams::new(max_pending_transfers, 60, alert_delays()),
            Err(DelayParamsError::PendingTransfersOutOfRange {
                max_pending_transfers
            })
        );
    }
    for max_pending_transfers in [1, 255] {
        assert_eq!(
            DelayParams::new(max_pending_transfers, 60, alert_delays())
                .unwrap()
                .max_pending_transfers(),
            max_pending_transfers
        );
    }
    assert_eq!(MAX_DELAYED_TRANSFER_SLOTS, 255);
}

#[test]
fn the_shortest_delay_is_one_second_up_to_the_longest_delay() {
    for min_delay_seconds in [0, MAX_DELAY_BOUND_SECONDS + 1, u64::MAX] {
        assert_eq!(
            DelayParams::new(16, min_delay_seconds, alert_delays()),
            Err(DelayParamsError::MinDelayOutOfRange { min_delay_seconds })
        );
    }
    for min_delay_seconds in [1, MAX_DELAY_BOUND_SECONDS] {
        assert_eq!(
            DelayParams::new(16, min_delay_seconds, alert_delays())
                .unwrap()
                .min_delay_seconds(),
            min_delay_seconds
        );
    }
}

#[test]
fn the_pending_transfers_are_checked_first() {
    assert_eq!(
        DelayParams::new(0, 0, alert_delays()),
        Err(DelayParamsError::PendingTransfersOutOfRange {
            max_pending_transfers: 0
        })
    );
}

#[test]
fn the_errors_say_which_bound_broke() {
    assert_eq!(
        DelayParamsError::PendingTransfersOutOfRange {
            max_pending_transfers: 256
        }
        .to_string(),
        "256 pending transfers: a network allows 1 to 255"
    );
    assert_eq!(
        DelayParamsError::MinDelayOutOfRange {
            min_delay_seconds: 0
        }
        .to_string(),
        "shortest delay 0 s is not 1 to 31536000"
    );
}

#[test]
fn a_definition_has_no_delay_or_one_of_the_shortest_at_least() {
    let params = DelayParams::new(16, 60, alert_delays()).unwrap();
    assert!(params.allows(&definition(0)));
    assert!(!params.allows(&definition(1)));
    assert!(!params.allows(&definition(59)));
    assert!(params.allows(&definition(60)));
    assert!(params.allows(&definition(61)));
    assert!(params.allows(&definition(MAX_DELAY_BOUND_SECONDS)));
}

#[test]
fn a_shortest_delay_of_one_second_allows_every_definition() {
    let params = DelayParams::new(16, 1, alert_delays()).unwrap();
    for delay_seconds in [0, 1, 2, MAX_DELAY_BOUND_SECONDS] {
        assert!(params.allows(&definition(delay_seconds)));
    }
}

#[test]
fn a_shortest_delay_of_the_longest_allows_that_delay_and_none() {
    let params = DelayParams::new(16, MAX_DELAY_BOUND_SECONDS, alert_delays()).unwrap();
    assert!(params.allows(&definition(0)));
    assert!(!params.allows(&definition(MAX_DELAY_BOUND_SECONDS - 1)));
    assert!(params.allows(&definition(MAX_DELAY_BOUND_SECONDS)));
}

proptest! {
    #[test]
    fn parameters_are_accepted_exactly_within_their_bounds(
        max_pending_transfers in 0usize..300,
        min_delay_seconds in prop_oneof![
            0u64..100,
            (MAX_DELAY_BOUND_SECONDS - 50)..(MAX_DELAY_BOUND_SECONDS + 50),
        ],
    ) {
        let within_bounds = (1..=255).contains(&max_pending_transfers)
            && (1..=MAX_DELAY_BOUND_SECONDS).contains(&min_delay_seconds);
        let params = DelayParams::new(max_pending_transfers, min_delay_seconds, alert_delays());
        prop_assert_eq!(params.is_ok(), within_bounds);
    }

    #[test]
    fn a_definition_is_allowed_exactly_when_its_delay_is(
        min_delay_seconds in 1..=MAX_DELAY_BOUND_SECONDS,
        delay_seconds in 0..=MAX_DELAY_BOUND_SECONDS,
    ) {
        let params = DelayParams::new(16, min_delay_seconds, alert_delays()).unwrap();
        prop_assert_eq!(
            params.allows(&definition(delay_seconds)),
            delay_seconds == 0 || delay_seconds >= min_delay_seconds
        );
    }
}
