use proptest::prelude::*;

use super::*;

fn alert_delays() -> AlertDelays {
    AlertDelays::new([0, 86_400, 172_800, 604_800]).unwrap()
}

/// The bounds of a production network: 2 hours to 7 days, 365 days twice, a minute.
fn delay_bounds() -> DelayBounds {
    DelayBounds::new(7_200, 604_800, 31_536_000, 31_536_000, 60).unwrap()
}

#[test]
fn the_parameters_are_read_back() {
    let params = DelayParams::new(16, delay_bounds(), alert_delays()).unwrap();
    assert_eq!(params.max_pending_transfers(), 16);
    assert_eq!(params.delay_bounds(), &delay_bounds());
    assert_eq!(params.alert_delays(), &alert_delays());
}

#[test]
fn a_network_allows_one_pending_transfer_up_to_what_the_row_holds() {
    for max_pending_transfers in [0, 256, usize::MAX] {
        assert_eq!(
            DelayParams::new(max_pending_transfers, delay_bounds(), alert_delays()),
            Err(DelayParamsError::PendingTransfersOutOfRange {
                max_pending_transfers
            })
        );
    }
    for max_pending_transfers in [1, 255] {
        assert_eq!(
            DelayParams::new(max_pending_transfers, delay_bounds(), alert_delays())
                .unwrap()
                .max_pending_transfers(),
            max_pending_transfers
        );
    }
    assert_eq!(MAX_DELAYED_TRANSFER_SLOTS, 255);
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
}

proptest! {
    #[test]
    fn parameters_are_accepted_exactly_within_their_bounds(
        max_pending_transfers in 0usize..300,
    ) {
        let params = DelayParams::new(max_pending_transfers, delay_bounds(), alert_delays());
        prop_assert_eq!(params.is_ok(), (1..=255).contains(&max_pending_transfers));
    }
}
