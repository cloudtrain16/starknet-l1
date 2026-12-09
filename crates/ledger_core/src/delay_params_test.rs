use proptest::prelude::*;

use super::*;
use crate::gas::BLOCK_GAS_LIMIT;
use crate::hash::Digest;
use crate::transaction::Address;

fn alert_delays() -> AlertDelays {
    AlertDelays::new(&[86_400, 172_800, 604_800]).unwrap()
}

/// The bounds of a production network: 2 hours to 7 days, 365 days twice, a minute.
fn delay_bounds() -> DelayBounds {
    DelayBounds::new(7_200, 604_800, 31_536_000, 31_536_000, 60).unwrap()
}

fn watchtower_whitelist() -> WatchtowerWhitelist {
    WatchtowerWhitelist::new(&[Address(Digest([7; 32]))]).unwrap()
}

const TIP_CAPS: TipCaps = TipCaps {
    max_config_change_tip: Amount(5),
    max_alert_tip: Amount(9),
};

/// The parameters of the tests with `max_pending_transfers` slots.
fn with_slots(max_pending_transfers: usize) -> Result<DelayParams, DelayParamsError> {
    DelayParams::new(
        max_pending_transfers,
        delay_bounds(),
        alert_delays(),
        watchtower_whitelist(),
        TIP_CAPS,
        BLOCK_GAS_LIMIT,
    )
}

#[test]
fn the_parameters_are_read_back() {
    let params = with_slots(16).unwrap();
    assert_eq!(params.max_pending_transfers(), 16);
    assert_eq!(params.delay_bounds(), &delay_bounds());
    assert_eq!(params.alert_delays(), &alert_delays());
    assert_eq!(params.watchtower_whitelist(), &watchtower_whitelist());
    assert_eq!(params.tip_caps(), TIP_CAPS);
    assert_eq!(params.block_release_gas_limit(), 30_000_000);
}

#[test]
fn a_network_allows_one_pending_transfer_up_to_what_the_row_holds() {
    for max_pending_transfers in [0, 256, usize::MAX] {
        assert_eq!(
            with_slots(max_pending_transfers),
            Err(DelayParamsError::PendingTransfersOutOfRange {
                max_pending_transfers
            })
        );
    }
    for max_pending_transfers in [1, 255] {
        assert_eq!(
            with_slots(max_pending_transfers)
                .unwrap()
                .max_pending_transfers(),
            max_pending_transfers
        );
    }
    assert_eq!(MAX_DELAYED_TRANSFER_SLOTS, 255);
}

#[test]
fn test_the_longest_alert_delay_is_at_most_the_longest_transfer_delay() {
    let with_longest_alert_delay = |alert_delay_seconds: u64| {
        DelayParams::new(
            16,
            delay_bounds(),
            AlertDelays::new(&[1, 2, alert_delay_seconds]).unwrap(),
            watchtower_whitelist(),
            TIP_CAPS,
            BLOCK_GAS_LIMIT,
        )
    };
    assert_eq!(
        with_longest_alert_delay(604_800)
            .unwrap()
            .alert_delays()
            .longest_step_seconds(),
        604_800
    );
    assert_eq!(
        with_longest_alert_delay(604_801),
        Err(DelayParamsError::AlertDelayAboveMaxTransferDelay {
            alert_delay_seconds: 604_801,
            max_transfer_delay_seconds: 604_800,
        })
    );
}

#[test]
fn test_the_release_limit_is_at_least_the_weight_of_the_heaviest_transfer() {
    let with_release_limit = |block_release_gas_limit: u64| {
        DelayParams::new(
            16,
            delay_bounds(),
            alert_delays(),
            watchtower_whitelist(),
            TIP_CAPS,
            block_release_gas_limit,
        )
    };
    assert_eq!(MAX_DELAYED_TRANSFER_WEIGHT, 348_000);
    assert_eq!(
        with_release_limit(348_000)
            .unwrap()
            .block_release_gas_limit(),
        348_000
    );
    for block_release_gas_limit in [0, 347_999] {
        assert_eq!(
            with_release_limit(block_release_gas_limit),
            Err(DelayParamsError::ReleaseGasLimitBelowHeaviestTransfer {
                block_release_gas_limit
            })
        );
    }
    assert_eq!(
        with_release_limit(u64::MAX)
            .unwrap()
            .block_release_gas_limit(),
        u64::MAX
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
        DelayParamsError::AlertDelayAboveMaxTransferDelay {
            alert_delay_seconds: 604_801,
            max_transfer_delay_seconds: 604_800,
        }
        .to_string(),
        "the longest alert delay of 604801 s is above the longest transfer delay of 604800 s"
    );
    assert_eq!(
        DelayParamsError::ReleaseGasLimitBelowHeaviestTransfer {
            block_release_gas_limit: 347_999
        }
        .to_string(),
        "a block release gas limit of 347999: the heaviest delayed transfer weighs 348000"
    );
}

proptest! {
    #[test]
    fn parameters_are_accepted_exactly_within_their_bounds(
        max_pending_transfers in 0usize..300,
    ) {
        let params = with_slots(max_pending_transfers);
        prop_assert_eq!(params.is_ok(), (1..=255).contains(&max_pending_transfers));
    }
}
