//! What a network sets for delayed actions (P2P design item 30, and
//! `docs/agents/ACCOUNT_TX_DESIGN.md`, part 1): the bounds on the delays an account may set, the `ALERT_DELAY` table, the
//! whitelist of watchtowers, the caps on the tip of a config change and of an alert, and the
//! weight of delayed transfers one block examines.
//!
//! They are rules of the network: every node runs with the same ones, and a node with others
//! judges the same block differently.

use core::fmt;

use crate::alert_delays::AlertDelays;
use crate::delay_bounds::DelayBounds;
use crate::delayed_slots::MAX_DELAYED_TRANSFER_SLOTS;
use crate::gas::MAX_DELAYED_TRANSFER_WEIGHT;
use crate::transaction::Amount;
use crate::watchtower_whitelist::WatchtowerWhitelist;

/// The caps on the priority fee per unit of gas of the two actions an account's thief could
/// burn its balance with (`docs/agents/ACCOUNT_TX_DESIGN.md`, 6.4). An action above its cap
/// is invalid; it is not lowered to the cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TipCaps {
    /// `MAX_CONFIG_CHANGE_TIP`: the most a config change names as its priority fee per unit
    /// of gas, in base units. Inclusive.
    pub max_config_change_tip: Amount,
    /// `MAX_ALERT_TIP`: the most an alert names as its priority fee per unit of gas, in base
    /// units. Inclusive.
    pub max_alert_tip: Amount,
}

/// Why values are not a network's [`DelayParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayParamsError {
    /// `max_pending_transfers` is 0 or above [`MAX_DELAYED_TRANSFER_SLOTS`].
    PendingTransfersOutOfRange { max_pending_transfers: usize },
    /// The longest alert delay, `alert_delay_seconds`, is above `max_transfer_delay_seconds`,
    /// the longest transfer delay an account may set.
    AlertDelayAboveMaxTransferDelay {
        alert_delay_seconds: u64,
        max_transfer_delay_seconds: u64,
    },
    /// `block_release_gas_limit` is below [`MAX_DELAYED_TRANSFER_WEIGHT`]: a block could
    /// never examine the heaviest delayed transfer, which would then stay first in the queue
    /// for good.
    ReleaseGasLimitBelowHeaviestTransfer { block_release_gas_limit: u64 },
}

impl fmt::Display for DelayParamsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PendingTransfersOutOfRange {
                max_pending_transfers,
            } => write!(
                formatter,
                "{max_pending_transfers} pending transfers: a network allows 1 to \
                 {MAX_DELAYED_TRANSFER_SLOTS}"
            ),
            Self::AlertDelayAboveMaxTransferDelay {
                alert_delay_seconds,
                max_transfer_delay_seconds,
            } => write!(
                formatter,
                "the longest alert delay of {alert_delay_seconds} s is above the longest \
                 transfer delay of {max_transfer_delay_seconds} s"
            ),
            Self::ReleaseGasLimitBelowHeaviestTransfer {
                block_release_gas_limit,
            } => write!(
                formatter,
                "a block release gas limit of {block_release_gas_limit}: the heaviest delayed \
                 transfer weighs {MAX_DELAYED_TRANSFER_WEIGHT}"
            ),
        }
    }
}

impl std::error::Error for DelayParamsError {}

/// A network's parameters of delayed actions. Built only through [`Self::new`], which checks
/// their bounds, so a value of the type is one a network can run with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DelayParams {
    max_pending_transfers: usize,
    delay_bounds: DelayBounds,
    alert_delays: AlertDelays,
    watchtower_whitelist: WatchtowerWhitelist,
    tip_caps: TipCaps,
    block_release_gas_limit: u64,
}

impl DelayParams {
    /// The parameters of a network whose accounts may set delays within `delay_bounds`,
    /// whose alert levels delay by `alert_delays`, whose watchtowers are those of
    /// `watchtower_whitelist`, whose config changes and alerts tip at most `tip_caps`, and
    /// whose blocks examine delayed transfers of at most `block_release_gas_limit` in weight
    /// ([`delayed_transfer_weight`](crate::delayed_transfer_weight)).
    /// `max_pending_transfers` (`MAX_PENDING_TRANSFERS`) is kept from the earlier rules: it is
    /// checked here and no rule reads it.
    ///
    /// # Errors
    ///
    /// The first of these that the values break, in this order:
    /// [`DelayParamsError::PendingTransfersOutOfRange`] unless `max_pending_transfers` is 1 to
    /// [`MAX_DELAYED_TRANSFER_SLOTS`], which is what the row of an account's slots holds;
    /// [`DelayParamsError::AlertDelayAboveMaxTransferDelay`] when the longest delay of
    /// `alert_delays` is above the longest transfer delay of `delay_bounds`; and
    /// [`DelayParamsError::ReleaseGasLimitBelowHeaviestTransfer`] when
    /// `block_release_gas_limit` is below [`MAX_DELAYED_TRANSFER_WEIGHT`]. The types of
    /// `delay_bounds`, `alert_delays` and `watchtower_whitelist` have checked theirs, and the
    /// caps have no bound.
    pub const fn new(
        max_pending_transfers: usize,
        delay_bounds: DelayBounds,
        alert_delays: AlertDelays,
        watchtower_whitelist: WatchtowerWhitelist,
        tip_caps: TipCaps,
        block_release_gas_limit: u64,
    ) -> Result<Self, DelayParamsError> {
        if max_pending_transfers == 0 || max_pending_transfers > MAX_DELAYED_TRANSFER_SLOTS {
            return Err(DelayParamsError::PendingTransfersOutOfRange {
                max_pending_transfers,
            });
        }
        let alert_delay_seconds = alert_delays.longest_step_seconds();
        let max_transfer_delay_seconds = delay_bounds.max_transfer_delay_seconds();
        if alert_delay_seconds > max_transfer_delay_seconds {
            return Err(DelayParamsError::AlertDelayAboveMaxTransferDelay {
                alert_delay_seconds,
                max_transfer_delay_seconds,
            });
        }
        if block_release_gas_limit < MAX_DELAYED_TRANSFER_WEIGHT {
            return Err(DelayParamsError::ReleaseGasLimitBelowHeaviestTransfer {
                block_release_gas_limit,
            });
        }
        Ok(Self {
            max_pending_transfers,
            delay_bounds,
            alert_delays,
            watchtower_whitelist,
            tip_caps,
            block_release_gas_limit,
        })
    }

    /// The slots an account had for delayed transfers under the earlier rules
    /// (`MAX_PENDING_TRANSFERS`). No rule reads it, and it limits nothing: the queue of delayed
    /// transfers has no bound per account.
    pub const fn max_pending_transfers(&self) -> usize {
        self.max_pending_transfers
    }

    /// The bounds on the three delays of a definition, which a definition is held to where it
    /// enters the state ([`DelayBounds::check_definition`]), and the time grid.
    pub const fn delay_bounds(&self) -> &DelayBounds {
        &self.delay_bounds
    }

    /// The delay of each alert level.
    pub const fn alert_delays(&self) -> &AlertDelays {
        &self.alert_delays
    }

    /// The addresses that may raise an alert, and that a config may name as a watchtower.
    pub const fn watchtower_whitelist(&self) -> &WatchtowerWhitelist {
        &self.watchtower_whitelist
    }

    /// The caps on the priority fee per unit of gas of a config change and of an alert.
    pub const fn tip_caps(&self) -> TipCaps {
        self.tip_caps
    }

    /// `block_release_gas_limit`: the most weight of delayed transfers one block examines, in
    /// gas units. At least [`MAX_DELAYED_TRANSFER_WEIGHT`], so every transfer fits a block.
    pub const fn block_release_gas_limit(&self) -> u64 {
        self.block_release_gas_limit
    }
}

#[cfg(test)]
#[path = "delay_params_test.rs"]
mod delay_params_test;
