//! What a network sets for delayed actions (P2P design item 30, and
//! `docs/agents/ACCOUNT_TX_DESIGN.md`, part 1): how many delayed transfers an account may have
//! waiting, the bounds on the delays an account may set, and the `ALERT_DELAY` table.
//!
//! They are rules of the network: every node runs with the same ones, and a node with others
//! judges the same block differently.

use core::fmt;

use crate::alert_delays::AlertDelays;
use crate::delay_bounds::DelayBounds;
use crate::delayed_slots::MAX_DELAYED_TRANSFER_SLOTS;

/// Why values are not a network's [`DelayParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayParamsError {
    /// `max_pending_transfers` is 0 or above [`MAX_DELAYED_TRANSFER_SLOTS`].
    PendingTransfersOutOfRange { max_pending_transfers: usize },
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
}

impl DelayParams {
    /// The parameters of a network whose accounts have `max_pending_transfers` slots for
    /// delayed transfers (`MAX_PENDING_TRANSFERS`) and may set delays within `delay_bounds`,
    /// and whose alert levels delay by `alert_delays`.
    ///
    /// # Errors
    ///
    /// [`DelayParamsError::PendingTransfersOutOfRange`] unless `max_pending_transfers` is 1 to
    /// [`MAX_DELAYED_TRANSFER_SLOTS`], which is what the row of an account's slots holds. The
    /// types of `delay_bounds` and `alert_delays` have checked theirs.
    pub const fn new(
        max_pending_transfers: usize,
        delay_bounds: DelayBounds,
        alert_delays: AlertDelays,
    ) -> Result<Self, DelayParamsError> {
        if max_pending_transfers == 0 || max_pending_transfers > MAX_DELAYED_TRANSFER_SLOTS {
            return Err(DelayParamsError::PendingTransfersOutOfRange {
                max_pending_transfers,
            });
        }
        Ok(Self {
            max_pending_transfers,
            delay_bounds,
            alert_delays,
        })
    }

    /// The slots an account has for delayed transfers: what
    /// [`DelayedSlots::take_slot`](crate::DelayedSlots::take_slot) is asked with.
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
}

#[cfg(test)]
#[path = "delay_params_test.rs"]
mod delay_params_test;
