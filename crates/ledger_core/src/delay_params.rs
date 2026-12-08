//! What a network sets for delayed actions (P2P design item 30): how many delayed transfers
//! an account may have waiting, the shortest delay an account may set, and the `ALERT_DELAY`
//! table.
//!
//! They are rules of the network: every node runs with the same ones, and a node with others
//! judges the same block differently.

use core::fmt;

use crate::account_definition::AccountDefinition;
use crate::alert_delays::AlertDelays;
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::delayed_slots::MAX_DELAYED_TRANSFER_SLOTS;

/// Why values are not a network's [`DelayParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayParamsError {
    /// `max_pending_transfers` is 0 or above [`MAX_DELAYED_TRANSFER_SLOTS`].
    PendingTransfersOutOfRange { max_pending_transfers: usize },
    /// `min_delay_seconds` is 0 or above [`MAX_DELAY_BOUND_SECONDS`].
    MinDelayOutOfRange { min_delay_seconds: u64 },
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
            Self::MinDelayOutOfRange { min_delay_seconds } => write!(
                formatter,
                "shortest delay {min_delay_seconds} s is not 1 to {MAX_DELAY_BOUND_SECONDS}"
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
    min_delay_seconds: u64,
    alert_delays: AlertDelays,
}

impl DelayParams {
    /// The parameters of a network whose accounts have `max_pending_transfers` slots for
    /// delayed transfers (`MAX_PENDING_TRANSFERS`) and may set a delay of none or of at least
    /// `min_delay_seconds`, and whose alert levels delay by `alert_delays`.
    ///
    /// # Errors
    ///
    /// [`DelayParamsError::PendingTransfersOutOfRange`] unless `max_pending_transfers` is 1 to
    /// [`MAX_DELAYED_TRANSFER_SLOTS`], which is what the row of an account's slots holds, and
    /// otherwise [`DelayParamsError::MinDelayOutOfRange`] unless `min_delay_seconds` is 1 to
    /// [`MAX_DELAY_BOUND_SECONDS`]. A shortest delay of 1 allows every delay a definition can
    /// hold.
    pub const fn new(
        max_pending_transfers: usize,
        min_delay_seconds: u64,
        alert_delays: AlertDelays,
    ) -> Result<Self, DelayParamsError> {
        if max_pending_transfers == 0 || max_pending_transfers > MAX_DELAYED_TRANSFER_SLOTS {
            return Err(DelayParamsError::PendingTransfersOutOfRange {
                max_pending_transfers,
            });
        }
        if min_delay_seconds == 0 || min_delay_seconds > MAX_DELAY_BOUND_SECONDS {
            return Err(DelayParamsError::MinDelayOutOfRange { min_delay_seconds });
        }
        Ok(Self {
            max_pending_transfers,
            min_delay_seconds,
            alert_delays,
        })
    }

    /// The slots an account has for delayed transfers: what
    /// [`DelayedSlots::take_slot`](crate::DelayedSlots::take_slot) is asked with.
    pub const fn max_pending_transfers(&self) -> usize {
        self.max_pending_transfers
    }

    /// The shortest delay an account may set, in seconds of block time, other than none.
    pub const fn min_delay_seconds(&self) -> u64 {
        self.min_delay_seconds
    }

    /// The delay of each alert level.
    pub const fn alert_delays(&self) -> &AlertDelays {
        &self.alert_delays
    }

    /// Whether an account of this network may hold `definition` (AS-N-07): its transfer delay is
    /// none, or at least [`Self::min_delay_seconds`]. The type has already checked every other
    /// rule of a definition, the longest delay included.
    pub fn allows(&self, definition: &AccountDefinition) -> bool {
        let delay_seconds = definition.transfer_delay_seconds();
        delay_seconds == 0 || delay_seconds >= self.min_delay_seconds
    }
}

#[cfg(test)]
#[path = "delay_params_test.rs"]
mod delay_params_test;
