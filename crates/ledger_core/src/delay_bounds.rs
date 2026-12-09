//! The bounds a network sets on the delays of an account's config, and its time grid
//! (`docs/agents/ACCOUNT_TX_DESIGN.md`, part 1, "Network parameters").
//!
//! They are rules of the network: every node runs with the same ones, and a node with others
//! judges the same block differently. They are checked together, where a network's
//! configuration is built. A devnet sets seconds where a production network sets hours.
//!
//! A definition is held to the bounds where it enters a network's state, a declaration or a
//! definition change ([`DelayBounds::check_definition`], design 3.1). The time
//! grid rounds every time a rule computes: when a change is due, when an alert expires, when
//! a transfer is released.

use core::fmt;

use crate::account_definition::AccountDefinition;
use crate::account_delays::RecoveryDelay;
use crate::time_grid::TimeGrid;

/// The longest delay any network allows, in seconds: 365 days. It is the one bound that is a
/// constant of the code, and it keeps every due time computed from a plausible timestamp far
/// inside a `u64`.
pub const MAX_DELAY_BOUND_SECONDS: u64 = 365 * 24 * 60 * 60;

/// Why values are not a network's [`DelayBounds`]. Each names the first rule, in the order of
/// [`DelayBounds::new`], that the values break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayBoundsError {
    /// `min_transfer_delay_seconds` is 0 or above `max_transfer_delay_seconds`.
    MinTransferDelayOutOfRange {
        min_transfer_delay_seconds: u64,
        max_transfer_delay_seconds: u64,
    },
    /// `max_transfer_delay_seconds` is above `max_owner_delay_seconds`.
    MaxTransferDelayAboveOwnerDelay {
        max_transfer_delay_seconds: u64,
        max_owner_delay_seconds: u64,
    },
    /// `max_owner_delay_seconds` is above `max_recovery_delay_seconds`.
    MaxOwnerDelayAboveRecoveryDelay {
        max_owner_delay_seconds: u64,
        max_recovery_delay_seconds: u64,
    },
    /// `max_recovery_delay_seconds` is above [`MAX_DELAY_BOUND_SECONDS`].
    MaxRecoveryDelayAboveCeiling { max_recovery_delay_seconds: u64 },
    /// `time_grid_seconds` is 0 or above `min_transfer_delay_seconds`.
    TimeGridOutOfRange {
        time_grid_seconds: u64,
        min_transfer_delay_seconds: u64,
    },
}

impl fmt::Display for DelayBoundsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MinTransferDelayOutOfRange {
                min_transfer_delay_seconds,
                max_transfer_delay_seconds,
            } => write!(
                formatter,
                "shortest transfer delay {min_transfer_delay_seconds} s is not 1 to the longest, \
                 {max_transfer_delay_seconds} s"
            ),
            Self::MaxTransferDelayAboveOwnerDelay {
                max_transfer_delay_seconds,
                max_owner_delay_seconds,
            } => write!(
                formatter,
                "longest transfer delay {max_transfer_delay_seconds} s is above the longest \
                 owner delay, {max_owner_delay_seconds} s"
            ),
            Self::MaxOwnerDelayAboveRecoveryDelay {
                max_owner_delay_seconds,
                max_recovery_delay_seconds,
            } => write!(
                formatter,
                "longest owner delay {max_owner_delay_seconds} s is above the longest recovery \
                 delay, {max_recovery_delay_seconds} s"
            ),
            Self::MaxRecoveryDelayAboveCeiling {
                max_recovery_delay_seconds,
            } => write!(
                formatter,
                "longest recovery delay {max_recovery_delay_seconds} s is above \
                 {MAX_DELAY_BOUND_SECONDS} s, the longest any network allows"
            ),
            Self::TimeGridOutOfRange {
                time_grid_seconds,
                min_transfer_delay_seconds,
            } => write!(
                formatter,
                "time grid {time_grid_seconds} s is not 1 to the shortest transfer delay, \
                 {min_transfer_delay_seconds} s"
            ),
        }
    }
}

impl std::error::Error for DelayBoundsError {}

/// Why a network's [`DelayBounds`] refuse a definition. Each names the first bound, in the
/// order of [`DelayBounds::check_definition`], that the definition's delays break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefinitionDelayError {
    /// The definition has a guardian and its `transfer_delay_seconds` is below the network's
    /// `min_transfer_delay_seconds`.
    TransferDelayTooShort {
        transfer_delay_seconds: u64,
        min_transfer_delay_seconds: u64,
    },
    /// `transfer_delay_seconds` is above the network's `max_transfer_delay_seconds`.
    TransferDelayTooLong {
        transfer_delay_seconds: u64,
        max_transfer_delay_seconds: u64,
    },
    /// `owner_delay_seconds` is above the network's `max_owner_delay_seconds`.
    OwnerDelayTooLong {
        owner_delay_seconds: u64,
        max_owner_delay_seconds: u64,
    },
    /// `recovery_delay_seconds` is above the network's `max_recovery_delay_seconds`.
    RecoveryDelayTooLong {
        recovery_delay_seconds: u64,
        max_recovery_delay_seconds: u64,
    },
}

impl fmt::Display for DefinitionDelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransferDelayTooShort {
                transfer_delay_seconds,
                min_transfer_delay_seconds,
            } => write!(
                formatter,
                "transfer delay {transfer_delay_seconds} s of an account with a guardian is \
                 below the network's shortest, {min_transfer_delay_seconds} s"
            ),
            Self::TransferDelayTooLong {
                transfer_delay_seconds,
                max_transfer_delay_seconds,
            } => write!(
                formatter,
                "transfer delay {transfer_delay_seconds} s is above the network's longest, \
                 {max_transfer_delay_seconds} s"
            ),
            Self::OwnerDelayTooLong {
                owner_delay_seconds,
                max_owner_delay_seconds,
            } => write!(
                formatter,
                "owner delay {owner_delay_seconds} s is above the network's longest, \
                 {max_owner_delay_seconds} s"
            ),
            Self::RecoveryDelayTooLong {
                recovery_delay_seconds,
                max_recovery_delay_seconds,
            } => write!(
                formatter,
                "recovery delay {recovery_delay_seconds} s is above the network's longest, \
                 {max_recovery_delay_seconds} s"
            ),
        }
    }
}

impl std::error::Error for DefinitionDelayError {}

/// A network's bounds on the three delays of a config, and its time grid. Built only through
/// [`Self::new`], which checks them together, so a value of the type is one a network can run
/// with: `1 ≤ time grid ≤ shortest transfer delay ≤ longest transfer delay ≤ longest owner
/// delay ≤ longest recovery delay ≤` [`MAX_DELAY_BOUND_SECONDS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DelayBounds {
    min_transfer_delay_seconds: u64,
    max_transfer_delay_seconds: u64,
    max_owner_delay_seconds: u64,
    max_recovery_delay_seconds: u64,
    time_grid: TimeGrid,
}

impl DelayBounds {
    /// The bounds of a network whose accounts set a transfer delay of
    /// `min_transfer_delay_seconds` to `max_transfer_delay_seconds` (`MIN_TRANSFER_DELAY`,
    /// `MAX_TRANSFER_DELAY`), an owner delay of at most `max_owner_delay_seconds`
    /// (`MAX_OWNER_DELAY`) and a recovery delay of at most `max_recovery_delay_seconds`
    /// (`MAX_RECOVERY_DELAY`), and whose due times are multiples of `time_grid_seconds`
    /// (`TIME_GRID`). All are in seconds of block time, and every bound is inclusive.
    ///
    /// # Errors
    ///
    /// The first of these that the values break, in this order:
    /// [`DelayBoundsError::MinTransferDelayOutOfRange`] unless `min_transfer_delay_seconds` is
    /// 1 to `max_transfer_delay_seconds`;
    /// [`DelayBoundsError::MaxTransferDelayAboveOwnerDelay`] unless
    /// `max_transfer_delay_seconds` is at most `max_owner_delay_seconds`;
    /// [`DelayBoundsError::MaxOwnerDelayAboveRecoveryDelay`] unless `max_owner_delay_seconds`
    /// is at most `max_recovery_delay_seconds`;
    /// [`DelayBoundsError::MaxRecoveryDelayAboveCeiling`] unless `max_recovery_delay_seconds`
    /// is at most [`MAX_DELAY_BOUND_SECONDS`]; and
    /// [`DelayBoundsError::TimeGridOutOfRange`] unless `time_grid_seconds` is 1 to
    /// `min_transfer_delay_seconds`.
    pub const fn new(
        min_transfer_delay_seconds: u64,
        max_transfer_delay_seconds: u64,
        max_owner_delay_seconds: u64,
        max_recovery_delay_seconds: u64,
        time_grid_seconds: u64,
    ) -> Result<Self, DelayBoundsError> {
        if min_transfer_delay_seconds == 0
            || min_transfer_delay_seconds > max_transfer_delay_seconds
        {
            return Err(DelayBoundsError::MinTransferDelayOutOfRange {
                min_transfer_delay_seconds,
                max_transfer_delay_seconds,
            });
        }
        if max_transfer_delay_seconds > max_owner_delay_seconds {
            return Err(DelayBoundsError::MaxTransferDelayAboveOwnerDelay {
                max_transfer_delay_seconds,
                max_owner_delay_seconds,
            });
        }
        if max_owner_delay_seconds > max_recovery_delay_seconds {
            return Err(DelayBoundsError::MaxOwnerDelayAboveRecoveryDelay {
                max_owner_delay_seconds,
                max_recovery_delay_seconds,
            });
        }
        if max_recovery_delay_seconds > MAX_DELAY_BOUND_SECONDS {
            return Err(DelayBoundsError::MaxRecoveryDelayAboveCeiling {
                max_recovery_delay_seconds,
            });
        }
        let time_grid = match TimeGrid::new(time_grid_seconds) {
            Ok(time_grid) if time_grid_seconds <= min_transfer_delay_seconds => time_grid,
            Ok(_) | Err(_) => {
                return Err(DelayBoundsError::TimeGridOutOfRange {
                    time_grid_seconds,
                    min_transfer_delay_seconds,
                });
            }
        };
        Ok(Self {
            min_transfer_delay_seconds,
            max_transfer_delay_seconds,
            max_owner_delay_seconds,
            max_recovery_delay_seconds,
            time_grid,
        })
    }

    /// `MIN_TRANSFER_DELAY`: the shortest transfer delay an account with a guardian may set,
    /// in seconds. At least 1.
    pub const fn min_transfer_delay_seconds(&self) -> u64 {
        self.min_transfer_delay_seconds
    }

    /// `MAX_TRANSFER_DELAY`: the longest transfer delay an account may set, in seconds.
    pub const fn max_transfer_delay_seconds(&self) -> u64 {
        self.max_transfer_delay_seconds
    }

    /// `MAX_OWNER_DELAY`: the longest owner delay an account may set, in seconds.
    pub const fn max_owner_delay_seconds(&self) -> u64 {
        self.max_owner_delay_seconds
    }

    /// `MAX_RECOVERY_DELAY`: the longest recovery delay an account may set, in seconds, other
    /// than "never". At most [`MAX_DELAY_BOUND_SECONDS`].
    pub const fn max_recovery_delay_seconds(&self) -> u64 {
        self.max_recovery_delay_seconds
    }

    /// `TIME_GRID`: the grid every due time is rounded up to.
    pub const fn time_grid(&self) -> TimeGrid {
        self.time_grid
    }

    /// Checks that an account of this network may hold `definition`
    /// (`docs/agents/ACCOUNT_TX_DESIGN.md`, 3.1). Every bound is inclusive. The definition's
    /// type has already checked the order of its delays, and that an account with no guardian
    /// has no recovery delay.
    ///
    /// # Errors
    ///
    /// The first of these that the definition's delays break, in this order:
    /// [`DefinitionDelayError::TransferDelayTooShort`] if the definition has a guardian and
    /// its transfer delay is below [`Self::min_transfer_delay_seconds`] (an account with no
    /// guardian may set any transfer delay from none);
    /// [`DefinitionDelayError::TransferDelayTooLong`] if its transfer delay is above
    /// [`Self::max_transfer_delay_seconds`]; [`DefinitionDelayError::OwnerDelayTooLong`] if
    /// its owner delay is above [`Self::max_owner_delay_seconds`]; and
    /// [`DefinitionDelayError::RecoveryDelayTooLong`] if it has a recovery delay above
    /// [`Self::max_recovery_delay_seconds`].
    pub fn check_definition(
        &self,
        definition: &AccountDefinition,
    ) -> Result<(), DefinitionDelayError> {
        let transfer_delay_seconds = definition.transfer_delay_seconds();
        if definition.guardian().is_some()
            && transfer_delay_seconds < self.min_transfer_delay_seconds
        {
            return Err(DefinitionDelayError::TransferDelayTooShort {
                transfer_delay_seconds,
                min_transfer_delay_seconds: self.min_transfer_delay_seconds,
            });
        }
        if transfer_delay_seconds > self.max_transfer_delay_seconds {
            return Err(DefinitionDelayError::TransferDelayTooLong {
                transfer_delay_seconds,
                max_transfer_delay_seconds: self.max_transfer_delay_seconds,
            });
        }
        let owner_delay_seconds = definition.owner_delay_seconds();
        if owner_delay_seconds > self.max_owner_delay_seconds {
            return Err(DefinitionDelayError::OwnerDelayTooLong {
                owner_delay_seconds,
                max_owner_delay_seconds: self.max_owner_delay_seconds,
            });
        }
        if let RecoveryDelay::After(recovery_delay_seconds) = definition.recovery_delay()
            && recovery_delay_seconds > self.max_recovery_delay_seconds
        {
            return Err(DefinitionDelayError::RecoveryDelayTooLong {
                recovery_delay_seconds,
                max_recovery_delay_seconds: self.max_recovery_delay_seconds,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "delay_bounds_test.rs"]
mod delay_bounds_test;
