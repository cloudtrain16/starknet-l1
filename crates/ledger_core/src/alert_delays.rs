//! The network's alert steps (`docs/agents/ACCOUNT_TX_DESIGN.md`, 6.3): how long an alert of
//! each level lasts, and so how long it makes the transfers of the accounts that name its
//! watchtower wait from their own requests.
//!
//! The table is a parameter of the network, the same for every watchtower: an alert names a
//! step by its level, never a duration.

use core::fmt;

use crate::transaction_kinds::{AlertLevel, MAX_ALERT_LEVEL};

/// The most steps a network's table holds: one per alert level above [`AlertLevel::None`],
/// since an alert names its step by its level.
pub const MAX_ALERT_STEPS: usize = MAX_ALERT_LEVEL as usize;

/// Why durations are not a network's table of alert steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertDelaysError {
    /// The table has `num_steps` steps, above [`MAX_ALERT_STEPS`].
    TooManySteps { num_steps: usize },
    /// The step of `level` lasts no time: an alert at it would expire in the block that
    /// raises it.
    ZeroStep { level: AlertLevel },
    /// The step of `level` is not longer than the step of the level below it.
    NotLongerThanLowerLevel { level: AlertLevel },
}

impl fmt::Display for AlertDelaysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManySteps { num_steps } => write!(
                formatter,
                "{num_steps} alert steps: a network has at most {MAX_ALERT_STEPS}"
            ),
            Self::ZeroStep { level } => {
                write!(formatter, "the step of alert level {level} lasts 0 s")
            }
            Self::NotLongerThanLowerLevel { level } => write!(
                formatter,
                "the step of alert level {level} is not longer than the step of the level \
                 below it"
            ),
        }
    }
}

impl std::error::Error for AlertDelaysError {}

/// The steps of a network's alerts, in seconds of block time: the step of level 1 first.
/// Built only through [`Self::new`], which keeps three rules: at most [`MAX_ALERT_STEPS`]
/// steps, each of at least a second, each longer than the one before. So a higher level
/// always lasts longer, and the longest step is the last.
///
/// That the longest step is at most the longest transfer delay of the network is checked
/// where the two are put together ([`DelayParams::new`](crate::DelayParams::new)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AlertDelays {
    /// The steps, then 0 in every entry past `num_steps`, so that two tables of the same
    /// steps are equal.
    step_seconds: [u64; MAX_ALERT_STEPS],
    num_steps: usize,
}

impl AlertDelays {
    /// The table of a network that has no alert step: every alert names no step, so none is
    /// valid.
    pub const NO_STEPS: Self = Self {
        step_seconds: [0; MAX_ALERT_STEPS],
        num_steps: 0,
    };

    /// The table whose entry `n` is the step of alert level `n + 1`, in seconds.
    ///
    /// # Errors
    ///
    /// [`AlertDelaysError::TooManySteps`] for more than [`MAX_ALERT_STEPS`] entries, and
    /// otherwise, for the lowest level that breaks one, [`AlertDelaysError::ZeroStep`] when
    /// its step is 0 and [`AlertDelaysError::NotLongerThanLowerLevel`] when its step is not
    /// above the step of the level below it.
    pub fn new(step_seconds: &[u64]) -> Result<Self, AlertDelaysError> {
        if step_seconds.len() > MAX_ALERT_STEPS {
            return Err(AlertDelaysError::TooManySteps {
                num_steps: step_seconds.len(),
            });
        }
        let mut shorter_step_seconds = 0;
        // The levels above `AlertLevel::None`, lowest first: one per entry.
        for (step, level) in step_seconds.iter().zip(&AlertLevel::ALL[1..]) {
            if *step == 0 {
                return Err(AlertDelaysError::ZeroStep { level: *level });
            }
            if *step <= shorter_step_seconds {
                return Err(AlertDelaysError::NotLongerThanLowerLevel { level: *level });
            }
            shorter_step_seconds = *step;
        }
        let mut delays = Self::NO_STEPS;
        delays.step_seconds[..step_seconds.len()].copy_from_slice(step_seconds);
        delays.num_steps = step_seconds.len();
        Ok(delays)
    }

    /// The steps in seconds, the step of level 1 first.
    pub fn steps(&self) -> &[u64] {
        &self.step_seconds[..self.num_steps]
    }

    /// The step `level` names, in seconds: at least 1. `None` when `level` names no step of
    /// the table: [`AlertLevel::None`], and a level above the number of steps.
    pub fn step_seconds(&self, level: AlertLevel) -> Option<u64> {
        let step_index = usize::from(level.number()).checked_sub(1)?;
        self.steps().get(step_index).copied()
    }

    /// The longest step of the table, in seconds: its last, since [`Self::new`] keeps each
    /// step longer than the one before. The longest an alert can make a transfer wait from
    /// its request, which is no time on a network with no step: this 0 is that rule, not a
    /// stand-in for a missing value.
    pub const fn longest_step_seconds(&self) -> u64 {
        match self.num_steps.checked_sub(1) {
            Some(last_step_index) => self.step_seconds[last_step_index],
            None => 0,
        }
    }
}

#[cfg(test)]
#[path = "alert_delays_test.rs"]
mod alert_delays_test;
