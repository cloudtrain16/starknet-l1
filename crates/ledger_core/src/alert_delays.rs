//! The network's `ALERT_DELAY` table: how long each alert level makes the actions of an
//! account's followers wait (AS-N-11, AS-N-12; P2P design item 30).
//!
//! The table is a parameter of the network, the same for every watchtower: a watchtower picks a
//! level, never a duration.

use core::fmt;

use crate::transaction_kinds::{AlertLevel, MAX_ALERT_LEVEL};

/// Number of alert levels, [`AlertLevel::None`] included: the length of the table.
pub const NUM_ALERT_LEVELS: usize = MAX_ALERT_LEVEL as usize + 1;

/// Why delays are not a network's `ALERT_DELAY` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertDelaysError {
    /// [`AlertLevel::None`] has a delay of `delay_seconds`, and no alert delays nothing.
    NoAlertDelays { delay_seconds: u64 },
    /// `level` has a shorter delay than the level below it.
    ShorterThanLowerLevel { level: AlertLevel },
}

impl fmt::Display for AlertDelaysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAlertDelays { delay_seconds } => write!(
                formatter,
                "alert level 0 has a delay of {delay_seconds} s, and no alert delays nothing"
            ),
            Self::ShorterThanLowerLevel { level } => write!(
                formatter,
                "alert level {level} has a shorter delay than the level below it"
            ),
        }
    }
}

impl std::error::Error for AlertDelaysError {}

/// The delay of each alert level, in seconds of block time. Built only through [`Self::new`],
/// which keeps two rules: [`AlertLevel::None`] delays nothing, and a higher level never delays
/// less than a lower one. So the highest level among an account's watchtowers is the one with
/// the longest delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AlertDelays([u64; NUM_ALERT_LEVELS]);

impl AlertDelays {
    /// The table whose entry `n` is the delay of alert level `n`, in seconds.
    ///
    /// # Errors
    ///
    /// [`AlertDelaysError::NoAlertDelays`] when entry 0 is not 0, and otherwise
    /// [`AlertDelaysError::ShorterThanLowerLevel`] for the lowest level whose delay is below
    /// the delay of the level under it.
    pub fn new(delay_seconds_by_level: [u64; NUM_ALERT_LEVELS]) -> Result<Self, AlertDelaysError> {
        let delays = Self(delay_seconds_by_level);
        let no_alert_delay_seconds = delays.delay_seconds(AlertLevel::None);
        if no_alert_delay_seconds != 0 {
            return Err(AlertDelaysError::NoAlertDelays {
                delay_seconds: no_alert_delay_seconds,
            });
        }
        for levels in AlertLevel::ALL.windows(2) {
            let (lower, level) = (levels[0], levels[1]);
            if delays.delay_seconds(level) < delays.delay_seconds(lower) {
                return Err(AlertDelaysError::ShorterThanLowerLevel { level });
            }
        }
        Ok(delays)
    }

    /// The delay of `level`, in seconds: 0 for [`AlertLevel::None`].
    pub const fn delay_seconds(&self, level: AlertLevel) -> u64 {
        // A level's number is at most MAX_ALERT_LEVEL, the table's last index.
        self.0[level.number() as usize]
    }

    /// The delay of the highest of `levels`, in seconds, which is the longest of their delays:
    /// the alert delay of an account whose watchtowers are at these levels. 0 for no levels.
    pub fn longest_delay_seconds(&self, levels: impl IntoIterator<Item = AlertLevel>) -> u64 {
        levels
            .into_iter()
            .max()
            .map_or(0, |highest| self.delay_seconds(highest))
    }

    /// The delay of the highest alert level, in seconds: the longest of the table, since
    /// [`Self::new`] keeps a higher level from delaying less. The longest an alert can make an
    /// action wait.
    pub const fn highest_delay_seconds(&self) -> u64 {
        self.0[NUM_ALERT_LEVELS - 1]
    }

    /// The delays in seconds, by level number.
    pub const fn delay_seconds_by_level(&self) -> [u64; NUM_ALERT_LEVELS] {
        self.0
    }
}

#[cfg(test)]
#[path = "alert_delays_test.rs"]
mod alert_delays_test;
