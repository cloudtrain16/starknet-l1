//! The alert of a watchtower that is active at a block (`docs/agents/ACCOUNT_TX_DESIGN.md`,
//! 6.3), read from the watchtower's account record.
//!
//! A record holds the level of the watchtower's last alert and the time it was raised. The
//! alert is active from the block that raised it, and expires at
//! `due(raised at, the step of its level)`: it is active in a block stamped before that time
//! and in none stamped at it or later. Nothing lowers an alert, so a record keeps the level
//! of one that has expired.

use core::fmt;

use crate::account::AccountRecord;
use crate::alert_delays::AlertDelays;
use crate::time_grid::{DueTimeOverflow, TimeGrid};
use crate::transaction_kinds::AlertLevel;

/// Why the alert a record holds is not one an alert action writes: the state breaks its own
/// rule, since an alert is refused unless its level names a step and its expiry fits a `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertRecordError {
    /// The record's `level` names no step of the network's table.
    LevelNamesNoStep { level: AlertLevel },
    /// The time the record's alert expires does not fit a `u64`.
    ExpiryOverflow(DueTimeOverflow),
}

impl fmt::Display for AlertRecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LevelNamesNoStep { level } => write!(
                formatter,
                "a record at alert level {level}, which names no step of the network"
            ),
            Self::ExpiryOverflow(overflow) => {
                write!(formatter, "the alert of a record: {overflow}")
            }
        }
    }
}

impl std::error::Error for AlertRecordError {}

/// An alert that is active at a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ActiveAlert {
    /// Its level, above [`AlertLevel::None`].
    pub level: AlertLevel,
    /// The step its level names, in seconds: how long a transfer of an account that names
    /// the watchtower waits from its own request, at least.
    pub step_seconds: u64,
    /// The timestamp, in seconds, of the block that first raised it. An alert that rose to a
    /// higher level while it was active keeps this time.
    pub raised_at: u64,
    /// The first block timestamp, in seconds, at which it is not active any more.
    pub expires_at: u64,
}

/// The alert of the account with `record` that is active in a block stamped `timestamp`, in
/// seconds, on a network with the steps `alert_delays` and the grid `time_grid`. `None` for a
/// record that never raised an alert, and for one whose alert has expired: its expiry is at
/// or before `timestamp`.
///
/// # Errors
///
/// [`AlertRecordError`] for a record whose alert no alert action could have written.
pub fn active_alert(
    record: &AccountRecord,
    alert_delays: &AlertDelays,
    time_grid: TimeGrid,
    timestamp: u64,
) -> Result<Option<ActiveAlert>, AlertRecordError> {
    let level = record.alert_level;
    if level == AlertLevel::None {
        return Ok(None);
    }
    let step_seconds = alert_delays
        .step_seconds(level)
        .ok_or(AlertRecordError::LevelNamesNoStep { level })?;
    let expires_at = time_grid
        .due(record.alert_raised_at, step_seconds)
        .map_err(AlertRecordError::ExpiryOverflow)?;
    Ok((timestamp < expires_at).then_some(ActiveAlert {
        level,
        step_seconds,
        raised_at: record.alert_raised_at,
        expires_at,
    }))
}

#[cfg(test)]
#[path = "active_alert_test.rs"]
mod active_alert_test;
