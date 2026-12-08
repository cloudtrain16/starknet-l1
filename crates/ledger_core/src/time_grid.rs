//! The grid of times at which something becomes due (`docs/agents/ACCOUNT_TX_DESIGN.md`,
//! part 1): a transfer's release time, the time a pending config change is due, the expiry of
//! an alert, and the end of the spacing between two changes.
//!
//! Every such time is rounded up to a multiple of a network's `TIME_GRID`, so that a block's
//! result is the same for every timestamp inside one grid cell. Times are block timestamps, in
//! seconds since the Unix epoch, and delays are in seconds.

use core::fmt;
use core::num::NonZeroU64;

/// A grid of zero seconds, which is no grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroTimeGrid;

impl fmt::Display for ZeroTimeGrid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "a time grid of 0 s: a network's is at least 1")
    }
}

impl std::error::Error for ZeroTimeGrid {}

/// The time at which something requested at `time` with a delay of `delay_seconds` becomes
/// due does not fit a `u64`. A transaction that asks for such a time is invalid; it does not
/// wait for a time that never comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DueTimeOverflow {
    pub time: u64,
    pub delay_seconds: u64,
}

impl fmt::Display for DueTimeOverflow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "what is delayed {} s from second {} is due past the last time",
            self.delay_seconds, self.time
        )
    }
}

impl std::error::Error for DueTimeOverflow {}

/// A network's `TIME_GRID`: the number of seconds, at least 1, that every due time is a
/// multiple of. A grid of 1 rounds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimeGrid {
    seconds: NonZeroU64,
}

impl TimeGrid {
    /// The grid of `seconds`.
    ///
    /// # Errors
    ///
    /// [`ZeroTimeGrid`] when `seconds` is 0.
    pub const fn new(seconds: u64) -> Result<Self, ZeroTimeGrid> {
        match NonZeroU64::new(seconds) {
            Some(seconds) => Ok(Self { seconds }),
            None => Err(ZeroTimeGrid),
        }
    }

    /// The grid's cell, in seconds.
    pub const fn seconds(self) -> u64 {
        self.seconds.get()
    }

    /// `due(time, delay_seconds)` of the design: the first block timestamp at which something
    /// requested in a block of timestamp `time`, with a delay of `delay_seconds`, is in force.
    /// With no delay it is `time` itself, not rounded: the same block. Otherwise it is
    /// `time + delay_seconds` rounded up to a multiple of the grid, so it is never early and
    /// is late by less than one cell.
    ///
    /// # Errors
    ///
    /// [`DueTimeOverflow`] when the rounded time does not fit a `u64`.
    pub const fn due(self, time: u64, delay_seconds: u64) -> Result<u64, DueTimeOverflow> {
        if delay_seconds == 0 {
            return Ok(time);
        }
        let Some(unrounded) = time.checked_add(delay_seconds) else {
            return Err(DueTimeOverflow {
                time,
                delay_seconds,
            });
        };
        match unrounded.checked_next_multiple_of(self.seconds.get()) {
            Some(due) => Ok(due),
            None => Err(DueTimeOverflow {
                time,
                delay_seconds,
            }),
        }
    }
}

#[cfg(test)]
#[path = "time_grid_test.rs"]
mod time_grid_test;
