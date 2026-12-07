//! How much of the proven chain lies between two checkpoints (design §8.4), and whether that
//! fits one reply.

use crate::authorization_proof::CHECKPOINT_ENTRIES;
use crate::proven_ranges_reply::{MAX_PROVEN_RANGES_PER_REPLY, MAX_RECORDS_PER_REPLY};

/// The size of a run of consecutive ranges: an interval between two checkpoints, or a part of
/// one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IntervalSize {
    pub num_ranges: u64,
    /// Records of the ranges' blocks: one per transaction.
    pub num_records: u64,
    /// Entries of the ranges' blocks: one per signature a proof covers.
    pub num_entries: u64,
}

impl IntervalSize {
    /// No range.
    pub const EMPTY: Self = Self {
        num_ranges: 0,
        num_records: 0,
        num_entries: 0,
    };

    /// Whether it holds no range.
    pub const fn is_empty(&self) -> bool {
        self.num_ranges == 0
    }

    /// The size of this run followed by `next`; `None` if a count would pass `u64::MAX`, which
    /// no counts of ranges a node verified do.
    #[must_use]
    pub const fn checked_plus(self, next: Self) -> Option<Self> {
        let (Some(num_ranges), Some(num_records), Some(num_entries)) = (
            self.num_ranges.checked_add(next.num_ranges),
            self.num_records.checked_add(next.num_records),
            self.num_entries.checked_add(next.num_entries),
        ) else {
            return None;
        };
        Some(Self {
            num_ranges,
            num_records,
            num_entries,
        })
    }

    /// Whether an interval of this size is one a node accepts in one reply: at most
    /// [`CHECKPOINT_ENTRIES`] entries, [`MAX_PROVEN_RANGES_PER_REPLY`] ranges and
    /// [`MAX_RECORDS_PER_REPLY`] records.
    pub const fn fits_one_reply(&self) -> bool {
        self.num_entries <= CHECKPOINT_ENTRIES
            && self.num_ranges <= MAX_PROVEN_RANGES_PER_REPLY as u64
            && self.num_records <= MAX_RECORDS_PER_REPLY as u64
    }

    /// The checkpoint rule (design §8.4), as a node applies it each time its proven chain is
    /// extended: whether the chain proof that ends an interval of this size is kept as a
    /// checkpoint when the ranges of `next`, one listing, are proven after it. It is when the
    /// two together would not fit one reply, so an interval never passes
    /// [`CHECKPOINT_ENTRIES`]. A node holds a chain proof only where a listing ended, so its
    /// checkpoints are among those range ends: the last of them that keeps its interval
    /// within a reply. For a prover's node, which is given one range at a time, that is the
    /// last such range end of all. An interval with no range ends at the checkpoint before
    /// it, or at genesis: nothing new to keep.
    pub const fn ends_at_checkpoint_before(&self, next: Self) -> bool {
        if self.is_empty() {
            return false;
        }
        // Counts past `u64::MAX` are past every cap.
        match self.checked_plus(next) {
            Some(together) => !together.fits_one_reply(),
            None => true,
        }
    }
}

#[cfg(test)]
#[path = "interval_size_test.rs"]
mod interval_size_test;
