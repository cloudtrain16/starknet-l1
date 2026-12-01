//! The devnet's difficulty adjustment: the target is set again once per period of blocks, from
//! the time the period took, so as to hold a set block interval, as in Bitcoin (original design §4,
//! "The difficulty adjustment sets the difficulty target from the timestamps of the preceding
//! headers").
//!
//! It trusts header timestamps: the design's timestamp rules are open (P2P design §6.3), so a
//! producer that lies about the time moves the difficulty, by at most
//! [`MAX_ADJUSTMENT_FACTOR`] per period. That is acceptable on a development network whose
//! producers are its operator's, and nowhere else.
//!
//! The interval it holds is a little above the one asked for: a period that happened to run
//! fast tightens the target by more than an equally slow one eases it, so the mean interval
//! settles at `period_blocks / (period_blocks - 1)` of the set one, 61 seconds for a minute
//! with periods of 60 blocks.

use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::storage::StoredHeader;
use starknet_pq_p2p::units::Target;

/// One adjustment changes the target by at most this factor, either way, as Bitcoin's does.
pub const MAX_ADJUSTMENT_FACTOR: u64 = 4;

/// The rule that sets the target of every block of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DifficultyAdjustment {
    /// The block interval the adjustment holds, in seconds, at least 1.
    pub block_interval_secs: u64,
    /// Blocks per period, at least 2. The blocks at heights `1..=period_blocks` are the first
    /// period, mined at the genesis block's target; each later period has the target the
    /// period before it gives.
    pub period_blocks: u64,
}

/// `value * numerator / denominator`, rounded down and saturating, for a `denominator` above
/// zero and a `numerator` whose product with `denominator` fits in a `u128`.
fn mul_div(value: u128, numerator: u128, denominator: u128) -> u128 {
    // value = quotient * denominator + remainder, so the result is
    // quotient * numerator + remainder * numerator / denominator, exactly.
    let quotient = value / denominator;
    let remainder = value % denominator;
    quotient
        .saturating_mul(numerator)
        .saturating_add(remainder * numerator / denominator)
}

impl DifficultyAdjustment {
    /// The target a child of `parent` must carry; `ancestor` resolves the headers before it.
    ///
    /// A child of the last block of a period starts a period. Its target is the period's,
    /// scaled by the time the period took over the time it should have taken, within
    /// [`MAX_ADJUSTMENT_FACTOR`] and never zero. The time a period took runs from the last
    /// block of the period before it to its own last block: `period_blocks` intervals. The
    /// first period is measured from its first block instead, one interval less, since the
    /// genesis block's timestamp is a constant of the network and not the time anything was
    /// mined at. A last block stamped before the first counts as no time at all.
    ///
    /// Every other block carries its parent's target.
    ///
    /// `None` for a block whose period cannot be measured because `ancestor` does not know one
    /// of its headers. A node holds every header of its own chain; of a peer's chain it can
    /// have forgotten some, and then it cannot tell which target the block must carry.
    pub fn next_target(
        &self,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Option<Target> {
        let parent_target = parent.header.difficulty_target;
        let parent_height = parent.height.0;
        if parent_height == 0 || !parent_height.is_multiple_of(self.period_blocks) {
            return Some(parent_target);
        }
        // The block the period is measured from: the last one of the period before, or the
        // first block of the chain.
        let first_height = parent_height.saturating_sub(self.period_blocks).max(1);
        let num_intervals = parent_height - first_height;
        let expected_secs = num_intervals.saturating_mul(self.block_interval_secs);
        if expected_secs == 0 {
            return Some(parent_target);
        }
        let mut first = *parent;
        for _ in 0..num_intervals {
            first = ancestor(first.header.parent_hash)?;
        }
        let actual_secs = parent
            .header
            .timestamp
            .saturating_sub(first.header.timestamp)
            // Rounded up, so that the target is never tightened by more than the factor.
            .clamp(
                expected_secs.div_ceil(MAX_ADJUSTMENT_FACTOR),
                expected_secs.saturating_mul(MAX_ADJUSTMENT_FACTOR),
            );
        // Both factors are below 2^64, so their product fits.
        let target = mul_div(
            parent_target.0,
            u128::from(actual_secs),
            u128::from(expected_secs),
        );
        Some(Target(target.max(1)))
    }
}

#[cfg(test)]
#[path = "difficulty_adjustment_test.rs"]
mod difficulty_adjustment_test;
