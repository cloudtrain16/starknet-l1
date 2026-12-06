//! Where a prover closes a range (design §8.9): at the first block at least `depth` deep where
//! the range holds `max_signatures` signatures or spans `max_blocks` blocks, and never past the
//! prover's own caps on a range.

use starknet_pq_p2p::block::MAX_TXS_PER_BLOCK_WIRE;

/// Most blocks one range spans, whatever its policy says.
pub const MAX_RANGE_BLOCKS: usize = 1_024;
/// Most signatures in one range, over all its blocks: as many as the transactions one block
/// can hold on the wire. It bounds what a prover sends a worker. A block's gas admits far
/// fewer signatures than this, so a range of one block fits.
pub const MAX_RANGE_SIGNATURES: usize = MAX_TXS_PER_BLOCK_WIRE;

/// A prover's settings for closing ranges: `N`, `K` and `D` of design §8.9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangePolicy {
    /// `N`: a range closes once it holds this many signatures, 1 to
    /// [`MAX_RANGE_SIGNATURES`].
    pub max_signatures: usize,
    /// `K`: a range closes once it spans this many blocks, with or without signatures, 1 to
    /// [`MAX_RANGE_BLOCKS`].
    pub max_blocks: usize,
    /// `D`: a block joins a range only once this many blocks are above it on the current chain,
    /// so that a reorg rarely reverts a proven block.
    pub depth: u64,
}

/// What to do with the next deep block of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextBlock {
    /// Add it to the open range, then close the range if `close` is set.
    Add { close: bool },
    /// Close the open range without it, which it would carry past a cap, and start the
    /// next range with it.
    CloseBefore,
}

impl RangePolicy {
    /// The policy of a prover that does not say: ranges of about a hundred signatures, where
    /// a proof is well below the signatures it replaces (design §8.1), at most an hour of the
    /// devnet's 10-second blocks, and 6 blocks deep.
    pub const DEFAULT: Self = Self {
        max_signatures: 96,
        max_blocks: 360,
        depth: 6,
    };

    /// What to do with a block of `block_signatures` signatures after an open range of `num_blocks`
    /// blocks holding `num_signatures` signatures. A block is always added to an empty range,
    /// whatever it holds: a range holds a block.
    pub fn next_block(
        &self,
        num_blocks: usize,
        num_signatures: usize,
        block_signatures: usize,
    ) -> NextBlock {
        let over_cap = num_blocks + 1 > MAX_RANGE_BLOCKS
            || num_signatures + block_signatures > MAX_RANGE_SIGNATURES;
        if over_cap && num_blocks > 0 {
            return NextBlock::CloseBefore;
        }
        NextBlock::Add {
            close: num_signatures + block_signatures >= self.max_signatures
                || num_blocks + 1 >= self.max_blocks,
        }
    }
}

#[cfg(test)]
#[path = "range_policy_test.rs"]
mod range_policy_test;
