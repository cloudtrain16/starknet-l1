//! Where a prover closes a range (design §8.7): at the first block at least `depth` deep where
//! the range holds `max_txs` transactions or spans `max_blocks` blocks, and never past the wire
//! caps of design §8.3.

use starknet_pq_p2p::authorization_proof::{
    MAX_AUTHORIZATION_PROOF_BLOCKS, MAX_AUTHORIZATION_PROOF_TXS,
};

/// A prover's settings for closing ranges: `N`, `K` and `D` of design §8.7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangePolicy {
    /// `N`: a range closes once it holds this many transactions, 1 to
    /// [`MAX_AUTHORIZATION_PROOF_TXS`].
    pub max_txs: usize,
    /// `K`: a range closes once it spans this many blocks, with or without transactions, 1 to
    /// [`MAX_AUTHORIZATION_PROOF_BLOCKS`].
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
    /// Close the open range without it, which it would carry past a wire cap, and start the
    /// next range with it.
    CloseBefore,
}

impl RangePolicy {
    /// The policy of a prover that does not say: ranges of about a hundred transactions, where
    /// a proof is well below the signatures it replaces (design §8.3), at most an hour of the
    /// devnet's 10-second blocks, and 6 blocks deep.
    pub const DEFAULT: Self = Self {
        max_txs: 96,
        max_blocks: 360,
        depth: 6,
    };

    /// What to do with a block of `block_txs` transactions after an open range of `num_blocks`
    /// blocks holding `num_txs` transactions. A block always fits an empty range, since one
    /// block holds at most [`MAX_AUTHORIZATION_PROOF_TXS`] transactions on the wire.
    pub fn next_block(&self, num_blocks: usize, num_txs: usize, block_txs: usize) -> NextBlock {
        let over_cap = num_blocks + 1 > MAX_AUTHORIZATION_PROOF_BLOCKS
            || num_txs + block_txs > MAX_AUTHORIZATION_PROOF_TXS;
        if over_cap && num_blocks > 0 {
            return NextBlock::CloseBefore;
        }
        NextBlock::Add {
            close: num_txs + block_txs >= self.max_txs || num_blocks + 1 >= self.max_blocks,
        }
    }
}

#[cfg(test)]
#[path = "range_policy_test.rs"]
mod range_policy_test;
