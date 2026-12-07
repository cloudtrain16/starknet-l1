//! Where a prover closes a range (design §8.9): at the first block at least `depth` deep where
//! the range holds `max_signatures` signatures or spans `max_blocks` blocks, never without a
//! signature, and never past the prover's own cap on a range's signatures.

use starknet_pq_p2p::block::MAX_TXS_PER_BLOCK_WIRE;
use starknet_pq_p2p::proven_ranges_reply::MAX_RECORDS_PER_REPLY;

/// Most blocks a policy closes a range at. A range with no signature has no such limit: it
/// stays open until one comes (design §8.4).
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
    /// `K`: a range that holds a signature closes once it spans this many blocks, 1 to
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

    /// What to do with a block of `block_signatures` signatures after an open range of
    /// `num_blocks` blocks holding `num_signatures` signatures. A range closes only with a
    /// signature in it: a proof needs one (design §8.4), so a range of blocks without any
    /// stays open, however many they are, and the first block that brings one closes it if
    /// the range is at `max_blocks` or past it by then.
    pub fn next_block(
        &self,
        num_blocks: usize,
        num_signatures: usize,
        block_signatures: usize,
    ) -> NextBlock {
        let would_hold = num_signatures + block_signatures;
        // Only a range that already holds a signature can close without the block.
        if num_signatures > 0 && would_hold > MAX_RANGE_SIGNATURES {
            return NextBlock::CloseBefore;
        }
        NextBlock::Add {
            close: would_hold > 0
                && (would_hold >= self.max_signatures || num_blocks + 1 >= self.max_blocks),
        }
    }
}

/// Whether the records of a range leave room for the next block's. A range is listed whole,
/// with one record per transaction, and a listing holds at most [`MAX_RECORDS_PER_REPLY`]
/// records (design §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordsRoom {
    /// The block's records fit the range.
    Fits,
    /// They do not, and the range holds a signature: it closes without the block.
    CloseBefore,
    /// They do not, and the range holds no signature, so it cannot close without the block:
    /// no listing can hold the range with the block in it. The block's transactions count
    /// whole here, whether a proof covers them or not.
    CannotBeListed,
}

/// The room the next block of `block_txs` transactions has in an open range that holds
/// `num_records` records and `num_signatures` signatures.
pub const fn records_room(
    num_records: usize,
    num_signatures: usize,
    block_txs: usize,
) -> RecordsRoom {
    if num_records + block_txs <= MAX_RECORDS_PER_REPLY {
        RecordsRoom::Fits
    } else if num_signatures > 0 {
        RecordsRoom::CloseBefore
    } else {
        RecordsRoom::CannotBeListed
    }
}

#[cfg(test)]
#[path = "range_policy_test.rs"]
mod range_policy_test;
