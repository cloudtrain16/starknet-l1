//! The producer's main chain as seen from its tip changes: which blocks each switch dropped and
//! added, how deep the reorgs went, and whose blocks survived. These are the propagation
//! figures the design wants from a test network (design §7.1).

use core::fmt;

use starknet_pq_metrics::histogram::Histogram;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::{Address, BlockHash};
use starknet_pq_p2p::storage::{ChainTip, StoredHeader};
use starknet_pq_p2p::units::Height;

/// What the watch keeps per main-chain block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainBlock {
    pub hash: BlockHash,
    pub reward_address: Address,
    /// The header's gas: zero for a block without transactions.
    pub gas: u64,
    /// The header's timestamp, in seconds since the Unix epoch.
    pub timestamp: u64,
}

/// The buckets of [`ChainWatch::block_intervals`], in milliseconds: 1 second to 10 minutes.
pub const BLOCK_INTERVAL_BOUNDS_MS: &[u64] = &[
    1_000, 2_000, 5_000, 10_000, 15_000, 20_000, 30_000, 45_000, 60_000, 90_000, 120_000, 180_000,
    300_000, 600_000,
];

/// What one tip change did to the main chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TipSwitch {
    pub height: Height,
    /// Blocks of the old main chain no longer on it; zero for a plain extension.
    pub dropped: u64,
    pub added: u64,
}

/// The tip's ancestry could not be walked back to the known chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainWatchError {
    /// The producer has no stored header for this block.
    MissingHeader(BlockHash),
    /// The walk reached a genesis other than the watched chain's.
    ForeignGenesis(BlockHash),
}

impl fmt::Display for ChainWatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeader(block_hash) => {
                write!(formatter, "no validated header for block {block_hash}")
            }
            Self::ForeignGenesis(block_hash) => {
                write!(
                    formatter,
                    "block {block_hash} descends from another genesis"
                )
            }
        }
    }
}

impl std::error::Error for ChainWatchError {}

/// The main chain from genesis, by height, with reorg counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainWatch {
    main_chain: Vec<ChainBlock>,
    num_reorgs: u64,
    max_reorg_depth: u64,
    blocks_dropped: u64,
    block_intervals: Histogram,
}

impl ChainWatch {
    pub fn new(genesis: &BlockHeader) -> Self {
        Self {
            main_chain: vec![ChainBlock {
                hash: genesis.hash(),
                reward_address: genesis.reward_address,
                gas: genesis.gas,
                timestamp: genesis.timestamp,
            }],
            num_reorgs: 0,
            max_reorg_depth: 0,
            blocks_dropped: 0,
            block_intervals: Histogram::new(BLOCK_INTERVAL_BOUNDS_MS),
        }
    }

    /// A watch that starts on `main_chain`, genesis first: the chain a producer continues
    /// from its storage. The reorg counters start at zero, and the block intervals empty.
    ///
    /// # Panics
    ///
    /// If `main_chain` is empty: a chain has at least its genesis block.
    pub fn from_main_chain(main_chain: Vec<ChainBlock>) -> Self {
        assert!(!main_chain.is_empty(), "a chain has a genesis block");
        Self {
            main_chain,
            num_reorgs: 0,
            max_reorg_depth: 0,
            blocks_dropped: 0,
            block_intervals: Histogram::new(BLOCK_INTERVAL_BOUNDS_MS),
        }
    }

    /// Walks from `tip` back to the first block already on the watched chain, through
    /// `header` (the producer's validated headers), and replaces everything above it.
    ///
    /// # Errors
    ///
    /// A block on the way has no validated header, or the walk ended at another genesis.
    pub async fn tip_changed<Fut>(
        &mut self,
        tip: ChainTip,
        header: impl Fn(BlockHash) -> Fut,
    ) -> Result<TipSwitch, ChainWatchError>
    where
        Fut: Future<Output = Option<StoredHeader>>,
    {
        let mut new_blocks = Vec::new();
        let mut current = tip.hash;
        let fork_height = loop {
            if let Some(height) = self.height_of(current) {
                break height;
            }
            let Some(stored) = header(current).await else {
                return Err(ChainWatchError::MissingHeader(current));
            };
            if stored.height == Height::GENESIS {
                return Err(ChainWatchError::ForeignGenesis(current));
            }
            new_blocks.push(ChainBlock {
                hash: current,
                reward_address: stored.header.reward_address,
                gas: stored.header.gas,
                timestamp: stored.header.timestamp,
            });
            current = stored.header.parent_hash;
        };
        let dropped = self.main_chain.len() - (fork_height + 1);
        self.main_chain.truncate(fork_height + 1);
        new_blocks.reverse();
        let added = new_blocks.len();
        for block in new_blocks {
            // The genesis timestamp is a constant of the network, not when mining began: the
            // gap to the first block says nothing about the block interval.
            if self.height() > Height::GENESIS {
                let parent_timestamp = self.tip().timestamp;
                // A header's timestamp may be before its parent's: that interval counts as
                // zero.
                let interval_secs = block.timestamp.saturating_sub(parent_timestamp);
                self.block_intervals
                    .observe_ms(interval_secs.saturating_mul(1_000));
            }
            self.main_chain.push(block);
        }
        let dropped = u64::try_from(dropped).expect("a chain length fits in a u64");
        if dropped > 0 {
            self.num_reorgs += 1;
            self.max_reorg_depth = self.max_reorg_depth.max(dropped);
            self.blocks_dropped += dropped;
        }
        Ok(TipSwitch {
            height: self.height(),
            dropped,
            added: u64::try_from(added).expect("a chain length fits in a u64"),
        })
    }

    /// The height of `block_hash` if it is on the watched chain.
    fn height_of(&self, block_hash: BlockHash) -> Option<usize> {
        // Switches are near the tip, so the search starts there.
        self.main_chain
            .iter()
            .rposition(|block| block.hash == block_hash)
    }

    pub fn height(&self) -> Height {
        Height(u64::try_from(self.main_chain.len() - 1).expect("a chain length fits in a u64"))
    }

    pub fn tip(&self) -> ChainBlock {
        *self
            .main_chain
            .last()
            .expect("the chain always holds genesis")
    }

    /// Main-chain blocks rewarded to `reward_address`.
    pub fn blocks_by(&self, reward_address: Address) -> u64 {
        self.count(|block| block.reward_address == reward_address)
    }

    /// Main-chain blocks with at least one transaction.
    pub fn blocks_with_txs(&self) -> u64 {
        self.count(|block| block.gas > 0)
    }

    /// Gas of the main chain's blocks above genesis. A reorg can lower it.
    pub fn gas_used(&self) -> u128 {
        self.main_chain[1..]
            .iter()
            .map(|block| u128::from(block.gas))
            .sum()
    }

    fn count(&self, predicate: impl Fn(&ChainBlock) -> bool) -> u64 {
        u64::try_from(
            self.main_chain[1..]
                .iter()
                .filter(|block| predicate(block))
                .count(),
        )
        .expect("a chain length fits in a u64")
    }

    pub const fn num_reorgs(&self) -> u64 {
        self.num_reorgs
    }

    pub const fn max_reorg_depth(&self) -> u64 {
        self.max_reorg_depth
    }

    pub const fn blocks_dropped(&self) -> u64 {
        self.blocks_dropped
    }

    /// The time between the timestamps of each block that joined the main chain since the
    /// watch started and its parent's, to the second. Blocks learned in a sync count like
    /// blocks relayed, and a block that joins again after a reorg counts again. A child of
    /// genesis is not measured: the genesis timestamp is not a time anything was mined at.
    pub const fn block_intervals(&self) -> &Histogram {
        &self.block_intervals
    }
}

#[cfg(test)]
#[path = "chain_watch_test.rs"]
mod chain_watch_test;
