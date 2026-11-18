//! The stored blocks and the current chain (design §4.0: tables `headers`, `main_chain`,
//! `chain_meta`, mirrored in memory), the block locator (§3.2), serving `GetHeaders` (§3.3)
//! and fork choice by most work among the chains with no invalid block (§4.5 step 10, §4.6).

use std::collections::HashMap;

use crate::block::BlockHeader;
use crate::hash::BlockHash;
use crate::storage::{BlockStatus, ChainTip, Storage, StoredHeader};
use crate::units::Height;

/// Dense entries at the start of a locator before the step starts doubling (design §3.2).
pub const LOCATOR_DENSE_ENTRIES: usize = 10;

/// How the current chain changes when the node moves to another block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reorg {
    /// Blocks leaving the chain, newest first; empty when the new block extends the tip.
    pub disconnect: Vec<BlockHash>,
    /// Blocks joining the chain, oldest first; empty when the target is an ancestor of the tip.
    pub connect: Vec<BlockHash>,
}

/// Every stored block (stateless validation passed), and which of them form the current chain.
#[derive(Debug)]
pub struct ChainIndex {
    blocks: HashMap<BlockHash, StoredHeader>,
    /// `main_chain[height]`, genesis first.
    main_chain: Vec<BlockHash>,
    tip: ChainTip,
}

impl ChainIndex {
    /// A chain holding only `genesis`, whose total work is its own target's.
    pub fn new(genesis: BlockHeader) -> Self {
        let hash = genesis.hash();
        let total_work = genesis.difficulty_target.work();
        let stored = StoredHeader {
            header: genesis,
            height: Height::GENESIS,
            total_work,
            status: BlockStatus::Stored,
        };
        Self {
            blocks: HashMap::from([(hash, stored)]),
            main_chain: vec![hash],
            tip: ChainTip {
                hash,
                height: Height::GENESIS,
                total_work,
            },
        }
    }

    /// Rebuilds from the tables (design §5.3 E9). `None` if the storage has no tip yet.
    pub fn from_storage(store: &impl Storage) -> Option<Self> {
        let tip = store.tip()?;
        let blocks: HashMap<BlockHash, StoredHeader> = store.headers().into_iter().collect();
        let mut main_chain = Vec::with_capacity(usize::try_from(tip.height.0).unwrap_or(0) + 1);
        for height in 0..=tip.height.0 {
            main_chain.push(store.main_chain_at(Height(height))?);
        }
        Some(Self {
            blocks,
            main_chain,
            tip,
        })
    }

    pub fn genesis_hash(&self) -> BlockHash {
        self.main_chain[0]
    }

    pub const fn tip(&self) -> ChainTip {
        self.tip
    }

    pub fn get(&self, block_hash: BlockHash) -> Option<&StoredHeader> {
        self.blocks.get(&block_hash)
    }

    pub fn contains(&self, block_hash: BlockHash) -> bool {
        self.blocks.contains_key(&block_hash)
    }

    pub fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
        usize::try_from(height.0)
            .ok()
            .and_then(|index| self.main_chain.get(index).copied())
    }

    pub fn is_on_main_chain(&self, block_hash: BlockHash) -> bool {
        self.blocks
            .get(&block_hash)
            .is_some_and(|stored| self.main_chain_at(stored.height) == Some(block_hash))
    }

    /// Records a stored block (design §5.3 E3). It joins the chain only through
    /// [`Self::connect`].
    pub fn insert(&mut self, block_hash: BlockHash, stored: StoredHeader) {
        self.blocks.insert(block_hash, stored);
    }

    /// Whether the block is marked as failing state validation (itself or an ancestor).
    pub fn is_invalid(&self, block_hash: BlockHash) -> bool {
        self.blocks
            .get(&block_hash)
            .is_some_and(|stored| stored.status == BlockStatus::StateInvalid)
    }

    /// Marks `block_hash` and every stored descendant as failing state validation (design
    /// §5.3 E8). Returns the blocks newly marked, `block_hash` first.
    ///
    /// # Panics
    ///
    /// If the block is on the current chain: its state was validated.
    pub fn mark_invalid(&mut self, block_hash: BlockHash) -> Vec<BlockHash> {
        assert!(
            !self.is_on_main_chain(block_hash),
            "mark_invalid: the block is on the current chain"
        );
        let mut marked = Vec::new();
        if let Some(stored) = self.blocks.get_mut(&block_hash)
            && stored.status != BlockStatus::StateInvalid
        {
            stored.status = BlockStatus::StateInvalid;
            marked.push(block_hash);
        }
        // Descendants: every block whose ancestry reaches a marked block. One pass per
        // generation; this runs only when a block fails state validation.
        loop {
            let children: Vec<BlockHash> = self
                .blocks
                .iter()
                .filter(|(_, stored)| stored.status != BlockStatus::StateInvalid)
                .filter(|(_, stored)| self.is_invalid(stored.header.parent_hash))
                .map(|(hash, _)| *hash)
                .collect();
            if children.is_empty() {
                break;
            }
            for child in children {
                self.blocks.get_mut(&child).expect("listed above").status =
                    BlockStatus::StateInvalid;
                marked.push(child);
            }
        }
        marked
    }

    /// Whether `block_hash` is a stored block, not marked invalid, with strictly more total
    /// work than the tip (design §4.5 step 10: a tie stays).
    pub fn beats_tip(&self, block_hash: BlockHash) -> bool {
        self.blocks.get(&block_hash).is_some_and(|stored| {
            stored.status != BlockStatus::StateInvalid && stored.total_work > self.tip.total_work
        })
    }

    /// The stored block with the most total work on a chain with no invalid block (design
    /// §4.5 step 10). It looks at every stored block, so fork choice calls it only in the
    /// first fork choice after a start. Among equals: `prefer` if it is one of them, else the
    /// tip if it is one of them, else the lowest hash. `prefer` is the block the node stood
    /// on when fork choice began: a switch that failed part of the way has moved the tip, and
    /// only strictly more work keeps the node off the block it stood on (original design §4.6).
    pub fn best_block(&self, prefer: Option<BlockHash>) -> BlockHash {
        let rank = |hash: BlockHash| {
            if Some(hash) == prefer {
                0u8
            } else if hash == self.tip.hash {
                1
            } else {
                2
            }
        };
        self.blocks
            .iter()
            .filter(|(_, stored)| stored.status != BlockStatus::StateInvalid)
            .map(|(hash, stored)| (*hash, stored.total_work))
            .min_by(|(hash_a, work_a), (hash_b, work_b)| {
                work_b
                    .cmp(work_a)
                    .then_with(|| rank(*hash_a).cmp(&rank(*hash_b)))
                    .then_with(|| hash_a.cmp(hash_b))
            })
            .map_or(self.tip.hash, |(hash, _)| hash)
    }

    /// The ancestor of `block_hash` at `height`, `block_hash` itself at its own height.
    pub fn ancestor_at(&self, block_hash: BlockHash, height: Height) -> Option<BlockHash> {
        let mut current = block_hash;
        loop {
            let stored = self.blocks.get(&current)?;
            if stored.height < height {
                return None;
            }
            if stored.height == height {
                return Some(current);
            }
            if self.is_on_main_chain(current) {
                return self.main_chain_at(height);
            }
            current = stored.header.parent_hash;
        }
    }

    /// The block locator of design §3.2: the tip and the 9 blocks below it, then a doubling
    /// walk, then genesis.
    pub fn locator(&self) -> Vec<BlockHash> {
        let mut locator = Vec::new();
        let mut step = 1u64;
        let mut height = self.tip.height.0;
        while height > 0 {
            locator
                .push(self.main_chain[usize::try_from(height).expect("height fits a usize index")]);
            if locator.len() >= LOCATOR_DENSE_ENTRIES {
                step = step.saturating_mul(2);
            }
            if height < step {
                break;
            }
            height -= step;
        }
        locator.push(self.genesis_hash());
        locator
    }

    /// A locator that continues a header sync from `last_received` (design §3.5 step 3):
    /// that hash first, then our own locator, so the peer resumes after the last header it
    /// sent us.
    pub fn locator_from(&self, last_received: BlockHash) -> Vec<BlockHash> {
        let mut locator = vec![last_received];
        locator.extend(
            self.locator()
                .into_iter()
                .filter(|hash| *hash != last_received),
        );
        locator
    }

    /// The first locator entry on our current chain (design §3.3 step 1).
    pub fn fork_point(&self, locator: &[BlockHash]) -> Option<Height> {
        locator.iter().find_map(|hash| {
            self.blocks
                .get(hash)
                .filter(|_| self.is_on_main_chain(*hash))
                .map(|stored| stored.height)
        })
    }

    /// Up to `max` current-chain blocks after `fork_point`, stopping after `stop_hash`
    /// (design §3.3 step 2).
    pub fn main_chain_after(
        &self,
        fork_point: Height,
        stop_hash: Option<BlockHash>,
        max: usize,
    ) -> Vec<BlockHash> {
        let mut blocks = Vec::new();
        let mut height = fork_point + 1;
        while blocks.len() < max {
            let Some(hash) = self.main_chain_at(height) else {
                break;
            };
            blocks.push(hash);
            if stop_hash == Some(hash) {
                break;
            }
            height = height + 1;
        }
        blocks
    }

    /// The path from the tip to `target`: the current-chain blocks to disconnect and the
    /// blocks to connect. `None` if `target` is the tip or unknown.
    pub fn path_to(&self, target: BlockHash) -> Option<Reorg> {
        if target == self.tip.hash {
            return None;
        }
        self.blocks.get(&target)?;
        let candidate = target;
        let mut connect = Vec::new();
        let mut current = candidate;
        while !self.is_on_main_chain(current) {
            connect.push(current);
            current = self.blocks.get(&current)?.header.parent_hash;
        }
        connect.reverse();
        let fork_height = self.blocks[&current].height;
        let disconnect: Vec<BlockHash> = self.main_chain
            [usize::try_from(fork_height.0 + 1).ok()?..]
            .iter()
            .rev()
            .copied()
            .collect();
        Some(Reorg {
            disconnect,
            connect,
        })
    }

    /// Makes `block_hash`, a stored child of the tip, the new tip (design §5.3 E4).
    pub fn connect(&mut self, block_hash: BlockHash) {
        let stored = self.blocks[&block_hash];
        assert_eq!(
            stored.header.parent_hash, self.tip.hash,
            "connect: not a child of the tip"
        );
        self.main_chain.push(block_hash);
        self.tip = ChainTip {
            hash: block_hash,
            height: stored.height,
            total_work: stored.total_work,
        };
    }

    /// Removes the tip from the current chain, returning it (design §5.3 E5). Genesis stays.
    pub fn disconnect_tip(&mut self) -> BlockHash {
        assert!(
            self.main_chain.len() > 1,
            "disconnect_tip: genesis cannot leave the chain"
        );
        let removed = self.main_chain.pop().expect("checked above");
        let parent = *self.main_chain.last().expect("genesis remains");
        let stored = self.blocks[&parent];
        self.tip = ChainTip {
            hash: parent,
            height: stored.height,
            total_work: stored.total_work,
        };
        removed
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::block::test_support::header;
    use crate::units::Work;

    /// Extends `index` with `count` stored blocks on top of `parent`, each with `work_each`
    /// more work and nonces starting at `first_nonce`, connecting them if `connect`.
    pub fn extend(
        index: &mut ChainIndex,
        parent: BlockHash,
        count: u64,
        first_nonce: u64,
        work_each: u128,
        connect: bool,
    ) -> Vec<BlockHash> {
        let mut hashes = Vec::new();
        let mut parent = parent;
        for offset in 0..count {
            let parent_stored = *index.get(parent).unwrap();
            let block = header(parent, first_nonce + offset);
            let hash = block.hash();
            index.insert(
                hash,
                StoredHeader {
                    header: block,
                    height: parent_stored.height + 1,
                    total_work: parent_stored.total_work.plus(Work(work_each)),
                    status: BlockStatus::Stored,
                },
            );
            if connect {
                index.connect(hash);
            }
            hashes.push(hash);
            parent = hash;
        }
        hashes
    }
}

#[cfg(test)]
#[path = "chain_test.rs"]
mod tests;
