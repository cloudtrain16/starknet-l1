//! Pending blocks (design §4.5 step 7): blocks that passed the cheap checks but whose
//! stateless validation cannot finish yet, with the maps that say what each one waits for.
//! Memory only: a block reaches the tables only once stateless validation passed (§5.3 E3),
//! and a pending block is forgotten a few block intervals after it was first received (§4.5
//! step 8).

use std::collections::{BTreeSet, HashMap};

use crate::block::BlockHeader;
use crate::hash::{BlockHash, TxHash};
use crate::seal::Seal;
use crate::units::{Height, PeerId, Work};

/// How a block reached the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockOrigin {
    /// A `BlockAnnounce`: forwarded by the normal rules (design §2.5).
    Announce,
    /// A `Headers` reply during sync: not announced to peers, which already have it (§3.6).
    Sync,
}

/// A block waiting for its transactions or for its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBlock {
    pub header: BlockHeader,
    /// The seal the block arrived with, checked on arrival.
    pub seal: Box<Seal>,
    pub tx_ids: Vec<TxHash>,
    pub height: Height,
    /// Work of the chain ending at this block, from its ancestors' targets.
    pub total_work: Work,
    /// Transactions not yet held verified.
    pub missing: BTreeSet<TxHash>,
    /// Peers that announced it, first announcer first: the sources for its transactions.
    pub announcers: Vec<PeerId>,
    /// Seconds since the Unix epoch.
    pub first_received: u64,
    pub origin: BlockOrigin,
    /// Whether it was forwarded to pool peers as the first block at its height (design §2.5
    /// step 6).
    pub forwarded: bool,
}

/// The pending blocks and the `waiting_on_*` maps of design §5.2.
#[derive(Debug, Default)]
pub struct PendingBlocks {
    blocks: HashMap<BlockHash, PendingBlock>,
    waiting_on_tx: HashMap<TxHash, BTreeSet<BlockHash>>,
    waiting_on_parent: HashMap<BlockHash, BTreeSet<BlockHash>>,
    /// Every transaction a pending block lists, missing or held (design §5.2, `listed_by_pending`).
    listed_by: HashMap<TxHash, BTreeSet<BlockHash>>,
    /// How many pending blocks each peer was the first to announce. A block's first announcer
    /// never changes: later ones are added after it.
    num_first_announced: HashMap<PeerId, usize>,
}

impl PendingBlocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn contains(&self, block_hash: BlockHash) -> bool {
        self.blocks.contains_key(&block_hash)
    }

    pub fn get(&self, block_hash: BlockHash) -> Option<&PendingBlock> {
        self.blocks.get(&block_hash)
    }

    pub fn get_mut(&mut self, block_hash: BlockHash) -> Option<&mut PendingBlock> {
        self.blocks.get_mut(&block_hash)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&BlockHash, &PendingBlock)> {
        self.blocks.iter()
    }

    /// Registers `block` and what it waits for; `parent_pending` says its parent is itself
    /// pending. A block already pending is left unchanged.
    pub fn insert(&mut self, block_hash: BlockHash, block: PendingBlock, parent_pending: bool) {
        if self.blocks.contains_key(&block_hash) {
            return;
        }
        for tx_id in &block.missing {
            self.waiting_on_tx
                .entry(*tx_id)
                .or_default()
                .insert(block_hash);
        }
        if parent_pending {
            self.waiting_on_parent
                .entry(block.header.parent_hash)
                .or_default()
                .insert(block_hash);
        }
        for tx_id in &block.tx_ids {
            self.listed_by.entry(*tx_id).or_default().insert(block_hash);
        }
        if let Some(first_announcer) = block.announcers.first() {
            *self
                .num_first_announced
                .entry(*first_announcer)
                .or_default() += 1;
        }
        self.blocks.insert(block_hash, block);
    }

    /// Unregisters and returns a block.
    pub fn remove(&mut self, block_hash: BlockHash) -> Option<PendingBlock> {
        let block = self.blocks.remove(&block_hash)?;
        for tx_id in &block.missing {
            Self::unregister(&mut self.waiting_on_tx, *tx_id, block_hash);
        }
        Self::unregister(
            &mut self.waiting_on_parent,
            block.header.parent_hash,
            block_hash,
        );
        for tx_id in &block.tx_ids {
            Self::unregister(&mut self.listed_by, *tx_id, block_hash);
        }
        if let Some(first_announcer) = block.announcers.first()
            && let Some(num_blocks) = self.num_first_announced.get_mut(first_announcer)
        {
            *num_blocks -= 1;
            if *num_blocks == 0 {
                self.num_first_announced.remove(first_announcer);
            }
        }
        Some(block)
    }

    /// Whether a pending block lists `tx_id`, so that its data is held for validation
    /// whatever the pool decides (design §5.1).
    pub fn lists(&self, tx_id: TxHash) -> bool {
        self.listed_by.contains_key(&tx_id)
    }

    /// Marks `tx_id` held: it leaves every missing set. Returns the blocks that now miss
    /// nothing, in hash order.
    pub fn tx_arrived(&mut self, tx_id: TxHash) -> Vec<BlockHash> {
        let Some(waiting) = self.waiting_on_tx.remove(&tx_id) else {
            return Vec::new();
        };
        let mut complete = Vec::new();
        for block_hash in waiting {
            if let Some(block) = self.blocks.get_mut(&block_hash) {
                block.missing.remove(&tx_id);
                if block.missing.is_empty() {
                    complete.push(block_hash);
                }
            }
        }
        complete
    }

    /// The pending blocks waiting for `tx_id`, in hash order.
    pub fn waiting_on_tx(&self, tx_id: TxHash) -> Vec<BlockHash> {
        self.waiting_on_tx
            .get(&tx_id)
            .map(|waiting| waiting.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Releases the children of `parent_hash` (it was stored or dropped), in hash order.
    pub fn take_children(&mut self, parent_hash: BlockHash) -> Vec<BlockHash> {
        self.waiting_on_parent
            .remove(&parent_hash)
            .map(|children| children.into_iter().collect())
            .unwrap_or_default()
    }

    /// `block_hash` and every pending block below it, parents before children.
    pub fn with_descendants(&self, block_hash: BlockHash) -> Vec<BlockHash> {
        let mut result = vec![block_hash];
        let mut index = 0;
        while index < result.len() {
            if let Some(children) = self.waiting_on_parent.get(&result[index]) {
                result.extend(children.iter().copied());
            }
            index += 1;
        }
        result
    }

    /// Blocks first received before `cutoff` (seconds since the Unix epoch), in hash order.
    pub fn received_before(&self, cutoff: u64) -> Vec<BlockHash> {
        let mut old: Vec<BlockHash> = self
            .blocks
            .iter()
            .filter(|(_, block)| block.first_received < cutoff)
            .map(|(block_hash, _)| *block_hash)
            .collect();
        old.sort();
        old
    }

    /// Pending blocks whose first announcer is `peer`. Kept as a count per peer: this is asked
    /// once for every header of a sync reply, and a walk over all pending blocks each time
    /// would grow with both.
    pub fn count_from(&self, peer: PeerId) -> usize {
        let num_blocks = self.num_first_announced.get(&peer).copied().unwrap_or(0);
        debug_assert_eq!(
            num_blocks,
            self.blocks
                .values()
                .filter(|block| block.announcers.first() == Some(&peer))
                .count(),
            "the count per peer follows every insert and remove"
        );
        num_blocks
    }

    fn unregister<K: Eq + std::hash::Hash>(
        map: &mut HashMap<K, BTreeSet<BlockHash>>,
        key: K,
        block_hash: BlockHash,
    ) {
        if let Some(waiting) = map.get_mut(&key) {
            waiting.remove(&block_hash);
            if waiting.is_empty() {
                map.remove(&key);
            }
        }
    }
}

#[cfg(test)]
#[path = "pending_test.rs"]
mod tests;
