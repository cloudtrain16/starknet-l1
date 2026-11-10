//! Pending blocks (design §4.3 step 7): blocks that passed the cheap checks but cannot be
//! fully validated yet, with the maps that say what each one waits for. Memory only: a block
//! reaches the disk only once fully validated (§5.3 E3), and a pending block is forgotten a
//! few block intervals after it was first received (§4.3 step 8).

use std::collections::{BTreeSet, HashMap};

use crate::hash::{BatchHash, BlockHash};
use crate::types::{BlockHeader, Height, PeerId, Work};

/// How a block reached the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockOrigin {
    /// A `BlockAnnounce`: forwarded by the normal rules (design §2.5).
    Announce,
    /// A `Headers` reply during sync: not announced to peers, which already have it (§3.6).
    Sync,
}

/// A block waiting for its batches, its parent's validation, or a lagged state root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBlock {
    pub header: BlockHeader,
    pub batch_ids: Vec<BatchHash>,
    pub height: Height,
    /// Work of the chain ending at this block, from its ancestors' targets.
    pub total_work: Work,
    /// Batches not yet held verified.
    pub missing: BTreeSet<BatchHash>,
    /// Peers that announced it, first announcer first: the sources for its batches.
    pub announcers: Vec<PeerId>,
    /// Seconds since the Unix epoch.
    pub first_received: u64,
    pub origin: BlockOrigin,
    /// Whether it was forwarded to batch-network peers as the first block at its height.
    pub forwarded: bool,
}

/// What a pending block waits for besides its missing batches, at insertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PendingWaits {
    /// The parent is itself pending.
    pub parent_pending: bool,
    /// The ancestor whose state root (rule 6) is not known yet.
    pub root_of: Option<BlockHash>,
}

/// The pending blocks and the `waiting_on_*` maps of design §5.2.
#[derive(Debug, Default)]
pub struct PendingBlocks {
    blocks: HashMap<BlockHash, PendingBlock>,
    waiting_on_batch: HashMap<BatchHash, BTreeSet<BlockHash>>,
    waiting_on_parent: HashMap<BlockHash, BTreeSet<BlockHash>>,
    waiting_on_root: HashMap<BlockHash, BTreeSet<BlockHash>>,
    /// Every batch a pending block lists, missing or held (design §5.2, `listed_by_pending`).
    listed_by: HashMap<BatchHash, BTreeSet<BlockHash>>,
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

    /// Registers `block` and what it waits for. A block already pending is left unchanged.
    pub fn insert(&mut self, block_hash: BlockHash, block: PendingBlock, waits: PendingWaits) {
        if self.blocks.contains_key(&block_hash) {
            return;
        }
        for batch_hash in &block.missing {
            self.waiting_on_batch
                .entry(*batch_hash)
                .or_default()
                .insert(block_hash);
        }
        if waits.parent_pending {
            self.waiting_on_parent
                .entry(block.header.parent_hash)
                .or_default()
                .insert(block_hash);
        }
        if let Some(ancestor) = waits.root_of {
            self.waiting_on_root
                .entry(ancestor)
                .or_default()
                .insert(block_hash);
        }
        for batch_hash in &block.batch_ids {
            self.listed_by
                .entry(*batch_hash)
                .or_default()
                .insert(block_hash);
        }
        self.blocks.insert(block_hash, block);
    }

    /// Unregisters and returns a block.
    pub fn remove(&mut self, block_hash: BlockHash) -> Option<PendingBlock> {
        let block = self.blocks.remove(&block_hash)?;
        for batch_hash in &block.missing {
            Self::unregister(&mut self.waiting_on_batch, *batch_hash, block_hash);
        }
        Self::unregister(
            &mut self.waiting_on_parent,
            block.header.parent_hash,
            block_hash,
        );
        let root_keys: Vec<BlockHash> = self
            .waiting_on_root
            .iter()
            .filter(|(_, waiting)| waiting.contains(&block_hash))
            .map(|(ancestor, _)| *ancestor)
            .collect();
        for ancestor in root_keys {
            Self::unregister(&mut self.waiting_on_root, ancestor, block_hash);
        }
        for batch_hash in &block.batch_ids {
            Self::unregister(&mut self.listed_by, *batch_hash, block_hash);
        }
        Some(block)
    }

    /// Whether a pending block lists `batch_hash`, so that its data is held for validation
    /// whatever the pool decides (design §5.1).
    pub fn lists(&self, batch_hash: BatchHash) -> bool {
        self.listed_by.contains_key(&batch_hash)
    }

    /// Marks `batch_hash` held: it leaves every missing set. Returns the blocks that now miss
    /// nothing, in hash order.
    pub fn batch_arrived(&mut self, batch_hash: BatchHash) -> Vec<BlockHash> {
        let Some(waiting) = self.waiting_on_batch.remove(&batch_hash) else {
            return Vec::new();
        };
        let mut complete = Vec::new();
        for block_hash in waiting {
            if let Some(block) = self.blocks.get_mut(&block_hash) {
                block.missing.remove(&batch_hash);
                if block.missing.is_empty() {
                    complete.push(block_hash);
                }
            }
        }
        complete
    }

    /// The pending blocks waiting for `batch_hash`, in hash order.
    pub fn waiting_on_batch(&self, batch_hash: BatchHash) -> Vec<BlockHash> {
        self.waiting_on_batch
            .get(&batch_hash)
            .map(|waiting| waiting.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Releases the children of `parent_hash` (it was validated or dropped), in hash order.
    pub fn take_children(&mut self, parent_hash: BlockHash) -> Vec<BlockHash> {
        self.waiting_on_parent
            .remove(&parent_hash)
            .map(|children| children.into_iter().collect())
            .unwrap_or_default()
    }

    /// Releases the blocks waiting for the state root after `ancestor`, in hash order.
    pub fn take_waiting_on_root(&mut self, ancestor: BlockHash) -> Vec<BlockHash> {
        self.waiting_on_root
            .remove(&ancestor)
            .map(|waiting| waiting.into_iter().collect())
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

    /// Pending blocks whose first announcer is `peer`.
    pub fn count_from(&self, peer: PeerId) -> usize {
        self.blocks
            .values()
            .filter(|block| block.announcers.first() == Some(&peer))
            .count()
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
mod tests {
    use super::*;
    use crate::types::test_support::header;

    fn block_hash(byte: u8) -> BlockHash {
        BlockHash::from([byte; 32])
    }

    fn batch_hash(byte: u8) -> BatchHash {
        BatchHash::from([byte; 32])
    }

    fn block(parent: BlockHash, missing: &[BatchHash], received: u64, peer: u64) -> PendingBlock {
        PendingBlock {
            header: header(parent, received),
            batch_ids: missing.to_vec(),
            height: Height(1),
            total_work: Work(1),
            missing: missing.iter().copied().collect(),
            announcers: vec![PeerId(peer)],
            first_received: received,
            origin: BlockOrigin::Announce,
            forwarded: false,
        }
    }

    #[test]
    fn listed_batches_are_tracked_until_the_last_block_listing_them_leaves() {
        let mut pending = PendingBlocks::new();
        let first = block_hash(1);
        let second = block_hash(2);
        let mut shared = block(block_hash(0), &[batch_hash(1)], 10, 1);
        shared.batch_ids.push(batch_hash(2));
        shared.missing.clear();
        pending.insert(first, shared, PendingWaits::default());
        pending.insert(
            second,
            block(block_hash(0), &[batch_hash(2)], 11, 1),
            PendingWaits::default(),
        );
        assert!(pending.lists(batch_hash(1)));
        assert!(pending.lists(batch_hash(2)));
        assert!(!pending.lists(batch_hash(3)));

        pending.remove(first);
        assert!(!pending.lists(batch_hash(1)));
        assert!(pending.lists(batch_hash(2)));
        pending.remove(second);
        assert!(!pending.lists(batch_hash(2)));
        assert_eq!(pending.remove(second), None);
    }

    #[test]
    fn batch_arrival_completes_blocks_that_miss_nothing_else() {
        let mut pending = PendingBlocks::new();
        let one_missing = block_hash(1);
        let two_missing = block_hash(2);
        pending.insert(
            one_missing,
            block(block_hash(0), &[batch_hash(1)], 10, 1),
            PendingWaits::default(),
        );
        pending.insert(
            two_missing,
            block(block_hash(0), &[batch_hash(1), batch_hash(2)], 11, 1),
            PendingWaits::default(),
        );
        assert_eq!(
            pending.waiting_on_batch(batch_hash(1)),
            vec![one_missing, two_missing]
        );
        assert_eq!(pending.batch_arrived(batch_hash(1)), vec![one_missing]);
        assert_eq!(pending.waiting_on_batch(batch_hash(1)), vec![]);
        assert!(pending.get(one_missing).unwrap().missing.is_empty());
        assert_eq!(pending.batch_arrived(batch_hash(2)), vec![two_missing]);
        assert_eq!(pending.batch_arrived(batch_hash(9)), vec![]);
        assert_eq!(pending.len(), 2);
    }

    #[test]
    fn remove_unregisters_every_wait() {
        let mut pending = PendingBlocks::new();
        let child = block_hash(2);
        pending.insert(
            child,
            block(block_hash(1), &[batch_hash(1)], 10, 1),
            PendingWaits {
                parent_pending: true,
                root_of: Some(block_hash(7)),
            },
        );
        assert_eq!(
            pending.with_descendants(block_hash(1)),
            vec![block_hash(1), child]
        );
        assert!(pending.remove(child).is_some());
        assert!(pending.remove(child).is_none());
        assert_eq!(pending.batch_arrived(batch_hash(1)), vec![]);
        assert_eq!(pending.take_children(block_hash(1)), vec![]);
        assert_eq!(pending.take_waiting_on_root(block_hash(7)), vec![]);
        assert!(pending.is_empty());
    }

    #[test]
    fn children_and_root_waits_are_released_once() {
        let mut pending = PendingBlocks::new();
        let parent = block_hash(1);
        let child_a = block_hash(2);
        let child_b = block_hash(3);
        let waits = PendingWaits {
            parent_pending: true,
            root_of: Some(block_hash(9)),
        };
        pending.insert(child_a, block(parent, &[], 10, 1), waits);
        pending.insert(child_b, block(parent, &[], 10, 1), waits);
        assert_eq!(pending.take_children(parent), vec![child_a, child_b]);
        assert_eq!(pending.take_children(parent), vec![]);
        assert_eq!(
            pending.take_waiting_on_root(block_hash(9)),
            vec![child_a, child_b]
        );
        assert_eq!(pending.take_waiting_on_root(block_hash(9)), vec![]);
    }

    #[test]
    fn descendants_are_listed_parents_first() {
        let mut pending = PendingBlocks::new();
        let waits = PendingWaits {
            parent_pending: true,
            root_of: None,
        };
        pending.insert(
            block_hash(1),
            block(block_hash(0), &[], 10, 1),
            PendingWaits::default(),
        );
        pending.insert(block_hash(2), block(block_hash(1), &[], 10, 1), waits);
        pending.insert(block_hash(3), block(block_hash(2), &[], 10, 1), waits);
        pending.insert(block_hash(4), block(block_hash(1), &[], 10, 2), waits);
        assert_eq!(
            pending.with_descendants(block_hash(1)),
            vec![block_hash(1), block_hash(2), block_hash(4), block_hash(3)]
        );
        assert_eq!(pending.with_descendants(block_hash(3)), vec![block_hash(3)]);
        assert_eq!(pending.count_from(PeerId(1)), 3);
        assert_eq!(pending.count_from(PeerId(2)), 1);
    }

    #[test]
    fn received_before_and_duplicate_insert() {
        let mut pending = PendingBlocks::new();
        pending.insert(
            block_hash(1),
            block(block_hash(0), &[], 10, 1),
            PendingWaits::default(),
        );
        pending.insert(
            block_hash(2),
            block(block_hash(0), &[], 20, 1),
            PendingWaits::default(),
        );
        pending.insert(
            block_hash(1),
            block(block_hash(0), &[], 99, 1),
            PendingWaits::default(),
        );
        assert_eq!(pending.get(block_hash(1)).unwrap().first_received, 10);
        assert_eq!(pending.received_before(20), vec![block_hash(1)]);
        assert_eq!(
            pending.received_before(21),
            vec![block_hash(1), block_hash(2)]
        );
        assert_eq!(pending.iter().count(), 2);
        assert!(pending.get_mut(block_hash(2)).is_some());
    }
}
