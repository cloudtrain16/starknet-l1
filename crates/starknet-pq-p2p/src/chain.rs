//! The validated blocks and the current chain (design §4.0: tables `headers`, `main_chain`,
//! `chain_meta`, mirrored in memory), the block locator (§3.2), serving `GetHeaders` (§3.3)
//! and fork choice by most work (§4.3 step 10).

use std::collections::HashMap;

use crate::hash::{BlockHash, StateRoot};
use crate::store::{ChainTip, Store, StoredHeader};
use crate::types::{BlockHeader, Height};

/// Dense entries at the start of a locator before the step starts doubling (design §3.2).
pub const LOCATOR_DENSE_ENTRIES: usize = 10;

/// How the current chain changes when fork choice switches to another block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reorg {
    /// Blocks leaving the chain, newest first; empty when the new block extends the tip.
    pub disconnect: Vec<BlockHash>,
    /// Blocks joining the chain, oldest first; never empty.
    pub connect: Vec<BlockHash>,
}

/// Every fully validated block, and which of them form the current chain.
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

    /// Rebuilds from the tables (design §5.3 E9). `None` if the store has no tip yet.
    pub fn from_store(store: &impl Store) -> Option<Self> {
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

    /// Records a validated block (design §5.3 E3). It joins the chain only through
    /// [`Self::connect`].
    pub fn insert(&mut self, block_hash: BlockHash, stored: StoredHeader) {
        self.blocks.insert(block_hash, stored);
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

    /// The switch to `candidate` if it has strictly more work than the tip (design §4.3
    /// step 10: ties stay on the first validated block); `None` otherwise or if unknown.
    pub fn plan_switch(&self, candidate: BlockHash) -> Option<Reorg> {
        let stored = self.blocks.get(&candidate)?;
        if stored.total_work <= self.tip.total_work {
            return None;
        }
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

    /// Makes `block_hash`, a validated child of the tip, the new tip (design §5.3 E4).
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

/// State root → height of the block it is the state after, read from the lagged roots of up
/// to `window` headers walking back from `from` (design §5.2 `anchor_heights`, §4.3 step 4).
/// `lookup` resolves a block hash to its header and height, from the chain index or from
/// pending blocks. The header at height `h` carries the root after `h - lag`, or the genesis
/// state for `h <= lag`. A root seen at several heights keeps the **earliest** (original design §5.1,
/// the Anchor rule: "if several ancestors have that root, t is the height of the earliest").
pub fn anchor_heights_along(
    from: BlockHash,
    window: u64,
    lag: u64,
    lookup: impl Fn(BlockHash) -> Option<(BlockHeader, Height)>,
) -> HashMap<StateRoot, Height> {
    let mut anchor_heights = HashMap::new();
    let mut current = from;
    for _ in 0..window {
        let Some((header, height)) = lookup(current) else {
            break;
        };
        let anchor_height = height.minus(lag).unwrap_or(Height::GENESIS);
        // Walking from the tip back, a later write is an older block: the earliest wins.
        anchor_heights.insert(header.lagged_state_root, anchor_height);
        if height == Height::GENESIS {
            break;
        }
        current = header.parent_hash;
    }
    anchor_heights
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::types::Work;
    use crate::types::test_support::header;

    /// Extends `index` with `count` validated blocks on top of `parent`, each with `work_each`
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
mod tests {
    use super::test_support::extend;
    use super::*;
    use crate::store::MemoryStore;
    use crate::types::Work;
    use crate::types::test_support::{header, root};

    fn genesis() -> BlockHeader {
        header(BlockHash::default(), 0)
    }

    fn chain_of(length: u64) -> ChainIndex {
        let mut index = ChainIndex::new(genesis());
        let genesis_hash = index.genesis_hash();
        extend(&mut index, genesis_hash, length, 1, 1, true);
        index
    }

    #[test]
    fn new_index_holds_genesis_as_tip() {
        let index = ChainIndex::new(genesis());
        let hash = genesis().hash();
        assert_eq!(index.genesis_hash(), hash);
        assert_eq!(
            index.tip(),
            ChainTip {
                hash,
                height: Height::GENESIS,
                total_work: Work(1)
            }
        );
        assert!(index.is_on_main_chain(hash));
        assert_eq!(index.locator(), vec![hash]);
        assert_eq!(index.main_chain_at(Height(1)), None);
    }

    #[test]
    fn locator_matches_the_design_example_at_height_100() {
        let index = chain_of(100);
        let expected_heights = [
            100, 99, 98, 97, 96, 95, 94, 93, 92, 91, 89, 85, 77, 61, 29, 0,
        ];
        let expected: Vec<BlockHash> = expected_heights
            .iter()
            .map(|height| index.main_chain_at(Height(*height)).unwrap())
            .collect();
        assert_eq!(index.locator(), expected);
    }

    #[test]
    fn locator_of_short_chain_lists_every_block_then_genesis_once() {
        let index = chain_of(3);
        let expected: Vec<BlockHash> = [3, 2, 1, 0]
            .iter()
            .map(|height| index.main_chain_at(Height(*height)).unwrap())
            .collect();
        assert_eq!(index.locator(), expected);
    }

    #[test]
    fn locator_from_puts_the_last_received_hash_first_without_duplicates() {
        let index = chain_of(3);
        let foreign = BlockHash::from([9; 32]);
        let mut expected = vec![foreign];
        expected.extend(index.locator());
        assert_eq!(index.locator_from(foreign), expected);
        assert_eq!(index.locator_from(index.tip().hash), index.locator());
    }

    #[test]
    fn fork_point_and_headers_after() {
        let index = chain_of(10);
        let at = |height: u64| index.main_chain_at(Height(height)).unwrap();
        let unknown = BlockHash::from([9; 32]);
        assert_eq!(index.fork_point(&[unknown, at(7), at(3)]), Some(Height(7)));
        assert_eq!(index.fork_point(&[unknown]), None);
        assert_eq!(index.fork_point(&[]), None);
        assert_eq!(
            index.main_chain_after(Height(7), None, 100),
            vec![at(8), at(9), at(10)]
        );
        assert_eq!(
            index.main_chain_after(Height(7), None, 2),
            vec![at(8), at(9)]
        );
        assert_eq!(
            index.main_chain_after(Height(7), Some(at(9)), 100),
            vec![at(8), at(9)]
        );
        assert_eq!(index.main_chain_after(Height(10), None, 100), vec![]);
    }

    #[test]
    fn side_chain_blocks_are_known_but_not_on_main_chain() {
        let mut index = chain_of(5);
        let fork_parent = index.main_chain_at(Height(3)).unwrap();
        let side = extend(&mut index, fork_parent, 1, 100, 1, false);
        assert!(index.contains(side[0]));
        assert!(!index.is_on_main_chain(side[0]));
        assert_eq!(index.fork_point(&[side[0], fork_parent]), Some(Height(3)));
        assert_eq!(index.ancestor_at(side[0], Height(3)), Some(fork_parent));
        assert_eq!(
            index.ancestor_at(side[0], Height(1)),
            index.main_chain_at(Height(1))
        );
        assert_eq!(index.ancestor_at(side[0], Height(4)), Some(side[0]));
        assert_eq!(index.ancestor_at(side[0], Height(5)), None);
        assert_eq!(index.ancestor_at(BlockHash::from([9; 32]), Height(0)), None);
    }

    #[test]
    fn plan_switch_requires_strictly_more_work() {
        let mut index = chain_of(5);
        let fork_parent = index.main_chain_at(Height(3)).unwrap();
        // Side chain of 2 blocks with the same total work as the main chain: a tie stays.
        let side = extend(&mut index, fork_parent, 2, 100, 1, false);
        assert_eq!(index.plan_switch(side[1]), None);
        // One more side block: more work, so switch.
        let more = extend(&mut index, side[1], 1, 200, 1, false);
        let reorg = index.plan_switch(more[0]).unwrap();
        assert_eq!(
            reorg.disconnect,
            vec![
                index.main_chain_at(Height(5)).unwrap(),
                index.main_chain_at(Height(4)).unwrap()
            ]
        );
        assert_eq!(reorg.connect, vec![side[0], side[1], more[0]]);
        assert_eq!(index.plan_switch(BlockHash::from([9; 32])), None);
        assert_eq!(index.plan_switch(index.tip().hash), None);
    }

    #[test]
    fn a_heavier_short_chain_beats_a_longer_light_one() {
        let mut index = chain_of(5);
        let genesis_hash = index.genesis_hash();
        let heavy = extend(&mut index, genesis_hash, 1, 100, 10, false);
        let reorg = index.plan_switch(heavy[0]).unwrap();
        assert_eq!(reorg.disconnect.len(), 5);
        assert_eq!(reorg.connect, heavy);
    }

    #[test]
    fn connect_and_disconnect_move_the_tip() {
        let mut index = chain_of(2);
        let tip_before = index.tip();
        let child = extend(&mut index, tip_before.hash, 1, 50, 1, false);
        index.connect(child[0]);
        assert_eq!(index.tip().hash, child[0]);
        assert_eq!(index.tip().height, Height(3));
        assert_eq!(index.tip().total_work, Work(4));
        assert_eq!(index.disconnect_tip(), child[0]);
        assert_eq!(index.tip(), tip_before);
        assert!(index.contains(child[0]));
        assert!(!index.is_on_main_chain(child[0]));
    }

    #[test]
    fn extending_the_tip_plans_a_pure_connect() {
        let mut index = chain_of(2);
        let tip_hash = index.tip().hash;
        let child = extend(&mut index, tip_hash, 1, 50, 1, false);
        assert_eq!(
            index.plan_switch(child[0]),
            Some(Reorg {
                disconnect: vec![],
                connect: child
            })
        );
    }

    #[test]
    fn from_store_rebuilds_blocks_and_main_chain() {
        let mut index = chain_of(3);
        let fork_parent = index.main_chain_at(Height(1)).unwrap();
        let side = extend(&mut index, fork_parent, 1, 100, 1, false);
        let mut store = MemoryStore::new();
        assert!(ChainIndex::from_store(&store).is_none());
        let mut ops = Vec::new();
        for (hash, stored) in &index.blocks {
            ops.push(crate::store::WriteOp::PutBlock {
                block_hash: *hash,
                stored: *stored,
                batch_ids: vec![],
            });
        }
        for (height, hash) in index.main_chain.iter().enumerate() {
            ops.push(crate::store::WriteOp::ConnectTip {
                tip: ChainTip {
                    hash: *hash,
                    height: Height(height as u64),
                    total_work: index.blocks[hash].total_work,
                },
            });
        }
        store.write(ops);
        let rebuilt = ChainIndex::from_store(&store).unwrap();
        assert_eq!(rebuilt.tip(), index.tip());
        assert_eq!(rebuilt.main_chain, index.main_chain);
        assert_eq!(rebuilt.blocks, index.blocks);
        assert!(rebuilt.contains(side[0]));
        assert!(!rebuilt.is_on_main_chain(side[0]));
    }

    #[test]
    fn anchor_heights_walk_back_with_lag_and_keep_the_newest_height() {
        // Heights 0..=5; the header at h carries root(h) as its lagged root, except height 5,
        // which repeats root(4) (an empty block leaves the state unchanged).
        let mut index = ChainIndex::new(BlockHeader {
            lagged_state_root: root(0),
            ..genesis()
        });
        let mut parent = index.genesis_hash();
        for height in 1..=5u8 {
            let parent_stored = *index.get(parent).unwrap();
            let block = BlockHeader {
                lagged_state_root: root(if height == 5 { 4 } else { height }),
                ..header(parent, u64::from(height))
            };
            let hash = block.hash();
            index.insert(
                hash,
                StoredHeader {
                    header: block,
                    height: parent_stored.height + 1,
                    total_work: Work(1),
                },
            );
            index.connect(hash);
            parent = hash;
        }
        let lookup = |hash| index.get(hash).map(|stored| (stored.header, stored.height));
        let heights = anchor_heights_along(index.tip().hash, 10, 2, lookup);
        assert_eq!(heights[&root(4)], Height(2)); // earliest: height 4 - lag 2, not 5 - 2
        assert_eq!(heights[&root(3)], Height(1));
        assert_eq!(heights[&root(2)], Height(0));
        assert_eq!(heights[&root(1)], Height(0));
        assert_eq!(heights[&root(0)], Height(0));
        assert_eq!(heights.len(), 5);

        let windowed = anchor_heights_along(index.tip().hash, 2, 2, lookup);
        assert_eq!(windowed.len(), 1);
        assert_eq!(windowed[&root(4)], Height(2));

        let unknown = anchor_heights_along(BlockHash::from([9; 32]), 10, 2, lookup);
        assert!(unknown.is_empty());
    }
}
