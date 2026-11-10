//! The on-disk tables (design §5.1) behind a trait, with an in-memory backend.
//!
//! Disk is authoritative and memory is a cache: every in-memory map of the node is rebuilt
//! from these tables at start (design §5.3 E9). The writes of one event go in a single
//! [`Store::write`] call, which a backend applies atomically. Reads are infallible: a backend
//! whose storage fails has no recovery path and must abort the process, as Bitcoin Core does.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::hash::{BatchHash, BlockHash};
use crate::types::{Batch, BlockHeader, Height, Work};

/// A fully validated block as stored: table `headers` (design §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHeader {
    pub header: BlockHeader,
    pub height: Height,
    /// Work of the chain ending at this block, genesis included.
    pub total_work: Work,
}

/// The current chain's tip: table `chain_meta` (design §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    pub hash: BlockHash,
    pub height: Height,
    pub total_work: Work,
}

/// One write to the tables. A [`Store::write`] applies its operations in order, atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOp {
    /// `batches[batch.hash()] = batch`: a verified batch.
    PutBatch {
        batch: Batch,
    },
    DeleteBatch {
        batch_hash: BatchHash,
    },
    /// `pool_members[batch_hash] = first_seen` (seconds since the Unix epoch).
    PutPoolMember {
        batch_hash: BatchHash,
        first_seen: u64,
    },
    DeletePoolMember {
        batch_hash: BatchHash,
    },
    /// A fully validated block: `headers`, `block_batches` and the `batch_blocks` reverse index.
    PutBlock {
        block_hash: BlockHash,
        stored: StoredHeader,
        batch_ids: Vec<BatchHash>,
    },
    /// The tip advances by one block: `main_chain[tip.height] = tip.hash` and `chain_meta.tip =
    /// tip`, as one op so the two can never be written apart (design §5.3 E4).
    ConnectTip {
        tip: ChainTip,
    },
    /// The tip retreats by one block: `main_chain[new_tip.height + 1]` is deleted and
    /// `chain_meta.tip = new_tip` (design §5.3 E5).
    DisconnectTip {
        new_tip: ChainTip,
    },
    /// `bans[ip] = banned_at` (seconds since the Unix epoch).
    PutBan {
        ip: IpAddr,
        banned_at: u64,
    },
}

/// The node's tables (design §5.1).
pub trait Store {
    /// Applies `ops` in order as one atomic write.
    fn write(&mut self, ops: Vec<WriteOp>);

    fn batch(&self, batch_hash: BatchHash) -> Option<Batch>;

    /// Whether `batches` holds the batch: the valid verdict (design §4.0).
    fn has_batch(&self, batch_hash: BatchHash) -> bool;

    /// Every `pool_members` entry with its `first_seen`.
    fn pool_members(&self) -> Vec<(BatchHash, u64)>;

    /// Every stored batch, in the pool or not, in no particular order.
    fn batch_hashes(&self) -> Vec<BatchHash>;

    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader>;

    /// Every stored block, current chain and side chains, in no particular order.
    fn headers(&self) -> Vec<(BlockHash, StoredHeader)>;

    /// The ordered batch hashes of a stored block.
    fn block_batches(&self, block_hash: BlockHash) -> Option<Vec<BatchHash>>;

    /// The stored blocks that include `batch_hash`, in no particular order.
    fn blocks_including(&self, batch_hash: BatchHash) -> Vec<BlockHash>;

    fn main_chain_at(&self, height: Height) -> Option<BlockHash>;

    /// `None` before the first start wrote genesis.
    fn tip(&self) -> Option<ChainTip>;

    fn bans(&self) -> Vec<(IpAddr, u64)>;
}

/// The tables in process memory. Lost on exit; for tests and for nodes that replay from peers.
#[derive(Debug, Default)]
pub struct MemoryStore {
    batches: HashMap<BatchHash, Batch>,
    pool_members: HashMap<BatchHash, u64>,
    headers: HashMap<BlockHash, StoredHeader>,
    block_batches: HashMap<BlockHash, Vec<BatchHash>>,
    batch_blocks: HashMap<BatchHash, HashSet<BlockHash>>,
    main_chain: BTreeMap<Height, BlockHash>,
    tip: Option<ChainTip>,
    bans: HashMap<IpAddr, u64>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of batches in `batches`.
    pub fn num_batches(&self) -> usize {
        self.batches.len()
    }
}

impl Store for MemoryStore {
    fn write(&mut self, ops: Vec<WriteOp>) {
        for op in ops {
            match op {
                WriteOp::PutBatch { batch } => {
                    self.batches.insert(batch.hash(), batch);
                }
                WriteOp::DeleteBatch { batch_hash } => {
                    self.batches.remove(&batch_hash);
                }
                WriteOp::PutPoolMember {
                    batch_hash,
                    first_seen,
                } => {
                    self.pool_members.insert(batch_hash, first_seen);
                }
                WriteOp::DeletePoolMember { batch_hash } => {
                    self.pool_members.remove(&batch_hash);
                }
                WriteOp::PutBlock {
                    block_hash,
                    stored,
                    batch_ids,
                } => {
                    for batch_hash in &batch_ids {
                        self.batch_blocks
                            .entry(*batch_hash)
                            .or_default()
                            .insert(block_hash);
                    }
                    self.headers.insert(block_hash, stored);
                    self.block_batches.insert(block_hash, batch_ids);
                }
                WriteOp::ConnectTip { tip } => {
                    self.main_chain.insert(tip.height, tip.hash);
                    self.tip = Some(tip);
                }
                WriteOp::DisconnectTip { new_tip } => {
                    self.main_chain.remove(&(new_tip.height + 1));
                    self.tip = Some(new_tip);
                }
                WriteOp::PutBan { ip, banned_at } => {
                    self.bans.insert(ip, banned_at);
                }
            }
        }
    }

    fn batch(&self, batch_hash: BatchHash) -> Option<Batch> {
        self.batches.get(&batch_hash).cloned()
    }

    fn has_batch(&self, batch_hash: BatchHash) -> bool {
        self.batches.contains_key(&batch_hash)
    }

    fn pool_members(&self) -> Vec<(BatchHash, u64)> {
        self.pool_members
            .iter()
            .map(|(hash, first_seen)| (*hash, *first_seen))
            .collect()
    }

    fn batch_hashes(&self) -> Vec<BatchHash> {
        self.batches.keys().copied().collect()
    }

    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader> {
        self.headers.get(&block_hash).copied()
    }

    fn headers(&self) -> Vec<(BlockHash, StoredHeader)> {
        self.headers
            .iter()
            .map(|(hash, stored)| (*hash, *stored))
            .collect()
    }

    fn block_batches(&self, block_hash: BlockHash) -> Option<Vec<BatchHash>> {
        self.block_batches.get(&block_hash).cloned()
    }

    fn blocks_including(&self, batch_hash: BatchHash) -> Vec<BlockHash> {
        self.batch_blocks
            .get(&batch_hash)
            .map(|blocks| blocks.iter().copied().collect())
            .unwrap_or_default()
    }

    fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
        self.main_chain.get(&height).copied()
    }

    fn tip(&self) -> Option<ChainTip> {
        self.tip
    }

    fn bans(&self) -> Vec<(IpAddr, u64)> {
        self.bans
            .iter()
            .map(|(ip, banned_at)| (*ip, *banned_at))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::types::test_support::{batch, header, root};

    fn stored(parent: BlockHash, height: u64, work: u128) -> StoredHeader {
        StoredHeader {
            header: header(parent, height),
            height: Height(height),
            total_work: Work(work),
        }
    }

    #[test]
    fn batches_and_pool_members() {
        let mut store = MemoryStore::new();
        let batch_a = batch(1, 1, 10, 100, root(1));
        let hash_a = batch_a.hash();
        store.write(vec![
            WriteOp::PutBatch {
                batch: batch_a.clone(),
            },
            WriteOp::PutPoolMember {
                batch_hash: hash_a,
                first_seen: 42,
            },
        ]);
        assert!(store.has_batch(hash_a));
        assert_eq!(store.batch(hash_a), Some(batch_a));
        assert_eq!(store.pool_members(), vec![(hash_a, 42)]);
        assert_eq!(store.num_batches(), 1);

        store.write(vec![
            WriteOp::DeletePoolMember { batch_hash: hash_a },
            WriteOp::DeleteBatch { batch_hash: hash_a },
        ]);
        assert!(!store.has_batch(hash_a));
        assert_eq!(store.batch(hash_a), None);
        assert_eq!(store.pool_members(), vec![]);
    }

    #[test]
    fn one_write_applies_its_ops_in_order() {
        let mut store = MemoryStore::new();
        let batch_a = batch(1, 1, 10, 100, root(1));
        let hash_a = batch_a.hash();
        store.write(vec![
            WriteOp::PutBatch { batch: batch_a },
            WriteOp::DeleteBatch { batch_hash: hash_a },
        ]);
        assert!(!store.has_batch(hash_a));
    }

    #[test]
    fn blocks_and_reverse_index() {
        let mut store = MemoryStore::new();
        let genesis = BlockHash::from([0; 32]);
        let block_1 = BlockHash::from([1; 32]);
        let block_2 = BlockHash::from([2; 32]);
        let shared = BatchHash::from([9; 32]);
        let only_in_2 = BatchHash::from([8; 32]);
        store.write(vec![
            WriteOp::PutBlock {
                block_hash: block_1,
                stored: stored(genesis, 1, 2),
                batch_ids: vec![shared],
            },
            WriteOp::PutBlock {
                block_hash: block_2,
                stored: stored(block_1, 2, 3),
                batch_ids: vec![shared, only_in_2],
            },
        ]);
        assert_eq!(store.header(block_1), Some(stored(genesis, 1, 2)));
        assert_eq!(store.header(BlockHash::from([7; 32])), None);
        assert_eq!(store.block_batches(block_2), Some(vec![shared, only_in_2]));
        assert_eq!(store.block_batches(genesis), None);
        let mut including_shared = store.blocks_including(shared);
        including_shared.sort();
        assert_eq!(including_shared, vec![block_1, block_2]);
        assert_eq!(store.blocks_including(only_in_2), vec![block_2]);
        assert_eq!(store.blocks_including(BatchHash::from([7; 32])), vec![]);
        let mut all = store.headers();
        all.sort_by_key(|(hash, _)| *hash);
        assert_eq!(
            all,
            vec![
                (block_1, stored(genesis, 1, 2)),
                (block_2, stored(block_1, 2, 3))
            ]
        );
    }

    #[test]
    fn main_chain_tip_and_bans() {
        let mut store = MemoryStore::new();
        assert_eq!(store.tip(), None);
        let block_1 = BlockHash::from([1; 32]);
        let tip = ChainTip {
            hash: block_1,
            height: Height(1),
            total_work: Work(2),
        };
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        store.write(vec![
            WriteOp::ConnectTip { tip },
            WriteOp::PutBan { ip, banned_at: 100 },
        ]);
        assert_eq!(store.main_chain_at(Height(1)), Some(block_1));
        assert_eq!(store.main_chain_at(Height(2)), None);
        assert_eq!(store.tip(), Some(tip));
        assert_eq!(store.bans(), vec![(ip, 100)]);

        let genesis_tip = ChainTip {
            hash: BlockHash::from([0; 32]),
            height: Height(0),
            total_work: Work(1),
        };
        store.write(vec![
            WriteOp::DisconnectTip {
                new_tip: genesis_tip,
            },
            WriteOp::PutBan { ip, banned_at: 200 },
        ]);
        assert_eq!(store.main_chain_at(Height(1)), None);
        assert_eq!(store.tip(), Some(genesis_tip));
        assert_eq!(store.bans(), vec![(ip, 200)]);
    }
}
