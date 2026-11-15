//! The node's tables (design §5.1) behind a general trait, with an in-memory implementation.
//!
//! The tables are authoritative and every in-memory map of the node is a cache of them: the
//! node rebuilds its maps from a [`Storage`] at start (design §5.3 E9). The writes of one event
//! go in a single [`Storage::write`] call, which an implementation applies atomically; the
//! account rows a block changes are written in the same call as the tip move, so the account
//! state always matches the tip. Reads are infallible: an implementation whose medium fails has
//! no recovery path and must abort the process, as Bitcoin Core does.
//!
//! [`MemoryStorage`] is the implementation here, for tests and for runs that keep nothing; the
//! disk implementation is the `starknet-pq-storage` crate.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

pub use ledger_core::AccountRecord;

use crate::block::BlockHeader;
use crate::hash::{Address, BlockHash, TxHash};
use crate::transaction::Transaction;
use crate::units::{Height, Work};

/// What is known about a stored block's validity (design §5.1, `headers.status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockStatus {
    /// Passed stateless validation. Its state is checked only when it joins the current chain.
    Stored,
    /// Failed state validation, or descends from a block that did. Permanent.
    StateInvalid,
}

/// A block that passed stateless validation, as stored: table `headers` (design §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHeader {
    pub header: BlockHeader,
    pub height: Height,
    /// Work of the chain ending at this block, genesis included.
    pub total_work: Work,
    pub status: BlockStatus,
}

/// The current chain's tip: table `chain_meta` (design §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    pub hash: BlockHash,
    pub height: Height,
    pub total_work: Work,
}

/// What a block of the current chain did to `accounts`, kept so that the block can be undone:
/// table `block_undo` (design §4.2, §5.1). Reverting the block puts back every overwritten
/// record and deletes every created one.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BlockUndo {
    /// The records the block overwrote, as they were before it, in address order.
    pub overwritten: Vec<(Address, AccountRecord)>,
    /// The addresses of the records the block created, in address order.
    pub created: Vec<Address>,
}

/// One write to the tables. A [`Storage::write`] applies its operations in order, atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOp {
    /// `txs[transaction.tx_hash()] = transaction`: a verified transaction.
    PutTx {
        transaction: Transaction,
    },
    DeleteTx {
        tx_id: TxHash,
    },
    /// `pool_members[tx_id] = first_seen` (seconds since the Unix epoch).
    PutPoolMember {
        tx_id: TxHash,
        first_seen: u64,
    },
    DeletePoolMember {
        tx_id: TxHash,
    },
    /// A block that passed stateless validation: `headers`, `block_txs` and the `tx_blocks`
    /// reverse index.
    PutBlock {
        block_hash: BlockHash,
        stored: StoredHeader,
        tx_ids: Vec<TxHash>,
    },
    /// `headers[block_hash].status = status` (design §5.3 E8).
    SetBlockStatus {
        block_hash: BlockHash,
        status: BlockStatus,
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
    /// `accounts[address] = record`; the record of an address with no row (no balance, nonce
    /// zero, the default definition) deletes the row.
    PutAccount {
        address: Address,
        record: AccountRecord,
    },
    /// `block_undo[block_hash] = undo`, in the write that connects the block (design §5.3 E4).
    PutBlockUndo {
        block_hash: BlockHash,
        undo: BlockUndo,
    },
    /// Deletes `block_undo[block_hash]`, in the write that disconnects the block (design §5.3
    /// E5).
    DeleteBlockUndo {
        block_hash: BlockHash,
    },
    /// `bans[ip] = banned_at` (seconds since the Unix epoch).
    PutBan {
        ip: IpAddr,
        banned_at: u64,
    },
}

/// The node's tables (design §5.1).
pub trait Storage {
    /// Applies `ops` in order as one atomic write.
    fn write(&mut self, ops: Vec<WriteOp>);

    fn tx(&self, tx_id: TxHash) -> Option<Transaction>;

    /// Whether `txs` holds the transaction: the valid verdict on its authorization (design
    /// §4.0). An invalid verdict is kept in memory instead, keyed by the transaction hash and
    /// the hash of the authorization bytes that failed.
    fn has_tx(&self, tx_id: TxHash) -> bool;

    /// Every `pool_members` entry with its `first_seen`.
    fn pool_members(&self) -> Vec<(TxHash, u64)>;

    /// Every stored transaction, in the pool or not, in no particular order.
    fn tx_ids(&self) -> Vec<TxHash>;

    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader>;

    /// Every stored block, current chain and side chains, in no particular order.
    fn headers(&self) -> Vec<(BlockHash, StoredHeader)>;

    /// The ordered transaction IDs of a stored block.
    fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>>;

    /// The stored blocks that include `tx_id`, in no particular order.
    fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash>;

    fn main_chain_at(&self, height: Height) -> Option<BlockHash>;

    /// `None` before the first start wrote genesis.
    fn tip(&self) -> Option<ChainTip>;

    /// The account's record after the tip; the empty record for an address with no row.
    fn account(&self, address: Address) -> AccountRecord;

    /// The undo record of a block of the current chain; `None` for any other block.
    fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo>;

    fn bans(&self) -> Vec<(IpAddr, u64)>;
}

/// The tables in process memory. Lost on exit.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    txs: HashMap<TxHash, Transaction>,
    pool_members: HashMap<TxHash, u64>,
    headers: HashMap<BlockHash, StoredHeader>,
    block_txs: HashMap<BlockHash, Vec<TxHash>>,
    tx_blocks: HashMap<TxHash, HashSet<BlockHash>>,
    main_chain: BTreeMap<Height, BlockHash>,
    tip: Option<ChainTip>,
    accounts: HashMap<Address, AccountRecord>,
    block_undo: HashMap<BlockHash, BlockUndo>,
    bans: HashMap<IpAddr, u64>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of rows in `txs`.
    pub fn num_txs(&self) -> usize {
        self.txs.len()
    }

    /// Number of rows in `accounts`.
    pub fn num_accounts(&self) -> usize {
        self.accounts.len()
    }

    /// Number of rows in `block_undo`.
    pub fn num_block_undos(&self) -> usize {
        self.block_undo.len()
    }
}

impl Storage for MemoryStorage {
    fn write(&mut self, ops: Vec<WriteOp>) {
        for op in ops {
            match op {
                WriteOp::PutTx { transaction } => {
                    self.txs.insert(transaction.tx_hash(), transaction);
                }
                WriteOp::DeleteTx { tx_id } => {
                    self.txs.remove(&tx_id);
                }
                WriteOp::PutPoolMember { tx_id, first_seen } => {
                    self.pool_members.insert(tx_id, first_seen);
                }
                WriteOp::DeletePoolMember { tx_id } => {
                    self.pool_members.remove(&tx_id);
                }
                WriteOp::PutBlock {
                    block_hash,
                    stored,
                    tx_ids,
                } => {
                    for tx_id in &tx_ids {
                        self.tx_blocks.entry(*tx_id).or_default().insert(block_hash);
                    }
                    self.headers.insert(block_hash, stored);
                    self.block_txs.insert(block_hash, tx_ids);
                }
                WriteOp::SetBlockStatus { block_hash, status } => {
                    if let Some(stored) = self.headers.get_mut(&block_hash) {
                        stored.status = status;
                    }
                }
                WriteOp::ConnectTip { tip } => {
                    self.main_chain.insert(tip.height, tip.hash);
                    self.tip = Some(tip);
                }
                WriteOp::DisconnectTip { new_tip } => {
                    self.main_chain.remove(&(new_tip.height + 1));
                    self.tip = Some(new_tip);
                }
                WriteOp::PutAccount { address, record } => {
                    if record == AccountRecord::default() {
                        self.accounts.remove(&address);
                    } else {
                        self.accounts.insert(address, record);
                    }
                }
                WriteOp::PutBlockUndo { block_hash, undo } => {
                    self.block_undo.insert(block_hash, undo);
                }
                WriteOp::DeleteBlockUndo { block_hash } => {
                    self.block_undo.remove(&block_hash);
                }
                WriteOp::PutBan { ip, banned_at } => {
                    self.bans.insert(ip, banned_at);
                }
            }
        }
    }

    fn tx(&self, tx_id: TxHash) -> Option<Transaction> {
        self.txs.get(&tx_id).cloned()
    }

    fn has_tx(&self, tx_id: TxHash) -> bool {
        self.txs.contains_key(&tx_id)
    }

    fn pool_members(&self) -> Vec<(TxHash, u64)> {
        self.pool_members
            .iter()
            .map(|(tx_id, first_seen)| (*tx_id, *first_seen))
            .collect()
    }

    fn tx_ids(&self) -> Vec<TxHash> {
        self.txs.keys().copied().collect()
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

    fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>> {
        self.block_txs.get(&block_hash).cloned()
    }

    fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash> {
        self.tx_blocks
            .get(&tx_id)
            .map(|blocks| blocks.iter().copied().collect())
            .unwrap_or_default()
    }

    fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
        self.main_chain.get(&height).copied()
    }

    fn tip(&self) -> Option<ChainTip> {
        self.tip
    }

    fn account(&self, address: Address) -> AccountRecord {
        self.accounts.get(&address).cloned().unwrap_or_default()
    }

    fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo> {
        self.block_undo.get(&block_hash).cloned()
    }

    fn bans(&self) -> Vec<(IpAddr, u64)> {
        self.bans
            .iter()
            .map(|(ip, banned_at)| (*ip, *banned_at))
            .collect()
    }
}

#[cfg(test)]
#[path = "storage_test.rs"]
mod tests;
