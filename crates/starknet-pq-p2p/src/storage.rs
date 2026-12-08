//! The node's tables (design §5.1) behind a general trait, with an in-memory implementation.
//!
//! The tables are two groups. The execution state is what the rules read when a block is
//! applied: the tables `accounts`, `account_configs`, `delayed_actions`, `delayed_by_account`,
//! `delayed_transfers` and `delayed_meta`, read through
//! [`StateStorage`], which is all the executor is given. Node storage is every other table,
//! read through [`Storage`], which extends it.
//!
//! The tables are authoritative and every in-memory map of the node is a cache of them: the
//! node rebuilds its maps from a [`Storage`] at start (design §5.3 E9). The writes of one event
//! go in a single [`Storage::write`] call, which an implementation applies atomically; the
//! state rows a block changes are written in the same call as the tip move, so the execution
//! state always matches the tip. Reads are infallible: an implementation whose medium fails has
//! no recovery path and must abort the process, as Bitcoin Core does.
//!
//! [`MemoryStorage`] is the implementation here, for tests and for runs that keep nothing; the
//! disk implementation is the `starknet-pq-storage` crate.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

pub use ledger_core::{
    AccountConfig, AccountDefinition, AccountRecord, AlertLevel, DelayedAction, DelayedSlots,
    DelayedTransfer, DelayedTransferKey,
};

use crate::authorization_record::AuthorizationRecord;
use crate::block::BlockHeader;
use crate::chain_proof::ChainProof;
use crate::hash::{Address, BlockHash, TxHash};
use crate::proven_range::ProvenRange;
use crate::seal::Seal;
use crate::transaction::{Transaction, TxBody};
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

/// One row of the execution state, key and value together, so that a write can never pair
/// the key of one table with a value of another (design §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateRow {
    /// `accounts[address] = record`. The empty record (no balance, nonce zero, no alert) is
    /// the absent row.
    Account(Address, AccountRecord),
    /// `account_configs[address] = config`: the config row of an account that set a definition,
    /// which holds the definition, with each of its keys as the hash of the key, the account's
    /// cancel count and its pending config change. `None` is the absent row: an account that
    /// set no definition.
    AccountConfig(Address, Option<AccountConfig>),
    /// `delayed_actions[request_hash] = delayed_action`: an action that waits out a delay,
    /// under the hash of the request that asked for it. `None` is the absent row.
    DelayedAction(TxHash, Option<DelayedAction>),
    /// `delayed_by_account[address] = slots`: the account's slots, one per action that waits
    /// and one per canceled action. A canceled slot stays in the row after its wait has
    /// passed too, until the next request of its kind takes it or a definition change clears
    /// the row. The slots with none used are the absent row.
    DelayedByAccount(Address, DelayedSlots),
    /// `delayed_transfers[key] = delayed_transfer`: a transfer that waits in the queue of
    /// delayed transfers, under its release time and its sequence number
    /// (`docs/agents/ACCOUNT_TX_DESIGN.md`, 2.1). `None` is the absent row. No rule writes
    /// one yet.
    DelayedTransfer(DelayedTransferKey, Option<DelayedTransfer>),
    /// `delayed_meta.next_sequence_number = number`: the sequence number that the next
    /// transfer put in the queue takes. 0 is the absent row: the counter starts there.
    DelayedSequence(u64),
}

impl StateRow {
    /// The row's table and its key in it.
    pub const fn key(&self) -> StateRowKey {
        match self {
            Self::Account(address, _) => StateRowKey::Account(*address),
            Self::AccountConfig(address, _) => StateRowKey::AccountConfig(*address),
            Self::DelayedAction(request_hash, _) => StateRowKey::DelayedAction(*request_hash),
            Self::DelayedByAccount(address, _) => StateRowKey::DelayedByAccount(*address),
            Self::DelayedTransfer(key, _) => StateRowKey::DelayedTransfer(*key),
            Self::DelayedSequence(_) => StateRowKey::DelayedSequence,
        }
    }

    /// Whether the value is the one an absent row reads as: writing this row deletes it.
    pub fn is_absent(&self) -> bool {
        match self {
            Self::Account(_, record) => *record == AccountRecord::default(),
            Self::AccountConfig(_, config) => config.is_none(),
            Self::DelayedAction(_, delayed_action) => delayed_action.is_none(),
            Self::DelayedByAccount(_, slots) => slots.is_empty(),
            Self::DelayedTransfer(_, delayed_transfer) => delayed_transfer.is_none(),
            Self::DelayedSequence(next_sequence_number) => *next_sequence_number == 0,
        }
    }
}

/// The table of a state row and the row's key in it. Key order, which the entries of a
/// [`BlockUndo`] are in, is the order of this type: by table in the order of the variants,
/// then by the key within the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StateRowKey {
    /// The row of `accounts` at this address.
    Account(Address),
    /// The row of `account_configs` at this address.
    AccountConfig(Address),
    /// The row of `delayed_actions` under this request hash.
    DelayedAction(TxHash),
    /// The row of `delayed_by_account` at this address.
    DelayedByAccount(Address),
    /// The row of `delayed_transfers` under this key. The rows of the table are in the order
    /// of their keys: by release time, then by sequence number.
    DelayedTransfer(DelayedTransferKey),
    /// The one row of `delayed_meta`: the next sequence number.
    DelayedSequence,
}

/// What a block of the current chain did to the execution state, kept so that the block can
/// be undone: table `block_undo` (design §4.2, §5.1). Reverting the block writes every row
/// back as it was, which deletes the rows the block created.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BlockUndo {
    /// The state rows the block wrote, each as it was before the block, in key order
    /// ([`StateRowKey`]): one entry per row, however many times the block wrote it. A row
    /// that was absent before the block has the absent value ([`StateRow::is_absent`]).
    pub rows_before: Vec<StateRow>,
}

/// One write to the tables. A [`Storage::write`] applies its operations in order, atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOp {
    /// `txs[transaction.tx_hash()] = transaction`: a transaction whose signature verified. It
    /// replaces a row without an authorization.
    PutTx {
        transaction: Transaction,
    },
    /// `txs[body.tx_hash()] = body`, without an authorization, marked with the block hash
    /// `after` (design §8.7). It replaces a row with an authorization, which is then
    /// discarded. Fast sync writes it for a transaction a chain proof covers, with the block
    /// the transaction's range starts after as the mark (design §8.5, §8.7).
    PutProvenBody {
        body: TxBody,
        after: BlockHash,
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
    /// A block that passed stateless validation: `headers`, `seals`, `block_txs` and the
    /// `tx_blocks` reverse index.
    PutBlock {
        block_hash: BlockHash,
        stored: StoredHeader,
        /// The block's proof of work; `None` for genesis alone, which has none.
        seal: Option<Box<Seal>>,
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
    /// Writes the state row, or deletes it when its value is the absent one
    /// ([`StateRow::is_absent`]).
    PutStateRow(StateRow),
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
    /// `proven_ranges[range.after] = range` (design §8.4): a range of the proven chain, keyed
    /// by the block before it.
    PutProvenRange {
        range: ProvenRange,
    },
    /// Deletes `proven_ranges[after]`.
    DeleteProvenRange {
        after: BlockHash,
    },
    /// `block_records[block_hash] = records` (design §8.2): one record per transaction of the
    /// block, in block order.
    PutBlockRecords {
        block_hash: BlockHash,
        records: Vec<AuthorizationRecord>,
    },
    /// Deletes `block_records[block_hash]`.
    DeleteBlockRecords {
        block_hash: BlockHash,
    },
    /// `checkpoints[chain_proof.last_height] = chain_proof` (design §8.4): a chain proof that
    /// is kept. One a height: checkpoints end on the current chain.
    PutCheckpoint {
        chain_proof: ChainProof,
    },
    /// Deletes `checkpoints[last_height]`.
    DeleteCheckpoint {
        last_height: Height,
    },
    /// Stores the node's latest chain proof, in place of the one before (design §8.4).
    PutChainProof {
        chain_proof: ChainProof,
    },
    /// Deletes the node's latest chain proof, if it holds one.
    DeleteChainProof,
}

/// The reads of the execution state: what the rules read when a block is applied. The
/// executor is given this trait and no other, so it cannot read node storage.
pub trait StateStorage {
    /// The account's record after the tip; the empty record for an address with no row.
    fn account(&self, address: Address) -> AccountRecord;

    /// The config row of the account at `address`: the definition it set, with each of its keys
    /// as the hash of the key, its cancel count and its pending config change; `None` for an
    /// account with no row, which set no definition.
    fn account_config(&self, address: Address) -> Option<AccountConfig>;

    /// The action that waits under `request_hash`, the hash of the request that asked for it;
    /// `None` when no action waits there.
    fn delayed_action(&self, request_hash: TxHash) -> Option<DelayedAction>;

    /// The slots of the account at `address`, every one in its row, by position: those of its
    /// actions that wait, with the time of each request, and those of its canceled actions,
    /// which the rate limit reads. The slots with none used for an account with no row.
    fn delayed_by_account(&self, address: Address) -> DelayedSlots;

    /// The first row of the queue of delayed transfers at or after `from`, with its key: the
    /// row of the least key that is not below `from`. `None` when the queue holds no row
    /// there. The head of the queue is the first row at or after the least key, release time
    /// 0 and sequence number 0.
    fn first_delayed_transfer(
        &self,
        from: DelayedTransferKey,
    ) -> Option<(DelayedTransferKey, DelayedTransfer)>;

    /// The sequence number that the next transfer put in the queue takes; 0 before any was.
    fn next_delayed_sequence_number(&self) -> u64;
}

/// The node's tables (design §5.1): the execution state, and node storage, which holds what
/// arrived from the network and what the node decided about it.
pub trait Storage: StateStorage {
    /// Applies `ops` in order as one atomic write.
    fn write(&mut self, ops: Vec<WriteOp>);

    /// The transaction with its authorization; `None` for no row, or a row whose authorization
    /// a proof replaced (design §8.7).
    fn tx(&self, tx_id: TxHash) -> Option<Transaction>;

    /// [`Self::tx`] of each of `tx_ids`, in their order, for a caller that reads many at once:
    /// an implementation on disk reads them in one go. A row without an authorization reads
    /// `None`, as from [`Self::tx`].
    fn txs(&self, tx_ids: &[TxHash]) -> Vec<Option<Transaction>> {
        tx_ids.iter().map(|tx_id| self.tx(*tx_id)).collect()
    }

    /// The transaction's body, with or without its authorization; `None` for no row.
    fn tx_body(&self, tx_id: TxHash) -> Option<TxBody>;

    /// [`Self::tx_body`] of each of `tx_ids`, in their order: an implementation on disk reads
    /// them in one go.
    fn tx_bodies(&self, tx_ids: &[TxHash]) -> Vec<Option<TxBody>> {
        tx_ids.iter().map(|tx_id| self.tx_body(*tx_id)).collect()
    }

    /// Whether `txs` holds the transaction, with or without its authorization: the verdict
    /// that it is authorized (design §4.0), by its signature or by a proof. An invalid verdict
    /// is kept in memory instead, keyed by the transaction hash and the hash of the
    /// authorization bytes that failed.
    fn has_tx(&self, tx_id: TxHash) -> bool;

    /// The block hash the `txs` row of `tx_id` is marked with, for a row that holds no
    /// authorization; `None` for a row authorized by its signature, or no row (design §8.7).
    fn proven_by(&self, tx_id: TxHash) -> Option<BlockHash>;

    /// Every `pool_members` entry with its `first_seen`.
    fn pool_members(&self) -> Vec<(TxHash, u64)>;

    /// Every stored transaction, in the pool or not, in no particular order. It reads the
    /// whole table, transactions with their authorizations, so the node never calls it; tests
    /// and tools do.
    fn tx_ids(&self) -> Vec<TxHash>;

    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader>;

    /// The seal a stored block was written with; `None` for genesis and for a block not stored.
    fn seal(&self, block_hash: BlockHash) -> Option<Seal>;

    /// Every stored block, current chain and side chains, in no particular order.
    fn headers(&self) -> Vec<(BlockHash, StoredHeader)>;

    /// The ordered transaction IDs of a stored block.
    fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>>;

    /// The stored blocks that include `tx_id`, in no particular order.
    fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash>;

    fn main_chain_at(&self, height: Height) -> Option<BlockHash>;

    /// `None` before the first start wrote genesis.
    fn tip(&self) -> Option<ChainTip>;

    /// The undo record of a block of the current chain; `None` for any other block.
    fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo>;

    fn bans(&self) -> Vec<(IpAddr, u64)>;

    /// The range of the proven chain that starts after the block `after` (design §8.4).
    fn proven_range(&self, after: BlockHash) -> Option<ProvenRange>;

    /// The records of a block's transactions, in block order (design §8.2); `None` for a block
    /// the node holds no records of.
    fn block_records(&self, block_hash: BlockHash) -> Option<Vec<AuthorizationRecord>>;

    /// The checkpoint that ends at height `last_height` (design §8.4).
    fn checkpoint(&self, last_height: Height) -> Option<ChainProof>;

    /// The heights every checkpoint ends at, increasing.
    fn checkpoint_heights(&self) -> Vec<Height>;

    /// The node's latest chain proof, if it holds one (design §8.4).
    fn chain_proof(&self) -> Option<ChainProof>;
}

/// The tables in process memory. Lost on exit.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    /// The `txs` rows with their authorization.
    txs: HashMap<TxHash, Transaction>,
    /// The `txs` rows without one: bodies a proof authorized (design §8.7).
    tx_bodies: HashMap<TxHash, TxBody>,
    /// `tx_id` → the block hash its row without an authorization is marked with; absent for
    /// a row authorized by its signature.
    proven_txs: HashMap<TxHash, BlockHash>,
    proven_ranges: HashMap<BlockHash, ProvenRange>,
    block_records: HashMap<BlockHash, Vec<AuthorizationRecord>>,
    checkpoints: BTreeMap<Height, ChainProof>,
    chain_proof: Option<ChainProof>,
    pool_members: HashMap<TxHash, u64>,
    headers: HashMap<BlockHash, StoredHeader>,
    seals: HashMap<BlockHash, Seal>,
    block_txs: HashMap<BlockHash, Vec<TxHash>>,
    tx_blocks: HashMap<TxHash, HashSet<BlockHash>>,
    main_chain: BTreeMap<Height, BlockHash>,
    tip: Option<ChainTip>,
    accounts: HashMap<Address, AccountRecord>,
    account_configs: HashMap<Address, AccountConfig>,
    delayed_actions: HashMap<TxHash, DelayedAction>,
    delayed_by_account: HashMap<Address, DelayedSlots>,
    /// The queue of delayed transfers, in the order of its keys.
    delayed_transfers: BTreeMap<DelayedTransferKey, DelayedTransfer>,
    next_delayed_sequence_number: u64,
    block_undo: HashMap<BlockHash, BlockUndo>,
    bans: HashMap<IpAddr, u64>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of rows in `txs`, with or without an authorization.
    pub fn num_txs(&self) -> usize {
        self.txs.len() + self.tx_bodies.len()
    }

    /// Number of rows in `accounts`.
    pub fn num_accounts(&self) -> usize {
        self.accounts.len()
    }

    /// Every row of the execution state, in key order.
    pub fn state_rows(&self) -> Vec<StateRow> {
        let mut rows: Vec<StateRow> =
            self.accounts
                .iter()
                .map(|(address, record)| StateRow::Account(*address, record.clone()))
                .chain(self.account_configs.iter().map(|(address, config)| {
                    StateRow::AccountConfig(*address, Some(config.clone()))
                }))
                .chain(
                    self.delayed_actions
                        .iter()
                        .map(|(request_hash, delayed_action)| {
                            StateRow::DelayedAction(*request_hash, Some(delayed_action.clone()))
                        }),
                )
                .chain(
                    self.delayed_by_account.iter().map(|(address, slots)| {
                        StateRow::DelayedByAccount(*address, slots.clone())
                    }),
                )
                .chain(
                    self.delayed_transfers
                        .iter()
                        .map(|(key, delayed_transfer)| {
                            StateRow::DelayedTransfer(*key, Some(delayed_transfer.clone()))
                        }),
                )
                .chain(
                    (self.next_delayed_sequence_number != 0)
                        .then_some(StateRow::DelayedSequence(self.next_delayed_sequence_number)),
                )
                .collect();
        rows.sort_by_key(StateRow::key);
        rows
    }

    /// Number of rows in `block_undo`.
    pub fn num_block_undos(&self) -> usize {
        self.block_undo.len()
    }
}

impl StateStorage for MemoryStorage {
    fn account(&self, address: Address) -> AccountRecord {
        self.accounts.get(&address).cloned().unwrap_or_default()
    }

    fn account_config(&self, address: Address) -> Option<AccountConfig> {
        self.account_configs.get(&address).cloned()
    }

    fn delayed_action(&self, request_hash: TxHash) -> Option<DelayedAction> {
        self.delayed_actions.get(&request_hash).cloned()
    }

    fn delayed_by_account(&self, address: Address) -> DelayedSlots {
        self.delayed_by_account
            .get(&address)
            .cloned()
            .unwrap_or_default()
    }

    fn first_delayed_transfer(
        &self,
        from: DelayedTransferKey,
    ) -> Option<(DelayedTransferKey, DelayedTransfer)> {
        self.delayed_transfers
            .range(from..)
            .next()
            .map(|(key, delayed_transfer)| (*key, delayed_transfer.clone()))
    }

    fn next_delayed_sequence_number(&self) -> u64 {
        self.next_delayed_sequence_number
    }
}

impl Storage for MemoryStorage {
    fn write(&mut self, ops: Vec<WriteOp>) {
        for op in ops {
            match op {
                WriteOp::PutTx { transaction } => {
                    let tx_id = transaction.tx_hash();
                    self.proven_txs.remove(&tx_id);
                    self.tx_bodies.remove(&tx_id);
                    self.txs.insert(tx_id, transaction);
                }
                WriteOp::PutProvenBody { body, after } => {
                    let tx_id = body.tx_hash();
                    self.proven_txs.insert(tx_id, after);
                    self.txs.remove(&tx_id);
                    self.tx_bodies.insert(tx_id, body);
                }
                WriteOp::DeleteTx { tx_id } => {
                    self.txs.remove(&tx_id);
                    self.tx_bodies.remove(&tx_id);
                    self.proven_txs.remove(&tx_id);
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
                    seal,
                    tx_ids,
                } => {
                    for tx_id in &tx_ids {
                        self.tx_blocks.entry(*tx_id).or_default().insert(block_hash);
                    }
                    self.headers.insert(block_hash, stored);
                    if let Some(seal) = seal {
                        self.seals.insert(block_hash, *seal);
                    }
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
                WriteOp::PutStateRow(row) => {
                    let absent = row.is_absent();
                    match row {
                        StateRow::Account(address, _) if absent => {
                            self.accounts.remove(&address);
                        }
                        StateRow::Account(address, record) => {
                            self.accounts.insert(address, record);
                        }
                        StateRow::AccountConfig(address, None) => {
                            self.account_configs.remove(&address);
                        }
                        StateRow::AccountConfig(address, Some(config)) => {
                            self.account_configs.insert(address, config);
                        }
                        StateRow::DelayedAction(request_hash, None) => {
                            self.delayed_actions.remove(&request_hash);
                        }
                        StateRow::DelayedAction(request_hash, Some(delayed_action)) => {
                            self.delayed_actions.insert(request_hash, delayed_action);
                        }
                        StateRow::DelayedByAccount(address, _) if absent => {
                            self.delayed_by_account.remove(&address);
                        }
                        StateRow::DelayedByAccount(address, slots) => {
                            self.delayed_by_account.insert(address, slots);
                        }
                        StateRow::DelayedTransfer(key, None) => {
                            self.delayed_transfers.remove(&key);
                        }
                        StateRow::DelayedTransfer(key, Some(delayed_transfer)) => {
                            self.delayed_transfers.insert(key, delayed_transfer);
                        }
                        // The absent value is 0, where the counter starts.
                        StateRow::DelayedSequence(next_sequence_number) => {
                            self.next_delayed_sequence_number = next_sequence_number;
                        }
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
                WriteOp::PutProvenRange { range } => {
                    self.proven_ranges.insert(range.after, range);
                }
                WriteOp::DeleteProvenRange { after } => {
                    self.proven_ranges.remove(&after);
                }
                WriteOp::PutBlockRecords {
                    block_hash,
                    records,
                } => {
                    self.block_records.insert(block_hash, records);
                }
                WriteOp::DeleteBlockRecords { block_hash } => {
                    self.block_records.remove(&block_hash);
                }
                WriteOp::PutCheckpoint { chain_proof } => {
                    self.checkpoints
                        .insert(chain_proof.last_height, chain_proof);
                }
                WriteOp::DeleteCheckpoint { last_height } => {
                    self.checkpoints.remove(&last_height);
                }
                WriteOp::PutChainProof { chain_proof } => {
                    self.chain_proof = Some(chain_proof);
                }
                WriteOp::DeleteChainProof => {
                    self.chain_proof = None;
                }
            }
        }
    }

    fn tx(&self, tx_id: TxHash) -> Option<Transaction> {
        self.txs.get(&tx_id).cloned()
    }

    fn tx_body(&self, tx_id: TxHash) -> Option<TxBody> {
        self.txs
            .get(&tx_id)
            .map(|transaction| transaction.body.clone())
            .or_else(|| self.tx_bodies.get(&tx_id).cloned())
    }

    fn has_tx(&self, tx_id: TxHash) -> bool {
        self.txs.contains_key(&tx_id) || self.tx_bodies.contains_key(&tx_id)
    }

    fn proven_by(&self, tx_id: TxHash) -> Option<BlockHash> {
        self.proven_txs.get(&tx_id).copied()
    }

    fn pool_members(&self) -> Vec<(TxHash, u64)> {
        self.pool_members
            .iter()
            .map(|(tx_id, first_seen)| (*tx_id, *first_seen))
            .collect()
    }

    fn tx_ids(&self) -> Vec<TxHash> {
        self.txs
            .keys()
            .chain(self.tx_bodies.keys())
            .copied()
            .collect()
    }

    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader> {
        self.headers.get(&block_hash).copied()
    }

    fn seal(&self, block_hash: BlockHash) -> Option<Seal> {
        self.seals.get(&block_hash).cloned()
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

    fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo> {
        self.block_undo.get(&block_hash).cloned()
    }

    fn bans(&self) -> Vec<(IpAddr, u64)> {
        self.bans
            .iter()
            .map(|(ip, banned_at)| (*ip, *banned_at))
            .collect()
    }

    fn proven_range(&self, after: BlockHash) -> Option<ProvenRange> {
        self.proven_ranges.get(&after).copied()
    }

    fn block_records(&self, block_hash: BlockHash) -> Option<Vec<AuthorizationRecord>> {
        self.block_records.get(&block_hash).cloned()
    }

    fn checkpoint(&self, last_height: Height) -> Option<ChainProof> {
        self.checkpoints.get(&last_height).cloned()
    }

    fn checkpoint_heights(&self) -> Vec<Height> {
        self.checkpoints.keys().copied().collect()
    }

    fn chain_proof(&self) -> Option<ChainProof> {
        self.chain_proof.clone()
    }
}

#[cfg(test)]
#[path = "storage_test.rs"]
mod tests;
