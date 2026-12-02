//! The executor (design §4.2): the account state after the current tip, and the two operations
//! that move it with the tip.
//!
//! The state lives in the tables `accounts`, `account_configs`, `delayed_actions` and
//! `delayed_by_account`; the executor keeps a cache of account records in front of the first,
//! and reads the others from the storage. It reads the execution state alone, through [`StateStorage`]: executing a
//! block needs the state and the block, and nothing of node storage. [`Executor::apply`] is a
//! block's state validation: it checks the Nonce, Balance and Gas rules transaction by
//! transaction and either changes the state or reports the block invalid and leaves the state
//! untouched. It also returns the block's undo record: every state row the block wrote, as it
//! was before the block. [`Executor::revert`] undoes the tip block from that record, which the
//! caller reads from node storage. Both return the writes, which the node puts in the same
//! storage write as the tip move.
//!
//! Gas is a function of a transaction's body and of the state it executes against (design
//! §4.1): a transfer to an address with no record creates the record and pays for it. A record
//! exists exactly when it is not the empty one, since amounts and the reward are positive.
//!
//! What a transaction pays (design §4.2, §6.4): its gas at the block's base price, which is
//! burned, and its gas at its priority fee, which goes to the block's producer.

use core::hash::Hash;
use std::collections::{HashMap, HashSet};

use crate::block::BlockHeader;
use crate::hash::Address;
use crate::rules::ConsensusRules;
use crate::storage::{AccountRecord, BlockUndo, StateRow, StateStorage, WriteOp};
use crate::transaction::{
    Amount, Nonce, Transaction, TxBody, num_created_records, tx_debit, tx_gas, tx_max_cost,
};

/// The gas limits of the Gas rule (design §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasLimits {
    /// The most gas one transaction may have, in the state it executes against.
    pub gas_max: u64,
    /// The most gas one block may hold.
    pub block_gas_limit: u64,
}

/// Why a block failed state validation (design §4.1): the rule, and the index of the
/// transaction that failed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateFailure {
    /// The nonce is not the sender's nonce at that point of the block.
    Nonce {
        index: usize,
        expected: u64,
        found: u64,
    },
    /// The sender's balance does not cover the transaction's debit: the amounts sent plus the
    /// gas at the block's base price and at the priority fee.
    Balance { index: usize },
    /// The transaction's `price` is below the block's base price.
    PriceBelowBase { index: usize },
    /// The transaction's gas, in the state it executes against, is above `gas_max`.
    GasAboveMax { index: usize },
    /// The header's `gas` is not the sum of the gas of its transactions, which is `found`.
    GasMismatch { header_gas: u64, found: u128 },
    /// The header's `gas` is above `block_gas_limit`.
    GasAboveLimit,
    /// A balance or a nonce would overflow.
    Overflow { index: usize },
}

/// How a transaction stands against the state at the tip (design §4.4 step 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStateCheck {
    /// The right nonce and a balance that covers the most the transaction can cost: it could be
    /// in the next block. `gas` is its gas at the tip's state.
    Valid { gas: u64 },
    /// Its nonce is below the account's: used on this chain (design §5.4).
    Expired,
    /// Its nonce is above the account's, which is `account_nonce`.
    NonceAhead { account_nonce: u64 },
    /// Its gas at the tip's state is above `gas_max`.
    GasAboveMax,
    /// The right nonce, but the balance does not cover it.
    BalanceNotCovered,
}

/// One state table as a block sees it while it executes: the tip's rows, with the rows the
/// block has written so far on top.
#[derive(Debug)]
struct TableInBlock<K, V> {
    /// Every row the block read, as it was at the tip: read from the tip's state once, and
    /// kept for the undo record.
    at_tip: HashMap<K, V>,
    /// Every row the block wrote, as it is now.
    written: HashMap<K, V>,
}

impl<K: Copy + Eq + Hash, V: Clone> TableInBlock<K, V> {
    fn new() -> Self {
        Self {
            at_tip: HashMap::new(),
            written: HashMap::new(),
        }
    }

    /// The row under `key` as the block sees it now. A row the block has not written is the
    /// tip's, which `read_at_tip` gives the first time the block asks for it.
    fn read(&mut self, key: K, read_at_tip: impl FnOnce() -> V) -> V {
        if let Some(written) = self.written.get(&key) {
            return written.clone();
        }
        self.at_tip.entry(key).or_insert_with(read_at_tip).clone()
    }

    /// Writes `value` under `key`, a row the block has read: its value at the tip is what
    /// the undo record keeps.
    fn write(&mut self, key: K, value: V) {
        self.written.insert(key, value);
    }

    /// Every row the block wrote, once however many times it wrote it: its key, its value
    /// now, and its value at the tip.
    fn into_written(mut self) -> impl Iterator<Item = (K, V, V)> {
        self.written.into_iter().map(move |(key, value)| {
            let value_at_tip = self
                .at_tip
                .remove(&key)
                .expect("a row is read before it is written");
            (key, value, value_at_tip)
        })
    }
}

/// The state a block executes against (design §4.2): the tip's state, with the rows the block
/// has written so far on top, one [`TableInBlock`] per state table the rules read.
struct BlockState<'a, S> {
    executor: &'a Executor,
    storage: &'a S,
    accounts: TableInBlock<Address, AccountRecord>,
}

impl<'a, S: StateStorage> BlockState<'a, S> {
    fn new(executor: &'a Executor, storage: &'a S) -> Self {
        Self {
            executor,
            storage,
            accounts: TableInBlock::new(),
        }
    }

    /// The record of `address` as the block sees it now.
    fn account(&mut self, address: Address) -> AccountRecord {
        let (executor, storage) = (self.executor, self.storage);
        self.accounts
            .read(address, || executor.view(storage, address))
    }

    /// Writes the record of `address`, which the block has read.
    fn set_account(&mut self, address: Address, record: AccountRecord) {
        self.accounts.write(address, record);
    }

    /// The gas of `body` in the state as the block sees it now.
    fn gas(&mut self, body: &TxBody) -> u64 {
        let num_created = num_created_records(body, |address| {
            self.account(*address) != AccountRecord::default()
        });
        tx_gas(body, num_created)
    }

    /// The rows the block wrote, in no order, and the same rows as they were at the tip, in
    /// key order, as the undo record holds them: one entry per row, however many times the
    /// block wrote it. The writes are put in key order when they are committed.
    fn into_rows(self) -> (Vec<StateRow>, Vec<StateRow>) {
        let (rows, mut rows_at_tip): (Vec<StateRow>, Vec<StateRow>) = self
            .accounts
            .into_written()
            .map(|(address, record, record_at_tip)| {
                (
                    StateRow::Account(address, record),
                    StateRow::Account(address, record_at_tip),
                )
            })
            .unzip();
        rows_at_tip.sort_by_key(StateRow::key);
        (rows, rows_at_tip)
    }
}

/// The account state after the tip, as a cache over the `accounts` table.
#[derive(Debug)]
pub struct Executor {
    cache: HashMap<Address, AccountRecord>,
    cache_capacity: usize,
}

impl Executor {
    /// An executor whose cache holds at most `cache_capacity` records.
    pub fn new(cache_capacity: usize) -> Self {
        Self {
            cache: HashMap::new(),
            cache_capacity,
        }
    }

    /// The account's record at the tip.
    pub fn view(&self, storage: &impl StateStorage, address: Address) -> AccountRecord {
        self.cache
            .get(&address)
            .cloned()
            .unwrap_or_else(|| storage.account(address))
    }

    /// The gas of the transaction with `body` at the tip's state.
    pub fn gas_at_tip(&self, storage: &impl StateStorage, body: &TxBody) -> u64 {
        let num_created =
            num_created_records(body, |address| self.exists_at_tip(storage, *address));
        tx_gas(body, num_created)
    }

    /// Whether `address` has a record at the tip.
    fn exists_at_tip(&self, storage: &impl StateStorage, address: Address) -> bool {
        self.view(storage, address) != AccountRecord::default()
    }

    /// Checks one transaction against the state at the tip, in the order of admission (design
    /// §4.4 step 4): the nonce, the gas, the balance. The authorization is not looked at.
    pub fn check_transaction(
        &self,
        storage: &impl StateStorage,
        transaction: &Transaction,
        gas_max: u64,
    ) -> TxStateCheck {
        let body = &transaction.body;
        let record = self.view(storage, body.sender);
        if body.nonce < record.nonce {
            return TxStateCheck::Expired;
        }
        if body.nonce > record.nonce {
            return TxStateCheck::NonceAhead {
                account_nonce: *record.nonce,
            };
        }
        let gas = self.gas_at_tip(storage, body);
        if gas > gas_max {
            return TxStateCheck::GasAboveMax;
        }
        match tx_max_cost(body, gas) {
            Some(max_cost) if max_cost <= record.balance => TxStateCheck::Valid { gas },
            _ => TxStateCheck::BalanceNotCovered,
        }
    }

    /// The total gas of `bodies` executed in this order from the tip's state (design §6.2): a
    /// record one of them creates exists for the ones after it. For a selection of pool
    /// transactions, which pass Nonce and Balance in any order.
    pub fn gas_in_order(&self, storage: &impl StateStorage, bodies: &[&TxBody]) -> u64 {
        let mut created: HashSet<Address> = HashSet::new();
        let mut total = 0u64;
        for body in bodies {
            let num_created = num_created_records(body, |address| {
                created.contains(address) || self.exists_at_tip(storage, *address)
            });
            total = total.saturating_add(tx_gas(body, num_created));
            created.extend(
                body.transfers
                    .as_slice()
                    .iter()
                    .map(|transfer| transfer.recipient),
            );
        }
        total
    }

    /// Applies the block after the tip: the `bodies` of its transactions in order, then the
    /// producer's income. Executing reads bodies only: an authorization is checked before.
    /// On success the state is the one after the block, and the returned writes hold every
    /// state row the block wrote and then its undo record: the same rows as they were before
    /// the block, in key order. On failure the state is unchanged.
    pub fn apply(
        &mut self,
        storage: &impl StateStorage,
        rules: &impl ConsensusRules,
        limits: GasLimits,
        header: &BlockHeader,
        bodies: &[TxBody],
    ) -> Result<Vec<WriteOp>, StateFailure> {
        let base_price = u128::from(header.base_price);
        let mut state = BlockState::new(self, storage);
        let mut gas_sum = 0u128;
        let mut priority_fees = 0u128;
        for (index, body) in bodies.iter().enumerate() {
            let mut sender = state.account(body.sender);
            if body.nonce != sender.nonce {
                return Err(StateFailure::Nonce {
                    index,
                    expected: *sender.nonce,
                    found: *body.nonce,
                });
            }
            // Before the transaction changes anything: the state it executes against.
            let gas = state.gas(body);
            if gas > limits.gas_max {
                return Err(StateFailure::GasAboveMax { index });
            }
            gas_sum += u128::from(gas);
            let priority_fee = body
                .priority_fee(base_price)
                .ok_or(StateFailure::PriceBelowBase { index })?;
            let debit = tx_debit(body, gas, base_price)
                .filter(|debit| *debit <= sender.balance)
                .ok_or(StateFailure::Balance { index })?;
            priority_fees = u128::from(gas)
                .checked_mul(*priority_fee)
                .and_then(|fee| priority_fees.checked_add(fee))
                .ok_or(StateFailure::Overflow { index })?;
            sender.balance = Amount(*sender.balance - *debit);
            sender.nonce = Nonce(
                sender
                    .nonce
                    .checked_add(1)
                    .ok_or(StateFailure::Overflow { index })?,
            );
            state.set_account(body.sender, sender);
            // The base fee is burned: nobody is credited. The priority fee is credited below.
            for transfer in body.transfers.as_slice() {
                let mut recipient = state.account(transfer.recipient);
                recipient.balance = Amount(
                    recipient
                        .balance
                        .checked_add(*transfer.amount)
                        .ok_or(StateFailure::Overflow { index })?,
                );
                state.set_account(transfer.recipient, recipient);
            }
        }
        // The Gas rule on the block: the header's gas is the sum, within the limit.
        if gas_sum != u128::from(header.gas) {
            return Err(StateFailure::GasMismatch {
                header_gas: header.gas,
                found: gas_sum,
            });
        }
        if header.gas > limits.block_gas_limit {
            return Err(StateFailure::GasAboveLimit);
        }
        // The reward and the priority fees are credited after the transactions: the producer
        // cannot spend them in the same block.
        let overflow = StateFailure::Overflow {
            index: bodies.len(),
        };
        let income = priority_fees
            .checked_add(rules.block_reward(header))
            .ok_or(overflow)?;
        let mut producer = state.account(header.reward_address);
        producer.balance = Amount(producer.balance.checked_add(income).ok_or(overflow)?);
        state.set_account(header.reward_address, producer);

        let (rows, rows_before) = state.into_rows();
        let mut ops = self.commit(rows);
        ops.push(WriteOp::PutBlockUndo {
            block_hash: header.hash(),
            undo: BlockUndo { rows_before },
        });
        Ok(ops)
    }

    /// Reverts the tip block, whose header is `header`, from `undo`, its undo record: every
    /// row the block wrote is written back as it was before the block, which deletes a row
    /// that was absent. The state is then the one after the parent. The returned writes hold
    /// the state rows and then delete the undo record. No transaction is read, and neither is
    /// the state.
    pub fn revert(&mut self, header: &BlockHeader, undo: BlockUndo) -> Vec<WriteOp> {
        let mut ops = self.commit(undo.rows_before);
        ops.push(WriteOp::DeleteBlockUndo {
            block_hash: header.hash(),
        });
        ops
    }

    /// Returns `rows` as writes, in key order, and moves the account rows among them into the
    /// cache. A row of another state table is written and not cached.
    fn commit(&mut self, mut rows: Vec<StateRow>) -> Vec<WriteOp> {
        let num_account_rows = rows
            .iter()
            .filter(|row| matches!(row, StateRow::Account(..)))
            .count();
        if self.cache.len().saturating_add(num_account_rows) > self.cache_capacity {
            self.cache.clear();
        }
        rows.sort_by_key(StateRow::key);
        rows.into_iter()
            .map(|row| {
                if self.cache_capacity > 0 {
                    match &row {
                        StateRow::Account(address, record) => {
                            self.cache.insert(*address, record.clone());
                        }
                        // The cache holds account records alone: a row of another state
                        // table is read from the storage each time.
                        StateRow::AccountConfig(..)
                        | StateRow::DelayedAction(..)
                        | StateRow::DelayedByAccount(..) => {}
                    }
                }
                WriteOp::PutStateRow(row)
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "executor_test.rs"]
mod tests;
