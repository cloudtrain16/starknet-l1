//! The state a block executes against (design §4.2): the tip's state, with the rows the block
//! has written so far on top.
//!
//! The executor reads and writes the state tables through [`BlockState`] while it applies a
//! block, or checks one transaction against the tip. Nothing reaches the storage from here:
//! [`BlockState::into_rows`] gives the rows to write and the undo record's rows, and a state
//! that is dropped leaves the tip's state as it was.

use core::hash::Hash;
use std::collections::HashMap;

use crate::delayed_queue_in_block::{DelayedQueueError, DelayedQueueInBlock};
use crate::executor::Executor;
use crate::hash::{Address, TxHash};
use crate::storage::{
    AccountConfig, AccountDefinition, AccountRecord, DelayedAction, DelayedSlots, DelayedTransfer,
    DelayedTransferKey, StateRow, StateStorage,
};

/// One state table as a block sees it while it executes: the tip's rows, with the rows the
/// block has written so far on top.
#[derive(Debug)]
pub(crate) struct TableInBlock<K, V> {
    /// Every row the block read, as it was at the tip: read from the tip's state once, and
    /// kept for the undo record.
    at_tip: HashMap<K, V>,
    /// Every row the block wrote, as it is now.
    written: HashMap<K, V>,
    /// The writes since the last [`Self::checkpoint`], oldest first: the key, and what
    /// `written` held under it before the write, `None` for a row not yet written.
    journal: Vec<(K, Option<V>)>,
}

impl<K: Copy + Eq + Hash, V: Clone> TableInBlock<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            at_tip: HashMap::new(),
            written: HashMap::new(),
            journal: Vec::new(),
        }
    }

    /// The row under `key` as the block sees it now. A row the block has not written is the
    /// tip's, which `read_at_tip` gives the first time the block asks for it.
    pub(crate) fn read(&mut self, key: K, read_at_tip: impl FnOnce() -> V) -> V {
        if let Some(written) = self.written.get(&key) {
            return written.clone();
        }
        self.at_tip.entry(key).or_insert_with(read_at_tip).clone()
    }

    /// The row under `key` if the block has written it, as it is now; `None` for a row the
    /// block has not written, or whose writes were all rolled back.
    pub(crate) fn written(&self, key: &K) -> Option<&V> {
        self.written.get(key)
    }

    /// Writes `value` under `key`. The row's value at the tip is what the undo record keeps:
    /// for a row the block has neither read nor written, `read_at_tip` gives it first.
    pub(crate) fn write(&mut self, key: K, value: V, read_at_tip: impl FnOnce() -> V) {
        if !self.written.contains_key(&key) {
            self.at_tip.entry(key).or_insert_with(read_at_tip);
        }
        let previous = self.written.insert(key, value);
        self.journal.push((key, previous));
    }

    /// Marks the point [`Self::rollback`] returns to: the writes so far stay.
    pub(crate) fn checkpoint(&mut self) {
        self.journal.clear();
    }

    /// Takes back every write since the last [`Self::checkpoint`], or since the table was
    /// made. What was read at the tip is kept: it is still the tip's.
    pub(crate) fn rollback(&mut self) {
        while let Some((key, previous)) = self.journal.pop() {
            match previous {
                Some(value) => self.written.insert(key, value),
                None => self.written.remove(&key),
            };
        }
    }

    /// Every row the block wrote, once however many times it wrote it: its key, its value
    /// now, and its value at the tip.
    pub(crate) fn into_written(mut self) -> impl Iterator<Item = (K, V, V)> {
        self.written.into_iter().map(move |(key, value)| {
            let value_at_tip = self
                .at_tip
                .remove(&key)
                .expect("a write keeps the row's value at the tip before the row is written");
            (key, value, value_at_tip)
        })
    }
}

/// The state a block executes against: one [`TableInBlock`] per state table that is read by
/// key, and the queue of delayed transfers, which is also read in key order. Account records
/// are read through the executor's cache, the other tables from the storage.
pub(crate) struct BlockState<'a, S> {
    executor: &'a Executor,
    storage: &'a S,
    accounts: TableInBlock<Address, AccountRecord>,
    account_configs: TableInBlock<Address, Option<AccountConfig>>,
    delayed_actions: TableInBlock<TxHash, Option<DelayedAction>>,
    delayed_by_account: TableInBlock<Address, DelayedSlots>,
    delayed_queue: DelayedQueueInBlock,
}

impl<'a, S: StateStorage> BlockState<'a, S> {
    /// The state at the tip, with nothing written.
    pub(crate) fn new(executor: &'a Executor, storage: &'a S) -> Self {
        Self {
            executor,
            storage,
            accounts: TableInBlock::new(),
            account_configs: TableInBlock::new(),
            delayed_actions: TableInBlock::new(),
            delayed_by_account: TableInBlock::new(),
            delayed_queue: DelayedQueueInBlock::new(),
        }
    }

    /// The record of `address` as the block sees it now: the empty record for an address
    /// with none.
    pub(crate) fn account(&mut self, address: Address) -> AccountRecord {
        let (executor, storage) = (self.executor, self.storage);
        self.accounts
            .read(address, || executor.view(storage, address))
    }

    /// Writes the record of `address`.
    pub(crate) fn set_account(&mut self, address: Address, record: AccountRecord) {
        let (executor, storage) = (self.executor, self.storage);
        self.accounts
            .write(address, record, || executor.view(storage, address));
    }

    /// Whether `address` has a record now: one that is not the empty record.
    pub(crate) fn account_exists(&mut self, address: Address) -> bool {
        self.account(address) != AccountRecord::default()
    }

    /// The config row of the account at `address`, as the block sees it now; `None` for an
    /// account that set no definition.
    pub(crate) fn account_config(&mut self, address: Address) -> Option<AccountConfig> {
        let storage = self.storage;
        self.account_configs
            .read(address, || storage.account_config(address))
    }

    /// Writes the config row of the account at `address`; `None` deletes it.
    pub(crate) fn set_account_config(&mut self, address: Address, config: Option<AccountConfig>) {
        let storage = self.storage;
        self.account_configs
            .write(address, config, || storage.account_config(address));
    }

    /// The definition the account at `address` set, as its config row holds it now; `None`
    /// for an account that set none.
    pub(crate) fn account_definition(&mut self, address: Address) -> Option<AccountDefinition> {
        self.account_config(address).map(|config| config.definition)
    }

    /// Writes `definition` into the config row of the account at `address`: the row's other
    /// fields stay, and an account with no row gets a new one.
    pub(crate) fn set_account_definition(
        &mut self,
        address: Address,
        definition: AccountDefinition,
    ) {
        let config = match self.account_config(address) {
            Some(config) => AccountConfig {
                definition,
                ..config
            },
            None => AccountConfig::new(definition),
        };
        self.set_account_config(address, Some(config));
    }

    /// The action that waits under `request_hash`, as the block sees it now; `None` when none
    /// does.
    pub(crate) fn delayed_action(&mut self, request_hash: TxHash) -> Option<DelayedAction> {
        let storage = self.storage;
        self.delayed_actions
            .read(request_hash, || storage.delayed_action(request_hash))
    }

    /// Writes the action under `request_hash`; `None` deletes it.
    pub(crate) fn set_delayed_action(
        &mut self,
        request_hash: TxHash,
        delayed_action: Option<DelayedAction>,
    ) {
        let storage = self.storage;
        self.delayed_actions
            .write(request_hash, delayed_action, || {
                storage.delayed_action(request_hash)
            });
    }

    /// The slots of the account at `address`, as the block sees them now: its row of
    /// `delayed_by_account`.
    pub(crate) fn delayed_by_account(&mut self, address: Address) -> DelayedSlots {
        let storage = self.storage;
        self.delayed_by_account
            .read(address, || storage.delayed_by_account(address))
    }

    /// Writes the slots of the account at `address`; the slots with none used delete its row.
    pub(crate) fn set_delayed_by_account(&mut self, address: Address, slots: DelayedSlots) {
        let storage = self.storage;
        self.delayed_by_account
            .write(address, slots, || storage.delayed_by_account(address));
    }

    /// Marks the point [`Self::rollback`] returns to, in every table: before a transaction.
    pub(crate) fn checkpoint(&mut self) {
        self.accounts.checkpoint();
        self.account_configs.checkpoint();
        self.delayed_actions.checkpoint();
        self.delayed_by_account.checkpoint();
        self.delayed_queue.checkpoint();
    }

    /// Takes back every write since the last [`Self::checkpoint`], in every table: what a
    /// transaction that failed had written before it failed.
    pub(crate) fn rollback(&mut self) {
        self.accounts.rollback();
        self.account_configs.rollback();
        self.delayed_actions.rollback();
        self.delayed_by_account.rollback();
        self.delayed_queue.rollback();
    }

    /// The rows the block wrote, in no order, and the same rows as they were at the tip, in
    /// key order, as the undo record holds them: one entry per row, however many times the
    /// block wrote it. The writes are put in key order when they are committed.
    pub(crate) fn into_rows(self) -> (Vec<StateRow>, Vec<StateRow>) {
        let accounts = self
            .accounts
            .into_written()
            .map(|(address, record, record_at_tip)| {
                (
                    StateRow::Account(address, record),
                    StateRow::Account(address, record_at_tip),
                )
            });
        let account_configs =
            self.account_configs
                .into_written()
                .map(|(address, config, config_at_tip)| {
                    (
                        StateRow::AccountConfig(address, config),
                        StateRow::AccountConfig(address, config_at_tip),
                    )
                });
        let delayed_actions =
            self.delayed_actions
                .into_written()
                .map(|(request_hash, action, action_at_tip)| {
                    (
                        StateRow::DelayedAction(request_hash, action),
                        StateRow::DelayedAction(request_hash, action_at_tip),
                    )
                });
        let delayed_by_account =
            self.delayed_by_account
                .into_written()
                .map(|(address, slots, slots_at_tip)| {
                    (
                        StateRow::DelayedByAccount(address, slots),
                        StateRow::DelayedByAccount(address, slots_at_tip),
                    )
                });
        let (rows, mut rows_at_tip): (Vec<StateRow>, Vec<StateRow>) = accounts
            .chain(account_configs)
            .chain(delayed_actions)
            .chain(delayed_by_account)
            .chain(self.delayed_queue.into_written())
            .unzip();
        rows_at_tip.sort_by_key(StateRow::key);
        (rows, rows_at_tip)
    }
}

/// The queue of delayed transfers (`docs/agents/ACCOUNT_TX_DESIGN.md`, 2.2), as the block sees
/// it now.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the rules that put transfers in the queue and release them come with the \
                  switch (docs/agents/ACCOUNT_TX_DESIGN.md, 5.3, stage 3)"
    )
)]
impl<S: StateStorage> BlockState<'_, S> {
    /// The first row of the queue at or after `from`, with its key: the row of the least key
    /// that is not below `from`. `None` when the queue holds no row there. The head of the
    /// queue is the first row at or after the least key; a reader that walks the queue passes
    /// the successor of the key it read last ([`DelayedTransferKey::successor`]).
    pub(crate) fn first_delayed_transfer(
        &self,
        from: DelayedTransferKey,
    ) -> Option<(DelayedTransferKey, DelayedTransfer)> {
        self.delayed_queue.first_at_or_after(from, self.storage)
    }

    /// Puts `delayed_transfer` in the queue, to be released at `release_time`, a timestamp in
    /// seconds, under the next sequence number, and returns its key. On an error nothing is
    /// written.
    pub(crate) fn push_delayed_transfer(
        &mut self,
        release_time: u64,
        delayed_transfer: DelayedTransfer,
    ) -> Result<DelayedTransferKey, DelayedQueueError> {
        self.delayed_queue
            .push(release_time, delayed_transfer, self.storage)
    }

    /// Deletes the row of the queue under `key`. On an error nothing is written.
    pub(crate) fn delete_delayed_transfer(
        &mut self,
        key: DelayedTransferKey,
    ) -> Result<(), DelayedQueueError> {
        self.delayed_queue.delete(key, self.storage)
    }
}

#[cfg(test)]
#[path = "block_state_test.rs"]
mod block_state_test;
