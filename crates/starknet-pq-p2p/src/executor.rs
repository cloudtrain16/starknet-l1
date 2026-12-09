//! The executor (design §4.2): the account state after the current tip, and the two operations
//! that move it with the tip.
//!
//! The state lives in the tables `accounts`, `account_configs`, `delayed_actions`,
//! `delayed_by_account`, `delayed_transfers` and `delayed_meta`; the executor keeps a cache of
//! account records in front of the first, and reads the others from the storage. It reads the
//! execution state alone, through [`StateStorage`]: executing a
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

use std::collections::{HashMap, HashSet};

use crate::block::BlockHeader;
use crate::block_state::BlockState;
use crate::hash::{Address, Digest};
use crate::release_outcome::{ReleaseOutcome, release_commitment};
use crate::release_phase::run_release_phase;
use crate::rules::ConsensusRules;
use crate::storage::{AccountRecord, BlockUndo, StateRow, StateStorage, WriteOp};
use crate::transaction::{
    Amount, Nonce, Transaction, TransactionBody, TxBody, num_created_records, tx_debit, tx_gas,
    tx_max_cost,
};
use crate::tx_execution::{ExecutionParams, Pricing, Signers, TxFailure, TxOutcome, execute_tx};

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
    /// The header's `gas` is above `block_gas_limit`. From [`Executor::block_fields`]: the gas
    /// of the transactions does not fit a header's `u64`, so it is above every limit.
    GasAboveLimit,
    /// The header's `release_commitment` is not the commitment to what the block's release
    /// phase did, which is `expected`
    /// ([`release_commitment`](crate::release_outcome::release_commitment)).
    ReleaseCommitmentMismatch { expected: Digest },
    /// A balance or a nonce would overflow.
    Overflow { index: usize },
    /// A transaction of the account design is invalid at its point ([`Executor::apply_kinds`]).
    Tx { index: usize, failure: TxFailure },
    /// The release phase of the block found the state breaking one of its own rules
    /// ([`Executor::apply_kinds`]): no block is valid on such a state.
    Release { failure: TxFailure },
}

/// What the header of a block must carry of its execution ([`Executor::block_fields`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockFields {
    /// The header's `gas`: the sum of the gas of the block's transactions.
    pub gas: u64,
    /// The header's `release_commitment`: the commitment to the outcomes of the block's
    /// release phase.
    pub release_commitment: Digest,
}

/// A transaction of the account design as a block executes it: its body, and the keys whose
/// signatures on it were verified or proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedBody<'a> {
    pub body: &'a TransactionBody,
    pub signers: Signers<'a>,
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
    ///
    /// No release phase runs on this path: it examines no row of the queue of delayed
    /// transfers, so the header's `release_commitment` must be the one of no outcome.
    pub fn apply(
        &mut self,
        storage: &impl StateStorage,
        rules: &impl ConsensusRules,
        limits: GasLimits,
        header: &BlockHeader,
        bodies: &[TxBody],
    ) -> Result<Vec<WriteOp>, StateFailure> {
        check_release_commitment(header, release_commitment(&[]))?;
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
            let gas = gas_in(&mut state, body);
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
        let block_totals = BlockTotals {
            num_txs: bodies.len(),
            gas_sum,
            priority_fees,
        };
        close_block(
            &mut state,
            rules,
            limits.block_gas_limit,
            header,
            block_totals,
        )?;
        let (rows, rows_before) = state.into_rows();
        Ok(self.write_block(header, rows, rows_before))
    }

    /// Applies the block after the tip, where its transactions are of the account design:
    /// the release phase ([`crate::release_phase`]) on the state the parent left, then
    /// `transactions` in order, each with the keys that signed it, then the producer's income.
    /// The header's `release_commitment` must be the commitment to the outcomes of the phase.
    /// The rules of each transaction are [`crate::tx_execution`]'s, in a block of the header's
    /// timestamp and base price. As for [`Self::apply`], on success the state is the one after
    /// the block and the returned writes hold every state row the block wrote and then its
    /// undo record, and on failure the state is unchanged.
    ///
    /// The node does not call it yet: it runs on the transaction of [`Self::apply`].
    pub fn apply_kinds(
        &mut self,
        storage: &impl StateStorage,
        rules: &impl ConsensusRules,
        params: &ExecutionParams,
        block_gas_limit: u64,
        header: &BlockHeader,
        transactions: &[SignedBody<'_>],
    ) -> Result<Vec<WriteOp>, StateFailure> {
        let pricing = Pricing::InBlock {
            base_price: u128::from(header.base_price),
        };
        let mut state = BlockState::new(self, storage);
        let release_outcomes = run_release_phase(&mut state, params, header.timestamp)
            .map_err(|failure| StateFailure::Release { failure })?;
        check_release_commitment(header, release_commitment(&release_outcomes))?;
        let block_totals =
            execute_transactions(&mut state, params, pricing, header.timestamp, transactions)?;
        close_block(&mut state, rules, block_gas_limit, header, block_totals)?;
        let (rows, rows_before) = state.into_rows();
        Ok(self.write_block(header, rows, rows_before))
    }

    /// What [`Self::apply_kinds`] requires of the header of a block after the tip that holds
    /// `transactions`, stamped `now`, in seconds since the Unix epoch, at `base_price`: the
    /// commitment to the outcomes of its release phase, and the sum of the gas of its
    /// transactions, each executed against the state the phase and the ones before it left.
    /// A release phase or a transaction that would fail the block fails this with the same
    /// [`StateFailure`]. The block's gas limit is not checked. Nothing is written.
    pub fn block_fields(
        &self,
        storage: &impl StateStorage,
        params: &ExecutionParams,
        base_price: u128,
        now: u64,
        transactions: &[SignedBody<'_>],
    ) -> Result<BlockFields, StateFailure> {
        let mut state = BlockState::new(self, storage);
        let release_outcomes = run_release_phase(&mut state, params, now)
            .map_err(|failure| StateFailure::Release { failure })?;
        let pricing = Pricing::InBlock { base_price };
        let block_totals = execute_transactions(&mut state, params, pricing, now, transactions)?;
        Ok(BlockFields {
            gas: u64::try_from(block_totals.gas_sum).map_err(|_| StateFailure::GasAboveLimit)?,
            release_commitment: release_commitment(&release_outcomes),
        })
    }

    /// The outcomes of the release phase of a block after the tip stamped `now`, in seconds
    /// since the Unix epoch, in the order the phase examined the rows: what the block's
    /// `release_commitment` commits to. Nothing is written.
    ///
    /// # Errors
    ///
    /// [`StateFailure::Release`] when the phase finds the state breaking one of its rules.
    pub fn release_outcomes(
        &self,
        storage: &impl StateStorage,
        params: &ExecutionParams,
        now: u64,
    ) -> Result<Vec<ReleaseOutcome>, StateFailure> {
        let mut state = BlockState::new(self, storage);
        run_release_phase(&mut state, params, now)
            .map_err(|failure| StateFailure::Release { failure })
    }

    /// Checks one transaction of the account design against the state at the tip, as
    /// admission does (design §4.4 step 4): every rule of [`crate::tx_execution`], with the
    /// most the transaction can pay in place of its fee, in a block that would be stamped
    /// `now`, in seconds since the Unix epoch. No release phase runs first: the check is
    /// against the tip's state as it is. Returns what it would take: its gas at the tip's
    /// state, and whether it would wait. Nothing is written.
    pub fn check_kind_at_tip(
        &self,
        storage: &impl StateStorage,
        params: &ExecutionParams,
        now: u64,
        transaction: SignedBody<'_>,
    ) -> Result<TxOutcome, TxFailure> {
        let mut state = BlockState::new(self, storage);
        execute_tx(
            &mut state,
            params,
            Pricing::AtMost,
            now,
            transaction.body,
            transaction.signers,
        )
    }

    /// The writes of a block that passed: the rows it wrote, which also go to the cache, and
    /// then its undo record, the same rows as they were before the block.
    fn write_block(
        &mut self,
        header: &BlockHeader,
        rows: Vec<StateRow>,
        rows_before: Vec<StateRow>,
    ) -> Vec<WriteOp> {
        let mut ops = self.commit(rows);
        ops.push(WriteOp::PutBlockUndo {
            block_hash: header.hash(),
            undo: BlockUndo { rows_before },
        });
        ops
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
                        | StateRow::DelayedByAccount(..)
                        | StateRow::DelayedTransfer(..)
                        | StateRow::DelayedSequence(_) => {}
                    }
                }
                WriteOp::PutStateRow(row)
            })
            .collect()
    }
}

/// What the transactions of a block came to.
#[derive(Clone, Copy, Debug)]
struct BlockTotals {
    num_txs: usize,
    /// The sum of their gas.
    gas_sum: u128,
    /// The sum of the producer's part of their fees.
    priority_fees: u128,
}

/// Executes `transactions` in order against `state`, in a block stamped `now` under `pricing`,
/// and returns what they came to, or the failure of the first that fails.
fn execute_transactions(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    transactions: &[SignedBody<'_>],
) -> Result<BlockTotals, StateFailure> {
    let mut gas_sum = 0u128;
    let mut priority_fees = 0u128;
    for (index, transaction) in transactions.iter().enumerate() {
        let outcome = execute_tx(
            state,
            params,
            pricing,
            now,
            transaction.body,
            transaction.signers,
        )
        .map_err(|failure| StateFailure::Tx { index, failure })?;
        gas_sum += u128::from(outcome.gas);
        priority_fees = priority_fees
            .checked_add(outcome.priority_fee)
            .ok_or(StateFailure::Overflow { index })?;
    }
    Ok(BlockTotals {
        num_txs: transactions.len(),
        gas_sum,
        priority_fees,
    })
}

/// The rule of the header's `release_commitment`: it is `expected`, the commitment to what
/// the block's release phase did.
fn check_release_commitment(header: &BlockHeader, expected: Digest) -> Result<(), StateFailure> {
    if header.release_commitment != expected {
        return Err(StateFailure::ReleaseCommitmentMismatch { expected });
    }
    Ok(())
}

/// What follows a block's last transaction: the Gas rule on the block, then the producer's
/// income.
fn close_block(
    state: &mut BlockState<'_, impl StateStorage>,
    rules: &impl ConsensusRules,
    block_gas_limit: u64,
    header: &BlockHeader,
    block_totals: BlockTotals,
) -> Result<(), StateFailure> {
    // The Gas rule on the block: the header's gas is the sum, within the limit.
    if block_totals.gas_sum != u128::from(header.gas) {
        return Err(StateFailure::GasMismatch {
            header_gas: header.gas,
            found: block_totals.gas_sum,
        });
    }
    if header.gas > block_gas_limit {
        return Err(StateFailure::GasAboveLimit);
    }
    // The reward and the priority fees are credited after the transactions: the producer
    // cannot spend them in the same block.
    let overflow = StateFailure::Overflow {
        index: block_totals.num_txs,
    };
    let income = block_totals
        .priority_fees
        .checked_add(rules.block_reward(header))
        .ok_or(overflow)?;
    let mut producer = state.account(header.reward_address);
    producer.balance = Amount(producer.balance.checked_add(income).ok_or(overflow)?);
    state.set_account(header.reward_address, producer);
    Ok(())
}

/// The gas of `body` in the state as the block sees it now.
fn gas_in(state: &mut BlockState<'_, impl StateStorage>, body: &TxBody) -> u64 {
    let num_created = num_created_records(body, |address| state.account_exists(*address));
    tx_gas(body, num_created)
}

#[cfg(test)]
#[path = "executor_test.rs"]
mod tests;
