//! The executor (design §4.2): the account state after the current tip, and the two operations
//! that move it with the tip.
//!
//! The state lives in the `accounts` table; the executor keeps a cache of records in front of
//! it. [`Executor::apply`] is a block's state validation: it checks the Key, Nonce and Balance
//! rules transaction by transaction and either changes the state or reports the block invalid
//! and leaves the state untouched. [`Executor::revert`] undoes the tip block by applying its
//! transactions in reverse order: every change is invertible from the transaction and the
//! header, so no undo data is kept. Both return the account writes, which the node puts in the
//! same storage write as the tip move.
//!
//! What a transaction pays (design §4.2, §6.4): its gas at the block's base price, which is
//! burned, and its gas at its own tip, which goes to the block's producer.

use std::collections::HashMap;

use crate::block::BlockHeader;
use crate::hash::Address;
use crate::rules::ConsensusRules;
use crate::storage::{AccountRecord, Storage, WriteOp};
use crate::transaction::{Amount, Nonce, Transaction, tx_gas, tx_max_cost};

/// Why a block failed state validation (design §4.1): the rule, and the index of the
/// transaction that failed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateFailure {
    /// The public key of the signature is not the key of the sender's account.
    WrongKey { index: usize },
    /// The nonce is not the sender's nonce at that point of the block.
    Nonce {
        index: usize,
        expected: u64,
        found: u64,
    },
    /// The sender's balance does not cover the amounts sent plus the gas at the highest base
    /// price the transaction accepts and at its tip.
    Balance { index: usize },
    /// A balance or a nonce would overflow.
    Overflow { index: usize },
}

/// How a transaction stands against the state at the tip (design §4.4 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStateCheck {
    /// The Key, Nonce and Balance rules hold: it could be in the next block.
    Valid,
    WrongKey,
    /// Its nonce is below the account's: used on this chain (design §5.4).
    Expired,
    /// Its nonce is above the account's, which is `account_nonce`.
    NonceAhead {
        account_nonce: u64,
    },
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
    pub fn view(&self, storage: &impl Storage, address: Address) -> AccountRecord {
        self.cache
            .get(&address)
            .cloned()
            .unwrap_or_else(|| storage.account(address))
    }

    /// Whether the transaction's public key is the key of its sender's account. Every account
    /// has the default definition, so the key is the one behind the address (the Key rule).
    pub fn key_matches(transaction: &Transaction) -> bool {
        transaction.authorization.public_key().address() == transaction.body.sender
    }

    /// Checks one transaction against the state at the tip.
    pub fn check_transaction(
        &self,
        storage: &impl Storage,
        transaction: &Transaction,
    ) -> TxStateCheck {
        if !Self::key_matches(transaction) {
            return TxStateCheck::WrongKey;
        }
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
        match tx_max_cost(body) {
            Some(max_cost) if max_cost <= record.balance => TxStateCheck::Valid,
            _ => TxStateCheck::BalanceNotCovered,
        }
    }

    /// The tips of a block's transactions: each one's gas at its tip.
    fn tips(transactions: &[Transaction]) -> Option<u128> {
        transactions.iter().try_fold(0u128, |sum, transaction| {
            let body = &transaction.body;
            let tip = u128::from(tx_gas(body)).checked_mul(*body.tip)?;
            sum.checked_add(tip)
        })
    }

    /// What a transaction takes from its sender in a block at `base_price`: the amounts sent,
    /// and its gas at the base price and at its tip.
    fn charge(transaction: &Transaction, base_price: u64) -> Option<u128> {
        let body = &transaction.body;
        let price_per_gas = u128::from(base_price).checked_add(*body.tip)?;
        let fees = price_per_gas.checked_mul(u128::from(tx_gas(body)))?;
        body.total_transferred()?.checked_add(fees)
    }

    /// Applies the block after the tip: its transactions in order, then the producer's income.
    /// On success the state is the one after the block, and the returned writes hold every
    /// account row it changed. On failure the state is unchanged.
    ///
    /// The Price rule (the block's base price is at most what each transaction accepts) is
    /// stateless and checked before this; given it, the charge is at most the checked maximum.
    pub fn apply(
        &mut self,
        storage: &impl Storage,
        rules: &impl ConsensusRules,
        header: &BlockHeader,
        transactions: &[Transaction],
    ) -> Result<Vec<WriteOp>, StateFailure> {
        let mut changes: HashMap<Address, AccountRecord> = HashMap::new();
        for (index, transaction) in transactions.iter().enumerate() {
            if !Self::key_matches(transaction) {
                return Err(StateFailure::WrongKey { index });
            }
            let body = &transaction.body;
            let mut sender = self.read(storage, &changes, body.sender);
            if body.nonce != sender.nonce {
                return Err(StateFailure::Nonce {
                    index,
                    expected: *sender.nonce,
                    found: *body.nonce,
                });
            }
            tx_max_cost(body)
                .filter(|max_cost| *max_cost <= sender.balance)
                .ok_or(StateFailure::Balance { index })?;
            let charge = Self::charge(transaction, header.base_price)
                .filter(|charge| *charge <= *sender.balance)
                .ok_or(StateFailure::Balance { index })?;
            sender.balance = Amount(*sender.balance - charge);
            sender.nonce = Nonce(
                sender
                    .nonce
                    .checked_add(1)
                    .ok_or(StateFailure::Overflow { index })?,
            );
            changes.insert(body.sender, sender);
            // The base fee is burned: nobody is credited. The tip is credited below.
            for transfer in body.transfers.as_slice() {
                let mut recipient = self.read(storage, &changes, transfer.recipient);
                recipient.balance = Amount(
                    recipient
                        .balance
                        .checked_add(*transfer.amount)
                        .ok_or(StateFailure::Overflow { index })?,
                );
                changes.insert(transfer.recipient, recipient);
            }
        }
        // The reward and the tips are credited after the transactions: the producer cannot
        // spend them in the same block.
        let overflow = StateFailure::Overflow {
            index: transactions.len(),
        };
        let income = Self::tips(transactions)
            .and_then(|tips| tips.checked_add(rules.block_reward(header)))
            .ok_or(overflow)?;
        let mut producer = self.read(storage, &changes, header.reward_address);
        producer.balance = Amount(producer.balance.checked_add(income).ok_or(overflow)?);
        changes.insert(header.reward_address, producer);
        Ok(self.commit(changes))
    }

    /// Reverts the tip block: the producer's income, then its transactions in reverse order.
    /// The state is then the one after the parent.
    ///
    /// # Panics
    ///
    /// If the block is not the one last applied: a balance or a nonce would go below zero.
    pub fn revert(
        &mut self,
        storage: &impl Storage,
        rules: &impl ConsensusRules,
        header: &BlockHeader,
        transactions: &[Transaction],
    ) -> Vec<WriteOp> {
        const NOT_THE_TIP: &str = "revert: the block is not the one last applied";
        let mut changes: HashMap<Address, AccountRecord> = HashMap::new();
        let income = Self::tips(transactions)
            .and_then(|tips| tips.checked_add(rules.block_reward(header)))
            .expect(NOT_THE_TIP);
        let mut producer = self.read(storage, &changes, header.reward_address);
        producer.balance = Amount(producer.balance.checked_sub(income).expect(NOT_THE_TIP));
        changes.insert(header.reward_address, producer);
        for transaction in transactions.iter().rev() {
            let body = &transaction.body;
            for transfer in body.transfers.as_slice().iter().rev() {
                let mut recipient = self.read(storage, &changes, transfer.recipient);
                recipient.balance = Amount(
                    recipient
                        .balance
                        .checked_sub(*transfer.amount)
                        .expect(NOT_THE_TIP),
                );
                changes.insert(transfer.recipient, recipient);
            }
            let charge = Self::charge(transaction, header.base_price).expect(NOT_THE_TIP);
            let mut sender = self.read(storage, &changes, body.sender);
            sender.balance = Amount(sender.balance.checked_add(charge).expect(NOT_THE_TIP));
            sender.nonce = Nonce(sender.nonce.checked_sub(1).expect(NOT_THE_TIP));
            changes.insert(body.sender, sender);
        }
        self.commit(changes)
    }

    fn read(
        &self,
        storage: &impl Storage,
        changes: &HashMap<Address, AccountRecord>,
        address: Address,
    ) -> AccountRecord {
        changes
            .get(&address)
            .cloned()
            .unwrap_or_else(|| self.view(storage, address))
    }

    /// Moves `changes` into the cache and returns them as writes, in address order.
    fn commit(&mut self, changes: HashMap<Address, AccountRecord>) -> Vec<WriteOp> {
        if self.cache.len().saturating_add(changes.len()) > self.cache_capacity {
            self.cache.clear();
        }
        let mut changed: Vec<(Address, AccountRecord)> = changes.into_iter().collect();
        changed.sort_by_key(|(address, _)| *address);
        changed
            .into_iter()
            .map(|(address, record)| {
                if self.cache_capacity > 0 {
                    self.cache.insert(address, record.clone());
                }
                WriteOp::PutAccount { address, record }
            })
            .collect()
    }
}

#[cfg(test)]
#[path = "executor_test.rs"]
mod tests;
