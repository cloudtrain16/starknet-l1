//! The pool of admitted transactions: at most one per sender, in arrival order.
//!
//! Arrival order is the order batches take transactions in, and so their execution order inside
//! a batch. One transaction per sender is the aggregator's rule (Section 3.4): two transactions of
//! one account cannot both be proven in one batch.

use std::collections::{BTreeMap, HashMap};

use ledger_core::{Address, Transaction, TxHash};

/// A transaction held in the pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PooledTx {
    pub tx_hash: TxHash,
    pub transaction: Transaction,
    /// Position in arrival order; strictly increasing across the pool's lifetime.
    pub arrival: u64,
}

/// Admitted transactions, indexed by sender and ordered by arrival.
#[derive(Debug, Default)]
pub struct Pool {
    by_arrival: BTreeMap<u64, PooledTx>,
    arrival_by_sender: HashMap<Address, u64>,
    next_arrival: u64,
}

impl Pool {
    /// Number of pooled transactions.
    pub fn len(&self) -> usize {
        self.by_arrival.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.by_arrival.is_empty()
    }

    /// The pooled transaction of `sender`, if any.
    pub fn get(&self, sender: &Address) -> Option<&PooledTx> {
        let arrival = self.arrival_by_sender.get(sender)?;
        self.by_arrival.get(arrival)
    }

    /// The pooled transactions, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &PooledTx> {
        self.by_arrival.values()
    }

    /// Adds `transaction`, whose hash is `tx_hash`, at the end of the arrival order. A pooled
    /// transaction of the same sender is removed and returned: the newcomer replaces it.
    pub(crate) fn insert(&mut self, tx_hash: TxHash, transaction: Transaction) -> Option<PooledTx> {
        debug_assert_eq!(
            tx_hash,
            transaction.body.tx_hash(),
            "the caller hashed this transaction"
        );
        let sender = transaction.body.sender;
        let replaced = self.remove(&sender);
        let arrival = self.next_arrival;
        self.next_arrival += 1;
        self.arrival_by_sender.insert(sender, arrival);
        self.by_arrival.insert(
            arrival,
            PooledTx {
                tx_hash,
                transaction,
                arrival,
            },
        );
        replaced
    }

    /// Removes and returns the pooled transaction of `sender`, if any.
    pub(crate) fn remove(&mut self, sender: &Address) -> Option<PooledTx> {
        let arrival = self.arrival_by_sender.remove(sender)?;
        self.by_arrival.remove(&arrival)
    }
}
