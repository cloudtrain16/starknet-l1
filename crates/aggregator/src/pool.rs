//! The pool of admitted transactions, in arrival order.
//!
//! Arrival order is the order batches take transactions in, and so their execution order inside
//! a batch. States, claims and expiry come once the aggregator follows the chain.

use std::collections::{BTreeMap, HashMap};

use ledger_core::{Encode, Transaction, TxHash};

/// A transaction held in the pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PooledTx {
    pub tx_hash: TxHash,
    pub transaction: Transaction,
    /// Length of the transaction's encoded body, in bytes, measured once at admission so closing
    /// a batch need not encode it again.
    pub num_body_bytes: usize,
    /// Position in arrival order; strictly increasing across the pool's lifetime.
    pub arrival: u64,
}

/// Admitted transactions, indexed by hash and ordered by arrival.
#[derive(Debug, Default)]
pub struct Pool {
    by_arrival: BTreeMap<u64, PooledTx>,
    arrival_by_hash: HashMap<TxHash, u64>,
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

    /// Whether `tx_hash` is pooled.
    pub fn contains(&self, tx_hash: &TxHash) -> bool {
        self.arrival_by_hash.contains_key(tx_hash)
    }

    /// The pooled transactions, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &PooledTx> {
        self.by_arrival.values()
    }

    /// Removes and returns the longest run of oldest transactions with at most `max_txs`
    /// transactions whose bodies encode to at most `max_body_bytes` bytes in total. The oldest
    /// transaction is taken even if its body alone is longer, so a non-empty pool always yields
    /// at least one transaction.
    pub(crate) fn take_oldest(&mut self, max_txs: usize, max_body_bytes: usize) -> Vec<PooledTx> {
        let mut taken_txs = Vec::with_capacity(max_txs.min(self.len()));
        let mut num_body_bytes = 0usize;
        while taken_txs.len() < max_txs {
            let Some(oldest) = self.by_arrival.first_entry() else {
                break;
            };
            let body_bytes = oldest.get().num_body_bytes;
            if !taken_txs.is_empty() && num_body_bytes + body_bytes > max_body_bytes {
                break;
            }
            num_body_bytes += body_bytes;
            let pooled = oldest.remove();
            self.arrival_by_hash.remove(&pooled.tx_hash);
            taken_txs.push(pooled);
        }
        taken_txs
    }

    /// Adds `transaction` at the end of the arrival order; `num_body_bytes` is the length of its
    /// encoded body. Returns false, changing nothing, if `tx_hash` is already pooled.
    pub(crate) fn insert(
        &mut self,
        tx_hash: TxHash,
        transaction: Transaction,
        num_body_bytes: usize,
    ) -> bool {
        debug_assert_eq!(
            num_body_bytes,
            transaction.output.body.encode().len(),
            "the caller measured this transaction's body"
        );
        if self.contains(&tx_hash) {
            return false;
        }
        let arrival = self.next_arrival;
        self.next_arrival += 1;
        self.arrival_by_hash.insert(tx_hash, arrival);
        self.by_arrival.insert(
            arrival,
            PooledTx {
                tx_hash,
                transaction,
                num_body_bytes,
                arrival,
            },
        );
        true
    }
}
