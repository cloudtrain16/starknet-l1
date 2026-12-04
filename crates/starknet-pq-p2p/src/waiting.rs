//! The `waiting` cache (design §5.2): verified transactions that are valid on the tip's state
//! but are not the pool's choice for their sender, which another producer may include. They
//! are the transaction a replacement pushed out of the pool, and a same-nonce transaction the
//! node verified for another reason (a pending block lists it, or it came back from a reverted
//! block) that did not replace the pool's. One that arrives on its own and misses the
//! replacement margin never gets here: it is refused before its authorization is verified.
//! Memory only, bounded, and short-lived; never a source for the block the node builds.

use std::collections::HashMap;

use crate::hash::{Address, TxHash};
use crate::transaction::Transaction;

/// The cache's bounds (design §4.9: values provisional).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitingLimits {
    pub max_txs: usize,
    /// An entry is dropped this long after it was received (`waiting_ttl`).
    pub ttl_secs: u64,
}

/// A waiting transaction, the account it is listed under, and when it was first received
/// (seconds since the Unix epoch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingTx {
    pub transaction: Transaction,
    /// The account whose transaction this is, as the caller of [`Waiting::insert`] gave it.
    pub sender: Address,
    pub received: u64,
}

/// The waiting transactions by ID, and the IDs of each sender's. Nothing reads them in nonce
/// order: the one caller that takes a sender's transactions sorts them itself.
#[derive(Debug)]
pub struct Waiting {
    limits: WaitingLimits,
    by_id: HashMap<TxHash, WaitingTx>,
    /// Sender → the IDs of its waiting transactions. A sender with none has no entry.
    by_sender: HashMap<Address, Vec<TxHash>>,
}

impl Waiting {
    pub fn new(limits: WaitingLimits) -> Self {
        Self {
            limits,
            by_id: HashMap::new(),
            by_sender: HashMap::new(),
        }
    }

    pub const fn limits(&self) -> WaitingLimits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn contains(&self, tx_id: TxHash) -> bool {
        self.by_id.contains_key(&tx_id)
    }

    pub fn get(&self, tx_id: TxHash) -> Option<&Transaction> {
        self.by_id.get(&tx_id).map(|waiting| &waiting.transaction)
    }

    /// Whether `sender` has any waiting transaction.
    pub fn has_sender(&self, sender: Address) -> bool {
        self.by_sender.contains_key(&sender)
    }

    /// Every sender with a waiting transaction, in no particular order.
    pub fn senders(&self) -> impl Iterator<Item = Address> + '_ {
        self.by_sender.keys().copied()
    }

    /// Adds a transaction of account `sender` received at `received`. Returns false if it is
    /// already here or the cache is full. The cache lists it under `sender` and does not read
    /// the sender from the transaction.
    pub fn insert(&mut self, transaction: Transaction, sender: Address, received: u64) -> bool {
        let tx_id = transaction.tx_hash();
        if self.by_id.contains_key(&tx_id) || self.by_id.len() >= self.limits.max_txs {
            return false;
        }
        self.by_sender.entry(sender).or_default().push(tx_id);
        self.by_id.insert(
            tx_id,
            WaitingTx {
                transaction,
                sender,
                received,
            },
        );
        true
    }

    pub fn remove(&mut self, tx_id: TxHash) -> Option<WaitingTx> {
        let removed = self.by_id.remove(&tx_id)?;
        let sender = removed.sender;
        if let Some(tx_ids) = self.by_sender.get_mut(&sender) {
            tx_ids.retain(|waiting_id| *waiting_id != tx_id);
            if tx_ids.is_empty() {
                self.by_sender.remove(&sender);
            }
        }
        Some(removed)
    }

    /// Removes and returns every waiting transaction of `sender`, in no particular order.
    pub fn take_sender(&mut self, sender: Address) -> Vec<WaitingTx> {
        self.by_sender
            .remove(&sender)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|tx_id| self.by_id.remove(&tx_id))
            .collect()
    }

    /// Drops every entry received before `cutoff` (design §5.3 E6, Age). Returns how many.
    pub fn drop_received_before(&mut self, cutoff: u64) -> usize {
        let old: Vec<TxHash> = self
            .by_id
            .iter()
            .filter(|(_, waiting)| waiting.received < cutoff)
            .map(|(tx_id, _)| *tx_id)
            .collect();
        for tx_id in &old {
            self.remove(*tx_id);
        }
        old.len()
    }
}

#[cfg(test)]
#[path = "waiting_test.rs"]
mod tests;
