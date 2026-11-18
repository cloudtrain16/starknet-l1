//! The `waiting` cache (design §5.2): verified transactions that are valid on the tip's state
//! but are not the pool's choice for their sender, which another producer may include. They
//! are the transaction a replacement pushed out of the pool, and a same-nonce transaction the
//! node verified for another reason (a pending block lists it, or it came back from a reverted
//! block) that did not replace the pool's. One that arrives on its own and misses the
//! replacement margin never gets here: it is refused before its authorization is verified.
//! Memory only, bounded, and short-lived; never a source for the block the node builds.

use std::collections::{BTreeMap, HashMap};

use crate::hash::{Address, TxHash};
use crate::transaction::Transaction;

/// The cache's bounds (design §4.9: values provisional).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitingLimits {
    pub max_txs: usize,
    /// An entry is dropped this long after it was received (`waiting_ttl`).
    pub ttl_secs: u64,
}

/// A waiting transaction and when it was first received (seconds since the Unix epoch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingTx {
    pub transaction: Transaction,
    pub received: u64,
}

/// sender → nonce → the set of its waiting transactions with that nonce.
#[derive(Debug)]
pub struct Waiting {
    limits: WaitingLimits,
    by_sender: HashMap<Address, BTreeMap<u64, Vec<WaitingTx>>>,
    index: HashMap<TxHash, (Address, u64)>,
}

impl Waiting {
    pub fn new(limits: WaitingLimits) -> Self {
        Self {
            limits,
            by_sender: HashMap::new(),
            index: HashMap::new(),
        }
    }

    pub const fn limits(&self) -> WaitingLimits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn contains(&self, tx_id: TxHash) -> bool {
        self.index.contains_key(&tx_id)
    }

    pub fn get(&self, tx_id: TxHash) -> Option<&Transaction> {
        let (sender, nonce) = self.index.get(&tx_id)?;
        self.by_sender
            .get(sender)?
            .get(nonce)?
            .iter()
            .map(|waiting| &waiting.transaction)
            .find(|transaction| transaction.tx_hash() == tx_id)
    }

    /// Whether `sender` has any waiting transaction.
    pub fn has_sender(&self, sender: Address) -> bool {
        self.by_sender.contains_key(&sender)
    }

    /// Every sender with a waiting transaction, in no particular order.
    pub fn senders(&self) -> impl Iterator<Item = Address> + '_ {
        self.by_sender.keys().copied()
    }

    /// Adds a transaction received at `received`. Returns false if it is already here or the
    /// cache is full.
    pub fn insert(&mut self, transaction: Transaction, received: u64) -> bool {
        let tx_id = transaction.tx_hash();
        if self.index.contains_key(&tx_id) || self.index.len() >= self.limits.max_txs {
            return false;
        }
        let (sender, nonce) = (transaction.body.sender, *transaction.body.nonce);
        self.index.insert(tx_id, (sender, nonce));
        self.by_sender
            .entry(sender)
            .or_default()
            .entry(nonce)
            .or_default()
            .push(WaitingTx {
                transaction,
                received,
            });
        true
    }

    pub fn remove(&mut self, tx_id: TxHash) -> Option<WaitingTx> {
        let (sender, nonce) = self.index.remove(&tx_id)?;
        let nonces = self.by_sender.get_mut(&sender)?;
        let same_nonce = nonces.get_mut(&nonce)?;
        let position = same_nonce
            .iter()
            .position(|waiting| waiting.transaction.tx_hash() == tx_id)?;
        let removed = same_nonce.remove(position);
        if same_nonce.is_empty() {
            nonces.remove(&nonce);
        }
        if nonces.is_empty() {
            self.by_sender.remove(&sender);
        }
        Some(removed)
    }

    /// Removes and returns every waiting transaction of `sender`, in nonce order.
    pub fn take_sender(&mut self, sender: Address) -> Vec<WaitingTx> {
        let Some(nonces) = self.by_sender.remove(&sender) else {
            return Vec::new();
        };
        let taken: Vec<WaitingTx> = nonces.into_values().flatten().collect();
        for waiting in &taken {
            self.index.remove(&waiting.transaction.tx_hash());
        }
        taken
    }

    /// Drops every entry received before `cutoff` (design §5.3 E6, Age). Returns how many.
    pub fn drop_received_before(&mut self, cutoff: u64) -> usize {
        let old: Vec<TxHash> = self
            .by_sender
            .values()
            .flat_map(BTreeMap::values)
            .flatten()
            .filter(|waiting| waiting.received < cutoff)
            .map(|waiting| waiting.transaction.tx_hash())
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
