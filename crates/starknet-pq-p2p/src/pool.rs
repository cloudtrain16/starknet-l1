//! The transaction pool (design §5.2): the transactions that are valid on the tip's state, at
//! most one per sender, which are the only candidates for the block the node builds.
//!
//! The pool holds metadata; the transactions themselves are in the `txs` table. Whether a
//! transaction is valid on the state is decided by the node (design §4.4 step 5) before it gets
//! here; the pool keeps the one-per-sender rule, the order by tip and the size limits.

use std::collections::{BTreeSet, HashMap};

use crate::hash::{Address, TxHash};
use crate::units::PeerId;

/// What the pool keeps per transaction (design §5.2, `PoolEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEntry {
    pub sender: Address,
    pub nonce: u64,
    pub gas: u64,
    /// The highest base price the transaction accepts: it fits a block iff
    /// `base_price <= max_base_price`.
    pub max_base_price: u128,
    /// What it pays the producer per unit of gas: the pool's order.
    pub tip: u128,
    /// Encoded size of the transaction with its proof.
    pub size_bytes: usize,
    /// Seconds since the Unix epoch.
    pub first_seen: u64,
    pub announced_by: BTreeSet<PeerId>,
}

/// The pool's size limits (design §5.5: values provisional).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolLimits {
    pub max_txs: usize,
    pub max_bytes: usize,
}

/// The pool and its indexes (design §5.2: `pool`, `by_sender`, `by_tip`).
#[derive(Debug)]
pub struct TxPool {
    limits: PoolLimits,
    entries: HashMap<TxHash, PoolEntry>,
    by_sender: HashMap<Address, TxHash>,
    by_tip: BTreeSet<(u128, TxHash)>,
    bytes: usize,
    /// The tip of the transaction most recently evicted for lack of room.
    last_evicted_tip: Option<u128>,
}

impl TxPool {
    pub fn new(limits: PoolLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            by_sender: HashMap::new(),
            by_tip: BTreeSet::new(),
            bytes: 0,
            last_evicted_tip: None,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, tx_id: TxHash) -> bool {
        self.entries.contains_key(&tx_id)
    }

    pub fn get(&self, tx_id: TxHash) -> Option<&PoolEntry> {
        self.entries.get(&tx_id)
    }

    /// The sender's pool transaction, if it has one.
    pub fn of_sender(&self, sender: Address) -> Option<TxHash> {
        self.by_sender.get(&sender).copied()
    }

    pub fn announced_by_mut(&mut self, tx_id: TxHash) -> Option<&mut BTreeSet<PeerId>> {
        self.entries
            .get_mut(&tx_id)
            .map(|entry| &mut entry.announced_by)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&TxHash, &PoolEntry)> {
        self.entries.iter()
    }

    pub const fn last_evicted_tip(&self) -> Option<u128> {
        self.last_evicted_tip
    }

    /// The transactions to evict so that one of `size_bytes` at `tip` fits: the lowest-tipping
    /// ones, each tipping strictly less than `tip`. `None` if it cannot enter: its tip is below
    /// `last_evicted_tip`, or making room would evict a transaction tipping as much or more
    /// (design §4.4 step 5). Empty when there is room already.
    pub fn room_for(&self, size_bytes: usize, tip: u128) -> Option<Vec<TxHash>> {
        let mut count = self.entries.len().saturating_add(1);
        let mut bytes = self.bytes.saturating_add(size_bytes);
        if count <= self.limits.max_txs && bytes <= self.limits.max_bytes {
            return Some(Vec::new());
        }
        if self.last_evicted_tip.is_some_and(|evicted| tip < evicted) {
            return None;
        }
        let mut evict = Vec::new();
        for (lowest_tip, tx_id) in &self.by_tip {
            if count <= self.limits.max_txs && bytes <= self.limits.max_bytes {
                break;
            }
            if *lowest_tip >= tip {
                return None;
            }
            count -= 1;
            bytes = bytes.saturating_sub(self.entries[tx_id].size_bytes);
            evict.push(*tx_id);
        }
        (count <= self.limits.max_txs && bytes <= self.limits.max_bytes).then_some(evict)
    }

    /// Adds a transaction.
    ///
    /// # Panics
    ///
    /// If the sender already has a pool transaction: the caller replaces it first.
    pub fn insert(&mut self, tx_id: TxHash, entry: PoolEntry) {
        let previous = self.by_sender.insert(entry.sender, tx_id);
        assert!(
            previous.is_none() || previous == Some(tx_id),
            "pool: one transaction per sender"
        );
        if previous.is_some() {
            return;
        }
        self.by_tip.insert((entry.tip, tx_id));
        self.bytes = self.bytes.saturating_add(entry.size_bytes);
        self.entries.insert(tx_id, entry);
    }

    pub fn remove(&mut self, tx_id: TxHash) -> Option<PoolEntry> {
        let entry = self.entries.remove(&tx_id)?;
        self.by_sender.remove(&entry.sender);
        self.by_tip.remove(&(entry.tip, tx_id));
        self.bytes = self.bytes.saturating_sub(entry.size_bytes);
        Some(entry)
    }

    /// Removes `tx_id` for lack of room and remembers its tip (design §5.3 E7).
    pub fn evict(&mut self, tx_id: TxHash) -> Option<PoolEntry> {
        let entry = self.remove(tx_id)?;
        self.last_evicted_tip = Some(entry.tip);
        Some(entry)
    }

    /// Forgets `last_evicted_tip` once the pool is below its limits again (design §5.3 E6).
    pub fn release_eviction_tip_if_room(&mut self) {
        if self.entries.len() < self.limits.max_txs && self.bytes < self.limits.max_bytes {
            self.last_evicted_tip = None;
        }
    }

    /// Transactions first seen before `cutoff` (seconds since the Unix epoch), in ID order.
    pub fn first_seen_before(&self, cutoff: u64) -> Vec<TxHash> {
        let mut old: Vec<TxHash> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.first_seen < cutoff)
            .map(|(tx_id, _)| *tx_id)
            .collect();
        old.sort();
        old
    }
}

#[cfg(test)]
#[path = "pool_test.rs"]
mod tests;
