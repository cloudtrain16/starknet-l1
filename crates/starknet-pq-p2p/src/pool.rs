//! The transaction pool (design §5.2): the transactions that are valid on the tip's state, at
//! most one per sender, which are the only candidates for the block the node builds.
//!
//! The pool holds metadata; the transactions themselves are in the `txs` table. Whether a
//! transaction is valid on the state is decided by the node (design §4.4 steps 4 and 5) before
//! it gets here; the pool keeps the one-per-sender rule, the order by priority fee and the size
//! limits.
//!
//! The order is by the priority fee per unit of gas a transaction would pay in the next block
//! (original design §4.2), which is what the producer earns by including it. It depends on the next
//! block's base price, so the node gives the pool that price whenever the tip changes
//! ([`TxPool::set_base_price`]).

use std::collections::{BTreeSet, HashMap};

use crate::hash::{Address, TxHash};
use crate::units::PeerId;

/// What the pool keeps per transaction (design §5.2, `PoolEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEntry {
    pub sender: Address,
    pub nonce: u64,
    /// Its gas at the tip's state when it was last placed. Along one chain the gas of a pool
    /// transaction never rises, so this bounds its gas in the next block.
    pub gas: u64,
    /// The most the transaction pays per unit of gas: it fits a block iff
    /// `base_price <= price`.
    pub price: u128,
    /// The most of `price` that goes to the producer.
    pub priority: u128,
    /// Encoded size of the transaction with its authorization.
    pub size_bytes: usize,
    /// Seconds since the Unix epoch.
    pub first_seen: u64,
    pub announced_by: BTreeSet<PeerId>,
}

/// The priority fee per unit of gas a transaction with `price` and `priority` pays in a block
/// at `base_price`: what `price` leaves above the base price, up to `priority`. `None` if the
/// transaction is not eligible for that block: `price` is below `base_price`.
pub fn priority_fee(price: u128, priority: u128, base_price: u128) -> Option<u128> {
    Some(price.checked_sub(base_price)?.min(priority))
}

/// The pool's size limits (design §5.5: values provisional).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolLimits {
    pub max_txs: usize,
    pub max_bytes: usize,
}

/// The pool and its indexes (design §5.2: `pool`, `by_sender`, `by_priority_fee`).
#[derive(Debug)]
pub struct TxPool {
    limits: PoolLimits,
    entries: HashMap<TxHash, PoolEntry>,
    by_sender: HashMap<Address, TxHash>,
    /// (priority fee in the next block, transaction): the order of selection, highest first,
    /// and of eviction, lowest first. A transaction that is not eligible pays nothing.
    by_priority_fee: BTreeSet<(u128, TxHash)>,
    bytes: usize,
    /// The base price of the next block, which `by_priority_fee` is computed at.
    base_price: u128,
    /// The `(price, priority)` of the transaction most recently evicted for lack of room. Its
    /// fields are kept, not its fee: the fee it would pay in the next block moves with the base
    /// price, like the fees it is compared with.
    last_evicted: Option<(u128, u128)>,
}

impl TxPool {
    pub fn new(limits: PoolLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            by_sender: HashMap::new(),
            by_priority_fee: BTreeSet::new(),
            bytes: 0,
            base_price: 0,
            last_evicted: None,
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

    /// Every sender with a pool transaction, in no particular order.
    pub fn senders(&self) -> impl Iterator<Item = Address> + '_ {
        self.by_sender.keys().copied()
    }

    pub fn announced_by_mut(&mut self, tx_id: TxHash) -> Option<&mut BTreeSet<PeerId>> {
        self.entries
            .get_mut(&tx_id)
            .map(|entry| &mut entry.announced_by)
    }

    /// Records the transaction's gas at the tip's state.
    pub fn set_gas(&mut self, tx_id: TxHash, gas: u64) {
        if let Some(entry) = self.entries.get_mut(&tx_id) {
            entry.gas = gas;
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&TxHash, &PoolEntry)> {
        self.entries.iter()
    }

    /// The base price of the next block, as last given.
    pub const fn base_price(&self) -> u128 {
        self.base_price
    }

    /// Sets the base price of the next block and orders the pool again by the priority fees at
    /// that price (design §5.3 E6).
    pub fn set_base_price(&mut self, base_price: u128) {
        if base_price == self.base_price {
            return;
        }
        self.base_price = base_price;
        self.by_priority_fee = self
            .entries
            .iter()
            .map(|(tx_id, entry)| {
                let fee = priority_fee(entry.price, entry.priority, base_price).unwrap_or(0);
                (fee, *tx_id)
            })
            .collect();
    }

    /// The priority fee per unit of gas a transaction with `price` and `priority` would pay in
    /// the next block: the pool's order. Zero if it is not eligible for that block.
    pub fn priority_fee(&self, price: u128, priority: u128) -> u128 {
        priority_fee(price, priority, self.base_price).unwrap_or(0)
    }

    /// The priority fee of a pool transaction in the next block, or `None` if it is not
    /// eligible for it.
    pub fn eligible_priority_fee(&self, tx_id: TxHash) -> Option<u128> {
        let entry = self.entries.get(&tx_id)?;
        priority_fee(entry.price, entry.priority, self.base_price)
    }

    /// The priority fee the transaction most recently evicted for lack of room would pay in
    /// the next block, at the base price as last given.
    pub fn last_evicted_priority_fee(&self) -> Option<u128> {
        self.last_evicted
            .map(|(price, priority)| self.priority_fee(price, priority))
    }

    /// The transactions to evict so that one of `size_bytes` paying `fee` in the next block
    /// fits: the lowest-paying ones, each paying strictly less than `fee`. `None` if it cannot
    /// enter: its fee is below `last_evicted_priority_fee`, or making room would evict a
    /// transaction paying as much or more (design §4.4 step 5). Empty when there is room
    /// already.
    pub fn room_for(&self, size_bytes: usize, fee: u128) -> Option<Vec<TxHash>> {
        let mut count = self.entries.len().saturating_add(1);
        let mut bytes = self.bytes.saturating_add(size_bytes);
        if count <= self.limits.max_txs && bytes <= self.limits.max_bytes {
            return Some(Vec::new());
        }
        if self
            .last_evicted_priority_fee()
            .is_some_and(|evicted| fee < evicted)
        {
            return None;
        }
        let mut evict = Vec::new();
        for (lowest_fee, tx_id) in &self.by_priority_fee {
            if count <= self.limits.max_txs && bytes <= self.limits.max_bytes {
                break;
            }
            if *lowest_fee >= fee {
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
        self.by_priority_fee
            .insert((self.priority_fee(entry.price, entry.priority), tx_id));
        self.bytes = self.bytes.saturating_add(entry.size_bytes);
        self.entries.insert(tx_id, entry);
    }

    pub fn remove(&mut self, tx_id: TxHash) -> Option<PoolEntry> {
        let entry = self.entries.remove(&tx_id)?;
        self.by_sender.remove(&entry.sender);
        self.by_priority_fee
            .remove(&(self.priority_fee(entry.price, entry.priority), tx_id));
        self.bytes = self.bytes.saturating_sub(entry.size_bytes);
        Some(entry)
    }

    /// Removes `tx_id` for lack of room and remembers its priority fee in the next block
    /// (design §5.3 E7).
    pub fn evict(&mut self, tx_id: TxHash) -> Option<PoolEntry> {
        let entry = self.remove(tx_id)?;
        self.last_evicted = Some((entry.price, entry.priority));
        Some(entry)
    }

    /// Forgets `last_evicted_priority_fee` once the pool is below its limits again (design
    /// §5.3 E6).
    pub fn release_eviction_fee_if_room(&mut self) {
        if self.entries.len() < self.limits.max_txs && self.bytes < self.limits.max_bytes {
            self.last_evicted = None;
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
