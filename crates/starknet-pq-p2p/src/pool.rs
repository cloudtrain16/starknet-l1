//! The batch pool: the verified batches not included in the current chain (design §5.2), with
//! the indexes the events of §5.3 need (`by_expiry`, `by_price`) and `last_evicted_price`.
//!
//! The pool holds metadata only; batch payloads live in the store's `batches` table.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::hash::{BatchHash, Digest, StateRoot};
use crate::types::{Batch, Height, PeerId};

/// The anchor window of original design §3.2 and the Anchor rule of §5.1: a batch anchored at height `a`
/// is includable at heights `h` with `a + d_min <= h < a + d_max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorWindow {
    pub d_min: u64,
    pub d_max: u64,
}

/// Per-batch metadata (design §5.2, `PoolEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolEntry {
    pub aggregator: Digest,
    pub num_txs: usize,
    /// Gas of all its transactions.
    pub gas: u64,
    /// The lowest `price` over its transactions: the pool order (original design §5.2).
    pub pool_price: u64,
    /// The state root the batch was proven against (original design §3.2).
    pub anchor: StateRoot,
    /// `height(anchor) + d_min`; `None` while the anchor is on no known chain.
    pub includable_from: Option<Height>,
    /// `height(anchor) + d_max`, exclusive; `None` while the anchor is on no known chain.
    pub expires_at: Option<Height>,
    /// Encoded output plus proof, in bytes.
    pub size_bytes: usize,
    /// Seconds since the Unix epoch when the batch arrived.
    pub first_seen: u64,
    pub announced_by: BTreeSet<PeerId>,
}

impl PoolEntry {
    /// The entry for `batch`, with anchor bounds from `anchor_heights` (state root → height of
    /// the earliest block with that root on the current chain). `None` when the batch can never
    /// be included: no transactions, or gas beyond `u64`, which is beyond any block limit
    /// (design §4.2 step 4).
    pub fn compute(
        batch: &Batch,
        anchor_heights: &HashMap<StateRoot, Height>,
        window: AnchorWindow,
        first_seen: u64,
    ) -> Option<Self> {
        let output = batch.output();
        let pool_price = output.pool_price()?;
        let gas = u64::try_from(output.total_gas()).ok()?;
        let anchor = output.anchor();
        let (includable_from, expires_at) = anchor_bounds(anchor, anchor_heights, window);
        Some(Self {
            aggregator: output.aggregator(),
            num_txs: output.num_transactions(),
            gas,
            pool_price,
            anchor,
            includable_from,
            expires_at,
            size_bytes: batch.size_bytes(),
            first_seen,
            announced_by: BTreeSet::new(),
        })
    }

    /// Recomputes the anchor bounds, e.g. after the current chain changed.
    pub fn set_anchor_bounds(
        &mut self,
        anchor_heights: &HashMap<StateRoot, Height>,
        window: AnchorWindow,
    ) {
        let (includable_from, expires_at) = anchor_bounds(self.anchor, anchor_heights, window);
        self.includable_from = includable_from;
        self.expires_at = expires_at;
    }

    /// Whether the batch may go into the block at `next_height` with `base_price` (design
    /// §5.2, eligibility).
    pub fn is_eligible(&self, next_height: Height, base_price: u64) -> bool {
        let (Some(includable_from), Some(expires_at)) = (self.includable_from, self.expires_at)
        else {
            return false;
        };
        self.pool_price >= base_price && includable_from <= next_height && next_height < expires_at
    }
}

/// `(includable_from, expires_at)` of a batch anchored at `anchor`, both `None` if the anchor's
/// height is unknown.
fn anchor_bounds(
    anchor: StateRoot,
    anchor_heights: &HashMap<StateRoot, Height>,
    window: AnchorWindow,
) -> (Option<Height>, Option<Height>) {
    match anchor_heights.get(&anchor) {
        Some(height) => (Some(*height + window.d_min), Some(*height + window.d_max)),
        None => (None, None),
    }
}

/// Pool bounds (design §5.4 leaves the values open).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolLimits {
    pub max_batches: usize,
    pub max_bytes: usize,
}

/// Why a verified batch was not admitted (design §5.3 E1 steps 3–4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// `expires_at <= tip height`.
    Expired { expires_at: Height },
    /// The pool is full and the batch is priced below the last eviction.
    PricedOut {
        pool_price: u64,
        last_evicted_price: u64,
    },
    /// Larger than the whole pool.
    TooLarge { size_bytes: usize },
}

/// The pool and its indexes.
#[derive(Debug)]
pub struct BatchPool {
    entries: HashMap<BatchHash, PoolEntry>,
    by_expiry: BTreeMap<Height, BTreeSet<BatchHash>>,
    unknown_expiry: HashSet<BatchHash>,
    /// The pool order of original design §5.2: lowest pool price first, so eviction pops the front and
    /// selection reads from the back.
    by_price: BTreeSet<(u64, BatchHash)>,
    total_bytes: usize,
    limits: PoolLimits,
    window: AnchorWindow,
    last_evicted_price: Option<u64>,
}

impl BatchPool {
    pub fn new(limits: PoolLimits, window: AnchorWindow) -> Self {
        Self {
            entries: HashMap::new(),
            by_expiry: BTreeMap::new(),
            unknown_expiry: HashSet::new(),
            by_price: BTreeSet::new(),
            total_bytes: 0,
            limits,
            window,
            last_evicted_price: None,
        }
    }

    pub const fn window(&self) -> AnchorWindow {
        self.window
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub const fn last_evicted_price(&self) -> Option<u64> {
        self.last_evicted_price
    }

    pub fn contains(&self, batch_hash: BatchHash) -> bool {
        self.entries.contains_key(&batch_hash)
    }

    pub fn get(&self, batch_hash: BatchHash) -> Option<&PoolEntry> {
        self.entries.get(&batch_hash)
    }

    /// Mutable access to fields the indexes do not key on (`announced_by`).
    pub fn announced_by_mut(&mut self, batch_hash: BatchHash) -> Option<&mut BTreeSet<PeerId>> {
        self.entries
            .get_mut(&batch_hash)
            .map(|entry| &mut entry.announced_by)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&BatchHash, &PoolEntry)> {
        self.entries.iter()
    }

    /// Whether admitting `incoming_bytes` more needs an eviction first.
    pub fn needs_room_for(&self, incoming_bytes: usize) -> bool {
        self.entries.len() >= self.limits.max_batches
            || self.total_bytes.saturating_add(incoming_bytes) > self.limits.max_bytes
    }

    /// The refusal rules of design §5.3 E1 steps 3–4, before any eviction.
    pub fn check_admission(
        &self,
        entry: &PoolEntry,
        tip_height: Height,
    ) -> Result<(), AdmissionRefusal> {
        if entry.size_bytes > self.limits.max_bytes {
            return Err(AdmissionRefusal::TooLarge {
                size_bytes: entry.size_bytes,
            });
        }
        if let Some(expires_at) = entry.expires_at
            && expires_at <= tip_height
        {
            return Err(AdmissionRefusal::Expired { expires_at });
        }
        if self.needs_room_for(entry.size_bytes)
            && let Some(last_evicted_price) = self.last_evicted_price
            && entry.pool_price < last_evicted_price
        {
            return Err(AdmissionRefusal::PricedOut {
                pool_price: entry.pool_price,
                last_evicted_price,
            });
        }
        Ok(())
    }

    /// Evicts lowest-priced batches until `incoming_bytes` fit (design §5.3 E7), returning
    /// them newest eviction last.
    pub fn make_room_for(&mut self, incoming_bytes: usize) -> Vec<(BatchHash, PoolEntry)> {
        let mut evicted = Vec::new();
        while self.needs_room_for(incoming_bytes) {
            match self.evict_lowest_price() {
                Some(eviction) => evicted.push(eviction),
                None => break,
            }
        }
        evicted
    }

    /// Adds a batch. Returns `false`, changing nothing, if it is already in the pool.
    pub fn insert(&mut self, batch_hash: BatchHash, entry: PoolEntry) -> bool {
        if self.entries.contains_key(&batch_hash) {
            return false;
        }
        self.index(batch_hash, &entry);
        self.total_bytes += entry.size_bytes;
        self.entries.insert(batch_hash, entry);
        true
    }

    pub fn remove(&mut self, batch_hash: BatchHash) -> Option<PoolEntry> {
        let entry = self.entries.remove(&batch_hash)?;
        self.unindex(batch_hash, &entry);
        self.total_bytes -= entry.size_bytes;
        Some(entry)
    }

    /// Removes the lowest-priced batch and remembers its price (design §5.3 E7).
    pub fn evict_lowest_price(&mut self) -> Option<(BatchHash, PoolEntry)> {
        let (price, batch_hash) = *self.by_price.first()?;
        let entry = self.remove(batch_hash)?;
        self.last_evicted_price = Some(price);
        Some((batch_hash, entry))
    }

    /// Forgets the last eviction price once the pool has room again (design §5.3 E6 step 4).
    pub fn release_eviction_price_if_room(&mut self) {
        if !self.needs_room_for(0) {
            self.last_evicted_price = None;
        }
    }

    /// Batches with `expires_at <= tip_height` (design §5.3 E6 step 2).
    pub fn expired(&self, tip_height: Height) -> Vec<BatchHash> {
        self.by_expiry
            .range(..=tip_height)
            .flat_map(|(_, hashes)| hashes.iter().copied())
            .collect()
    }

    /// Batches with unknown expiry whose `first_seen <= first_seen_cutoff` (design §5.3 E6
    /// step 3).
    pub fn stale_unknown_expiry(&self, first_seen_cutoff: u64) -> Vec<BatchHash> {
        self.unknown_expiry
            .iter()
            .filter(|batch_hash| self.entries[*batch_hash].first_seen <= first_seen_cutoff)
            .copied()
            .collect()
    }

    /// Recomputes every entry's anchor bounds against `anchor_heights` and re-keys `by_expiry`
    /// (design §5.3 E6 step 1).
    pub fn rekey_anchors(&mut self, anchor_heights: &HashMap<StateRoot, Height>) {
        self.by_expiry.clear();
        self.unknown_expiry.clear();
        let window = self.window;
        for (batch_hash, entry) in &mut self.entries {
            entry.set_anchor_bounds(anchor_heights, window);
            match entry.expires_at {
                Some(expires_at) => {
                    self.by_expiry
                        .entry(expires_at)
                        .or_default()
                        .insert(*batch_hash);
                }
                None => {
                    self.unknown_expiry.insert(*batch_hash);
                }
            }
        }
    }

    /// The candidates for the block at `next_height` with `base_price`: an unordered set
    /// (design §5.2, `eligible`).
    pub fn eligible(&self, next_height: Height, base_price: u64) -> Vec<BatchHash> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.is_eligible(next_height, base_price))
            .map(|(batch_hash, _)| *batch_hash)
            .collect()
    }

    fn index(&mut self, batch_hash: BatchHash, entry: &PoolEntry) {
        match entry.expires_at {
            Some(expires_at) => {
                self.by_expiry
                    .entry(expires_at)
                    .or_default()
                    .insert(batch_hash);
            }
            None => {
                self.unknown_expiry.insert(batch_hash);
            }
        }
        self.by_price.insert((entry.pool_price, batch_hash));
    }

    fn unindex(&mut self, batch_hash: BatchHash, entry: &PoolEntry) {
        match entry.expires_at {
            Some(expires_at) => {
                if let Some(hashes) = self.by_expiry.get_mut(&expires_at) {
                    hashes.remove(&batch_hash);
                    if hashes.is_empty() {
                        self.by_expiry.remove(&expires_at);
                    }
                }
            }
            None => {
                self.unknown_expiry.remove(&batch_hash);
            }
        }
        self.by_price.remove(&(entry.pool_price, batch_hash));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_support::{batch, root};

    const WINDOW: AnchorWindow = AnchorWindow {
        d_min: 2,
        d_max: 10,
    };

    fn heights(pairs: &[(StateRoot, u64)]) -> HashMap<StateRoot, Height> {
        pairs
            .iter()
            .map(|(root, height)| (*root, Height(*height)))
            .collect()
    }

    fn entry_for(batch: &Batch, anchor_heights: &HashMap<StateRoot, Height>) -> PoolEntry {
        PoolEntry::compute(batch, anchor_heights, WINDOW, 1_000).unwrap()
    }

    fn pool(max_batches: usize, max_bytes: usize) -> BatchPool {
        BatchPool::new(
            PoolLimits {
                max_batches,
                max_bytes,
            },
            WINDOW,
        )
    }

    #[test]
    fn compute_derives_price_gas_and_anchor_bounds() {
        let batch = batch(1, 3, 10, 100, root(1));
        let entry = entry_for(&batch, &heights(&[(root(1), 50)]));
        assert_eq!(entry.gas, 30);
        assert_eq!(entry.num_txs, 3);
        assert_eq!(entry.pool_price, 100);
        assert_eq!(entry.anchor, root(1));
        assert_eq!(entry.includable_from, Some(Height(52)));
        assert_eq!(entry.expires_at, Some(Height(60)));
        assert_eq!(entry.size_bytes, batch.size_bytes());
        assert_eq!(entry.first_seen, 1_000);
        assert_eq!(entry.aggregator, Digest([1; 32]));
    }

    #[test]
    fn compute_rejects_empty_batch_and_leaves_unknown_anchor_unbounded() {
        let empty = batch(1, 0, 10, 100, root(1));
        assert_eq!(PoolEntry::compute(&empty, &HashMap::new(), WINDOW, 0), None);
        let unknown = entry_for(&batch(1, 1, 10, 100, root(9)), &heights(&[(root(1), 50)]));
        assert_eq!((unknown.includable_from, unknown.expires_at), (None, None));
        assert!(!unknown.is_eligible(Height(100), 0));
    }

    #[test]
    fn eligibility_follows_the_anchor_window_and_the_pool_price() {
        let entry = entry_for(&batch(1, 2, 1, 10, root(1)), &heights(&[(root(1), 20)]));
        assert_eq!(entry.includable_from, Some(Height(22)));
        assert_eq!(entry.expires_at, Some(Height(30)));
        assert!(!entry.is_eligible(Height(21), 10));
        assert!(entry.is_eligible(Height(22), 10));
        assert!(entry.is_eligible(Height(29), 10));
        assert!(!entry.is_eligible(Height(30), 10));
        assert!(!entry.is_eligible(Height(25), 11));
    }

    #[test]
    fn admission_refusals() {
        let anchor_heights = heights(&[(root(1), 50)]);
        let mut pool = pool(1, 10_000);
        let cheap = batch(1, 1, 10, 50, root(1));
        let cheap_entry = entry_for(&cheap, &anchor_heights);
        assert_eq!(pool.check_admission(&cheap_entry, Height(59)), Ok(()));
        assert_eq!(
            pool.check_admission(&cheap_entry, Height(60)),
            Err(AdmissionRefusal::Expired {
                expires_at: Height(60)
            })
        );
        let huge = PoolEntry {
            size_bytes: 10_001,
            ..cheap_entry.clone()
        };
        assert_eq!(
            pool.check_admission(&huge, Height(0)),
            Err(AdmissionRefusal::TooLarge { size_bytes: 10_001 })
        );

        assert!(pool.insert(cheap.hash(), cheap_entry));
        assert!(pool.needs_room_for(0));
        let (evicted_hash, _) = pool.evict_lowest_price().unwrap();
        assert_eq!(evicted_hash, cheap.hash());
        assert_eq!(pool.last_evicted_price(), Some(50));
        // Room again, but the eviction price stays until released.
        let pricier = entry_for(&batch(2, 1, 10, 70, root(1)), &anchor_heights);
        assert!(pool.insert(BatchHash::from([2; 32]), pricier));
        let cheaper = entry_for(&batch(3, 1, 10, 40, root(1)), &anchor_heights);
        assert_eq!(
            pool.check_admission(&cheaper, Height(0)),
            Err(AdmissionRefusal::PricedOut {
                pool_price: 40,
                last_evicted_price: 50
            })
        );
        let same_price = entry_for(&batch(4, 1, 10, 50, root(1)), &anchor_heights);
        assert_eq!(pool.check_admission(&same_price, Height(0)), Ok(()));
        pool.remove(BatchHash::from([2; 32]));
        pool.release_eviction_price_if_room();
        assert_eq!(pool.last_evicted_price(), None);
        assert_eq!(pool.check_admission(&cheaper, Height(0)), Ok(()));
    }

    #[test]
    fn make_room_evicts_lowest_prices_first_by_count_and_bytes() {
        let anchor_heights = heights(&[(root(1), 50)]);
        let mut pool = pool(3, 1_000_000);
        let batches: Vec<Batch> = [(1, 30), (2, 10), (3, 20)]
            .iter()
            .map(|(seed, price)| batch(*seed, 1, 10, *price, root(1)))
            .collect();
        for batch in &batches {
            assert!(pool.insert(batch.hash(), entry_for(batch, &anchor_heights)));
        }
        assert_eq!(pool.len(), 3);
        let evicted: Vec<BatchHash> = pool
            .make_room_for(0)
            .into_iter()
            .map(|(hash, _)| hash)
            .collect();
        assert_eq!(evicted, vec![batches[1].hash()]);
        assert_eq!(pool.last_evicted_price(), Some(10));
        assert_eq!(pool.len(), 2);

        let size = pool.get(batches[0].hash()).unwrap().size_bytes;
        let mut tight = BatchPool::new(
            PoolLimits {
                max_batches: 10,
                max_bytes: 2 * size,
            },
            WINDOW,
        );
        for batch in &batches[..2] {
            assert!(tight.insert(batch.hash(), entry_for(batch, &anchor_heights)));
        }
        assert_eq!(tight.total_bytes(), 2 * size);
        let evicted: Vec<BatchHash> = tight
            .make_room_for(size)
            .into_iter()
            .map(|(hash, _)| hash)
            .collect();
        assert_eq!(evicted, vec![batches[1].hash()]);
        assert_eq!(tight.total_bytes(), size);
        assert!(!tight.needs_room_for(size));
    }

    #[test]
    fn insert_twice_is_a_no_op_and_remove_updates_indexes() {
        let anchor_heights = heights(&[(root(1), 50)]);
        let mut pool = pool(10, 1_000_000);
        let batch = batch(1, 1, 10, 50, root(1));
        let entry = entry_for(&batch, &anchor_heights);
        assert!(pool.insert(batch.hash(), entry.clone()));
        assert!(!pool.insert(batch.hash(), entry));
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.expired(Height(60)), vec![batch.hash()]);
        assert_eq!(pool.expired(Height(59)), vec![]);
        assert!(pool.remove(batch.hash()).is_some());
        assert_eq!(pool.remove(batch.hash()), None);
        assert_eq!(pool.expired(Height(60)), vec![]);
        assert!(pool.is_empty());
        assert_eq!(pool.total_bytes(), 0);
        assert_eq!(pool.evict_lowest_price(), None);
    }

    #[test]
    fn rekey_anchors_moves_entries_between_known_and_unknown_expiry() {
        let mut pool = pool(10, 1_000_000);
        let batch = batch(1, 1, 10, 50, root(1));
        assert!(pool.insert(batch.hash(), entry_for(&batch, &HashMap::new())));
        assert_eq!(pool.expired(Height(1_000)), vec![]);
        assert_eq!(pool.stale_unknown_expiry(1_000), vec![batch.hash()]);
        assert_eq!(pool.stale_unknown_expiry(999), vec![]);

        pool.rekey_anchors(&heights(&[(root(1), 50)]));
        assert_eq!(pool.get(batch.hash()).unwrap().expires_at, Some(Height(60)));
        assert_eq!(pool.expired(Height(60)), vec![batch.hash()]);
        assert_eq!(pool.stale_unknown_expiry(1_000), vec![]);

        pool.rekey_anchors(&HashMap::new());
        assert_eq!(pool.expired(Height(1_000)), vec![]);
        assert_eq!(pool.stale_unknown_expiry(1_000), vec![batch.hash()]);
    }

    #[test]
    fn eligible_filters_by_price_and_window() {
        let anchor_heights = heights(&[(root(1), 50), (root(2), 55)]);
        let mut pool = pool(10, 1_000_000);
        let ready = batch(1, 1, 10, 100, root(1)); // includable 52..60, price 100
        let later = batch(2, 1, 10, 100, root(2)); // includable 57..65
        let cheap = batch(3, 1, 10, 30, root(1)); // price 30
        for batch in [&ready, &later, &cheap] {
            assert!(pool.insert(batch.hash(), entry_for(batch, &anchor_heights)));
        }
        let mut eligible = pool.eligible(Height(55), 50);
        eligible.sort();
        assert_eq!(eligible, vec![ready.hash()]);
        let mut eligible = pool.eligible(Height(57), 30);
        eligible.sort();
        let mut expected = vec![ready.hash(), later.hash(), cheap.hash()];
        expected.sort();
        assert_eq!(eligible, expected);
        assert_eq!(pool.eligible(Height(60), 50), vec![later.hash()]);
    }

    #[test]
    fn announced_by_is_editable_in_place() {
        let mut pool = pool(10, 1_000_000);
        let batch = batch(1, 1, 10, 50, root(1));
        assert!(pool.insert(batch.hash(), entry_for(&batch, &HashMap::new())));
        pool.announced_by_mut(batch.hash())
            .unwrap()
            .insert(PeerId(4));
        assert_eq!(
            pool.get(batch.hash()).unwrap().announced_by,
            BTreeSet::from([PeerId(4)])
        );
        assert!(pool.announced_by_mut(BatchHash::default()).is_none());
    }
}
