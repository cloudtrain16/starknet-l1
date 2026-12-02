//! Pending blocks (design §4.5 step 7): blocks that passed the cheap checks but whose
//! stateless validation cannot finish yet, with the maps that say what each one waits for.
//! Memory only: a block reaches the tables only once stateless validation passed (§5.3 E3),
//! and a pending block is forgotten a few block intervals after it was first received (§4.5
//! step 8). So are the transactions that only pending blocks need (`held`): a restart forgets
//! the blocks, and with them every reason to keep those transactions.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};

use crate::block::BlockHeader;
use crate::hash::{BlockHash, TxHash};
use crate::seal::Seal;
use crate::storage::WriteOp;
use crate::transaction::{Transaction, TxBody, size_bytes};
use crate::units::{Height, PeerId, Work};

/// How a block reached the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockOrigin {
    /// A `BlockAnnounce`: forwarded by the normal rules (design §2.5).
    Announce,
    /// A `Headers` reply during sync: not announced to peers, which already have it (§3.6).
    Sync,
}

/// A block waiting for its transactions or for its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBlock {
    pub header: BlockHeader,
    /// The seal the block arrived with, checked on arrival.
    pub seal: Box<Seal>,
    pub tx_ids: Vec<TxHash>,
    pub height: Height,
    /// Work of the chain ending at this block, from its ancestors' targets.
    pub total_work: Work,
    /// Transactions not yet held verified.
    pub missing: BTreeSet<TxHash>,
    /// Peers that announced it, first announcer first: the sources for its transactions.
    pub announcers: Vec<PeerId>,
    /// Seconds since the Unix epoch.
    pub first_received: u64,
    /// When the node last asked its announcers, of its own accord, for the transactions it
    /// lacks, in seconds since the Unix epoch: when it was first received, then each time the
    /// node asked again (design §4.5 step 5). A peer's later announcement does not move it.
    pub txs_asked_at: u64,
    pub origin: BlockOrigin,
    /// Whether it was forwarded to pool peers as the first block at its height (design §2.5
    /// step 6).
    pub forwarded: bool,
}

/// A transaction held for pending blocks alone (design §5.2, `held_for_pending`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldTx {
    /// Its signature verified.
    Verified(Transaction),
    /// Taken on the authorization proof keyed by `after`: the body alone, since no signature
    /// of it was verified and none is kept (design §8.5, §8.8).
    Proven { body: TxBody, after: BlockHash },
}

impl HeldTx {
    pub const fn body(&self) -> &TxBody {
        match self {
            Self::Verified(transaction) => &transaction.body,
            Self::Proven { body, .. } => body,
        }
    }

    pub fn tx_hash(&self) -> TxHash {
        self.body().tx_hash()
    }

    /// The `after` of the authorization proof it was taken on; `None` when its signature
    /// verified.
    pub const fn proven_by(&self) -> Option<BlockHash> {
        match self {
            Self::Verified(_) => None,
            Self::Proven { after, .. } => Some(*after),
        }
    }

    /// The bytes it counts for in the held bytes: its encoding, with its authorization if it
    /// is held with one.
    fn num_bytes(&self) -> usize {
        match self {
            Self::Verified(transaction) => size_bytes(transaction),
            Self::Proven { body, .. } => body.encoded_len(),
        }
    }

    /// The write that puts it in `txs`, as it is held (design §5.3 E3).
    pub fn into_write(self) -> WriteOp {
        match self {
            Self::Verified(transaction) => WriteOp::PutTx { transaction },
            Self::Proven { body, after } => WriteOp::PutProvenBody { body, after },
        }
    }
}

/// A block taken out of the pending set, with the held transactions no pending block lists any
/// more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedBlock {
    pub block: PendingBlock,
    /// Transactions of `block` that were held for pending blocks alone and that no other
    /// pending block lists, in the order of `block.tx_ids`. They are no longer held.
    pub released: Vec<HeldTx>,
}

/// The pending blocks and the `waiting_on_*` maps of design §5.2.
#[derive(Debug, Default)]
pub struct PendingBlocks {
    blocks: HashMap<BlockHash, PendingBlock>,
    waiting_on_tx: HashMap<TxHash, BTreeSet<BlockHash>>,
    waiting_on_parent: HashMap<BlockHash, BTreeSet<BlockHash>>,
    /// Every transaction a pending block lists, missing or held (design §5.2, `listed_by_pending`).
    listed_by: HashMap<TxHash, BTreeSet<BlockHash>>,
    /// Transactions that a pending block lists and that the tables do not hold, in neither the
    /// pool nor a stored block (design §5.2, `held_for_pending`): verified, or taken on an
    /// authorization proof. A key of `held` is always a key of `listed_by`.
    held: HashMap<TxHash, HeldTx>,
    /// The encoded sizes of the transactions in `held`, summed.
    held_bytes: usize,
    /// How many pending blocks each peer was the first to announce. A block's first announcer
    /// never changes: later ones are added after it.
    num_first_announced: HashMap<PeerId, usize>,
}

impl PendingBlocks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn contains(&self, block_hash: BlockHash) -> bool {
        self.blocks.contains_key(&block_hash)
    }

    pub fn get(&self, block_hash: BlockHash) -> Option<&PendingBlock> {
        self.blocks.get(&block_hash)
    }

    pub fn get_mut(&mut self, block_hash: BlockHash) -> Option<&mut PendingBlock> {
        self.blocks.get_mut(&block_hash)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&BlockHash, &PendingBlock)> {
        self.blocks.iter()
    }

    /// Registers `block` and what it waits for; `parent_pending` says its parent is itself
    /// pending. A block already pending is left unchanged.
    pub fn insert(&mut self, block_hash: BlockHash, block: PendingBlock, parent_pending: bool) {
        if self.blocks.contains_key(&block_hash) {
            return;
        }
        for tx_id in &block.missing {
            self.waiting_on_tx
                .entry(*tx_id)
                .or_default()
                .insert(block_hash);
        }
        if parent_pending {
            self.waiting_on_parent
                .entry(block.header.parent_hash)
                .or_default()
                .insert(block_hash);
        }
        for tx_id in &block.tx_ids {
            self.listed_by.entry(*tx_id).or_default().insert(block_hash);
        }
        if let Some(first_announcer) = block.announcers.first() {
            *self
                .num_first_announced
                .entry(*first_announcer)
                .or_default() += 1;
        }
        self.blocks.insert(block_hash, block);
    }

    /// Unregisters a block and returns it, with the held transactions it alone listed.
    pub fn remove(&mut self, block_hash: BlockHash) -> Option<RemovedBlock> {
        let block = self.blocks.remove(&block_hash)?;
        for tx_id in &block.missing {
            Self::unregister(&mut self.waiting_on_tx, *tx_id, block_hash);
        }
        Self::unregister(
            &mut self.waiting_on_parent,
            block.header.parent_hash,
            block_hash,
        );
        let mut released = Vec::new();
        for tx_id in &block.tx_ids {
            Self::unregister(&mut self.listed_by, *tx_id, block_hash);
            if !self.listed_by.contains_key(tx_id)
                && let Some(held) = self.unhold(*tx_id)
            {
                released.push(held);
            }
        }
        if let Some(first_announcer) = block.announcers.first()
            && let Some(num_blocks) = self.num_first_announced.get_mut(first_announcer)
        {
            *num_blocks -= 1;
            if *num_blocks == 0 {
                self.num_first_announced.remove(first_announcer);
            }
        }
        Some(RemovedBlock { block, released })
    }

    /// Whether a pending block lists `tx_id`, so that its data is held for validation
    /// whatever the pool decides (design §5.1).
    pub fn lists(&self, tx_id: TxHash) -> bool {
        self.listed_by.contains_key(&tx_id)
    }

    /// Holds a verified transaction for the pending blocks that list it, until it enters the
    /// pool or a stored block ([`Self::unhold`]) or no pending block lists it any more
    /// ([`Self::remove`]). The caller holds only what the tables do not. Returns whether it
    /// is held after the call: `false` when no pending block lists it. A verified copy
    /// replaces a body held on a proof.
    pub fn hold(&mut self, transaction: Transaction) -> bool {
        self.hold_tx(HeldTx::Verified(transaction))
    }

    /// Holds, as [`Self::hold`] does, a body taken on the authorization proof keyed by `after`,
    /// without an authorization (design §8.5, §8.8). A copy held already stays.
    pub fn hold_proven(&mut self, body: TxBody, after: BlockHash) -> bool {
        self.hold_tx(HeldTx::Proven { body, after })
    }

    fn hold_tx(&mut self, to_hold: HeldTx) -> bool {
        let tx_id = to_hold.tx_hash();
        if !self.listed_by.contains_key(&tx_id) {
            return false;
        }
        match self.held.entry(tx_id) {
            Entry::Vacant(entry) => {
                self.held_bytes += to_hold.num_bytes();
                entry.insert(to_hold);
            }
            Entry::Occupied(mut entry)
                if to_hold.proven_by().is_none() && entry.get().proven_by().is_some() =>
            {
                self.held_bytes -= entry.get().num_bytes();
                self.held_bytes += to_hold.num_bytes();
                entry.insert(to_hold);
            }
            Entry::Occupied(_) => {}
        }
        true
    }

    /// Stops holding `tx_id` and returns it. The caller keeps it or loses it: it is the only
    /// copy unless the transaction entered the pool or a stored block, whose tables hold it
    /// from then on, or is also in `waiting`, from which step 7 of block handling copied it
    /// (design §4.5). [`Self::remove`] calls it for what it releases, whose caller offers each
    /// held with its authorization to the pool once and drops the ones refused.
    pub fn unhold(&mut self, tx_id: TxHash) -> Option<HeldTx> {
        let held = self.held.remove(&tx_id)?;
        self.held_bytes -= held.num_bytes();
        Some(held)
    }

    /// A transaction held for pending blocks alone with its authorization, its signature
    /// verified; `None` for one held as its body alone (design §8.8).
    pub fn held(&self, tx_id: TxHash) -> Option<&Transaction> {
        match self.held.get(&tx_id)? {
            HeldTx::Verified(transaction) => Some(transaction),
            HeldTx::Proven { .. } => None,
        }
    }

    /// The body of a transaction held for pending blocks alone, with or without its
    /// authorization.
    pub fn held_body(&self, tx_id: TxHash) -> Option<&TxBody> {
        self.held.get(&tx_id).map(HeldTx::body)
    }

    /// The `after` of the authorization proof a held transaction was taken on, if its own
    /// signature was not verified (design §8.5).
    pub fn held_proven_by(&self, tx_id: TxHash) -> Option<BlockHash> {
        self.held.get(&tx_id)?.proven_by()
    }

    /// Whether `tx_id` is held for pending blocks alone, in `held`: not whether the node
    /// holds it anywhere (`txs`, `waiting`).
    pub fn holds(&self, tx_id: TxHash) -> bool {
        self.held.contains_key(&tx_id)
    }

    /// The encoded sizes of the held transactions, summed, in bytes.
    pub const fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Every pending block, in the order the held-bytes cap forgets them (design §4.5 step 8):
    /// deepest first, a block's depth being how many pending blocks lie between it and a stored
    /// block; among blocks as deep, first received earliest first; then the lowest hash. A block
    /// whose parent is stored (depth 0) validates as soon as its transactions arrive, so in a
    /// header sync the block it needs next stays; near the tip, where every candidate's parent
    /// is stored, a block that has waited longest goes before a new one.
    pub fn forget_order(&self) -> Vec<BlockHash> {
        let mut depths: HashMap<BlockHash, usize> = HashMap::new();
        for block_hash in self.blocks.keys() {
            self.fill_depth(*block_hash, &mut depths);
        }
        let mut order: Vec<(Reverse<usize>, u64, BlockHash)> = self
            .blocks
            .iter()
            .map(|(block_hash, block)| {
                (
                    Reverse(depths[block_hash]),
                    block.first_received,
                    *block_hash,
                )
            })
            .collect();
        order.sort();
        order
            .into_iter()
            .map(|(_, _, block_hash)| block_hash)
            .collect()
    }

    /// Whether `block_hash` lists a held transaction, alone or with other pending blocks: held
    /// bytes it shares are released once every block listing them is forgotten. It reads the
    /// block's own list only, so asking it of every pending block costs what they list, not
    /// what their subtrees do.
    pub fn lists_held(&self, block_hash: BlockHash) -> bool {
        self.blocks.get(&block_hash).is_some_and(|block| {
            block
                .tx_ids
                .iter()
                .any(|tx_id| self.held.contains_key(tx_id))
        })
    }

    /// Records in `depths` the depth of `block_hash` and of the pending blocks between it and
    /// one whose depth is known or whose parent is not pending, walking up once.
    fn fill_depth(&self, block_hash: BlockHash, depths: &mut HashMap<BlockHash, usize>) {
        let mut path = Vec::new();
        let mut current = block_hash;
        let known_depth = loop {
            if let Some(depth) = depths.get(&current) {
                break Some(*depth);
            }
            path.push(current);
            match self.blocks.get(&current) {
                Some(block) if self.blocks.contains_key(&block.header.parent_hash) => {
                    current = block.header.parent_hash;
                }
                _ => break None,
            }
        };
        let first_depth = known_depth.map_or(0, |known| known + 1);
        for (depth, hash) in (first_depth..).zip(path.into_iter().rev()) {
            depths.insert(hash, depth);
        }
    }

    /// Marks `tx_id` held: it leaves every missing set. Returns the blocks that now miss
    /// nothing, in hash order.
    pub fn tx_arrived(&mut self, tx_id: TxHash) -> Vec<BlockHash> {
        let Some(waiting) = self.waiting_on_tx.remove(&tx_id) else {
            return Vec::new();
        };
        let mut complete = Vec::new();
        for block_hash in waiting {
            if let Some(block) = self.blocks.get_mut(&block_hash) {
                block.missing.remove(&tx_id);
                if block.missing.is_empty() {
                    complete.push(block_hash);
                }
            }
        }
        complete
    }

    /// The pending blocks waiting for `tx_id`, in hash order.
    pub fn waiting_on_tx(&self, tx_id: TxHash) -> Vec<BlockHash> {
        self.waiting_on_tx
            .get(&tx_id)
            .map(|waiting| waiting.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Releases the children of `parent_hash` (it was stored or dropped), in hash order.
    pub fn take_children(&mut self, parent_hash: BlockHash) -> Vec<BlockHash> {
        self.waiting_on_parent
            .remove(&parent_hash)
            .map(|children| children.into_iter().collect())
            .unwrap_or_default()
    }

    /// `block_hash` and every pending block below it, parents before children.
    pub fn with_descendants(&self, block_hash: BlockHash) -> Vec<BlockHash> {
        let mut result = vec![block_hash];
        let mut index = 0;
        while index < result.len() {
            if let Some(children) = self.waiting_on_parent.get(&result[index]) {
                result.extend(children.iter().copied());
            }
            index += 1;
        }
        result
    }

    /// Blocks first received before `cutoff` (seconds since the Unix epoch), in hash order.
    pub fn received_before(&self, cutoff: u64) -> Vec<BlockHash> {
        let mut old: Vec<BlockHash> = self
            .blocks
            .iter()
            .filter(|(_, block)| block.first_received < cutoff)
            .map(|(block_hash, _)| *block_hash)
            .collect();
        old.sort();
        old
    }

    /// Pending blocks whose first announcer is `peer`. Kept as a count per peer: this is asked
    /// once for every header of a sync reply, and a walk over all pending blocks each time
    /// would grow with both.
    pub fn count_from(&self, peer: PeerId) -> usize {
        let num_blocks = self.num_first_announced.get(&peer).copied().unwrap_or(0);
        debug_assert_eq!(
            num_blocks,
            self.blocks
                .values()
                .filter(|block| block.announcers.first() == Some(&peer))
                .count(),
            "the count per peer follows every insert and remove"
        );
        num_blocks
    }

    fn unregister<K: Eq + std::hash::Hash>(
        map: &mut HashMap<K, BTreeSet<BlockHash>>,
        key: K,
        block_hash: BlockHash,
    ) {
        if let Some(waiting) = map.get_mut(&key) {
            waiting.remove(&block_hash);
            if waiting.is_empty() {
                map.remove(&key);
            }
        }
    }
}

#[cfg(test)]
#[path = "pending_test.rs"]
mod tests;
