//! Syncing one checkpoint interval from proofs (design §8.5, steps 1 to 6): a node that is
//! behind takes the blocks of a peer's next interval without the signatures of the
//! transactions the proof covers. Part of [`Node`].
//!
//! The node asks a peer for the ranges after its tip, which is where its proven chain ends.
//! From the listing it then fetches, from the same peer, the headers up to the listing's end,
//! each block's transaction IDs, the covered transactions as bodies and the others whole. All
//! of it is held in memory. Once it is complete the node executes the blocks on a copy of its
//! state that lives in memory, derives the entries, folds them onto the output its proven
//! chain ends with, and verifies the proof. Only then is anything written: the blocks, their
//! state, the records and the proof, in one write.
//!
//! One interval is synced at a time, from one peer: the peer that sent the records sent the
//! proof, so a failure is that peer's.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::authorization_proof::ProofOutput;
use crate::authorization_record::{AuthorizationRecord, default_definition_entries};
use crate::block::SealedHeader;
use crate::chain_proof::ChainProof;
use crate::executor::{Executor, GasLimits};
use crate::hash::{Address, BlockHash, TxHash};
use crate::interval_size::IntervalSize;
use crate::merkle::tx_list_root;
use crate::message::{
    BlockTxIdsReply, BodiesReply, GetHeaders, MAX_BLOCKS_PER_TX_IDS_REQUEST,
    MAX_TX_IDS_PER_REQUEST, Message,
};
use crate::node::fast_sync::{
    DerivedRange, ExtendProvenChainError, PROOF_REQUEST_TIMEOUT_SECS, count_of, listed_with_range,
};
use crate::node::{DisconnectReason, HeaderRefusal, Node, check_tx_rules, touched_address};
use crate::peer::Peer;
use crate::proven_range::ProvenRange;
use crate::proven_ranges_reply::{ProvenRangesReply, RangeListing};
use crate::rules::ConsensusRules;
use crate::seal::Seal;
use crate::storage::{
    AccountDefinition, AccountRecord, BlockStatus, ChainTip, DelayedAction, DelayedSlots, StateRow,
    StateRowKey, StateStorage, Storage, StoredHeader, WriteOp,
};
use crate::transaction::{Transaction, TxBody};
use crate::units::PeerId;

/// Most blocks of one interval a node syncs from proofs. The entries bound an interval's
/// transactions, and nothing bounds its blocks: empty ones add no entry. A node holds an
/// interval's headers in memory until it verifies, so it takes no more than this; a longer
/// interval is synced by its signatures. Provisional (design §8.11).
pub const MAX_INTERVAL_BLOCKS: usize = 16_384;

/// Most transaction IDs the node waits for at once, bodies and whole transactions each: 16
/// requests' worth.
const MAX_TX_IDS_AWAITED: usize = 16 * MAX_TX_IDS_PER_REQUEST;

/// A block of the interval, held in memory.
struct IntervalBlock {
    block_hash: BlockHash,
    stored: StoredHeader,
    seal: Seal,
    /// The block's transaction IDs, once the peer sent them.
    tx_ids: Vec<TxHash>,
    /// The record of each of them, once the listing was laid over the blocks.
    records: Vec<AuthorizationRecord>,
}

/// What the node waits for from the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The listing of the interval.
    Listing,
    /// The headers up to the listing's end.
    Headers,
    /// The transaction IDs of the blocks.
    TxIds,
    /// The bodies of the covered transactions, and the others whole.
    Transactions,
}

/// The interval a node is syncing from proofs.
pub(crate) struct IntervalSync {
    peer: PeerId,
    /// The node's tip when it asked: the block the interval starts after.
    after: BlockHash,
    stage: Stage,
    /// When the node stops waiting for what it asked last, in seconds since the Unix epoch.
    deadline: u64,
    listing: Option<RangeListing>,
    /// The interval's blocks so far, in chain order.
    blocks: Vec<IntervalBlock>,
    /// The same blocks' headers by hash, for the rules that read an ancestor.
    views: HashMap<BlockHash, StoredHeader>,
    /// How many of `blocks`, from the first, have their transaction IDs.
    num_with_tx_ids: usize,
    /// The range of the listing that the next block to get its transaction IDs belongs to,
    /// by its index, and how many IDs the blocks of that range hold so far.
    range_index: usize,
    range_num_txs: usize,
    /// The blocks whose transaction IDs were asked for and not answered yet.
    tx_ids_asked: Vec<BlockHash>,
    bodies: HashMap<TxHash, TxBody>,
    /// The transactions the proof does not cover, each with its signature verified.
    transactions: HashMap<TxHash, Transaction>,
    bodies_to_ask: VecDeque<TxHash>,
    transactions_to_ask: VecDeque<TxHash>,
    bodies_awaited: HashSet<TxHash>,
    transactions_awaited: HashSet<TxHash>,
}

impl IntervalSync {
    pub(crate) const fn peer(&self) -> PeerId {
        self.peer
    }

    /// The last block held, or the block the interval starts after.
    fn last_hash(&self) -> BlockHash {
        self.blocks
            .last()
            .map_or(self.after, |block| block.block_hash)
    }

    /// Where the listing ends.
    fn end(&self) -> Option<BlockHash> {
        self.listing
            .as_ref()
            .and_then(|listing| listing.ranges().last())
            .map(|range| range.last)
    }
}

/// How the sync of an interval ended without the interval.
enum IntervalEnd {
    /// The node could not take the interval, by no fault it can lay on the peer: the peer
    /// lists nothing, the interval is one this node does not sync from proofs, or a block
    /// of it is not valid, which the sync by signatures is left to judge. The node syncs
    /// from the peer by signatures.
    NotTaken,
    /// The peer sent what no honest peer sends: it is disconnected.
    Fault(DisconnectReason),
}

/// The state the interval's blocks are executed on: the rows they wrote so far, in memory,
/// over the node's state.
struct IntervalState<'a, S> {
    base: &'a S,
    rows: HashMap<StateRowKey, StateRow>,
}

impl<S: StateStorage> StateStorage for IntervalState<'_, S> {
    fn account(&self, address: Address) -> AccountRecord {
        match self.rows.get(&StateRowKey::Account(address)) {
            Some(StateRow::Account(_, record)) => record.clone(),
            _ => self.base.account(address),
        }
    }

    fn account_config(&self, address: Address) -> Option<AccountDefinition> {
        match self.rows.get(&StateRowKey::AccountConfig(address)) {
            Some(StateRow::AccountConfig(_, definition)) => definition.clone(),
            _ => self.base.account_config(address),
        }
    }

    fn delayed_action(&self, request_hash: TxHash) -> Option<DelayedAction> {
        match self.rows.get(&StateRowKey::DelayedAction(request_hash)) {
            Some(StateRow::DelayedAction(_, delayed_action)) => delayed_action.clone(),
            _ => self.base.delayed_action(request_hash),
        }
    }

    fn delayed_by_account(&self, address: Address) -> DelayedSlots {
        match self.rows.get(&StateRowKey::DelayedByAccount(address)) {
            Some(StateRow::DelayedByAccount(_, slots)) => slots.clone(),
            _ => self.base.delayed_by_account(address),
        }
    }
}

impl<S: Storage, R: ConsensusRules> Node<S, R> {
    /// Whether the node is syncing an interval from proofs.
    pub(crate) const fn is_syncing_an_interval(&self) -> bool {
        self.interval_sync.is_some()
    }

    /// Starts the sync from `peer`, whose chain holds more work than the node's (design
    /// §3, §8.5): of its next interval from proofs, if the node has a verifier and its proven
    /// chain ends at its tip, and by signatures otherwise. While an interval is being
    /// synced no other sync starts from here: the peers that hold more work are asked when it
    /// ends. (A block a peer announces can still start a sync by signatures with it.)
    /// And no interval starts while a sync by signatures is under way with any peer.
    pub(crate) fn start_sync_with(&mut self, peer: PeerId, now: u64) {
        if self.interval_sync.is_some() {
            return;
        }
        // An interval starts at the tip, which a sync by signatures under way would move.
        let syncs_by_signatures = self.peers.values().any(Peer::is_syncing);
        if self.proof_verifier.is_some()
            && self.chain.tip().hash == self.proven_tip().end
            && !syncs_by_signatures
        {
            self.start_interval_sync(peer, now);
        } else {
            self.request_headers(peer, now);
        }
    }

    /// Asks `peer` for the ranges after the node's tip.
    fn start_interval_sync(&mut self, peer: PeerId, now: u64) {
        let after = self.chain.tip().hash;
        self.interval_sync = Some(IntervalSync {
            peer,
            after,
            stage: Stage::Listing,
            deadline: now.saturating_add(PROOF_REQUEST_TIMEOUT_SECS),
            listing: None,
            blocks: Vec::new(),
            views: HashMap::new(),
            num_with_tx_ids: 0,
            range_index: 0,
            range_num_txs: 0,
            tx_ids_asked: Vec::new(),
            bodies: HashMap::new(),
            transactions: HashMap::new(),
            bodies_to_ask: VecDeque::new(),
            transactions_to_ask: VecDeque::new(),
            bodies_awaited: HashSet::new(),
            transactions_awaited: HashSet::new(),
        });
        self.send(peer, Message::GetProvenRanges(after));
        // Block production stops while a sync is under way (design §3.7).
        self.rebuild_template(now, false);
    }

    /// The interval sync, taken out of the node, if `peer` is its peer and it waits for
    /// `stage`. The caller puts it back ([`Self::continue_interval`]) or ends it.
    fn take_interval_sync(&mut self, peer: PeerId, stage: Stage) -> Option<IntervalSync> {
        if self
            .interval_sync
            .as_ref()
            .is_some_and(|sync| sync.peer == peer && sync.stage == stage)
        {
            self.interval_sync.take()
        } else {
            None
        }
    }

    /// Puts the sync back, or ends it as `result` says.
    fn continue_interval(&mut self, sync: IntervalSync, result: Result<(), IntervalEnd>, now: u64) {
        match result {
            Ok(()) => self.interval_sync = Some(sync),
            Err(end) => self.end_interval_sync(sync.peer, end, now),
        }
    }

    /// Ends a sync that did not commit its interval: the peer is disconnected for a fault,
    /// and otherwise synced from by signatures. The syncs that waited for this one start.
    fn end_interval_sync(&mut self, peer: PeerId, end: IntervalEnd, now: u64) {
        self.interval_sync = None;
        match end {
            IntervalEnd::NotTaken => self.request_headers(peer, now),
            IntervalEnd::Fault(reason) => self.disconnect(peer, reason, now),
        }
        self.start_deferred_syncs(now);
    }

    /// Starts the sync from each peer that holds more work than the node and is not being
    /// synced from, in the order of the peer IDs: those whose sync waited for an interval.
    pub(crate) fn start_deferred_syncs(&mut self, now: u64) {
        let tip_work = self.chain.tip().total_work;
        let mut waiting: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, state)| {
                state.is_handshaken() && state.claimed_work > tip_work && !state.is_syncing()
            })
            .map(|(peer, _)| *peer)
            .collect();
        waiting.sort();
        let starts_a_sync = !waiting.is_empty();
        for peer in waiting {
            self.start_sync_with(peer, now);
        }
        if starts_a_sync {
            // Block production stops while a sync is under way (design §3.7).
            self.rebuild_template(now, false);
        }
    }

    /// Forgets the interval being synced from `peer`, which is gone.
    pub(crate) fn forget_interval_sync_peer(&mut self, peer: PeerId, now: u64) {
        if self
            .interval_sync
            .as_ref()
            .is_some_and(|sync| sync.peer == peer)
        {
            self.interval_sync = None;
            self.start_deferred_syncs(now);
        }
    }

    /// On a tick: a peer that let the sync wait past its deadline. One that did not list its
    /// ranges in time is synced from by signatures, with no penalty (design §8.5); one that
    /// sent a listing and then stopped serving it is disconnected, like a peer that owes a
    /// reply of the sync by signatures.
    pub(crate) fn interval_sync_tick(&mut self, now: u64) {
        let Some(sync) = &self.interval_sync else {
            return;
        };
        if sync.deadline > now {
            return;
        }
        let (peer, stage) = (sync.peer, sync.stage);
        let end = if stage == Stage::Listing {
            IntervalEnd::NotTaken
        } else {
            IntervalEnd::Fault(DisconnectReason::SyncRequestTimedOut)
        };
        self.end_interval_sync(peer, end, now);
    }

    /// The reply to the request for the interval's listing, if `peer` owes one: `true` if
    /// the reply was the sync's.
    pub(crate) fn on_interval_listing(
        &mut self,
        peer: PeerId,
        reply: &ProvenRangesReply,
        now: u64,
    ) -> bool {
        let Some(mut sync) = self.take_interval_sync(peer, Stage::Listing) else {
            return false;
        };
        let result = match reply {
            ProvenRangesReply::Nothing => Err(IntervalEnd::NotTaken),
            ProvenRangesReply::Ranges(listing) => {
                let format = self
                    .proof_verifier
                    .as_ref()
                    .map(|verifier| verifier.format());
                if format == Some(listing.format()) {
                    sync.listing = Some(listing.clone());
                    sync.stage = Stage::Headers;
                    self.ask_interval_headers(&mut sync, now);
                    Ok(())
                } else {
                    Err(IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(
                        ExtendProvenChainError::WrongFormat {
                            found: listing.format(),
                        },
                    )))
                }
            }
        };
        self.continue_interval(sync, result, now);
        true
    }

    /// Asks for the headers after the last one held, up to the listing's end.
    fn ask_interval_headers(&mut self, sync: &mut IntervalSync, now: u64) {
        sync.deadline = self.sync_reply_deadline(now);
        self.send(
            sync.peer,
            Message::GetHeaders(GetHeaders {
                locator: vec![sync.last_hash()],
                stop_hash: sync.end(),
            }),
        );
    }

    /// A `Headers` reply, if `peer` owes the interval's: `true` if the reply was the sync's.
    /// Each header is held to the rules of a synced header (design §3.5 step 1).
    pub(crate) fn on_interval_headers(
        &mut self,
        peer: PeerId,
        headers: &[SealedHeader],
        now: u64,
    ) -> bool {
        let Some(mut sync) = self.take_interval_sync(peer, Stage::Headers) else {
            return false;
        };
        let result = self.take_interval_headers(&mut sync, headers, now);
        self.continue_interval(sync, result, now);
        true
    }

    fn take_interval_headers(
        &mut self,
        sync: &mut IntervalSync,
        headers: &[SealedHeader],
        now: u64,
    ) -> Result<(), IntervalEnd> {
        let end = sync
            .end()
            .expect("the headers are asked for with a listing");
        if headers.is_empty() {
            // The peer no longer holds the listing's end on its chain.
            return Err(IntervalEnd::NotTaken);
        }
        for SealedHeader { header, seal } in headers {
            let parent_hash = sync.last_hash();
            if header.parent_hash != parent_hash {
                return Err(IntervalEnd::Fault(DisconnectReason::HeadersNotLinked));
            }
            let parent = sync
                .views
                .get(&parent_hash)
                .copied()
                .or_else(|| self.block_view(parent_hash))
                .expect("an interval block held, or the block the interval starts after, which the chain index keeps wherever the tip is");
            let views = &sync.views;
            let checked = self.check_header(header, seal, &parent, &|hash| {
                views.get(&hash).copied().or_else(|| self.block_view(hash))
            });
            match checked {
                Ok(()) => {}
                Err(HeaderRefusal::Violation(reason)) => return Err(IntervalEnd::Fault(reason)),
                Err(HeaderRefusal::UnknownAncestor) => return Err(IntervalEnd::NotTaken),
            }
            if self.is_too_new(header, now) || sync.blocks.len() == MAX_INTERVAL_BLOCKS {
                return Err(IntervalEnd::NotTaken);
            }
            let block_hash = header.hash();
            let stored = StoredHeader {
                header: *header,
                height: parent.height + 1,
                total_work: parent.total_work.plus(header.difficulty_target.work()),
                status: BlockStatus::Stored,
            };
            sync.views.insert(block_hash, stored);
            sync.blocks.push(IntervalBlock {
                block_hash,
                stored,
                seal: seal.clone(),
                tx_ids: Vec::new(),
                records: Vec::new(),
            });
            if block_hash == end {
                sync.stage = Stage::TxIds;
                self.ask_interval_tx_ids(sync, now);
                return Ok(());
            }
        }
        // A page that is not full is the last the peer has: its chain does not reach the
        // listing's end from here. Only a full page is followed by another, as in the sync by
        // signatures (design §3.5), so a peer cannot pace the node a header at a time.
        if headers.len() < self.config.max_headers_per_reply {
            return Err(IntervalEnd::NotTaken);
        }
        self.ask_interval_headers(sync, now);
        Ok(())
    }

    /// Asks for the transaction IDs of the next blocks that lack them.
    fn ask_interval_tx_ids(&mut self, sync: &mut IntervalSync, now: u64) {
        sync.tx_ids_asked = sync.blocks[sync.num_with_tx_ids..]
            .iter()
            .take(MAX_BLOCKS_PER_TX_IDS_REQUEST)
            .map(|block| block.block_hash)
            .collect();
        sync.deadline = self.sync_reply_deadline(now);
        self.send(sync.peer, Message::GetBlockTxIds(sync.tx_ids_asked.clone()));
    }

    /// A `BlockTxIds` reply, if `peer` owes the interval's: `true` if the reply was the
    /// sync's. Each list is held to its header's commitment and to the rules of an announced
    /// block's list (design §2.5).
    pub(crate) fn on_interval_block_tx_ids(
        &mut self,
        peer: PeerId,
        reply: &BlockTxIdsReply,
        now: u64,
    ) -> bool {
        let Some(mut sync) = self.take_interval_sync(peer, Stage::TxIds) else {
            return false;
        };
        let result = self.take_interval_tx_ids(&mut sync, reply, now);
        // With every transaction already held there is nothing to wait for.
        self.finish_or_continue(sync, result, now);
        true
    }

    fn take_interval_tx_ids(
        &mut self,
        sync: &mut IntervalSync,
        reply: &BlockTxIdsReply,
        now: u64,
    ) -> Result<(), IntervalEnd> {
        let listing = sync
            .listing
            .as_ref()
            .expect("the blocks are fetched with a listing");
        // The records of each range, and the block it ends at.
        let ranges: Vec<(BlockHash, usize)> = listing
            .ranges()
            .iter()
            .map(|range| (range.last, range.records.len()))
            .collect();
        let lists: HashMap<BlockHash, &Vec<TxHash>> = reply
            .blocks
            .iter()
            .map(|block| (block.block_hash, &block.tx_ids))
            .collect();
        for block_hash in std::mem::take(&mut sync.tx_ids_asked) {
            let block = &mut sync.blocks[sync.num_with_tx_ids];
            debug_assert_eq!(block.block_hash, block_hash);
            // The peer no longer holds the block: its chain changed.
            let tx_ids = *lists.get(&block_hash).ok_or(IntervalEnd::NotTaken)?;
            if tx_ids.len() > self.config.max_txs_per_block {
                return Err(IntervalEnd::Fault(DisconnectReason::TooManyTxs {
                    count: tx_ids.len(),
                }));
            }
            if tx_list_root(tx_ids) != block.stored.header.tx_list_commitment {
                return Err(IntervalEnd::Fault(DisconnectReason::CommitmentMismatch));
            }
            let mut listed: HashSet<TxHash> = HashSet::new();
            if !tx_ids.iter().all(|tx_id| listed.insert(*tx_id)) {
                return Err(IntervalEnd::Fault(DisconnectReason::DuplicateTxId));
            }
            block.tx_ids.clone_from(tx_ids);
            sync.num_with_tx_ids += 1;
            // A range lists one record per transaction of its blocks: once its blocks so far
            // hold more IDs than it has records, the listing is not of these blocks, and no
            // more of them are held. A block past the last range's end belongs to none.
            let Some((range_last, num_records)) = ranges.get(sync.range_index).copied() else {
                return Err(IntervalEnd::NotTaken);
            };
            sync.range_num_txs += tx_ids.len();
            if sync.range_num_txs > num_records {
                return Err(IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(
                    ExtendProvenChainError::RecordCount {
                        index: sync.range_index,
                        num_txs: sync.range_num_txs,
                    },
                )));
            }
            if block_hash == range_last {
                sync.range_index += 1;
                sync.range_num_txs = 0;
            }
        }
        if sync.num_with_tx_ids < sync.blocks.len() {
            self.ask_interval_tx_ids(sync, now);
            return Ok(());
        }
        self.lay_the_listing_over_the_blocks(sync)?;
        sync.stage = Stage::Transactions;
        self.ask_interval_transactions(sync, now);
        Ok(())
    }

    /// Gives each transaction of the interval its record (design §8.5 step 2: one record per
    /// transaction of each block), and sorts the transactions into those the node holds and
    /// those it asks for: a covered one as its body, another whole.
    fn lay_the_listing_over_the_blocks(&self, sync: &mut IntervalSync) -> Result<(), IntervalEnd> {
        let listing = sync
            .listing
            .as_ref()
            .expect("the blocks are fetched with a listing");
        let mut next_block = 0;
        for (index, range) in listing.ranges().iter().enumerate() {
            // A range ends at a block of the headers the peer served, past the range before.
            let num_blocks = sync.blocks[next_block..]
                .iter()
                .position(|block| block.block_hash == range.last)
                .ok_or(IntervalEnd::NotTaken)?
                + 1;
            let range_blocks = &mut sync.blocks[next_block..next_block + num_blocks];
            let num_txs: usize = range_blocks.iter().map(|block| block.tx_ids.len()).sum();
            if num_txs != range.records.len() {
                return Err(IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(
                    ExtendProvenChainError::RecordCount { index, num_txs },
                )));
            }
            let mut records = range.records.iter().copied();
            for block in range_blocks {
                block.records = records.by_ref().take(block.tx_ids.len()).collect();
            }
            next_block += num_blocks;
        }
        debug_assert_eq!(
            next_block,
            sync.blocks.len(),
            "the headers end at the last range"
        );
        for block in &sync.blocks {
            for (tx_id, record) in block.tx_ids.iter().zip(&block.records) {
                if *record == AuthorizationRecord::NotCovered {
                    // The node holds one only with a signature it verified.
                    match self.held_tx(*tx_id) {
                        Some(transaction) => {
                            sync.transactions.insert(*tx_id, transaction);
                        }
                        None => sync.transactions_to_ask.push_back(*tx_id),
                    }
                } else {
                    match self.held_body(*tx_id) {
                        Some(body) => {
                            sync.bodies.insert(*tx_id, body);
                        }
                        None => sync.bodies_to_ask.push_back(*tx_id),
                    }
                }
            }
        }
        Ok(())
    }

    /// Asks for more of the interval's transactions, up to what the node waits for at once.
    fn ask_interval_transactions(&mut self, sync: &mut IntervalSync, now: u64) {
        while sync.bodies_awaited.len() < MAX_TX_IDS_AWAITED && !sync.bodies_to_ask.is_empty() {
            let num_asked = sync
                .bodies_to_ask
                .len()
                .min(MAX_TX_IDS_PER_REQUEST)
                .min(MAX_TX_IDS_AWAITED - sync.bodies_awaited.len());
            let tx_ids: Vec<TxHash> = sync.bodies_to_ask.drain(..num_asked).collect();
            sync.bodies_awaited.extend(&tx_ids);
            self.send(sync.peer, Message::GetBodies(tx_ids));
        }
        while sync.transactions_awaited.len() < MAX_TX_IDS_AWAITED
            && !sync.transactions_to_ask.is_empty()
        {
            let num_asked = sync
                .transactions_to_ask
                .len()
                .min(MAX_TX_IDS_PER_REQUEST)
                .min(MAX_TX_IDS_AWAITED - sync.transactions_awaited.len());
            let tx_ids: Vec<TxHash> = sync.transactions_to_ask.drain(..num_asked).collect();
            sync.transactions_awaited.extend(&tx_ids);
            self.send(sync.peer, Message::GetTxs(tx_ids));
        }
        sync.deadline = self.sync_reply_deadline(now);
    }

    /// Whether every transaction of the interval is held.
    fn holds_every_transaction(sync: &IntervalSync) -> bool {
        sync.bodies_to_ask.is_empty()
            && sync.transactions_to_ask.is_empty()
            && sync.bodies_awaited.is_empty()
            && sync.transactions_awaited.is_empty()
    }

    /// A `Bodies` reply (design §8.7). One the node did not ask `peer` for is ignored. A body
    /// is named by its hash, which is the ID asked for, so a body is what the header
    /// committed to.
    pub(crate) fn on_bodies(&mut self, peer: PeerId, reply: BodiesReply, now: u64) {
        let Some(mut sync) = self.take_interval_sync(peer, Stage::Transactions) else {
            return;
        };
        let mut result = Ok(());
        let mut num_taken = 0;
        for body in reply.bodies {
            let tx_id = body.tx_hash();
            if sync.bodies_awaited.remove(&tx_id) {
                sync.bodies.insert(tx_id, body);
                num_taken += 1;
            }
        }
        if reply
            .not_found
            .iter()
            .any(|tx_id| sync.bodies_awaited.contains(tx_id))
        {
            // The peer listed the interval and does not hold a transaction of it.
            result = Err(IntervalEnd::NotTaken);
        }
        if result.is_ok() && num_taken == 0 {
            // A reply that brings no body the node waits for moves nothing, the deadline
            // least of all.
            self.interval_sync = Some(sync);
            return;
        }
        let result = result.and_then(|()| self.go_on_with_transactions(&mut sync, now));
        self.finish_or_continue(sync, result, now);
    }

    /// A transaction of a `Txs` reply from `peer`, if the interval's sync waits for it:
    /// `true` if it was the sync's. Its signature is verified as that of any transaction a
    /// peer sends (design §4.4): an invalid one bans the peer.
    pub(crate) fn on_interval_transaction(
        &mut self,
        peer: PeerId,
        transaction: &Transaction,
        now: u64,
    ) -> bool {
        let tx_id = transaction.tx_hash();
        if !self.interval_sync.as_ref().is_some_and(|sync| {
            sync.peer == peer
                && sync.stage == Stage::Transactions
                && sync.transactions_awaited.contains(&tx_id)
        }) {
            return false;
        }
        if !self.is_includable(transaction) {
            // An honest node never sends such a transaction (design §4.8).
            self.end_interval_sync(
                peer,
                IntervalEnd::Fault(DisconnectReason::NeverIncludableTx),
                now,
            );
            return true;
        }
        if !self.authorization_verifies(transaction) {
            self.metrics.invalid_signatures += 1;
            // Banning forgets the peer, and the sync with it.
            self.ban(peer, now);
            return true;
        }
        let mut sync = self
            .take_interval_sync(peer, Stage::Transactions)
            .expect("checked above");
        sync.transactions_awaited.remove(&tx_id);
        sync.transactions.insert(tx_id, transaction.clone());
        let result = self.go_on_with_transactions(&mut sync, now);
        self.finish_or_continue(sync, result, now);
        true
    }

    /// A transaction `peer` says it does not hold, if the interval's sync waits for it.
    pub(crate) fn on_interval_transaction_not_found(
        &mut self,
        peer: PeerId,
        tx_id: TxHash,
        now: u64,
    ) {
        if self
            .interval_sync
            .as_ref()
            .is_some_and(|sync| sync.peer == peer && sync.transactions_awaited.contains(&tx_id))
        {
            self.end_interval_sync(peer, IntervalEnd::NotTaken, now);
        }
    }

    /// Asks for more transactions if some are left to ask for.
    fn go_on_with_transactions(
        &mut self,
        sync: &mut IntervalSync,
        now: u64,
    ) -> Result<(), IntervalEnd> {
        if !Self::holds_every_transaction(sync) {
            self.ask_interval_transactions(sync, now);
        }
        Ok(())
    }

    /// Commits the interval if it is complete, and otherwise puts the sync back or ends it.
    fn finish_or_continue(
        &mut self,
        sync: IntervalSync,
        result: Result<(), IntervalEnd>,
        now: u64,
    ) {
        if result.is_err()
            || sync.stage != Stage::Transactions
            || !Self::holds_every_transaction(&sync)
        {
            self.continue_interval(sync, result, now);
            return;
        }
        let peer = sync.peer;
        match self.commit_interval(sync, now) {
            Ok(()) => {
                // The next interval, from the same peer, while it holds more work. Then the
                // peers whose sync waited: if an interval started they wait on, and if the
                // peer is synced from by signatures, or not at all, they are asked now.
                let tip_work = self.chain.tip().total_work;
                if self
                    .peers
                    .get(&peer)
                    .is_some_and(|state| state.claimed_work > tip_work)
                {
                    self.start_sync_with(peer, now);
                }
                self.start_deferred_syncs(now);
            }
            Err(end) => self.end_interval_sync(peer, end, now),
        }
    }

    /// Design §8.5 steps 4 to 6: executes the interval's blocks on a copy of the state in
    /// memory, derives the entries, folds the ranges' digests onto the output the proven
    /// chain ends with, and verifies the listing's proof. If it verifies, one write holds the
    /// blocks, their transactions, the state after them with each block's undo record, the
    /// records, the ranges and the proof, and the node's tip is the interval's end. If
    /// anything fails nothing is written.
    fn commit_interval(&mut self, sync: IntervalSync, now: u64) -> Result<(), IntervalEnd> {
        let fault = |error| IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(error));
        let listing = sync.listing.expect("a complete interval has its listing");
        // The node's chain moved while the interval was fetched: it no longer starts at the
        // tip.
        if self.chain.tip().hash != sync.after || self.proven_tip().end != sync.after {
            return Err(IntervalEnd::NotTaken);
        }
        let verifier = self
            .proof_verifier
            .as_deref()
            .ok_or(IntervalEnd::NotTaken)?;
        let mut output: Option<ProofOutput> = self
            .output_at_proven_end(verifier)
            .map_err(|_| IntervalEnd::NotTaken)?;

        // Step 4: the blocks, executed in memory.
        let limits = GasLimits {
            gas_max: self.config.gas_max,
            block_gas_limit: self.config.block_gas_limit,
        };
        let mut state = IntervalState {
            base: &self.storage,
            rows: HashMap::new(),
        };
        let mut executor = Executor::new(self.config.account_cache_size);
        let mut block_writes: Vec<Vec<WriteOp>> = Vec::with_capacity(sync.blocks.len());
        let mut block_bodies: Vec<Vec<TxBody>> = Vec::with_capacity(sync.blocks.len());
        for block in &sync.blocks {
            let header = &block.stored.header;
            let bodies: Vec<TxBody> = block
                .tx_ids
                .iter()
                .map(|tx_id| {
                    sync.bodies
                        .get(tx_id)
                        .cloned()
                        .or_else(|| sync.transactions.get(tx_id).map(Transaction::body))
                        .expect("a complete interval holds every transaction")
                })
                .collect();
            // A block that breaks a rule is not the peer's fault: the header chain holds
            // it. The sync by signatures marks it invalid.
            if header.gas > self.config.block_gas_limit
                || bodies.iter().any(|body| {
                    !self.is_body_includable(body) || check_tx_rules(header, body).is_err()
                })
            {
                return Err(IntervalEnd::NotTaken);
            }
            let writes = executor
                .apply(&state, &self.rules, limits, header, &bodies)
                .map_err(|_| IntervalEnd::NotTaken)?;
            for write in &writes {
                if let WriteOp::PutStateRow(row) = write {
                    state.rows.insert(row.key(), row.clone());
                }
            }
            block_writes.push(writes);
            block_bodies.push(bodies);
        }

        // Step 5: the entries, the digests, and the proof.
        let mut derived_ranges = Vec::with_capacity(listing.ranges().len());
        let mut listed = IntervalSize::EMPTY;
        let mut next_block = 0;
        let mut range_start = sync.after;
        // The block each transaction's range starts after: the mark of a body held alone.
        let mut range_starts: Vec<BlockHash> = Vec::with_capacity(sync.blocks.len());
        for (index, range) in listing.ranges().iter().enumerate() {
            let mut entries = Vec::new();
            let mut block_records = Vec::new();
            let mut last_height = None;
            while last_height.is_none() {
                let block = &sync.blocks[next_block];
                for (body, record) in block_bodies[next_block].iter().zip(&block.records) {
                    entries.extend(default_definition_entries(body, *record).map_err(|error| {
                        fault(ExtendProvenChainError::Record {
                            tx_id: body.tx_hash(),
                            error,
                        })
                    })?);
                }
                block_records.push((block.block_hash, block.records.clone()));
                range_starts.push(range_start);
                if block.block_hash == range.last {
                    last_height = Some(block.stored.height);
                }
                next_block += 1;
            }
            let digest = verifier
                .range_digest(&entries)
                .ok_or_else(|| fault(ExtendProvenChainError::EmptyRange { index }))?;
            listed = listed_with_range(
                listed,
                IntervalSize {
                    num_ranges: 1,
                    num_records: count_of(range.records.len()),
                    num_entries: count_of(entries.len()),
                },
            )
            .map_err(fault)?;
            output = Some(output.map_or(digest, |chain_output| {
                verifier.fold_output(&chain_output, &digest)
            }));
            derived_ranges.push(DerivedRange {
                range: ProvenRange {
                    after: range_start,
                    last: range.last,
                    last_height: last_height.expect("set when the loop ends"),
                    num_entries: count_of(entries.len()),
                    digest: Some(digest),
                },
                block_records,
            });
            range_start = range.last;
        }
        let output = output.expect("a listing holds at least one range");
        if !verifier.verifies(listing.proof(), &output) {
            return Err(fault(ExtendProvenChainError::ProofRejected));
        }

        // Step 6: one write.
        let last = sync
            .blocks
            .last()
            .expect("every range's last block was found among the interval's blocks");
        let chain_proof = ChainProof {
            format: listing.format(),
            last: last.block_hash,
            last_height: last.stored.height,
            output,
            proof: listing.proof().clone(),
        };
        let mut ops = Vec::new();
        let mut touched = Vec::new();
        let mut num_txs = 0;
        let blocks = sync.blocks.iter().zip(block_bodies).zip(block_writes);
        for (((block, bodies), writes), range_start) in blocks.zip(range_starts) {
            for (tx_id, body) in block.tx_ids.iter().zip(bodies) {
                // A row the node holds with a signature it verified stays as it is.
                if self.storage.tx(*tx_id).is_some() {
                    continue;
                }
                // So does a signature it holds in memory, for a pending block or waiting
                // for its turn: the transaction is written with it.
                let signed = sync
                    .transactions
                    .get(tx_id)
                    .cloned()
                    .or_else(|| self.held_tx(*tx_id));
                match signed {
                    Some(transaction) => ops.push(WriteOp::PutTx { transaction }),
                    None => ops.push(WriteOp::PutProvenBody {
                        body,
                        after: range_start,
                    }),
                }
            }
            ops.push(WriteOp::PutBlock {
                block_hash: block.block_hash,
                stored: block.stored,
                seal: Some(Box::new(block.seal.clone())),
                tx_ids: block.tx_ids.clone(),
            });
            touched.extend(writes.iter().filter_map(|write| match write {
                WriteOp::PutStateRow(row) => touched_address(row),
                _ => None,
            }));
            ops.extend(writes);
            ops.push(WriteOp::ConnectTip {
                tip: ChainTip {
                    hash: block.block_hash,
                    height: block.stored.height,
                    total_work: block.stored.total_work,
                },
            });
            for tx_id in &block.tx_ids {
                if self.pool.remove(*tx_id).is_some() {
                    ops.push(WriteOp::DeletePoolMember { tx_id: *tx_id });
                }
                self.waiting.remove(*tx_id);
            }
            num_txs += block.tx_ids.len();
        }
        let (proven_writes, proven_tip) =
            self.proven_chain_writes(derived_ranges, listed, chain_proof);
        ops.extend(proven_writes);
        self.storage.write(ops);

        for block in &sync.blocks {
            self.chain.insert(block.block_hash, block.stored);
            self.chain.connect(block.block_hash);
        }
        // The state after the interval is the one the copy reached: its cache of account
        // records is the node's from here.
        self.executor = executor;
        self.touched.extend(touched);
        self.proven_tip = proven_tip;
        self.metrics.blocks_connected += count_of(sync.blocks.len());
        self.metrics.txs_connected += count_of(num_txs);
        self.tip_changed(true, now);
        Ok(())
    }
}

#[cfg(test)]
#[path = "interval_sync_test.rs"]
mod interval_sync_test;
