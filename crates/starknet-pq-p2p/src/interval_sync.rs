//! Syncing one checkpoint interval from proofs (design §8.5, steps 1 to 6): a node that is
//! behind takes the blocks of a peer's next interval without the signatures of the
//! transactions the proof covers. Part of [`Node`].
//!
//! The node asks a peer for the ranges after its tip, which is where its proven chain ends.
//! From the listing it then fetches, from the same peer, the headers up to the listing's end,
//! each block's transaction IDs, the covered transactions as bodies and the others whole. All
//! of it is held in memory. Once it is complete the node derives the entries, folds them onto
//! the output its proven chain ends with, and asks for the proof to be verified with the
//! result, which is not done while the node handles an event
//! ([`crate::node::Action::VerifyProof`]). When it is told that the proof verifies it executes
//! the blocks on a copy of its state that lives in memory. Only then is anything written: the
//! blocks, their state, the records and the proof, in one write.
//!
//! One interval is synced at a time, from one peer: the peer that sent the records sent the
//! proof, so a failure is that peer's.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::iter::repeat_n;

use crate::authorization_proof::ProofOutput;
use crate::authorization_record::AuthorizationRecord;
use crate::block::SealedHeader;
use crate::executor::{Executor, GasLimits};
use crate::hash::{Address, BlockHash, TxHash};
use crate::interval_size::IntervalSize;
use crate::merkle::tx_list_root;
use crate::message::{
    BlockTxIdsReply, BodiesReply, GetHeaders, MAX_BLOCKS_PER_TX_IDS_REQUEST,
    MAX_TX_IDS_PER_REQUEST, Message,
};
use crate::node::fast_sync::{
    DerivedRange, ExtendProvenChainError, PROOF_REQUEST_TIMEOUT_SECS, chain_proof_at_end, count_of,
    listed_size_and_output,
};
use crate::node::{DisconnectReason, HeaderRefusal, Node, check_tx_rules, touched_address};
use crate::peer::Peer;
use crate::proof_verifier::ProofCheckId;
use crate::proven_ranges_reply::{ProvenRangesReply, RangeListing};
use crate::rules::ConsensusRules;
use crate::seal::Seal;
use crate::storage::{
    AccountConfig, AccountRecord, BlockStatus, ChainTip, DelayedTransfer, DelayedTransferKey,
    StateRow, StateRowKey, StateStorage, Storage, StoredHeader, WriteOp,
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
    /// The record of each of them, from the listing.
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
    /// Nothing more: the interval is complete, and the node waits to be told whether the
    /// listing's proof verifies ([`Node::proof_verified`]).
    Verdict,
}

/// What the node derived of a complete interval when it asked for the listing's proof to be
/// verified: what it executes and writes if the proof verifies.
struct IntervalCheck {
    check: ProofCheckId,
    /// The output the proof must have.
    output: ProofOutput,
    derived_ranges: Vec<DerivedRange>,
    /// The size of the listing.
    listed: IntervalSize,
    /// The bodies of each block's transactions, in the block's order.
    block_bodies: Vec<Vec<TxBody>>,
    /// [`Node::num_proven_tip_changes`] when the interval was derived.
    num_proven_tip_changes: u64,
}

/// The interval a node is syncing from proofs.
pub(crate) struct IntervalSync {
    pub(super) peer: PeerId,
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
    /// What was derived of the interval, while the node waits for the verdict.
    check: Option<IntervalCheck>,
}

impl IntervalSync {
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

/// The IDs of the next request, moved from `to_ask` to `awaited`: as many as one request
/// names and the node waits for at once. `None` when nothing is left to ask for, or the node
/// already waits for [`MAX_TX_IDS_AWAITED`].
fn next_request(
    to_ask: &mut VecDeque<TxHash>,
    awaited: &mut HashSet<TxHash>,
) -> Option<Vec<TxHash>> {
    if to_ask.is_empty() || awaited.len() >= MAX_TX_IDS_AWAITED {
        return None;
    }
    let num_asked = to_ask
        .len()
        .min(MAX_TX_IDS_PER_REQUEST)
        .min(MAX_TX_IDS_AWAITED - awaited.len());
    let tx_ids: Vec<TxHash> = to_ask.drain(..num_asked).collect();
    awaited.extend(&tx_ids);
    Some(tx_ids)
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
    /// In key order, so that the rows of the queue of delayed transfers are read in the
    /// queue's order.
    rows: BTreeMap<StateRowKey, StateRow>,
}

impl<S: StateStorage> StateStorage for IntervalState<'_, S> {
    fn account(&self, address: Address) -> AccountRecord {
        match self.rows.get(&StateRowKey::Account(address)) {
            Some(StateRow::Account(_, record)) => record.clone(),
            _ => self.base.account(address),
        }
    }

    fn account_config(&self, address: Address) -> Option<AccountConfig> {
        match self.rows.get(&StateRowKey::AccountConfig(address)) {
            Some(StateRow::AccountConfig(_, config)) => config.clone(),
            _ => self.base.account_config(address),
        }
    }

    fn first_delayed_transfer(
        &self,
        from: DelayedTransferKey,
    ) -> Option<(DelayedTransferKey, DelayedTransfer)> {
        // The first row the interval's blocks wrote at or after `from` and left in the queue.
        let first_written = self
            .rows
            .range(StateRowKey::DelayedTransfer(from)..)
            .map_while(|(_, row)| match row {
                StateRow::DelayedTransfer(key, delayed_transfer) => Some((key, delayed_transfer)),
                _ => None,
            })
            .find_map(|(key, delayed_transfer)| Some((*key, delayed_transfer.clone()?)));
        // The first row of the node's state at or after `from` that the interval's blocks
        // neither deleted nor wrote over: a row they wrote is read above.
        let mut base_from = Some(from);
        let mut first_at_base = None;
        while let Some(next_from) = base_from {
            let Some((key, delayed_transfer)) = self.base.first_delayed_transfer(next_from) else {
                break;
            };
            if self.rows.contains_key(&StateRowKey::DelayedTransfer(key)) {
                base_from = key.successor();
            } else {
                first_at_base = Some((key, delayed_transfer));
                break;
            }
        }
        match (first_written, first_at_base) {
            (Some(written), Some(at_base)) => Some(if written.0 < at_base.0 {
                written
            } else {
                at_base
            }),
            (written, at_base) => written.or(at_base),
        }
    }

    fn next_delayed_sequence_number(&self) -> u64 {
        match self.rows.get(&StateRowKey::DelayedSequence) {
            Some(StateRow::DelayedSequence(next_sequence_number)) => *next_sequence_number,
            _ => self.base.next_delayed_sequence_number(),
        }
    }
}

impl<S: Storage, R: ConsensusRules> Node<S, R> {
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
            check: None,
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
    /// A peer that left while the node waited for the verdict is neither.
    fn end_interval_sync(&mut self, peer: PeerId, end: IntervalEnd, now: u64) {
        self.interval_sync = None;
        if self.peers.contains_key(&peer) {
            match end {
                IntervalEnd::NotTaken => self.request_headers(peer, now),
                IntervalEnd::Fault(reason) => self.disconnect(peer, reason, now),
            }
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

    /// Forgets the interval being synced from `peer`, which is gone; but not one that is
    /// complete and waits for the verdict of its proof, which needs nothing more of the peer.
    pub(crate) fn forget_interval_sync_peer(&mut self, peer: PeerId, now: u64) {
        if self
            .interval_sync
            .as_ref()
            .is_some_and(|sync| sync.peer == peer && sync.stage != Stage::Verdict)
        {
            self.interval_sync = None;
            self.start_deferred_syncs(now);
        }
    }

    /// On a tick: a peer that let the sync wait past its deadline. One that did not list its
    /// ranges in time is synced from by signatures, with no penalty (design §8.5); one that
    /// sent a listing and then stopped serving it is disconnected, like a peer that owes a
    /// reply of the sync by signatures. While the node waits for the verdict the peer owes
    /// nothing.
    pub(crate) fn interval_sync_tick(&mut self, now: u64) {
        let Some(sync) = &self.interval_sync else {
            return;
        };
        if sync.deadline > now || sync.stage == Stage::Verdict {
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
            // The block's records are the next of its range's, one per transaction (design
            // §8.5 step 2), and the range's last block takes the last of them: a listing
            // with fewer or more is not of these blocks, and no more of them are held. A
            // block past the last range's end belongs to none.
            let range = listing
                .ranges()
                .get(sync.range_index)
                .ok_or(IntervalEnd::NotTaken)?;
            let ends_the_range = block_hash == range.last;
            let range_num_txs = sync.range_num_txs + tx_ids.len();
            let records = range
                .records
                .get(sync.range_num_txs..range_num_txs)
                .filter(|_| !ends_the_range || range_num_txs == range.records.len())
                .ok_or(IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(
                    ExtendProvenChainError::RecordCount {
                        index: sync.range_index,
                    },
                )))?;
            block.tx_ids.clone_from(tx_ids);
            block.records = records.to_vec();
            sync.num_with_tx_ids += 1;
            if ends_the_range {
                sync.range_index += 1;
                sync.range_num_txs = 0;
            } else {
                sync.range_num_txs = range_num_txs;
            }
        }
        if sync.num_with_tx_ids < sync.blocks.len() {
            self.ask_interval_tx_ids(sync, now);
            return Ok(());
        }
        // A range that ends at none of the headers the peer served.
        if sync.range_index < listing.ranges().len() {
            return Err(IntervalEnd::NotTaken);
        }
        self.sort_interval_transactions(sync);
        sync.stage = Stage::Transactions;
        self.ask_interval_transactions(sync, now);
        Ok(())
    }

    /// Sorts the interval's transactions into those the node holds and those it asks for: a
    /// covered one as its body, another whole.
    fn sort_interval_transactions(&self, sync: &mut IntervalSync) {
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
    }

    /// Asks for more of the interval's transactions, up to what the node waits for at once.
    fn ask_interval_transactions(&mut self, sync: &mut IntervalSync, now: u64) {
        while let Some(tx_ids) = next_request(&mut sync.bodies_to_ask, &mut sync.bodies_awaited) {
            self.send(sync.peer, Message::GetBodies(tx_ids));
        }
        while let Some(tx_ids) = next_request(
            &mut sync.transactions_to_ask,
            &mut sync.transactions_awaited,
        ) {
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
            self.end_interval_sync(peer, IntervalEnd::NotTaken, now);
            return;
        }
        if num_taken == 0 {
            // A reply that brings no body the node waits for moves nothing, the deadline
            // least of all.
            self.interval_sync = Some(sync);
            return;
        }
        self.ask_interval_transactions(&mut sync, now);
        self.finish_or_continue(sync, Ok(()), now);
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
        self.ask_interval_transactions(&mut sync, now);
        self.finish_or_continue(sync, Ok(()), now);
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

    /// Asks for the verdict of the listing's proof if the interval is complete, and
    /// otherwise puts the sync back or ends it.
    fn finish_or_continue(
        &mut self,
        mut sync: IntervalSync,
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
        let result = self.ask_for_interval_verdict(&mut sync);
        self.continue_interval(sync, result, now);
    }

    /// The verdict of the proof named `check`, if it is the one the interval's sync waits
    /// for: `true` if it was. A proof that verifies commits the interval
    /// ([`Self::commit_interval`]); one that does not is the peer's fault.
    pub(crate) fn interval_proof_verified(
        &mut self,
        check: ProofCheckId,
        verifies: bool,
        now: u64,
    ) -> bool {
        if !self.interval_sync.as_ref().is_some_and(|sync| {
            sync.check
                .as_ref()
                .is_some_and(|interval_check| interval_check.check == check)
        }) {
            return false;
        }
        let sync = self.interval_sync.take().expect("checked above");
        let peer = sync.peer;
        let committed = if verifies {
            self.commit_interval(sync, now)
        } else {
            Err(IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(
                ExtendProvenChainError::ProofRejected,
            )))
        };
        match committed {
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
        true
    }

    /// Design §8.5 step 5, for a complete interval, which the code does before step 4:
    /// derives the entries from the bodies and the records, folds the ranges' digests onto
    /// the output the proven chain ends with, and asks for the listing's proof to be verified
    /// with the result ([`crate::node::Action::VerifyProof`]). The sync then waits for the
    /// verdict. Nothing is executed yet: the entries need no state, and the blocks of a
    /// listing whose proof does not verify are not worth executing. The rules a block must
    /// meet whatever the state are checked first, so that no proof is verified for an
    /// interval the node would not take.
    fn ask_for_interval_verdict(&mut self, sync: &mut IntervalSync) -> Result<(), IntervalEnd> {
        let fault = |error| IntervalEnd::Fault(DisconnectReason::InvalidProvenRanges(error));
        let listing = sync
            .listing
            .as_ref()
            .expect("a complete interval has its listing");
        // The node's chain moved while the interval was fetched: it no longer starts at the
        // tip.
        if self.chain.tip().hash != sync.after || self.proven_tip().end != sync.after {
            return Err(IntervalEnd::NotTaken);
        }
        let verifier = self
            .proof_verifier
            .as_deref()
            .ok_or(IntervalEnd::NotTaken)?;
        let output = self
            .output_at_proven_end(verifier)
            .map_err(|_| IntervalEnd::NotTaken)?;
        // The bodies move to what is derived of the interval: the wait for the verdict has
        // no deadline, and holds them once.
        let bodies = std::mem::take(&mut sync.bodies);
        let block_bodies: Vec<Vec<TxBody>> = sync
            .blocks
            .iter()
            .map(|block| {
                block
                    .tx_ids
                    .iter()
                    .map(|tx_id| {
                        bodies
                            .get(tx_id)
                            .cloned()
                            .or_else(|| sync.transactions.get(tx_id).map(Transaction::body))
                            .expect("a complete interval holds every transaction")
                    })
                    .collect()
            })
            .collect();
        drop(bodies);
        // A block that breaks a rule is not the peer's fault: the header chain holds it. The
        // sync by signatures marks it invalid.
        for (block, bodies) in sync.blocks.iter().zip(&block_bodies) {
            let header = &block.stored.header;
            if header.gas > self.config.block_gas_limit
                || bodies.iter().any(|body| {
                    !self.is_body_includable(body) || check_tx_rules(header, body).is_err()
                })
            {
                return Err(IntervalEnd::NotTaken);
            }
        }

        let mut derived_ranges = Vec::with_capacity(listing.ranges().len());
        let mut range_start = sync.after;
        let mut num_blocks_before = 0;
        for (index, range) in listing.ranges().iter().enumerate() {
            let num_blocks = 1 + sync.blocks[num_blocks_before..]
                .iter()
                .position(|block| block.block_hash == range.last)
                .expect("every range ends at one of the interval's blocks");
            let range_blocks = num_blocks_before..num_blocks_before + num_blocks;
            let last = &sync.blocks[range_blocks.end - 1];
            let derived = DerivedRange::derive(
                verifier,
                index,
                range_start,
                (last.block_hash, last.stored.height),
                sync.blocks[range_blocks.clone()]
                    .iter()
                    .zip(&block_bodies[range_blocks])
                    .map(|(block, bodies)| {
                        (
                            block.block_hash,
                            bodies.as_slice(),
                            block.records.as_slice(),
                        )
                    }),
            )
            .map_err(fault)?;
            derived_ranges.push(derived);
            range_start = range.last;
            num_blocks_before += num_blocks;
        }
        let (listed, output) =
            listed_size_and_output(verifier, listing, output, &derived_ranges).map_err(fault)?;
        let proof = listing.proof().clone();
        let num_proven_tip_changes = self.num_proven_tip_changes();
        let check = self.ask_for_verdict(proof, output);
        sync.stage = Stage::Verdict;
        sync.check = Some(IntervalCheck {
            check,
            output,
            derived_ranges,
            listed,
            block_bodies,
            num_proven_tip_changes,
        });
        Ok(())
    }

    /// Design §8.5 steps 4 and 6, for an interval whose proof verified: executes the blocks
    /// on a copy of the state in memory, and in one write stores the blocks, their
    /// transactions, the state after them with each block's undo record, the records, the
    /// ranges and the proof. The node's tip is then the interval's end. If anything fails
    /// nothing is written.
    fn commit_interval(&mut self, sync: IntervalSync, now: u64) -> Result<(), IntervalEnd> {
        let listing = sync.listing.expect("a complete interval has its listing");
        let IntervalCheck {
            output,
            derived_ranges,
            listed,
            block_bodies,
            num_proven_tip_changes,
            ..
        } = sync
            .check
            .expect("an interval whose proof was verified was derived");
        // The node's chain moved while the proof was verified: the interval no longer starts
        // at the tip, or was folded onto a proven chain that changed since.
        if self.chain.tip().hash != sync.after
            || self.proven_tip().end != sync.after
            || self.num_proven_tip_changes() != num_proven_tip_changes
        {
            return Err(IntervalEnd::NotTaken);
        }

        // Step 4: the blocks, executed in memory.
        let limits = GasLimits {
            gas_max: self.config.gas_max,
            block_gas_limit: self.config.block_gas_limit,
        };
        let mut state = IntervalState {
            base: &self.storage,
            rows: BTreeMap::new(),
        };
        let mut executor = Executor::new(self.config.account_cache_size);
        let mut block_writes: Vec<Vec<WriteOp>> = Vec::with_capacity(sync.blocks.len());
        for (block, bodies) in sync.blocks.iter().zip(&block_bodies) {
            // A block that fails on the state is not the peer's fault: the header chain
            // holds it. The sync by signatures marks it invalid.
            let writes = executor
                .apply(&state, &self.rules, limits, &block.stored.header, bodies)
                .map_err(|_| IntervalEnd::NotTaken)?;
            for write in &writes {
                if let WriteOp::PutStateRow(row) = write {
                    state.rows.insert(row.key(), row.clone());
                }
            }
            block_writes.push(writes);
        }
        let chain_proof = chain_proof_at_end(
            listing.format(),
            listing.proof().clone(),
            output,
            &derived_ranges,
        );

        // Step 6: one write. A body held alone is marked with the block its range starts
        // after.
        let range_starts: Vec<BlockHash> = derived_ranges
            .iter()
            .flat_map(|derived| repeat_n(derived.range.after, derived.block_records.len()))
            .collect();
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
        self.set_proven_tip(proven_tip);
        self.metrics.blocks_connected += count_of(sync.blocks.len());
        self.metrics.txs_connected += count_of(num_txs);
        self.tip_changed(true, now);
        Ok(())
    }
}

#[cfg(test)]
#[path = "interval_sync_test.rs"]
mod interval_sync_test;
