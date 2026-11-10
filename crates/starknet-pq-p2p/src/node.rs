//! The node: what it does with each message (design §2, §4), the storage events (§5.3), header
//! sync (§3) and block production (§6), as a state machine without I/O.
//!
//! The transport feeds [`Node`] events and carries out the [`Action`]s it emits. Time is passed
//! in as seconds since the Unix epoch, so the machine is deterministic and testable.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use crate::chain::{ChainIndex, Reorg, anchor_heights_along};
use crate::config::NodeConfig;
use crate::hash::{BatchHash, BlockHash, Digest, ProofDigest, StateRoot};
use crate::merkle::batch_list_root;
use crate::message::{BatchesReply, GetHeaders, Handshake, MAX_BATCH_IDS_PER_REQUEST, Message};
use crate::peer::{Direction, InFlightRequest, Peer};
use crate::pending::{BlockOrigin, PendingBlock, PendingBlocks, PendingWaits};
use crate::pool::{BatchPool, PoolEntry};
use crate::producer::{Template, TemplateCandidate, TemplateInputs, build_template};
use crate::recent::RecentSet;
use crate::rules::{ConsensusRules, ProofVerifier};
use crate::store::{ChainTip, Store, StoredHeader, WriteOp};
use crate::types::{
    Batch, BlockHeader, ExecutionResult, Height, NetworkId, PeerId, ProtocolVersion, RelayedBlock,
    Role, Work,
};

/// Heights below `tip - FIRST_SEEN_RETENTION` leave `first_seen_at_height` (design §5.2:
/// "heights near the tip").
const FIRST_SEEN_RETENTION: u64 = 64;

/// Why the node closed a connection (design §4.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    WrongNetwork {
        theirs: NetworkId,
    },
    NoCommonVersion {
        theirs: ProtocolVersion,
    },
    MessageBeforeHandshake,
    DuplicateHandshake,
    /// The peer's IP is banned.
    Banned,
    /// A header failing its target (design §4.7).
    InvalidProofOfWork,
    /// A header carrying a target other than the one the difficulty rule prescribes.
    WrongTarget,
    /// The announced batch list does not match the header's commitment.
    CommitmentMismatch,
    /// More batches than `max_batches_per_block`.
    TooManyBatches {
        count: usize,
    },
    /// A batch hash twice in the block, or one an ancestor within the preceding
    /// `d_max − d_min` blocks commits to (original design §5.1, the Uniqueness rule; design §4.3 step 3).
    DuplicateBatch,
    /// A batch with no transactions, a transaction over `gas_max`, or more gas than a block
    /// holds (design §4.2 step 4).
    NeverIncludableBatch,
    /// No locator entry on our chain, genesis included: another network (design §3.3).
    UnknownLocator,
    /// A `Headers` reply whose first header has an unknown parent or whose headers do not
    /// chain (design §3.5 step 1).
    HeadersNotLinked,
    /// The peer's header chain ended with less work than its `Handshake` claimed (design
    /// §3.8, testnet candidate).
    WorkClaimUnmet {
        claimed: Work,
        best: Work,
    },
}

/// What the transport must do (design §2: what a node sends; §4.7: penalties; §6.5: mining).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Send {
        peer: PeerId,
        message: Message,
    },
    /// Close both connections; the node forgot the peer already.
    Disconnect {
        peer: PeerId,
        reason: DisconnectReason,
    },
    /// Close both connections and refuse `ip` until `until` (seconds since the Unix epoch).
    Ban {
        peer: PeerId,
        ip: IpAddr,
        until: u64,
    },
    /// Mine this template from now on; `None` stops the nonce search.
    Template(Option<Template>),
    TipChanged(ChainTip),
}

/// Counters the design asks for or that tests read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeMetrics {
    pub invalid_proofs: u64,
    pub invalid_blocks: u64,
    pub batches_admitted: u64,
    pub batches_refused: u64,
    pub proofs_verified: u64,
}

/// Why a header reported by the miner was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnBlockError {
    /// The node has no template: it is not a producer, is syncing, or lacks a lagged root.
    NoTemplate,
    /// The header is not the current template with a nonce and timestamp.
    NotTheTemplate,
    ProofOfWorkNotMet,
}

/// The outcome of handling a block (an announcement or a synced header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockOutcome {
    /// Already validated, pending or known invalid.
    Known,
    /// The parent is neither validated nor pending.
    UnknownParent,
    /// Failed a check; the peer was disconnected if the check was a protocol violation.
    Rejected,
    /// A synced block that the peer's pending cap has no room for: the page stops here and
    /// resumes once the peer's pending blocks drain (design §3.5, §3.8).
    PendingCapReached,
    /// Pending or validated.
    Accepted,
}

/// A block fails one of the Gas, Price, Anchor or Lag rules (original design §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockRuleFailure {
    BasePrice,
    GasAboveLimit,
    GasAboveMax,
    GasMismatch,
    PriceBelowBase,
    AnchorOutsideWindow,
    Lag,
    MissingBatch,
}

#[derive(Debug)]
struct ProducerState {
    template: Option<Template>,
    /// When the last template was emitted.
    last_rebuild: u64,
    /// A new batch may belong in the template; rebuild at the next allowed time.
    dirty: bool,
}

/// The node state machine. `S` is the store, `V` verifies batch proofs, `R` holds the
/// consensus rules the protocol defers to.
pub struct Node<S, V, R> {
    config: NodeConfig,
    store: S,
    verifier: V,
    rules: R,
    chain: ChainIndex,
    pool: BatchPool,
    /// State root → height of the earliest block it is the state after, on the current chain
    /// (design §5.2).
    anchor_heights: HashMap<StateRoot, Height>,
    /// Block hash → (state root after it, its paid gas), from the executor (design §5.2, E8).
    lagged_results: HashMap<BlockHash, ExecutionResult>,
    pending: PendingBlocks,
    first_seen_at_height: HashMap<Height, BlockHash>,
    invalid_blocks: RecentSet<BlockHash>,
    invalid_proofs: RecentSet<(BatchHash, ProofDigest)>,
    /// Validated side-chain blocks never announced: announced if fork choice switches to them
    /// (design §2.5 step 8).
    unannounced: HashSet<BlockHash>,
    /// Blocks announced to at least one peer, so that a tip reached by sync is announced once
    /// the node is caught up (design §3.6) and never twice.
    announced: RecentSet<BlockHash>,
    in_flight: HashMap<BatchHash, InFlightRequest>,
    peers: HashMap<PeerId, Peer>,
    /// IP → `banned_at` (design §5.1, `bans`).
    bans: HashMap<IpAddr, u64>,
    /// Batches of blocks disconnected in the reorg under way (design §5.2, `returning`).
    returning: Vec<BatchHash>,
    producer: Option<ProducerState>,
    metrics: NodeMetrics,
    actions: Vec<Action>,
}

impl<S: Store, V: ProofVerifier, R: ConsensusRules> Node<S, V, R> {
    /// Starts a node from `store`, rebuilding every cache (design §5.3 E9), or writes genesis
    /// on an empty store. `now` is seconds since the Unix epoch.
    ///
    /// # Panics
    ///
    /// If `config` fails [`NodeConfig::validate`].
    pub fn new(config: NodeConfig, mut store: S, verifier: V, rules: R, now: u64) -> Self {
        config.validate().expect("invalid node config");
        let chain = match ChainIndex::from_store(&store) {
            Some(chain) => chain,
            None => {
                let chain = ChainIndex::new(config.genesis);
                let tip = chain.tip();
                store.write(vec![
                    WriteOp::PutBlock {
                        block_hash: tip.hash,
                        stored: StoredHeader {
                            header: config.genesis,
                            height: Height::GENESIS,
                            total_work: tip.total_work,
                        },
                        batch_ids: vec![],
                    },
                    WriteOp::ConnectTip { tip },
                ]);
                chain
            }
        };
        let producer = config.producer.map(|_| ProducerState {
            template: None,
            last_rebuild: 0,
            dirty: false,
        });
        let bans = store
            .bans()
            .into_iter()
            .filter(|(_, banned_at)| banned_at.saturating_add(config.ban_duration_secs) > now)
            .collect();
        let mut node = Self {
            pool: BatchPool::new(config.pool_limits, config.anchor_window),
            invalid_blocks: RecentSet::new(config.invalid_cache_size),
            invalid_proofs: RecentSet::new(config.invalid_cache_size),
            config,
            store,
            verifier,
            rules,
            chain,
            anchor_heights: HashMap::new(),
            lagged_results: HashMap::new(),
            pending: PendingBlocks::new(),
            first_seen_at_height: HashMap::new(),
            unannounced: HashSet::new(),
            announced: RecentSet::new(FIRST_SEEN_RETENTION as usize),
            in_flight: HashMap::new(),
            peers: HashMap::new(),
            bans,
            returning: Vec::new(),
            producer,
            metrics: NodeMetrics::default(),
            actions: Vec::new(),
        };
        node.anchor_heights = node.main_chain_anchor_heights();
        for (batch_hash, first_seen) in node.store.pool_members() {
            let Some(batch) = node.store.batch(batch_hash) else {
                continue;
            };
            let window = node.config.anchor_window;
            if let Some(entry) =
                PoolEntry::compute(&batch, &node.anchor_heights, window, first_seen)
            {
                node.pool.insert(batch_hash, entry);
            }
        }
        // Batches held only for pending blocks, which the restart forgot (design §5.3 E9).
        let orphaned: Vec<WriteOp> = node
            .store
            .batch_hashes()
            .into_iter()
            .filter(|batch_hash| {
                !node.pool.contains(*batch_hash)
                    && node.store.blocks_including(*batch_hash).is_empty()
            })
            .map(|batch_hash| WriteOp::DeleteBatch { batch_hash })
            .collect();
        if !orphaned.is_empty() {
            node.store.write(orphaned);
        }
        node.tip_changed(false, now);
        node
    }

    pub const fn config(&self) -> &NodeConfig {
        &self.config
    }

    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Gives the store back, e.g. to restart a node on it (design §5.3 E9).
    pub fn into_store(self) -> S {
        self.store
    }

    pub const fn chain(&self) -> &ChainIndex {
        &self.chain
    }

    pub const fn pool(&self) -> &BatchPool {
        &self.pool
    }

    pub const fn pending(&self) -> &PendingBlocks {
        &self.pending
    }

    pub const fn metrics(&self) -> NodeMetrics {
        self.metrics
    }

    pub fn tip(&self) -> ChainTip {
        self.chain.tip()
    }

    pub fn peer(&self, peer: PeerId) -> Option<&Peer> {
        self.peers.get(&peer)
    }

    pub fn num_peers(&self) -> usize {
        self.peers.len()
    }

    /// The current template, if the node is mining.
    pub fn template(&self) -> Option<&Template> {
        self.producer
            .as_ref()
            .and_then(|producer| producer.template.as_ref())
    }

    /// Whether `ip` is banned at `now` (design §4.7).
    pub fn is_banned(&self, ip: IpAddr, now: u64) -> bool {
        self.bans
            .get(&ip)
            .is_some_and(|banned_at| banned_at.saturating_add(self.config.ban_duration_secs) > now)
    }

    /// Whether no peer is mid-sync (design §3.7): the node mines only then.
    pub fn is_synced(&self) -> bool {
        self.peers.values().all(|peer| !peer.is_syncing())
    }

    /// Takes the actions emitted since the last call, in order.
    pub fn drain_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    // ---------------------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------------------

    /// Both connections to a new peer are up: send our `Handshake` (design §2.1).
    pub fn peer_connected(&mut self, peer: PeerId, ip: IpAddr, direction: Direction, now: u64) {
        if self.is_banned(ip, now) {
            self.actions.push(Action::Disconnect {
                peer,
                reason: DisconnectReason::Banned,
            });
            return;
        }
        self.peers.insert(
            peer,
            Peer::new(ip, direction, self.config.known_inventory_size),
        );
        let tip = self.chain.tip();
        self.send(
            peer,
            Message::Handshake(Handshake {
                version: self.config.max_version,
                network: self.config.network,
                role: self.config.role,
                tip: tip.hash,
                work: tip.total_work,
            }),
        );
    }

    /// The transport lost the peer.
    pub fn peer_disconnected(&mut self, peer: PeerId, now: u64) {
        self.remove_peer(peer, now);
    }

    /// A message arrived from `peer`.
    pub fn handle_message(&mut self, peer: PeerId, message: Message, now: u64) {
        if !self.peers.contains_key(&peer) {
            return;
        }
        if let Message::Handshake(handshake) = message {
            self.on_handshake(peer, handshake, now);
            return;
        }
        if !self.peers[&peer].is_handshaken() {
            self.disconnect(peer, DisconnectReason::MessageBeforeHandshake, now);
            return;
        }
        match message {
            Message::Handshake(_) => unreachable!("handled above"),
            Message::BatchAnnounce(batch_hash) => self.on_batch_announce(peer, batch_hash, now),
            Message::GetBatches(batch_ids) => self.on_get_batches(peer, &batch_ids),
            Message::Batches(reply) => self.on_batches(peer, reply, now),
            Message::BlockAnnounce(block) => {
                self.known(peer, block.hash().0);
                self.on_block(peer, block, BlockOrigin::Announce, now);
            }
            Message::GetHeaders(request) => self.on_get_headers(peer, &request, now),
            Message::Headers(blocks) => self.on_headers(peer, blocks, now),
        }
    }

    /// The clock: request timeouts, forgetting pending blocks, template refresh.
    pub fn tick(&mut self, now: u64) {
        let timed_out: Vec<BatchHash> = self
            .in_flight
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(batch_hash, _)| *batch_hash)
            .collect();
        for batch_hash in timed_out {
            self.retry_from_fallback(batch_hash, now);
        }

        let cutoff = now.saturating_sub(
            self.config
                .pending_forget_intervals
                .saturating_mul(self.config.block_interval_secs),
        );
        for block_hash in self.pending.received_before(cutoff) {
            if self.pending.contains(block_hash) {
                self.drop_pending_subtree(block_hash, false, now);
            }
        }

        if let Some(producer) = &self.producer
            && let Some(producer_config) = self.config.producer
            && now.saturating_sub(producer.last_rebuild) >= producer_config.rebuild_interval_secs
            && (producer.dirty || producer.template.is_some())
        {
            self.rebuild_template(now, true);
        }
    }

    /// The executor reports the state root after `block_hash` and its paid gas (design §5.3
    /// E8): what a header `L` blocks later commits to.
    pub fn block_executed(&mut self, block_hash: BlockHash, result: ExecutionResult, now: u64) {
        self.lagged_results.insert(block_hash, result);
        let next_height = self.chain.tip().height + 1;
        if next_height
            .minus(self.config.lag)
            .and_then(|height| self.chain.main_chain_at(height))
            == Some(block_hash)
        {
            self.rebuild_template(now, true);
        }
        for pending_hash in self.pending.take_waiting_on_root(block_hash) {
            self.try_validate(pending_hash, now);
        }
    }

    /// A batch handed to the node locally, e.g. by the aggregator role: verified and admitted
    /// like one fetched from a peer, then announced (design §2.2 step 4). Returns whether it
    /// is now held.
    pub fn submit_batch(&mut self, batch: Batch, now: u64) -> bool {
        let batch_hash = batch.hash();
        if self.store.has_batch(batch_hash) {
            if let Some(held) = self.held_only(batch_hash) {
                return self.admit_batch(None, held, now);
            }
            return true;
        }
        self.in_flight.remove(&batch_hash);
        self.metrics.proofs_verified += 1;
        if !self.verifier.verify(&batch) {
            return false;
        }
        self.admit_batch(None, batch, now)
    }

    /// The miner found `header` meeting the template's target (design §6.5, "own block found").
    pub fn own_block_found(
        &mut self,
        header: BlockHeader,
        now: u64,
    ) -> Result<BlockHash, OwnBlockError> {
        let template = self.template().cloned().ok_or(OwnBlockError::NoTemplate)?;
        if !template.produced(&header) {
            return Err(OwnBlockError::NotTheTemplate);
        }
        if !header
            .difficulty_target
            .is_met_by(&self.rules.pow_hash(&header))
        {
            return Err(OwnBlockError::ProofOfWorkNotMet);
        }
        let block_hash = header.hash();
        let tip = self.chain.tip();
        let stored = StoredHeader {
            header,
            height: template.height,
            total_work: tip.total_work.plus(header.difficulty_target.work()),
        };
        self.store.write(vec![WriteOp::PutBlock {
            block_hash,
            stored,
            batch_ids: template.batch_ids.clone(),
        }]);
        self.chain.insert(block_hash, stored);
        self.first_seen_at_height
            .entry(template.height)
            .or_insert(block_hash);
        self.announced.insert(block_hash);
        let block = RelayedBlock {
            header,
            batch_ids: template.batch_ids,
        };
        for peer in self.handshaken_peers(None) {
            self.send(peer, Message::BlockAnnounce(block.clone()));
        }
        if let Some(reorg) = self.chain.plan_switch(block_hash) {
            self.apply_reorg(reorg, now);
        }
        Ok(block_hash)
    }

    // ---------------------------------------------------------------------------------------
    // Handshake (design §2.1)
    // ---------------------------------------------------------------------------------------

    fn on_handshake(&mut self, peer: PeerId, handshake: Handshake, now: u64) {
        if self.peers[&peer].is_handshaken() {
            self.disconnect(peer, DisconnectReason::DuplicateHandshake, now);
            return;
        }
        if handshake.network != self.config.network {
            self.disconnect(
                peer,
                DisconnectReason::WrongNetwork {
                    theirs: handshake.network,
                },
                now,
            );
            return;
        }
        let agreed = handshake.version.min(self.config.max_version);
        if agreed < self.config.min_version {
            self.disconnect(
                peer,
                DisconnectReason::NoCommonVersion {
                    theirs: handshake.version,
                },
                now,
            );
            return;
        }
        let state = self.peers.get_mut(&peer).expect("checked above");
        state.role = Some(handshake.role);
        state.version = Some(agreed);
        state.claimed_tip = Some(handshake.tip);
        state.claimed_work = handshake.work;
        if handshake.work > self.chain.tip().total_work {
            self.request_headers(peer);
            // Mining stops while a sync is under way (design §3.7).
            self.rebuild_template(now, false);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Batches (design §2.2–2.4, §4.1–4.2, §5.3 E1, E2, E10)
    // ---------------------------------------------------------------------------------------

    fn on_batch_announce(&mut self, peer: PeerId, batch_hash: BatchHash, now: u64) {
        self.known(peer, batch_hash.0);
        if self.peers[&peer].role != Some(Role::BatchNode) {
            return;
        }
        if self.store.has_batch(batch_hash) {
            if let Some(held) = self.held_only(batch_hash) {
                self.admit_batch(Some(peer), held, now);
            } else if let Some(announced_by) = self.pool.announced_by_mut(batch_hash) {
                announced_by.insert(peer);
            }
            return;
        }
        if let Some(request) = self.in_flight.get_mut(&batch_hash) {
            request.add_fallback(peer);
            return;
        }
        self.request_batches(peer, vec![batch_hash], now);
    }

    fn on_get_batches(&mut self, peer: PeerId, batch_ids: &[BatchHash]) {
        let mut reply = BatchesReply::default();
        for batch_hash in batch_ids {
            match self.store.batch(*batch_hash) {
                Some(batch) => reply.batches.push(batch),
                None => reply.not_found.push(*batch_hash),
            }
        }
        self.send(peer, Message::Batches(reply));
    }

    fn on_batches(&mut self, peer: PeerId, reply: BatchesReply, now: u64) {
        for batch in reply.batches {
            if !self.peers.contains_key(&peer) {
                return;
            }
            self.on_batch_received(peer, batch, now);
        }
        for batch_hash in reply.not_found {
            if self
                .in_flight
                .get(&batch_hash)
                .is_some_and(|request| request.asked == peer)
            {
                self.retry_from_fallback(batch_hash, now);
            }
        }
    }

    /// Design §4.2.
    fn on_batch_received(&mut self, peer: PeerId, batch: Batch, now: u64) {
        let batch_hash = batch.hash();
        if !self
            .in_flight
            .get(&batch_hash)
            .is_some_and(|request| request.asked == peer)
        {
            return;
        }
        self.known(peer, batch_hash.0);
        if self.store.has_batch(batch_hash) {
            self.in_flight.remove(&batch_hash);
            return;
        }
        let verdict_key = (batch_hash, batch.proof_digest());
        let valid = if self.invalid_proofs.contains(&verdict_key) {
            false
        } else {
            self.metrics.proofs_verified += 1;
            self.verifier.verify(&batch)
        };
        if !valid {
            // E2. Banning forgets the peer, which moves its requests to their fallbacks.
            self.invalid_proofs.insert(verdict_key);
            self.metrics.invalid_proofs += 1;
            self.ban(peer, now);
            return;
        }
        self.admit_batch(Some(peer), batch, now);
    }

    /// A batch stored only for a pending block's validation (design §4.1 step 1): verified,
    /// but neither in the pool nor in a stored block. Offered to the pool again when it is
    /// announced, submitted, or its pending block is dropped.
    fn held_only(&self, batch_hash: BatchHash) -> Option<Batch> {
        if self.pool.contains(batch_hash) || !self.store.blocks_including(batch_hash).is_empty() {
            return None;
        }
        self.store.batch(batch_hash)
    }

    /// E1 for a batch whose proof verified: the never-includable checks, the hold for the
    /// pending blocks that list it, pool admission, forwarding and the template. Returns
    /// whether the batch is now held. A held-only batch offered again starts here with its
    /// stored copy; the proof is never verified twice.
    fn admit_batch(&mut self, from: Option<PeerId>, batch: Batch, now: u64) -> bool {
        let batch_hash = batch.hash();
        let window = self.config.anchor_window;
        let entry = PoolEntry::compute(&batch, &self.anchor_heights, window, now)
            .filter(|entry| entry.gas <= self.config.block_gas_limit)
            .filter(|_| {
                batch
                    .output()
                    .max_transaction_gas()
                    .is_none_or(|gas| gas <= self.config.gas_max)
            });
        let Some(mut entry) = entry else {
            if let Some(peer) = from {
                self.disconnect(peer, DisconnectReason::NeverIncludableBatch, now);
            }
            self.in_flight.remove(&batch_hash);
            return false;
        };
        self.in_flight.remove(&batch_hash);
        // A batch a pending block lists is held for that block's validation whatever the pool
        // rules say (design §4.2 step 6): they judge the current chain, the block its own branch.
        let held_for_validation = self.pending.lists(batch_hash);
        let admitted = self
            .pool
            .check_admission(&entry, self.chain.tip().height)
            .is_ok();
        if !admitted {
            self.metrics.batches_refused += 1;
            if !held_for_validation {
                return false;
            }
        }
        let mut ops = Vec::new();
        if admitted {
            for (evicted_hash, _) in self.pool.make_room_for(entry.size_bytes) {
                self.push_pool_deletion_ops(evicted_hash, &mut ops);
            }
            ops.push(WriteOp::PutPoolMember {
                batch_hash,
                first_seen: now,
            });
        }
        ops.push(WriteOp::PutBatch { batch });
        self.store.write(ops);
        if admitted {
            if let Some(peer) = from {
                entry.announced_by.insert(peer);
            }
            self.pool.insert(batch_hash, entry);
            self.metrics.batches_admitted += 1;
        }

        for block_hash in self.pending.batch_arrived(batch_hash) {
            self.try_validate(block_hash, now);
        }

        // A batch held only for validation reaches peers through the block that lists it.
        if admitted {
            for peer in self.batch_node_peers(from, batch_hash.0) {
                self.send(peer, Message::BatchAnnounce(batch_hash));
            }
            self.template_may_change(now);
        }
        true
    }

    /// Sends `GetBatches` for `batch_ids` to `peer`, registering each in `in_flight`; a batch
    /// already in flight gets `peer` as a fallback instead.
    fn request_batches(&mut self, peer: PeerId, batch_ids: Vec<BatchHash>, now: u64) {
        let mut fresh: Vec<BatchHash> = Vec::new();
        for batch_hash in batch_ids {
            if self.store.has_batch(batch_hash) || fresh.contains(&batch_hash) {
                continue;
            }
            if let Some(request) = self.in_flight.get_mut(&batch_hash) {
                request.add_fallback(peer);
                continue;
            }
            fresh.push(batch_hash);
        }
        let deadline = now.saturating_add(self.config.request_timeout_secs);
        for chunk in fresh.chunks(MAX_BATCH_IDS_PER_REQUEST) {
            for batch_hash in chunk {
                self.in_flight
                    .insert(*batch_hash, InFlightRequest::new(peer, deadline));
            }
            self.send(peer, Message::GetBatches(chunk.to_vec()));
        }
    }

    /// Moves a request to its next connected fallback announcer, or drops it (design §5.3
    /// E10).
    fn retry_from_fallback(&mut self, batch_hash: BatchHash, now: u64) {
        let Some(request) = self.in_flight.get_mut(&batch_hash) else {
            return;
        };
        while let Some(next) = request.fallbacks.pop_front() {
            if self.peers.contains_key(&next) {
                request.asked = next;
                request.deadline = now.saturating_add(self.config.request_timeout_secs);
                self.send(next, Message::GetBatches(vec![batch_hash]));
                return;
            }
        }
        self.in_flight.remove(&batch_hash);
    }

    // ---------------------------------------------------------------------------------------
    // Blocks (design §2.5, §4.3)
    // ---------------------------------------------------------------------------------------

    fn on_block(
        &mut self,
        peer: PeerId,
        block: RelayedBlock,
        origin: BlockOrigin,
        now: u64,
    ) -> BlockOutcome {
        let block_hash = block.hash();
        let header = block.header;

        // Step 1: known.
        if self.chain.contains(block_hash) || self.invalid_blocks.contains(&block_hash) {
            return BlockOutcome::Known;
        }
        if let Some(pending) = self.pending.get_mut(block_hash) {
            if !pending.announcers.contains(&peer) {
                pending.announcers.push(peer);
            }
            let missing: Vec<BatchHash> = pending.missing.iter().copied().collect();
            for batch_hash in missing {
                if let Some(request) = self.in_flight.get_mut(&batch_hash) {
                    request.add_fallback(peer);
                }
            }
            return BlockOutcome::Known;
        }

        // Step 2: unknown parent.
        let Some(parent) = self.block_view(header.parent_hash) else {
            if origin == BlockOrigin::Announce {
                self.request_headers(peer);
            }
            return BlockOutcome::UnknownParent;
        };
        let height = parent.height + 1;

        // Step 3: cheap header checks; any failure is a protocol violation.
        if block.batch_ids.len() > self.config.max_batches_per_block {
            self.disconnect(
                peer,
                DisconnectReason::TooManyBatches {
                    count: block.batch_ids.len(),
                },
                now,
            );
            return BlockOutcome::Rejected;
        }
        if batch_list_root(&block.batch_ids) != header.batch_list_commitment {
            self.disconnect(peer, DisconnectReason::CommitmentMismatch, now);
            return BlockOutcome::Rejected;
        }
        if self.violates_uniqueness(&block.batch_ids, header.parent_hash) {
            self.disconnect(peer, DisconnectReason::DuplicateBatch, now);
            return BlockOutcome::Rejected;
        }
        let expected_target = self
            .rules
            .next_target(&parent, &|hash| self.block_view(hash));
        if header.difficulty_target != expected_target {
            self.disconnect(peer, DisconnectReason::WrongTarget, now);
            return BlockOutcome::Rejected;
        }
        if !header
            .difficulty_target
            .is_met_by(&self.rules.pow_hash(&header))
        {
            self.disconnect(peer, DisconnectReason::InvalidProofOfWork, now);
            return BlockOutcome::Rejected;
        }
        let (pending_cap, cap_outcome) = match origin {
            BlockOrigin::Announce => (
                self.config.max_pending_blocks_per_peer,
                BlockOutcome::Rejected,
            ),
            BlockOrigin::Sync => (
                self.config.max_pending_headers_per_peer,
                BlockOutcome::PendingCapReached,
            ),
        };
        if self.pending.count_from(peer) >= pending_cap {
            return cap_outcome;
        }

        // Step 4: checks with the batches already held; a failure is invalid, no penalty.
        let anchor_heights = self.anchor_heights_for(header.parent_hash);
        if let Err(failure) = self.check_block_rules(
            &header,
            &block.batch_ids,
            height,
            &anchor_heights,
            false,
            &parent.header,
        ) {
            debug_assert_ne!(failure, BlockRuleFailure::MissingBatch);
            self.mark_invalid(block_hash);
            return BlockOutcome::Rejected;
        }

        // Step 5: missing batches.
        let mut missing: Vec<BatchHash> = Vec::new();
        for batch_hash in &block.batch_ids {
            if !self.store.has_batch(*batch_hash) && !missing.contains(batch_hash) {
                missing.push(*batch_hash);
            }
        }
        if origin == BlockOrigin::Announce && !missing.is_empty() {
            self.request_batches(peer, missing.clone(), now);
        }

        // Step 6: forward to batch-network peers if first at its height.
        let mut forwarded = false;
        if origin == BlockOrigin::Announce && !self.first_seen_at_height.contains_key(&height) {
            self.first_seen_at_height.insert(height, block_hash);
            self.announced.insert(block_hash);
            for other in self.batch_node_peers(Some(peer), block_hash.0) {
                self.send(other, Message::BlockAnnounce(block.clone()));
            }
            forwarded = true;
        }

        // Step 7: pending.
        let total_work = parent.total_work.plus(header.difficulty_target.work());
        let root_of = self
            .root_ancestor(header.parent_hash, height)
            .filter(|ancestor| !self.lagged_results.contains_key(ancestor));
        let waits = PendingWaits {
            parent_pending: self.pending.contains(header.parent_hash),
            root_of,
        };
        self.pending.insert(
            block_hash,
            PendingBlock {
                header,
                batch_ids: block.batch_ids,
                height,
                total_work,
                missing: missing.iter().copied().collect(),
                announcers: vec![peer],
                first_received: now,
                origin,
                forwarded,
            },
            waits,
        );
        if origin == BlockOrigin::Sync
            && let Some(state) = self.peers.get_mut(&peer)
        {
            state.best_header_work = state.best_header_work.max(total_work);
            state.sync_queue.push_back(block_hash);
        }
        if missing.is_empty() && !waits.parent_pending && waits.root_of.is_none() {
            self.try_validate(block_hash, now);
        }
        BlockOutcome::Accepted
    }

    /// Step 9: full validation once nothing is missing; then E3, forwarding to full nodes,
    /// releasing children and fork choice.
    fn try_validate(&mut self, block_hash: BlockHash, now: u64) {
        let Some(pending) = self.pending.get(block_hash) else {
            return;
        };
        if !pending.missing.is_empty() || !self.chain.contains(pending.header.parent_hash) {
            return;
        }
        let header = pending.header;
        let height = pending.height;
        let batch_ids = pending.batch_ids.clone();
        let parent = *self.chain.get(header.parent_hash).expect("checked above");
        let Some(expected) = self.expected_lagged_result(header.parent_hash, height) else {
            return;
        };
        let anchor_heights = self.anchor_heights_for(header.parent_hash);
        let result = self
            .check_block_rules(
                &header,
                &batch_ids,
                height,
                &anchor_heights,
                true,
                &parent.header,
            )
            .and_then(|()| {
                if header.lagged_result() == expected {
                    Ok(())
                } else {
                    Err(BlockRuleFailure::Lag)
                }
            });
        if result.is_err() {
            self.drop_pending_subtree(block_hash, true, now);
            return;
        }

        // E3.
        let pending = self.pending.remove(block_hash).expect("present");
        let stored = StoredHeader {
            header,
            height,
            total_work: pending.total_work,
        };
        self.store.write(vec![WriteOp::PutBlock {
            block_hash,
            stored,
            batch_ids: batch_ids.clone(),
        }]);
        self.chain.insert(block_hash, stored);

        // Forwarded to full nodes only after validation, and only if it was the first block at
        // its height (design §4.3, the forwarding table); otherwise only after a switch.
        if pending.origin == BlockOrigin::Announce {
            if pending.forwarded {
                let block = RelayedBlock { header, batch_ids };
                for peer in self.full_node_peers(block_hash.0) {
                    self.send(peer, Message::BlockAnnounce(block.clone()));
                }
            } else {
                self.unannounced.insert(block_hash);
            }
        }

        if let Some(reorg) = self.chain.plan_switch(block_hash) {
            self.apply_reorg(reorg, now);
        }
        self.pending_resolved(block_hash, now);

        for child in self.pending.take_children(block_hash) {
            self.try_validate(child, now);
        }
    }

    /// Announces the tip once if it was never announced: for a tip reached by sync, once the
    /// node is caught up (design §3.6).
    fn announce_tip_once(&mut self) {
        let tip = self.chain.tip();
        if tip.height == Height::GENESIS || self.announced.contains(&tip.hash) {
            return;
        }
        self.announced.insert(tip.hash);
        let block = RelayedBlock {
            header: self.chain.get(tip.hash).expect("tip is stored").header,
            batch_ids: self.store.block_batches(tip.hash).unwrap_or_default(),
        };
        for peer in self.handshaken_peers(Some(tip.hash.0)) {
            self.send(peer, Message::BlockAnnounce(block.clone()));
        }
    }

    /// The Gas, Price and Anchor rules of original design §5.1 over the batches held (`require_all`
    /// false: design §4.3 step 4) or over the whole block (`require_all` true: step 9),
    /// including the base price the Price rule prescribes.
    fn check_block_rules(
        &self,
        header: &BlockHeader,
        batch_ids: &[BatchHash],
        height: Height,
        anchor_heights: &HashMap<StateRoot, Height>,
        require_all: bool,
        parent: &BlockHeader,
    ) -> Result<(), BlockRuleFailure> {
        if header.base_price != self.rules.next_base_price(parent) {
            return Err(BlockRuleFailure::BasePrice);
        }
        if header.gas > self.config.block_gas_limit {
            return Err(BlockRuleFailure::GasAboveLimit);
        }
        let window = self.config.anchor_window;
        let mut gas_sum: u128 = 0;
        for batch_hash in batch_ids {
            let Some(batch) = self.store.batch(*batch_hash) else {
                if require_all {
                    return Err(BlockRuleFailure::MissingBatch);
                }
                continue;
            };
            let output = batch.output();
            gas_sum += output.total_gas();
            if gas_sum > u128::from(header.gas) {
                return Err(BlockRuleFailure::GasMismatch);
            }
            for transaction in output.transactions() {
                if transaction.gas > self.config.gas_max {
                    return Err(BlockRuleFailure::GasAboveMax);
                }
                if transaction.price < header.base_price {
                    return Err(BlockRuleFailure::PriceBelowBase);
                }
            }
            let Some(anchor_height) = anchor_heights.get(&output.anchor()) else {
                return Err(BlockRuleFailure::AnchorOutsideWindow);
            };
            if *anchor_height + window.d_min > height || height >= *anchor_height + window.d_max {
                return Err(BlockRuleFailure::AnchorOutsideWindow);
            }
        }
        if require_all && gas_sum != u128::from(header.gas) {
            return Err(BlockRuleFailure::GasMismatch);
        }
        Ok(())
    }

    /// The Uniqueness rule (original design §5.1): a batch hash twice in `batch_ids`, or one that an
    /// ancestor within the preceding `d_max − d_min` blocks commits to. Read from the batch-ID
    /// lists of validated and pending ancestors, so it needs no batch payload (design §4.3
    /// step 3).
    fn violates_uniqueness(&self, batch_ids: &[BatchHash], parent_hash: BlockHash) -> bool {
        let mut seen: HashSet<BatchHash> = HashSet::new();
        if !batch_ids.iter().all(|batch_hash| seen.insert(*batch_hash)) {
            return true;
        }
        let window = self
            .config
            .anchor_window
            .d_max
            .saturating_sub(self.config.anchor_window.d_min);
        let mut current = parent_hash;
        for _ in 0..window {
            let Some(view) = self.block_view(current) else {
                break;
            };
            let ancestor_ids = match self.pending.get(current) {
                Some(pending) => pending.batch_ids.clone(),
                None => self.store.block_batches(current).unwrap_or_default(),
            };
            if ancestor_ids
                .iter()
                .any(|batch_hash| seen.contains(batch_hash))
            {
                return true;
            }
            if view.height == Height::GENESIS {
                break;
            }
            current = view.header.parent_hash;
        }
        false
    }

    /// Records `block_hash` invalid (design §4.3 step 9, invalid branch).
    fn mark_invalid(&mut self, block_hash: BlockHash) {
        if self.invalid_blocks.insert(block_hash) {
            self.metrics.invalid_blocks += 1;
        }
    }

    /// Removes a pending block and its pending descendants, marking them invalid if
    /// `invalid`; otherwise they are merely forgotten (design §4.3 step 8).
    fn drop_pending_subtree(&mut self, block_hash: BlockHash, invalid: bool, now: u64) {
        let mut released = BTreeSet::new();
        for hash in self.pending.with_descendants(block_hash) {
            if let Some(dropped) = self.pending.remove(hash) {
                if invalid {
                    self.mark_invalid(hash);
                }
                released.extend(dropped.batch_ids);
                self.pending_resolved(hash, now);
            }
        }
        // Design §4.3 step 8: a batch the dropped blocks alone held is offered to the pool
        // once; refused, its data goes too.
        let mut ops = Vec::new();
        for batch_hash in released {
            if self.pending.lists(batch_hash) {
                continue;
            }
            let Some(held) = self.held_only(batch_hash) else {
                continue;
            };
            if !self.admit_batch(None, held, now) {
                ops.push(WriteOp::DeleteBatch { batch_hash });
            }
        }
        if !ops.is_empty() {
            self.store.write(ops);
        }
    }

    /// A pending block was validated or dropped: unblock the sync windows that held it.
    fn pending_resolved(&mut self, block_hash: BlockHash, now: u64) {
        let peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.sync_in_flight.contains(&block_hash))
            .map(|(id, _)| *id)
            .collect();
        for peer in peers {
            if let Some(state) = self.peers.get_mut(&peer) {
                state.sync_in_flight.remove(&block_hash);
            }
            self.schedule_sync(peer, now);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Fork choice and the chain events (design §4.3 step 10, §5.3 E4–E6)
    // ---------------------------------------------------------------------------------------

    fn apply_reorg(&mut self, reorg: Reorg, now: u64) {
        let reorged = !reorg.disconnect.is_empty();
        for block_hash in reorg.disconnect {
            self.disconnect_block(block_hash);
        }
        for block_hash in reorg.connect {
            self.connect_block(block_hash);
        }
        self.tip_changed(reorged, now);
    }

    /// E5.
    fn disconnect_block(&mut self, block_hash: BlockHash) {
        let tip = self.chain.tip();
        assert_eq!(tip.hash, block_hash, "disconnect: not the tip");
        self.chain.disconnect_tip();
        self.store.write(vec![WriteOp::DisconnectTip {
            new_tip: self.chain.tip(),
        }]);
        self.returning
            .extend(self.store.block_batches(block_hash).unwrap_or_default());
    }

    /// E4.
    fn connect_block(&mut self, block_hash: BlockHash) {
        let batch_ids = self.store.block_batches(block_hash).unwrap_or_default();
        self.chain.connect(block_hash);
        let tip = self.chain.tip();
        let mut ops = vec![WriteOp::ConnectTip { tip }];
        for batch_hash in batch_ids {
            if self.pool.remove(batch_hash).is_some() {
                ops.push(WriteOp::DeletePoolMember { batch_hash });
            }
        }
        self.store.write(ops);
        if self.unannounced.remove(&block_hash) {
            self.announced.insert(block_hash);
            let block = RelayedBlock {
                header: self.chain.get(block_hash).expect("connected").header,
                batch_ids: self.store.block_batches(block_hash).unwrap_or_default(),
            };
            for peer in self.handshaken_peers(Some(block_hash.0)) {
                self.send(peer, Message::BlockAnnounce(block.clone()));
            }
        }
    }

    /// E6.
    fn tip_changed(&mut self, reorged: bool, now: u64) {
        let tip = self.chain.tip();
        self.anchor_heights = self.main_chain_anchor_heights();
        let mut ops = Vec::new();
        if reorged {
            let returning = std::mem::take(&mut self.returning);
            for batch_hash in returning {
                let included = self
                    .store
                    .blocks_including(batch_hash)
                    .into_iter()
                    .any(|block| self.chain.is_on_main_chain(block));
                if included || self.pool.contains(batch_hash) {
                    continue;
                }
                let Some(batch) = self.store.batch(batch_hash) else {
                    continue;
                };
                if let Some(entry) =
                    PoolEntry::compute(&batch, &self.anchor_heights, self.config.anchor_window, now)
                {
                    self.pool.insert(batch_hash, entry);
                    ops.push(WriteOp::PutPoolMember {
                        batch_hash,
                        first_seen: now,
                    });
                }
            }
        }
        self.pool.rekey_anchors(&self.anchor_heights);
        for batch_hash in self.pool.expired(tip.height) {
            self.delete_pool_batch(batch_hash, &mut ops);
        }
        let stale_cutoff = now.saturating_sub(
            self.config
                .anchor_window
                .d_max
                .saturating_mul(self.config.block_interval_secs),
        );
        for batch_hash in self.pool.stale_unknown_expiry(stale_cutoff) {
            self.delete_pool_batch(batch_hash, &mut ops);
        }
        if !ops.is_empty() {
            self.store.write(ops);
        }
        self.pool.release_eviction_price_if_room();
        self.first_seen_at_height
            .retain(|height, _| height.plus(FIRST_SEEN_RETENTION) >= tip.height);
        self.unannounced.retain(|hash| {
            self.chain
                .get(*hash)
                .is_some_and(|stored| stored.height.plus(FIRST_SEEN_RETENTION) >= tip.height)
        });
        self.actions.push(Action::TipChanged(tip));
        self.rebuild_template(now, true);
    }

    /// Removes a batch from the pool, and its data if no stored block references it.
    fn delete_pool_batch(&mut self, batch_hash: BatchHash, ops: &mut Vec<WriteOp>) {
        if self.pool.remove(batch_hash).is_some() {
            self.push_pool_deletion_ops(batch_hash, ops);
        }
    }

    /// The writes that take a batch already removed from the pool off the disk: its pool
    /// membership, and its data unless a stored block or a pending block references it
    /// (design §5.1).
    fn push_pool_deletion_ops(&self, batch_hash: BatchHash, ops: &mut Vec<WriteOp>) {
        ops.push(WriteOp::DeletePoolMember { batch_hash });
        if self.store.blocks_including(batch_hash).is_empty() && !self.pending.lists(batch_hash) {
            ops.push(WriteOp::DeleteBatch { batch_hash });
        }
    }

    // ---------------------------------------------------------------------------------------
    // Header sync (design §3)
    // ---------------------------------------------------------------------------------------

    fn request_headers(&mut self, peer: PeerId) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        if state.headers_in_flight {
            return;
        }
        state.headers_in_flight = true;
        state.headers_synced = false;
        let locator = self.chain.locator();
        self.send(
            peer,
            Message::GetHeaders(GetHeaders {
                locator,
                stop_hash: None,
            }),
        );
    }

    /// Design §3.3.
    fn on_get_headers(&mut self, peer: PeerId, request: &GetHeaders, now: u64) {
        let Some(fork_point) = self.chain.fork_point(&request.locator) else {
            self.disconnect(peer, DisconnectReason::UnknownLocator, now);
            return;
        };
        let blocks: Vec<RelayedBlock> = self
            .chain
            .main_chain_after(
                fork_point,
                request.stop_hash,
                self.config.max_headers_per_reply,
            )
            .into_iter()
            .map(|hash| RelayedBlock {
                header: self.chain.get(hash).expect("on main chain").header,
                batch_ids: self.store.block_batches(hash).unwrap_or_default(),
            })
            .collect();
        self.send(peer, Message::Headers(blocks));
    }

    /// Design §3.5.
    fn on_headers(&mut self, peer: PeerId, blocks: Vec<RelayedBlock>, now: u64) {
        {
            let state = self.peers.get_mut(&peer).expect("checked by caller");
            if !state.headers_in_flight {
                return;
            }
            state.headers_in_flight = false;
        }
        let full = blocks.len() >= self.config.max_headers_per_reply;
        let mut previous: Option<BlockHash> = None;
        let mut last_received: Option<BlockHash> = None;
        let mut cap_reached = false;
        for block in blocks {
            let linked = match previous {
                Some(previous_hash) => block.header.parent_hash == previous_hash,
                None => self.block_view(block.header.parent_hash).is_some(),
            };
            if !linked {
                self.disconnect(peer, DisconnectReason::HeadersNotLinked, now);
                return;
            }
            previous = Some(block.hash());
            self.known(peer, block.hash().0);
            match self.on_block(peer, block, BlockOrigin::Sync, now) {
                BlockOutcome::Rejected => break,
                BlockOutcome::PendingCapReached => {
                    cap_reached = true;
                    break;
                }
                BlockOutcome::UnknownParent => {
                    self.disconnect(peer, DisconnectReason::HeadersNotLinked, now);
                    return;
                }
                BlockOutcome::Known | BlockOutcome::Accepted => {}
            }
            if !self.peers.contains_key(&peer) {
                return;
            }
            last_received = previous;
        }
        if let Some(last) = last_received {
            self.peers
                .get_mut(&peer)
                .expect("still connected")
                .last_header = Some(last);
        }
        if cap_reached {
            // The rest of the page is asked for again from the last accepted header once the
            // pending blocks drain (`schedule_sync`); the peer is not synced yet.
            self.peers
                .get_mut(&peer)
                .expect("still connected")
                .headers_paused = true;
        } else if full && let Some(last) = last_received {
            if self.pending.count_from(peer) < self.config.max_pending_headers_per_peer {
                let state = self.peers.get_mut(&peer).expect("still connected");
                state.headers_in_flight = true;
                let locator = self.chain.locator_from(last);
                self.send(
                    peer,
                    Message::GetHeaders(GetHeaders {
                        locator,
                        stop_hash: None,
                    }),
                );
            } else {
                self.peers
                    .get_mut(&peer)
                    .expect("still connected")
                    .headers_paused = true;
            }
        } else {
            let state = self.peers.get_mut(&peer).expect("still connected");
            state.headers_synced = true;
            let best = state.best_header_work.max(self.chain.tip().total_work);
            if state.claimed_work > best {
                let claimed = state.claimed_work;
                self.disconnect(
                    peer,
                    DisconnectReason::WorkClaimUnmet { claimed, best },
                    now,
                );
                return;
            }
        }
        self.schedule_sync(peer, now);
    }

    /// Requests batches block by block for the peer's synced headers (design §3.5 step 4),
    /// and resumes a paused header sync once pending blocks drained.
    fn schedule_sync(&mut self, peer: PeerId, now: u64) {
        let Some(state) = self.peers.get(&peer) else {
            return;
        };
        let was_syncing = state.is_syncing();
        loop {
            let state = self.peers.get_mut(&peer).expect("checked above");
            if state.sync_in_flight.len() >= self.config.max_blocks_in_flight_per_peer {
                break;
            }
            let Some(block_hash) = state.sync_queue.pop_front() else {
                break;
            };
            let Some(pending) = self.pending.get(block_hash) else {
                continue;
            };
            let missing: Vec<BatchHash> = pending.missing.iter().copied().collect();
            if missing.is_empty() {
                continue;
            }
            state.sync_in_flight.insert(block_hash);
            self.request_batches(peer, missing, now);
        }
        if self
            .peers
            .get(&peer)
            .is_some_and(|state| state.headers_paused)
            && self.pending.count_from(peer) < self.config.max_pending_headers_per_peer
        {
            let state = self.peers.get_mut(&peer).expect("checked above");
            state.headers_paused = false;
            let locator = state.last_header.map_or_else(
                || self.chain.locator(),
                |last| self.chain.locator_from(last),
            );
            state.headers_in_flight = true;
            self.send(
                peer,
                Message::GetHeaders(GetHeaders {
                    locator,
                    stop_hash: None,
                }),
            );
        }
        if was_syncing
            && self
                .peers
                .get(&peer)
                .is_some_and(|state| !state.is_syncing())
        {
            if self.is_synced() {
                self.announce_tip_once();
            }
            self.rebuild_template(now, true);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Block production (design §6.5)
    // ---------------------------------------------------------------------------------------

    /// A batch arrived or left: rebuild now if allowed, else at the next tick (design §6.5,
    /// at most once per rebuild interval).
    fn template_may_change(&mut self, now: u64) {
        let Some(producer_config) = self.config.producer else {
            return;
        };
        let Some(producer) = &mut self.producer else {
            return;
        };
        if now.saturating_sub(producer.last_rebuild) >= producer_config.rebuild_interval_secs {
            self.rebuild_template(now, false);
        } else {
            producer.dirty = true;
        }
    }

    /// Builds the next template and emits it if it changed, or if `force` (a new tip, root or
    /// timestamp). Emits `Template(None)` when mining must stop.
    fn rebuild_template(&mut self, now: u64, force: bool) {
        let Some(producer_config) = self.config.producer else {
            return;
        };
        let Some(producer) = &self.producer else {
            return;
        };
        let previous = producer.template.clone();
        let tip = self.chain.tip();
        let next_height = tip.height + 1;
        let lagged = self
            .expected_lagged_result(tip.hash, next_height)
            .filter(|_| self.is_synced());
        let template = if let Some(lagged) = lagged {
            let tip_header = self.chain.get(tip.hash).expect("tip is stored");
            let base_price = self.rules.next_base_price(&tip_header.header);
            let target = self
                .rules
                .next_target(tip_header, &|hash| self.chain.get(hash).copied());
            let mature_before = now.saturating_sub(producer_config.maturity_secs);
            let candidates: Vec<TemplateCandidate> = self
                .pool
                .eligible(next_height, base_price)
                .into_iter()
                .filter_map(|batch_hash| {
                    let entry = self.pool.get(batch_hash)?;
                    (entry.first_seen <= mature_before).then_some(TemplateCandidate {
                        batch_hash,
                        gas: entry.gas,
                        pool_price: entry.pool_price,
                        expires_at: entry.expires_at?,
                    })
                })
                .collect();
            Some(build_template(
                TemplateInputs {
                    parent: tip,
                    base_price,
                    target,
                    lagged_state_root: lagged.state_root,
                    lagged_paid_gas: lagged.paid_gas,
                    timestamp: now,
                    block_gas_limit: self.config.block_gas_limit,
                    max_batches: self.config.max_batches_per_block,
                    reward_address: producer_config.reward_address,
                },
                candidates,
            ))
        } else {
            None
        };
        let changed = match (&previous, &template) {
            (None, None) => false,
            (Some(old), Some(new)) => !old.same_block(new),
            _ => true,
        };
        let producer = self.producer.as_mut().expect("checked above");
        producer.dirty = false;
        if changed || force {
            producer.template.clone_from(&template);
            producer.last_rebuild = now;
            self.actions.push(Action::Template(template));
        }
    }

    // ---------------------------------------------------------------------------------------
    // Branch lookups
    // ---------------------------------------------------------------------------------------

    /// A validated or pending block as a header with height and work.
    fn block_view(&self, block_hash: BlockHash) -> Option<StoredHeader> {
        if let Some(stored) = self.chain.get(block_hash) {
            return Some(*stored);
        }
        self.pending.get(block_hash).map(|pending| StoredHeader {
            header: pending.header,
            height: pending.height,
            total_work: pending.total_work,
        })
    }

    /// The ancestor at `height` of the branch ending at `from`, through pending blocks.
    fn branch_ancestor_at(&self, from: BlockHash, height: Height) -> Option<BlockHash> {
        let mut current = from;
        loop {
            if self.chain.contains(current) {
                return self.chain.ancestor_at(current, height);
            }
            let pending = self.pending.get(current)?;
            if pending.height < height {
                return None;
            }
            if pending.height == height {
                return Some(current);
            }
            current = pending.header.parent_hash;
        }
    }

    /// The block whose state root a block at `height` with parent `parent_hash` commits to;
    /// `None` when `height <= lag`, where the genesis state is prescribed.
    fn root_ancestor(&self, parent_hash: BlockHash, height: Height) -> Option<BlockHash> {
        let ancestor_height = height
            .minus(self.config.lag)
            .filter(|ancestor| *ancestor > Height::GENESIS)?;
        self.branch_ancestor_at(parent_hash, ancestor_height)
    }

    /// The lagged state root and paid gas a block at `height` on `parent_hash` must carry
    /// (original design §5.1, the Lag rule): the genesis state and no paid gas for `height <= lag`,
    /// else the executor's result for the ancestor `lag` back, `None` while not reported.
    fn expected_lagged_result(
        &self,
        parent_hash: BlockHash,
        height: Height,
    ) -> Option<ExecutionResult> {
        match self.root_ancestor(parent_hash, height) {
            None => Some(ExecutionResult {
                state_root: self.config.genesis.lagged_state_root,
                paid_gas: 0,
            }),
            Some(ancestor) => self.lagged_results.get(&ancestor).copied(),
        }
    }

    fn main_chain_anchor_heights(&self) -> HashMap<StateRoot, Height> {
        anchor_heights_along(
            self.chain.tip().hash,
            self.config.anchor_heights_window(),
            self.config.lag,
            |hash| {
                self.chain
                    .get(hash)
                    .map(|stored| (stored.header, stored.height))
            },
        )
    }

    /// Anchor heights for a block whose parent is `parent_hash`: the current chain's for a
    /// block extending the tip, else those of the branch's own ancestors (design §4.3 step 4).
    fn anchor_heights_for(&self, parent_hash: BlockHash) -> HashMap<StateRoot, Height> {
        if parent_hash == self.chain.tip().hash {
            return self.anchor_heights.clone();
        }
        anchor_heights_along(
            parent_hash,
            self.config.anchor_heights_window(),
            self.config.lag,
            |hash| {
                self.block_view(hash)
                    .map(|stored| (stored.header, stored.height))
            },
        )
    }

    // ---------------------------------------------------------------------------------------
    // Peers and sending
    // ---------------------------------------------------------------------------------------

    fn send(&mut self, peer: PeerId, message: Message) {
        let hashes: Vec<Digest> = match &message {
            Message::BatchAnnounce(batch_hash) => vec![batch_hash.0],
            Message::BlockAnnounce(block) => vec![block.hash().0],
            Message::Batches(reply) => reply.batches.iter().map(|batch| batch.hash().0).collect(),
            _ => Vec::new(),
        };
        if let Some(state) = self.peers.get_mut(&peer) {
            for hash in hashes {
                state.known_inventory.insert(hash);
            }
        }
        self.actions.push(Action::Send { peer, message });
    }

    /// Records that `peer` has `hash`.
    fn known(&mut self, peer: PeerId, hash: Digest) {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.known_inventory.insert(hash);
        }
    }

    /// Handshaken peers, skipping those known to have `hash`, in id order.
    fn handshaken_peers(&self, except_known: Option<Digest>) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.is_handshaken())
            .filter(|(_, peer)| {
                except_known.is_none_or(|hash| !peer.known_inventory.contains(&hash))
            })
            .map(|(id, _)| *id)
            .collect();
        peers.sort();
        peers
    }

    /// Batch-network peers other than `except` not known to have `hash`, in id order.
    fn batch_node_peers(&self, except: Option<PeerId>, hash: Digest) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(id, peer)| Some(**id) != except && peer.role == Some(Role::BatchNode))
            .filter(|(_, peer)| !peer.known_inventory.contains(&hash))
            .map(|(id, _)| *id)
            .collect();
        peers.sort();
        peers
    }

    /// Full-node peers not known to have `hash`, in id order.
    fn full_node_peers(&self, hash: Digest) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                peer.role == Some(Role::FullNode) && !peer.known_inventory.contains(&hash)
            })
            .map(|(id, _)| *id)
            .collect();
        peers.sort();
        peers
    }

    fn disconnect(&mut self, peer: PeerId, reason: DisconnectReason, now: u64) {
        self.remove_peer(peer, now);
        self.actions.push(Action::Disconnect { peer, reason });
    }

    /// Design §4.7, ban: only for an invalid batch proof.
    fn ban(&mut self, peer: PeerId, now: u64) {
        let Some(state) = self.peers.get(&peer) else {
            return;
        };
        let ip = state.ip;
        self.bans.insert(ip, now);
        self.store
            .write(vec![WriteOp::PutBan { ip, banned_at: now }]);
        self.actions.push(Action::Ban {
            peer,
            ip,
            until: now.saturating_add(self.config.ban_duration_secs),
        });
        self.remove_peer(peer, now);
    }

    /// Forgets a peer: its in-flight requests move to their fallbacks.
    fn remove_peer(&mut self, peer: PeerId, now: u64) {
        if self.peers.remove(&peer).is_none() {
            return;
        }
        let mut to_retry = Vec::new();
        for (batch_hash, request) in &mut self.in_flight {
            request.forget(peer);
            if request.asked == peer {
                to_retry.push(*batch_hash);
            }
        }
        for batch_hash in to_retry {
            self.retry_from_fallback(batch_hash, now);
        }
        if self.producer.is_some() && self.is_synced() {
            self.rebuild_template(now, false);
        }
    }
}

#[cfg(test)]
#[path = "node_test.rs"]
mod tests;
