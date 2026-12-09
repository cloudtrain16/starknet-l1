//! The node: what it does with each message (design §2, §4), the storage events (§5.3), header
//! sync (§3) and block production (§6), as a state machine without I/O.
//!
//! The transport feeds [`Node`] events and carries out the [`Action`]s it emits. Time is passed
//! in as seconds since the Unix epoch, so the machine is deterministic and testable.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use crate::authorization_proof::{ProofBytes, ProofOutput};
use crate::block::{BlockHeader, RelayedBlock, SealedHeader};
use crate::candidate_book::{Candidate, CandidateBook};
use crate::chain::ChainIndex;
use crate::config::NodeConfig;
use crate::executor::{Executor, GasLimits, StateFailure, TxStateCheck};
use crate::hash::{Address, AuthorizationDigest, BlockHash, Digest, TxHash};
use crate::merkle::tx_list_root;
use crate::message::{
    BlockTxIds, BlockTxIdsReply, BodiesReply, CandidateSeal, Channel, GetHeaders, Handshake,
    MAX_BLOCKS_PER_TX_IDS_REQUEST, MAX_TX_IDS_PER_ANNOUNCE, MAX_TX_IDS_PER_REQUEST, Message,
    TxsReply,
};
use crate::peer::{Direction, InFlightRequest, Peer};
use crate::pending::{BlockOrigin, PendingBlock, PendingBlocks};
use crate::pool::{PoolEntry, TxPool, priority_fee};
use crate::producer::{
    BlockContent, SharedTemplate, Template, TemplateCandidate, priority_fees, select_transactions,
};
use crate::proof_verifier::{ProofCheckId, ProofVerifier};
use crate::recent::RecentSet;
use crate::rules::ConsensusRules;
use crate::seal::Seal;
use crate::storage::{
    AccountRecord, AlertLevel, BlockStatus, ChainTip, StateRow, Storage, StoredHeader, WriteOp,
};
use crate::transaction::{
    Amount, Nonce, Transaction, TxBody, authorization_digest, size_bytes, tx_min_gas,
};
use crate::tx_placement::TxPlacement;
use crate::units::{Height, NetworkId, PeerId, ProtocolVersion, Work};
use crate::waiting::Waiting;

#[path = "fast_sync.rs"]
pub(crate) mod fast_sync;
#[path = "interval_sync.rs"]
mod interval_sync;

use interval_sync::IntervalSync;
pub use interval_sync::MAX_INTERVAL_BLOCKS;

pub use fast_sync::{
    ExtendProvenChainError, PROOF_REQUEST_TIMEOUT_SECS, PROVEN_RANGES_ASK_INTERVAL_SECS, ProvenTip,
};
use fast_sync::{Extension, ListingOrigin, ProvenRangesRequest};

/// Heights below `tip - FIRST_SEEN_RETENTION` leave `first_seen_at_height` (design §5.2:
/// "heights near the tip").
const FIRST_SEEN_RETENTION: u64 = 64;

/// Most block candidates a producer remembers on one tip, the oldest forgotten first. Each
/// template rebuild makes a new candidate, since the timestamp is part of the block hash; a seal
/// for a forgotten one is ignored.
pub const MAX_REMEMBERED_CANDIDATES: usize = 16;

/// Why the node closed a connection (design §4.8).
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
    /// A header failing its target.
    InvalidProofOfWork,
    /// A header carrying a target other than the one the difficulty rule prescribes.
    WrongTarget,
    /// A header carrying a base price other than the one computed from its parent.
    WrongBasePrice,
    /// A header whose timestamp is not after its parent's.
    TimestampNotAfterParent,
    /// The announced transaction list does not match the header's commitment.
    CommitmentMismatch,
    /// A transaction ID twice in a block's list.
    DuplicateTxId,
    /// More transactions than `max_txs_per_block`.
    TooManyTxs {
        count: usize,
    },
    /// A transaction no block can ever include (design §4.4 step 2): another signature scheme,
    /// a new definition, an amount that is not positive, or more gas than `gas_max` in every
    /// state.
    NeverIncludableTx,
    /// No locator entry on our chain, genesis included: another network (design §3.3).
    UnknownLocator,
    /// No `Headers` or `BlockTxIds` reply within `request_timeout_secs` of the request
    /// (design §3.7).
    SyncRequestTimedOut,
    /// A `ProvenRanges` reply the node asked for that does not hold: its ranges, records or
    /// proof are not those of the node's own blocks (design §8.5 step 6).
    InvalidProvenRanges(ExtendProvenChainError),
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

/// What the transport must do (design §2: what a node sends; §4.8: penalties; §6.5: block production).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Send {
        peer: PeerId,
        message: Message,
    },
    /// Close the connection; the node forgot the peer already.
    Disconnect {
        peer: PeerId,
        reason: DisconnectReason,
    },
    /// Close the connection and refuse `ip` until `until` (seconds since the Unix epoch).
    Ban {
        peer: PeerId,
        ip: IpAddr,
        until: u64,
    },
    /// The producer's template changed; a new one was sent to the miner peers as a block
    /// candidate. `None` when block production stops.
    Template(Option<Template>),
    TipChanged(ChainTip),
    /// A miner's block candidates changed: these are all it may seal now, one per peer, in
    /// peer-ID order. Empty when the tip changed.
    BlockCandidates(Vec<(PeerId, BlockHeader)>),
    /// Call [`Node::delayed_tx_requests_due`] with `batch` once `delay_millis` have passed.
    /// The node's clock counts whole seconds, so the transport keeps this time.
    DelayTxRequests {
        batch: u64,
        delay_millis: u64,
    },
    /// Find out whether `proof` verifies with the public output `output`, under the node's
    /// verifier ([`Node::proof_verifier`]), and tell the node ([`Node::proof_verified`]).
    /// Verifying is the one step of taking a listing that reads nothing of the node, and the
    /// slowest, so the node does not do it while it handles an event (design §8.5).
    VerifyProof {
        check: ProofCheckId,
        proof: ProofBytes,
        output: ProofOutput,
    },
}

/// Counters the design asks for or that tests read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeMetrics {
    pub signatures_verified: u64,
    /// Offered transactions whose authorization was judged invalid, whether a peer sent them
    /// or the node's own user submitted them.
    pub invalid_signatures: u64,
    /// Blocks that failed stateless validation.
    pub invalid_blocks: u64,
    /// Blocks that failed state validation, descendants not counted.
    pub state_invalid_blocks: u64,
    pub txs_pooled: u64,
    pub txs_waiting: u64,
    pub txs_refused: u64,
    /// Tip changes that disconnected at least one block.
    pub reorgs: u64,
    /// Blocks that passed state validation and joined the current chain, a block again each
    /// time it joins.
    pub blocks_connected: u64,
    /// Blocks reverted off the current chain.
    pub blocks_disconnected: u64,
    /// Transactions of the blocks counted in `blocks_connected`.
    pub txs_connected: u64,
    /// Transactions of the blocks counted in `blocks_disconnected`.
    pub txs_disconnected: u64,
    /// Bytes of the transactions held for pending blocks alone, as encoded: a level, not a
    /// count.
    pub held_bytes: u64,
    /// Times fork choice looked at every stored block. It does so only in the first fork
    /// choice after a start: once to begin with, and once more for each block that fails state
    /// validation in it.
    pub stored_block_scans: u64,
}

/// Why a transaction is in neither the pool nor the waiting cache (design §4.4 steps 4 and
/// 5). Never a violation: the peer may be on another tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The nonce is below the account's: used on this chain.
    Expired,
    /// The nonce is above the account's. An account has a single live transaction, the one
    /// with its next nonce; its wallet sends the following one after that one is included.
    NonceAhead,
    /// Its gas at the tip's state is above `gas_max`.
    GasAboveMax,
    BalanceNotCovered,
    /// The pool is full and the transaction would not pay more than its lowest-paying one.
    PoolFull,
    /// The pool holds a transaction of this sender, and this one does not have both `price`
    /// and `priority` higher by the replacement margin.
    MarginNotMet,
    /// A verified transaction that is not the pool's had no room left in `waiting`.
    WaitingFull,
}

/// Where a verified transaction ended up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Valid on the tip's state: a candidate for the next block.
    Pool,
    /// Not in the pool, but may be valid in another block or on another branch.
    Waiting,
    Refused(Refusal),
}

/// What became of a transaction handed to the node locally ([`Node::submit_transaction`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    Placed(Placement),
    /// Already in a block of the current chain.
    AlreadyIncluded,
    /// The authorization is not valid under the sender's definition: the key is not the
    /// account's, or the signature does not verify.
    InvalidSignature,
    /// No block can ever include it (design §4.4 step 2).
    NeverIncludable,
}

/// Why a transaction offered to the node went no further than the checks before placement
/// (design §4.4 steps 2 to 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NotAdmitted {
    /// No block can ever include it (step 2).
    NeverIncludable,
    /// It fails a check on the tip's state or misses the replacement margin (step 4).
    Refused(Refusal),
    /// Its authorization is not valid (step 5).
    InvalidSignature,
}

/// Why a header reported by the miner was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnBlockError {
    /// The node has no template: it is not a producer, or is syncing.
    NoTemplate,
    /// The header is not a block candidate this producer announced on the current tip.
    NotTheTemplate,
    ProofOfWorkNotMet,
    /// The block did not join the chain: its state validation failed, which a template built
    /// from the pool rules out.
    NotConnected,
    /// A transaction of the candidate is no longer held anywhere: it left the pool, by
    /// replacement or age, after the candidate was built. The block cannot be stored.
    TransactionGone,
}

/// The block candidate of a reward address ([`Node::candidate_for`]): what the caller mines,
/// and what it is told about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressCandidate {
    /// The hash of `header`: what a proof of work for the candidate commits to.
    pub block_hash: BlockHash,
    /// The candidate's header: its parent is the tip, its reward address the caller's.
    pub header: BlockHeader,
    /// The height of the candidate's block.
    pub height: Height,
    /// What the block credits the reward address when it is applied (design §6.4): the block
    /// reward and the priority fees of its transactions.
    pub credit: u128,
    /// The hash of the oldest candidate remembered, which this call made the node forget: the
    /// cap on remembered candidates was reached, which no honest use does, so the caller logs
    /// a warning. `None` if nothing was forgotten.
    pub forgotten: Option<BlockHash>,
}

/// Why a reward address gets no candidate ([`Node::candidate_for`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateRefusal {
    /// The node has no block to offer: it is not a producer, is syncing, or block production
    /// is stopped, as while a block on the tip would be stamped further ahead of the clock
    /// than nodes accept.
    NoTemplate,
    /// The block reward and the priority fees of the template's transactions pass
    /// `u128::MAX` together: applying a block of the template would fail (design §4.2).
    IncomeOverflows,
}

/// Why a header does not pass the checks that need its parent ([`Node::check_header`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderRefusal {
    /// A protocol violation: the reason to disconnect the peer that sent the header.
    Violation(DisconnectReason),
    /// The difficulty rule reads an ancestor of the header that this node holds neither stored
    /// nor pending, so the target the header must carry is unknown. Not a fault of the peer's:
    /// the node forgot the ancestor.
    UnknownAncestor,
}

/// The outcome of handling a block (an announcement or a synced header with its ID list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockOutcome {
    /// Already stored, pending or known invalid.
    Known,
    /// The parent, or an ancestor the difficulty rule reads, is neither stored nor pending.
    UnknownParent,
    /// Failed a check; the peer was disconnected if the check was a protocol violation.
    Rejected,
    /// Stamped too far ahead of the local clock. Not a fault of the block or of the peer: the
    /// block is dropped unmarked, and is accepted when it comes again after its time.
    TooNew,
    /// A synced block that the peer's pending cap has no room for.
    PendingCapReached,
    /// Pending or stored.
    Accepted,
}

/// A block fails one of the stateless rules that read its transactions (design §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockRuleFailure {
    GasAboveLimit,
    PriceBelowBase,
    NonPositiveAmount,
    MissingTx,
}

/// How far an announced block was relayed (design §2.5 steps 6–7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Relay {
    /// Forwarded to pool peers on arrival: non-pool peers get it once it joins the chain.
    ForwardedToPoolPeers,
    /// Not forwarded on arrival: every peer gets it once it joins the chain.
    NotForwarded,
}

/// Where a transaction offered to the pool comes from.
#[derive(Clone, Copy, Debug)]
struct Offer {
    /// The peer it came from, which is not announced to.
    from: Option<PeerId>,
    /// Whether peers are told if it enters the pool. Not for a transaction that a reorg
    /// returns from a reverted block (propagation is one-shot) or one that was in the pool
    /// already. A transaction held with a reverted block that a peer announces is told like
    /// a new one (design §5.3 E10).
    announce: bool,
    /// Its `first_seen` if it enters the pool, and its `received` if it waits.
    seen: u64,
}

#[derive(Debug)]
struct ProducerState {
    template: Option<Template>,
    /// What the candidates of the last template emitted share, kept while block production is
    /// stopped too: a template on the same tip with the same transactions, as when production
    /// resumes, has the same content.
    last_shared: Option<Arc<SharedTemplate>>,
    /// When the last template was emitted.
    last_rebuild: u64,
    /// The pool changed; rebuild at the next allowed time.
    dirty: bool,
    /// The templates emitted on the current tip, oldest first, at most
    /// [`MAX_REMEMBERED_CANDIDATES`]: the block candidates a seal may come back for.
    announced: VecDeque<Template>,
    /// The candidates made for reward addresses on the current tip ([`Node::candidate_for`]),
    /// each a header of a shared template this producer emitted on it.
    candidates: CandidateBook,
}

/// The node state machine. `S` is the storage, `R` holds the consensus rules the protocol
/// defers to.
pub struct Node<S, R> {
    config: NodeConfig,
    storage: S,
    rules: R,
    chain: ChainIndex,
    executor: Executor,
    pool: TxPool,
    waiting: Waiting,
    pending: PendingBlocks,
    first_seen_at_height: HashMap<Height, BlockHash>,
    /// Blocks that failed stateless validation (design §5.2).
    invalid_blocks: RecentSet<BlockHash>,
    invalid_signatures: RecentSet<(TxHash, AuthorizationDigest)>,
    /// Announced blocks not yet relayed to everyone (design §2.5 steps 6–7).
    relay: HashMap<BlockHash, Relay>,
    /// Blocks announced to at least one peer, so that a tip reached by sync is announced once
    /// the node is caught up (design §3.6) and never twice.
    announced: RecentSet<BlockHash>,
    in_flight: HashMap<TxHash, InFlightRequest>,
    /// Transactions inbound peers announced that the node may not ask them for yet, with
    /// those announcers, first announcer first (design §2.2 step 3).
    delayed_requests: HashMap<TxHash, Vec<PeerId>>,
    /// The transactions of `delayed_requests` by the [`Action::DelayTxRequests`] that ends
    /// their delay. Each is in one batch.
    delayed_batches: HashMap<u64, Vec<TxHash>>,
    next_delayed_batch: u64,
    peers: HashMap<PeerId, Peer>,
    /// IP → `banned_at` (design §5.1, `bans`).
    bans: HashMap<IpAddr, u64>,
    /// Transactions of blocks disconnected since the last tip change (design §5.2).
    returning: Vec<TxHash>,
    /// Accounts changed by blocks applied or reverted since the last tip change (design §5.2).
    touched: BTreeSet<Address>,
    /// Whether a block was undone since the last tip change: the gas of any pool transaction
    /// may have risen, so the whole pool is checked again (design §5.3 E6).
    undone_since_tip_change: bool,
    producer: Option<ProducerState>,
    /// Whether the tip is known to be the best stored block (design §4.5 step 10). It is
    /// after every fork choice; it is not at a start, since a stop between storing a block and
    /// connecting it leaves a better block behind.
    tip_is_best_stored_block: bool,
    /// Whether the tip was the best stored block when the node started, found by one search
    /// then. It was not if a stop landed between storing a block and connecting it; fork
    /// choice does not read this, and searches in its first run either way.
    tip_was_best_stored_block_at_start: bool,
    metrics: NodeMetrics,
    actions: Vec<Action>,
    /// For each peer, the index in `actions` of the last message queued to its control
    /// connection since the actions were last drained: an announcement or a request of
    /// transactions joins it when it is of the same kind ([`Self::send`]).
    last_control_send: HashMap<PeerId, usize>,
    /// The verifier of the network's proof format (design §8.8); `None` for a node that was
    /// given none, which accepts no proof.
    proof_verifier: Option<Arc<dyn ProofVerifier + Send + Sync>>,
    /// Where the node's proven chain ends (design §8.4).
    proven_tip: ProvenTip,
    /// How many times `proven_tip` was set since the node started. What the node derived of
    /// a listing while this had one value holds only while it still has it: the listing was
    /// folded onto the proven chain as it was then.
    num_proven_tip_changes: u64,
    /// How many proofs the node asked to have verified since it started: the next one's name.
    num_proof_checks: u64,
    /// The listings over blocks the node holds whose proofs are being verified, each with
    /// who gave it (design §8.5): at most one from a peer, since the node asks for no ranges
    /// while one waits here.
    extensions_awaiting_verdict: HashMap<ProofCheckId, (Extension, ListingOrigin)>,
    /// The request for proven ranges a peer has not answered yet (design §8.5): one at a
    /// time.
    proven_ranges_request: Option<ProvenRangesRequest>,
    /// When each peer was last asked for proven ranges, in seconds since the Unix epoch.
    proven_ranges_asked_at: HashMap<PeerId, u64>,
    /// When a peer at each address was last asked for proven ranges, for the addresses asked
    /// within the last [`PROVEN_RANGES_ASK_INTERVAL_SECS`]. It outlives the peer, so that one
    /// that reconnects is not asked sooner than one that stayed.
    proven_ranges_asked_at_ip: HashMap<IpAddr, u64>,
    /// The peers that let a request for proven ranges pass its deadline and have not answered
    /// since. None is asked again until its answer comes: a reply names no request, so the
    /// answer to a second request could not be told from the late answer to the first.
    proven_ranges_unanswered: HashSet<PeerId>,
    /// The interval the node is syncing from proofs, if it is (design §8.5): one at a time.
    interval_sync: Option<IntervalSync>,
    /// The range end up to which the node has replaced the signatures its proven chain covers
    /// since it started, and its height (design §8.7); genesis at a start.
    replaced_signatures_to: (BlockHash, Height),
}

impl<S: Storage, R: ConsensusRules> Node<S, R> {
    /// Starts a node from `storage`, rebuilding every cache (design §5.3 E9), or writes genesis
    /// and the genesis accounts on an empty storage (design §6.6). `now` is seconds since the
    /// Unix epoch.
    ///
    /// # Panics
    ///
    /// If `config` fails [`NodeConfig::validate`].
    pub fn new(config: NodeConfig, mut storage: S, rules: R, now: u64) -> Self {
        config.validate().expect("invalid node config");
        let chain = match ChainIndex::from_storage(&storage) {
            Some(chain) => chain,
            None => {
                let chain = ChainIndex::new(config.genesis);
                let tip = chain.tip();
                let mut ops = vec![
                    WriteOp::PutBlock {
                        block_hash: tip.hash,
                        stored: StoredHeader {
                            header: config.genesis,
                            height: Height::GENESIS,
                            total_work: tip.total_work,
                            status: BlockStatus::Stored,
                        },
                        seal: None,
                        tx_ids: vec![],
                    },
                    WriteOp::ConnectTip { tip },
                ];
                ops.extend(config.genesis_accounts.iter().map(|(address, balance)| {
                    WriteOp::PutStateRow(StateRow::Account(
                        *address,
                        AccountRecord {
                            balance: Amount(*balance),
                            nonce: Nonce(0),
                            alert_level: AlertLevel::None,
                            alert_raised_at: 0,
                        },
                    ))
                }));
                storage.write(ops);
                chain
            }
        };
        let producer = config.producer.map(|producer_config| ProducerState {
            template: None,
            last_shared: None,
            last_rebuild: 0,
            dirty: false,
            announced: VecDeque::new(),
            candidates: CandidateBook::new(producer_config.candidate_cap),
        });
        let bans = storage
            .bans()
            .into_iter()
            .filter(|(_, banned_at)| Self::ban_end(&config, *banned_at) > now)
            .collect();
        let proven_tip = ProvenTip::from_storage(&storage, &chain);
        let genesis = (chain.genesis_hash(), Height::GENESIS);
        let start_tip = chain.tip().hash;
        let tip_was_best_stored_block_at_start = chain.best_block(Some(start_tip)) == start_tip;
        let mut node = Self {
            executor: Executor::new(config.account_cache_size),
            pool: TxPool::new(config.pool_limits),
            waiting: Waiting::new(config.waiting_limits),
            invalid_blocks: RecentSet::new(config.invalid_cache_size),
            invalid_signatures: RecentSet::new(config.invalid_cache_size),
            config,
            storage,
            rules,
            chain,
            pending: PendingBlocks::new(),
            first_seen_at_height: HashMap::new(),
            relay: HashMap::new(),
            announced: RecentSet::new(FIRST_SEEN_RETENTION as usize),
            in_flight: HashMap::new(),
            delayed_requests: HashMap::new(),
            delayed_batches: HashMap::new(),
            next_delayed_batch: 0,
            peers: HashMap::new(),
            bans,
            returning: Vec::new(),
            touched: BTreeSet::new(),
            undone_since_tip_change: false,
            producer,
            tip_is_best_stored_block: false,
            tip_was_best_stored_block_at_start,
            metrics: NodeMetrics::default(),
            actions: Vec::new(),
            last_control_send: HashMap::new(),
            proof_verifier: None,
            proven_tip,
            num_proven_tip_changes: 0,
            num_proof_checks: 0,
            extensions_awaiting_verdict: HashMap::new(),
            proven_ranges_request: None,
            proven_ranges_asked_at: HashMap::new(),
            proven_ranges_asked_at_ip: HashMap::new(),
            proven_ranges_unanswered: HashSet::new(),
            interval_sync: None,
            replaced_signatures_to: genesis,
        };
        // The pool: its members are checked against the state again; no authorization is
        // verified.
        let mut members = node.storage.pool_members();
        members.sort();
        for (tx_id, first_seen) in members {
            let Some(transaction) = node.storage.tx(tx_id) else {
                node.storage
                    .write(vec![WriteOp::DeletePoolMember { tx_id }]);
                continue;
            };
            // The membership stays until the transaction is placed, so that its rows change in
            // one write whatever the outcome, and a crash in between leaves it a member.
            let placement = node.place(
                transaction,
                Offer {
                    from: None,
                    announce: false,
                    seen: first_seen,
                },
                now,
            );
            // Back in the pool: entering it wrote the membership again. Otherwise (refused, or
            // waiting in memory) the membership goes, and the row with it unless a stored block
            // includes it, so that every row of `txs` stays in the pool or in a stored block
            // (design §5.1). No pending block exists yet.
            if placement != Placement::Pool {
                let mut ops = vec![WriteOp::DeletePoolMember { tx_id }];
                if node.storage.blocks_including(tx_id).is_empty() {
                    ops.push(WriteOp::DeleteTx { tx_id });
                }
                node.storage.write(ops);
            }
        }
        // Nothing to clean up: the transactions held only for pending blocks were in memory,
        // and went with them.
        node.tip_changed(true, now);
        node
    }

    pub const fn config(&self) -> &NodeConfig {
        &self.config
    }

    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Gives the storage back, e.g. to restart a node on it (design §5.3 E9).
    pub fn into_storage(self) -> S {
        self.storage
    }

    pub const fn chain(&self) -> &ChainIndex {
        &self.chain
    }

    pub const fn pool(&self) -> &TxPool {
        &self.pool
    }

    pub const fn waiting(&self) -> &Waiting {
        &self.waiting
    }

    pub const fn pending(&self) -> &PendingBlocks {
        &self.pending
    }

    pub fn metrics(&self) -> NodeMetrics {
        NodeMetrics {
            held_bytes: self.pending.held_bytes() as u64,
            ..self.metrics
        }
    }

    pub fn tip(&self) -> ChainTip {
        self.chain.tip()
    }

    /// The account's record at the tip (design §4.2, `view`).
    pub fn account(&self, address: Address) -> AccountRecord {
        self.executor.view(&self.storage, address)
    }

    /// Whether the tip is the best block the node stores (design §4.5 step 10), so that its
    /// state is the latest the node can show. It is after every fork choice. After a start it
    /// is too, unless a stop landed between storing a block and connecting it: then it is not
    /// until the first fork choice, which the next stored block starts.
    pub const fn tip_is_best_stored_block(&self) -> bool {
        self.tip_is_best_stored_block || self.tip_was_best_stored_block_at_start
    }

    /// Where the node holds `tx_id`: in a block of the current chain, with its position there;
    /// else in the pool or the waiting cache; else nowhere it can tell.
    pub fn tx_placement(&self, tx_id: TxHash) -> TxPlacement {
        for block_hash in self.storage.blocks_including(tx_id) {
            if !self.chain.is_on_main_chain(block_hash) {
                continue;
            }
            let (Some(stored), Some(tx_ids)) = (
                self.chain.get(block_hash),
                self.storage.block_txs(block_hash),
            ) else {
                continue;
            };
            if let Some(position) = tx_ids.iter().position(|listed| *listed == tx_id) {
                return TxPlacement::Included {
                    block_hash,
                    height: stored.height,
                    position,
                };
            }
        }
        if self.pool.contains(tx_id) {
            return TxPlacement::Pool {
                price_below_base: self.pool.eligible_priority_fee(tx_id).is_none(),
            };
        }
        if self.waiting.contains(tx_id) {
            return TxPlacement::Waiting;
        }
        TxPlacement::Unknown
    }

    pub fn peer(&self, peer: PeerId) -> Option<&Peer> {
        self.peers.get(&peer)
    }

    pub fn num_peers(&self) -> usize {
        self.peers.len()
    }

    /// The current template, if the node is producing blocks.
    pub fn template(&self) -> Option<&Template> {
        self.producer
            .as_ref()
            .and_then(|producer| producer.template.as_ref())
    }

    /// Whether `ip` is banned at `now` (design §4.8).
    pub fn is_banned(&self, ip: IpAddr, now: u64) -> bool {
        self.bans
            .get(&ip)
            .is_some_and(|banned_at| Self::ban_end(&self.config, *banned_at) > now)
    }

    /// The bans that last beyond `now`, sorted by IP, each with the time it ends at, in
    /// seconds since the Unix epoch and exclusive: the IP is banned at every time before it.
    /// After a start these are the bans loaded from storage (design §5.3 E9 step 4), which
    /// whoever dials and accepts connections for the node has to be told, since
    /// [`Action::Ban`] is emitted only when a ban is made.
    pub fn active_bans(&self, now: u64) -> Vec<(IpAddr, u64)> {
        let mut active_bans: Vec<(IpAddr, u64)> = self
            .bans
            .iter()
            .map(|(ip, banned_at)| (*ip, Self::ban_end(&self.config, *banned_at)))
            .filter(|(_, ban_end)| *ban_end > now)
            .collect();
        active_bans.sort();
        active_bans
    }

    /// The first second at which a ban made at `banned_at` no longer holds: the one rule for
    /// when a ban ends, for the bans loaded at a start and for those made since.
    const fn ban_end(config: &NodeConfig, banned_at: u64) -> u64 {
        banned_at.saturating_add(config.ban_duration_secs)
    }

    /// Whether no peer is mid-sync (design §3.7): the node produces blocks only then.
    pub fn is_synced(&self) -> bool {
        self.interval_sync.is_none() && self.peers.values().all(|peer| !peer.is_syncing())
    }

    /// Takes the actions emitted since the last call, in order.
    pub fn drain_actions(&mut self) -> Vec<Action> {
        self.last_control_send.clear();
        std::mem::take(&mut self.actions)
    }

    // ---------------------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------------------

    /// The connection to a new peer is up: send our `Handshake` (design §2.1).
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
                relay_txs: self.config.relay_txs,
                seals_candidates: self.config.seals_candidates,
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
            Message::TxAnnounce(tx_ids) => self.on_tx_announce(peer, &tx_ids, now),
            Message::GetTxs(tx_ids) => self.on_get_txs(peer, &tx_ids),
            Message::Txs(reply) => self.on_txs(peer, reply, now),
            Message::BlockAnnounce(block) => {
                self.known(peer, block.hash().0);
                self.on_block(peer, block, BlockOrigin::Announce, now);
            }
            Message::GetHeaders(request) => self.on_get_headers(peer, &request, now),
            Message::Headers(headers) => self.on_headers(peer, headers, now),
            Message::GetBlockTxIds(block_hashes) => self.on_get_block_tx_ids(peer, &block_hashes),
            Message::BlockTxIds(reply) => self.on_block_tx_ids(peer, reply, now),
            Message::Candidate(header) => self.on_candidate(peer, header, now),
            Message::CandidateSeal(candidate_seal) => {
                self.on_candidate_seal(peer, candidate_seal, now);
            }
            Message::GetBodies(tx_ids) => self.on_get_bodies(peer, &tx_ids),
            Message::Bodies(reply) => self.on_bodies(peer, reply, now),
            Message::GetProvenRanges(after) => self.on_get_proven_ranges(peer, after),
            Message::ProvenRanges(reply) => self.on_proven_ranges(peer, reply, now),
        }
        self.forget_past_held_cap(now);
    }

    /// The clock: request timeouts, forgetting pending blocks, the pool's and the waiting
    /// cache's time limits, template refresh.
    pub fn tick(&mut self, now: u64) {
        // A peer that owes a sync reply keeps the node from producing blocks (design §3.7), so it is
        // given up on, in the order of the peer IDs.
        let mut overdue_peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, state)| state.is_sync_reply_overdue(now))
            .map(|(peer, _)| *peer)
            .collect();
        overdue_peers.sort();
        for peer in overdue_peers {
            self.disconnect(peer, DisconnectReason::SyncRequestTimedOut, now);
        }

        let timed_out: Vec<TxHash> = self
            .in_flight
            .iter()
            .filter(|(_, request)| request.deadline <= now)
            .map(|(tx_id, _)| *tx_id)
            .collect();
        for tx_id in timed_out {
            self.retry_from_fallback(tx_id, now);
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
        // After the timeouts above, which may just have given a request up, and after the
        // blocks too old to ask for are gone.
        self.ask_announcers_again(now);

        // A sync can wait with no request in flight: for the peer's backlog to drain, which
        // counts the pending blocks it announced. Those end without an event that names the
        // sync (they are forgotten above, or another peer completes them), so the sync is
        // looked at again here. Whatever it then asks for has a deadline.
        let mut syncing_peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, state)| state.is_syncing())
            .map(|(peer, _)| *peer)
            .collect();
        syncing_peers.sort();
        for peer in syncing_peers {
            self.schedule_sync(peer, now);
        }

        if self.age_out(now) {
            self.template_may_change(now);
        }
        self.interval_sync_tick(now);
        self.proven_ranges_tick(now);
        self.replace_signatures_tick();

        if let Some(producer) = &self.producer
            && let Some(producer_config) = self.config.producer
            && now.saturating_sub(producer.last_rebuild) >= producer_config.rebuild_interval_secs
            && (producer.dirty || producer.template.is_some())
        {
            self.rebuild_template(now, true);
        }
        // Last: aging the pool can move transactions a pending block lists into `held`.
        self.forget_past_held_cap(now);
    }

    /// A transaction handed to the node locally (a wallet's entry point, a test): verified and
    /// placed like one fetched from a peer, and announced if it enters the pool.
    pub fn submit_transaction(&mut self, transaction: Transaction, now: u64) -> SubmitOutcome {
        self.submit(transaction, true, now)
    }

    /// [`Self::submit_transaction`] for an originator that chooses who hears of the
    /// transaction first: if it is in the pool after the call, it is announced to `peer` alone
    /// (when `peer` is a connected pool peer), also if `peer` was told before. The other peers
    /// learn it from `peer`. Calling it again repeats the announcement.
    pub fn submit_transaction_to(
        &mut self,
        transaction: Transaction,
        peer: PeerId,
        now: u64,
    ) -> SubmitOutcome {
        let tx_id = transaction.tx_hash();
        let outcome = self.submit(transaction, false, now);
        if outcome == SubmitOutcome::Placed(Placement::Pool)
            && self
                .peers
                .get(&peer)
                .is_some_and(|peer| peer.is_pool_peer())
        {
            self.send(peer, Message::TxAnnounce(vec![tx_id]));
        }
        outcome
    }

    /// The connected peers that keep a pool, in ID order.
    pub fn pool_peer_ids(&self) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.is_pool_peer())
            .map(|(id, _)| *id)
            .collect();
        peers.sort();
        peers
    }

    fn submit(&mut self, transaction: Transaction, announce: bool, now: u64) -> SubmitOutcome {
        let outcome = self.admit_submitted(transaction, announce, now);
        self.forget_past_held_cap(now);
        outcome
    }

    fn admit_submitted(
        &mut self,
        transaction: Transaction,
        announce: bool,
        now: u64,
    ) -> SubmitOutcome {
        let tx_id = transaction.tx_hash();
        if self.pool.contains(tx_id) {
            return SubmitOutcome::Placed(Placement::Pool);
        }
        if self.waiting.contains(tx_id) {
            return SubmitOutcome::Placed(Placement::Waiting);
        }
        let offer = Offer {
            from: None,
            announce,
            seen: now,
        };
        // A copy held on a proof alone, outside the current chain, is replaced by this one if
        // its signature verifies, below (design §8.7): its own bytes may verify nothing.
        if self.is_stored_or_held(tx_id) {
            if self.is_included(tx_id) {
                return SubmitOutcome::AlreadyIncluded;
            }
            // Held with its authorization: placed as held. Held on a proof alone, which keeps
            // the body only (design §8.7): this copy replaces it below if its signature verifies.
            // Not in the pool (checked above) nor in a block of the current chain.
            if let Some(held) = self.held_only(tx_id) {
                return SubmitOutcome::Placed(self.place(held, offer, now));
            }
        }
        self.in_flight.remove(&tx_id);
        match self.check_offered_tx(&transaction) {
            Err(NotAdmitted::NeverIncludable) => SubmitOutcome::NeverIncludable,
            Err(NotAdmitted::Refused(refusal)) => {
                SubmitOutcome::Placed(Placement::Refused(refusal))
            }
            Err(NotAdmitted::InvalidSignature) => SubmitOutcome::InvalidSignature,
            Ok(()) => SubmitOutcome::Placed(self.accept_verified(transaction, offer, now)),
        }
    }

    /// Announces a transaction of this node's pool again, to every pool peer, whether or not
    /// they were told before. For the transaction's originator (a wallet) when it is not
    /// included after a while: a peer that holds it ignores the announcement, one that lost it
    /// fetches it again. Returns whether the transaction is in the pool.
    pub fn rebroadcast_transaction(&mut self, tx_id: TxHash) -> bool {
        if !self.pool.contains(tx_id) {
            return false;
        }
        for peer in self.pool_peer_ids() {
            self.send(peer, Message::TxAnnounce(vec![tx_id]));
        }
        true
    }

    /// `seal` seals `header`, a block candidate this producer announced on the current tip
    /// (design §6.5, "own block found"): the local entry of what a miner peer's `CandidateSeal`
    /// does.
    pub fn own_block_found(
        &mut self,
        header: BlockHeader,
        seal: Seal,
        now: u64,
    ) -> Result<BlockHash, OwnBlockError> {
        if self.template().is_none() {
            return Err(OwnBlockError::NoTemplate);
        }
        let block_hash = header.hash();
        let template = self
            .announced_candidate(block_hash)
            .ok_or(OwnBlockError::NotTheTemplate)?;
        if seal
            .check(&block_hash, self.rules.chain_id(), header.difficulty_target)
            .is_err()
        {
            return Err(OwnBlockError::ProofOfWorkNotMet);
        }
        self.store_own_block(template, seal, now)
    }

    /// The block candidate that pays `reward_address`, for a caller that mines it (design
    /// §6.8); `now` is in seconds since the Unix epoch. It is a header of the producer's
    /// template for that address, so it costs one header hash: no transaction is chosen or
    /// executed for it.
    ///
    /// While a tip stands, an address is answered with the candidate it was answered with
    /// before, timestamp included, unless one of two things happened. At least the refresh
    /// time ([`crate::config::ProducerConfig::candidate_refresh`]) passed since that
    /// candidate was made and the template's transactions are no longer the candidate's; or
    /// a transaction of the candidate left the pool, evicted or replaced, so that its block
    /// might not be stored (design §6.5). The address then gets a new candidate, and the
    /// earlier ones stay remembered, since a proof of work may still come for them. The
    /// clock alone makes no new candidate. A new tip, or block production that stops,
    /// forgets every candidate.
    pub fn candidate_for(
        &mut self,
        reward_address: Address,
        now: u64,
    ) -> Result<AddressCandidate, CandidateRefusal> {
        // A sync may have started since the template was last rebuilt (design §3.7).
        if !self.is_synced() {
            return Err(CandidateRefusal::NoTemplate);
        }
        // A template that holds a transaction the pool lost is rebuilt before a candidate
        // is made of it, without waiting for the next tick.
        if self
            .producer_template()
            .is_some_and(|shared| self.holds_a_transaction_the_pool_lost(shared))
        {
            self.rebuild_template(now, false);
        }
        let (Some(producer_config), Some(shared)) =
            (self.config.producer, self.producer_template().cloned())
        else {
            return Err(CandidateRefusal::NoTemplate);
        };
        let producer = self
            .producer
            .as_ref()
            .expect("a node with a template is a producer");
        let refresh_secs = producer_config.candidate_refresh.get();
        let standing = producer
            .candidates
            .latest_of(reward_address)
            .filter(|latest| {
                // A local timer: a clock that went back counts as no time passed.
                let refresh_passed = now.saturating_sub(latest.made_at()) >= refresh_secs;
                (latest.template().tx_ids == shared.tx_ids || !refresh_passed)
                    && !self.holds_a_transaction_the_pool_lost(latest.template())
            })
            .cloned();
        if let Some(candidate) = standing {
            let credit = self.credit_of(&candidate)?;
            return Ok(Self::address_candidate_of(&candidate, credit, None));
        }
        // As for a template: a block stamped further ahead of the clock than nodes accept
        // is not built yet (design §6.3). The template was in the bound when it was built,
        // so this refuses only a clock that went back.
        let timestamp = self.next_block_timestamp(now);
        if timestamp > now.saturating_add(self.config.max_future_timestamp_secs) {
            return Err(CandidateRefusal::NoTemplate);
        }
        let candidate = Candidate::new(shared, reward_address, timestamp, now);
        // Before the candidate is remembered: a refusal changes nothing.
        let credit = self.credit_of(&candidate)?;
        let producer = self.producer.as_mut().expect("checked above");
        let insertion = producer.candidates.insert(candidate.clone());
        Ok(Self::address_candidate_of(
            &candidate,
            credit,
            insertion.forgotten,
        ))
    }

    /// What the block of `candidate` credits its reward address (design §6.4).
    fn credit_of(&self, candidate: &Candidate) -> Result<u128, CandidateRefusal> {
        candidate
            .template()
            .content
            .priority_fees
            .and_then(|priority_fees| {
                priority_fees.checked_add(self.rules.block_reward(candidate.header()))
            })
            .ok_or(CandidateRefusal::IncomeOverflows)
    }

    fn address_candidate_of(
        candidate: &Candidate,
        credit: u128,
        forgotten: Option<BlockHash>,
    ) -> AddressCandidate {
        AddressCandidate {
            block_hash: candidate.block_hash(),
            header: *candidate.header(),
            height: candidate.template().height,
            credit,
            forgotten,
        }
    }

    /// What the candidates of the producer's template share; `None` while the node has no
    /// template: it is not a producer, is syncing, or block production is stopped.
    fn producer_template(&self) -> Option<&Arc<SharedTemplate>> {
        let producer = self.producer.as_ref()?;
        producer.template.as_ref()?;
        Some(
            producer
                .last_shared
                .as_ref()
                .expect("a producer with a template keeps the shared part it was made from"),
        )
    }

    /// Whether a transaction of `template` is no longer in the pool: it was evicted or
    /// replaced since the template was built.
    fn holds_a_transaction_the_pool_lost(&self, template: &SharedTemplate) -> bool {
        template
            .tx_ids
            .iter()
            .any(|tx_id| !self.pool.contains(*tx_id))
    }

    /// The candidate whose block hash is `block_hash`, if this producer made it for a reward
    /// address on the current tip ([`Node::candidate_for`]) and still remembers it.
    pub fn address_candidate(&self, block_hash: BlockHash) -> Option<&Candidate> {
        self.producer.as_ref()?.candidates.get(block_hash)
    }

    /// The template of the block candidate `block_hash`, if this producer announced it on the
    /// current tip and still remembers it.
    fn announced_candidate(&self, block_hash: BlockHash) -> Option<Template> {
        let tip_hash = self.chain.tip().hash;
        self.producer
            .as_ref()?
            .announced
            .iter()
            .find(|template| {
                template.header.parent_hash == tip_hash && template.header.hash() == block_hash
            })
            .cloned()
    }

    /// Stores the block of `template`, a candidate on the current tip, with `seal`, which the
    /// caller checked, and makes it the tip.
    fn store_own_block(
        &mut self,
        template: Template,
        seal: Seal,
        now: u64,
    ) -> Result<BlockHash, OwnBlockError> {
        let header = template.header;
        let block_hash = header.hash();
        let tip = self.chain.tip();
        // A second seal of a block that is stored and did not become the tip: its state
        // validation failed, and another seal does not change that.
        if self.chain.contains(block_hash) {
            return Err(OwnBlockError::NotConnected);
        }
        // The candidate's transactions were in the pool when it was built; one may have left it
        // since (replaced, or aged out) and lost its row. It is written again from where the
        // node still holds it, in the same write as the block: a stored block's transactions
        // are in `txs` (design §5.1).
        let gone = template.tx_ids.iter().any(|tx_id| {
            !self.storage.has_tx(*tx_id)
                && !self.pending.holds(*tx_id)
                && !self.waiting.contains(*tx_id)
        });
        if gone {
            return Err(OwnBlockError::TransactionGone);
        }
        let mut ops = Vec::new();
        for tx_id in &template.tx_ids {
            if self.storage.has_tx(*tx_id) {
                continue;
            }
            if self.pending.holds(*tx_id) {
                let transaction = self.pending.unhold(*tx_id).expect("checked above");
                ops.push(WriteOp::PutTx { transaction });
            } else if let Some(transaction) = self.waiting.get(*tx_id) {
                ops.push(WriteOp::PutTx {
                    transaction: transaction.clone(),
                });
            }
        }
        let stored = StoredHeader {
            header,
            height: template.height,
            total_work: tip.total_work.plus(header.difficulty_target.work()),
            status: BlockStatus::Stored,
        };
        ops.push(WriteOp::PutBlock {
            block_hash,
            stored,
            seal: Some(Box::new(seal)),
            tx_ids: template.tx_ids,
        });
        self.storage.write(ops);
        self.chain.insert(block_hash, stored);
        self.first_seen_at_height
            .entry(template.height)
            .or_insert(block_hash);
        // We validated it ourselves: it goes to all peers once it is connected.
        self.relay.insert(block_hash, Relay::NotForwarded);
        self.activate_best_chain(block_hash, now);
        // A new tip drops expired pool transactions, which may move to `held`.
        self.forget_past_held_cap(now);
        if self.chain.is_on_main_chain(block_hash) {
            Ok(block_hash)
        } else {
            Err(OwnBlockError::NotConnected)
        }
    }

    /// A miner peer sealed a block candidate (design §6.5). A candidate this producer no longer
    /// remembers is ignored: the tip moved since, or the seal is late. The seal verifies
    /// itself, so it is taken from any peer.
    fn on_candidate_seal(&mut self, peer: PeerId, candidate_seal: CandidateSeal, now: u64) {
        let CandidateSeal { block_hash, seal } = candidate_seal;
        let Some(template) = self.announced_candidate(block_hash) else {
            return;
        };
        // The block hash does not cover the seal: a seal that fails says nothing about the
        // candidate, which another seal may still complete.
        if seal
            .check(
                &block_hash,
                self.rules.chain_id(),
                template.header.difficulty_target,
            )
            .is_err()
        {
            self.disconnect(peer, DisconnectReason::InvalidProofOfWork, now);
            return;
        }
        // A failure here is the node's own: its template did not pass state validation.
        let _ = self.store_own_block(template, *seal, now);
    }

    // ---------------------------------------------------------------------------------------
    // A miner's block candidates (design §6.5)
    // ---------------------------------------------------------------------------------------

    /// The block candidates this miner may seal: the newest of each peer that extends the tip,
    /// in peer-ID order.
    pub fn block_candidates(&self) -> Vec<(PeerId, BlockHeader)> {
        let mut candidates: Vec<(PeerId, BlockHeader)> = self
            .peers
            .iter()
            .filter_map(|(peer, state)| state.candidate.map(|header| (*peer, header)))
            .collect();
        candidates.sort_by_key(|(peer, _)| *peer);
        candidates
    }

    /// Sends `seal` for the block `block_hash` to `peer`, and to nobody else, if that is still
    /// the candidate the miner holds from it. Returns whether it was sent.
    pub fn submit_seal(&mut self, peer: PeerId, block_hash: BlockHash, seal: Seal) -> bool {
        let holds_candidate = self
            .peers
            .get(&peer)
            .and_then(|state| state.candidate)
            .is_some_and(|header| header.hash() == block_hash);
        if holds_candidate {
            self.send(
                peer,
                Message::CandidateSeal(CandidateSeal {
                    block_hash,
                    seal: Box::new(seal),
                }),
            );
        }
        holds_candidate
    }

    /// A producer's block candidate. Only a miner that is not syncing keeps it, and only if it
    /// extends the tip; one for another parent is a race with a block on its way, not a fault.
    /// The checks are a header's without its seal: the miner never sees the transactions.
    fn on_candidate(&mut self, peer: PeerId, header: BlockHeader, now: u64) {
        if !self.config.seals_candidates || !self.is_synced() {
            return;
        }
        let tip = self.chain.tip();
        if header.parent_hash != tip.hash {
            return;
        }
        let parent = *self.chain.get(tip.hash).expect("tip is stored");
        let header_check =
            self.check_header_without_seal(&header, &parent, &|hash| self.block_view(hash));
        match header_check {
            Ok(()) => {}
            Err(HeaderRefusal::Violation(reason)) => {
                self.disconnect(peer, reason, now);
                return;
            }
            // The tip's ancestors are all stored, so only a rule that reads further than
            // genesis gives no target here. A candidate that cannot be judged is not kept.
            Err(HeaderRefusal::UnknownAncestor) => return,
        }
        let state = self.peers.get_mut(&peer).expect("a handshaken peer");
        if state.candidate != Some(header) {
            state.candidate = Some(header);
            self.emit_candidates();
        }
    }

    fn emit_candidates(&mut self) {
        let candidates = self.block_candidates();
        self.actions.push(Action::BlockCandidates(candidates));
    }

    /// Sends the block candidate `header` to `peers`.
    fn send_candidate(&mut self, peers: Vec<PeerId>, header: BlockHeader) {
        for peer in peers {
            self.send(peer, Message::Candidate(header));
        }
    }

    /// Handshaken miner peers, in id order.
    fn miner_peers(&self) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.is_handshaken() && peer.seals_candidates)
            .map(|(id, _)| *id)
            .collect();
        peers.sort();
        peers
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
        state.relay_txs = Some(handshake.relay_txs);
        state.seals_candidates = handshake.seals_candidates;
        state.version = Some(agreed);
        state.claimed_tip = Some(handshake.tip);
        state.claimed_work = handshake.work;
        if handshake.work > self.chain.tip().total_work {
            self.start_sync_with(peer, now);
            // Mining stops while a sync is under way (design §3.7).
            self.rebuild_template(now, false);
        }
        if handshake.seals_candidates
            && let Some(template) = self.template()
        {
            let header = template.header;
            self.send_candidate(vec![peer], header);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Transactions (design §2.2–2.3, §4.3–4.4, §5.3 E1, E2, E7, E10)
    // ---------------------------------------------------------------------------------------

    /// Design §4.3. Any peer may announce transactions. An announcement carries transaction
    /// IDs and nothing else: this decides which ones to fetch, and offers to the pool one the
    /// node holds only with a reverted or pending block (design §5.3 E10). A transaction's
    /// data is validated when it arrives ([`Self::on_tx_received`]).
    ///
    /// What memory knows is asked first, so that an announcement of a transaction in the pool,
    /// in `waiting` or in flight reads no storage. A transaction none of them has costs one
    /// read, which says whether it is stored.
    ///
    /// A transaction to fetch is asked of an outbound peer at once, and of an inbound peer
    /// only `inbound_tx_request_delay_millis` after it announced (design §2.2 step 3). Any
    /// address can connect inbound and announce every transaction first; asked at once and
    /// silent, it would hold each one back by `request_timeout_secs`.
    fn on_tx_announce(&mut self, peer: PeerId, tx_ids: &[TxHash], now: u64) {
        let is_delayed = self.config.inbound_tx_request_delay_millis > 0
            && self
                .peers
                .get(&peer)
                .is_some_and(|state| state.direction == Direction::Inbound);
        self.handle_tx_announce(peer, tx_ids, is_delayed, now);
    }

    /// The delay of `batch` ended ([`Action::DelayTxRequests`]): each of its transactions is
    /// handled as if its inbound announcers, those still connected, announced it now, in the
    /// order they did. The first is asked unless the transaction arrived or was requested
    /// meanwhile, and the others are its fallbacks.
    pub fn delayed_tx_requests_due(&mut self, batch: u64, now: u64) {
        let Some(tx_ids) = self.delayed_batches.remove(&batch) else {
            return;
        };
        for tx_id in tx_ids {
            let Some(announcers) = self.delayed_requests.remove(&tx_id) else {
                continue;
            };
            for announcer in announcers {
                if self.peers.contains_key(&announcer) {
                    self.handle_tx_announce(announcer, &[tx_id], false, now);
                }
            }
        }
    }

    /// [`Self::on_tx_announce`]. With `is_delayed`, the transactions to fetch are not asked
    /// for: they wait in `delayed_requests`.
    fn handle_tx_announce(&mut self, peer: PeerId, tx_ids: &[TxHash], is_delayed: bool, now: u64) {
        let mut not_held_tx_ids = Vec::new();
        for tx_id in tx_ids {
            let tx_id = *tx_id;
            self.known(peer, tx_id.0);
            if let Some(announced_by) = self.pool.announced_by_mut(tx_id) {
                announced_by.insert(peer);
                continue;
            }
            if self.waiting.contains(tx_id) {
                continue;
            }
            if let Some(request) = self.in_flight.get_mut(&tx_id) {
                request.add_fallback(peer);
                continue;
            }
            if is_delayed && let Some(announcers) = self.delayed_requests.get_mut(&tx_id) {
                if !announcers.contains(&peer) {
                    announcers.push(peer);
                }
                continue;
            }
            if !self.is_stored_or_held(tx_id) {
                not_held_tx_ids.push(tx_id);
                continue;
            }
            // Held and not in the pool: in a block of the current chain, which leaves nothing
            // to do, or held only with a block that left the chain or for a pending block.
            // The data of such a transaction is here and its authorization was checked when it
            // was held, so it is offered to the pool as it is. Fetching it again would be
            // refused as already held, and it could never return to the pool from the network
            // (design §5.4: "the wallet sends them again in turn").
            let held_transaction = if let Some(held) = self.pending.held(tx_id) {
                Some(held.clone())
            } else if self.is_included(tx_id) {
                continue;
            } else {
                self.storage.tx(tx_id)
            };
            if let Some(held_transaction) = held_transaction {
                let offer = Offer {
                    from: Some(peer),
                    announce: true,
                    seen: now,
                };
                self.place(held_transaction, offer, now);
            } else if !self.pending.lists(tx_id) {
                // Held as its body alone, on a proof (design §8.7). Listed by no pending block
                // and in no block of the current chain, it counts as not held: a copy whose
                // signature verifies is fetched to replace it and be pooled
                // ([`Self::awaits_signature`]).
                not_held_tx_ids.push(tx_id);
            }
        }
        if is_delayed {
            self.delay_tx_requests(peer, not_held_tx_ids);
        } else {
            self.request_txs_not_held(peer, not_held_tx_ids, now);
        }
    }

    /// Holds the requests for `tx_ids`, which the inbound `peer` announced, in one batch, and
    /// has the transport end its delay. One whose request is held already stays in its batch:
    /// a peer that repeats its announcement does not put the request off.
    fn delay_tx_requests(&mut self, peer: PeerId, tx_ids: Vec<TxHash>) {
        let mut batch_tx_ids = Vec::new();
        for tx_id in tx_ids {
            match self.delayed_requests.entry(tx_id) {
                Entry::Occupied(mut delayed) => {
                    if !delayed.get().contains(&peer) {
                        delayed.get_mut().push(peer);
                    }
                }
                Entry::Vacant(vacant) => {
                    vacant.insert(vec![peer]);
                    batch_tx_ids.push(tx_id);
                }
            }
        }
        if batch_tx_ids.is_empty() {
            return;
        }
        let batch = self.next_delayed_batch;
        self.next_delayed_batch += 1;
        self.delayed_batches.insert(batch, batch_tx_ids);
        self.actions.push(Action::DelayTxRequests {
            batch,
            delay_millis: self.config.inbound_tx_request_delay_millis,
        });
    }

    /// Design §2.3: every verified transaction the node holds, from `txs`, from the pending
    /// blocks' `held` or from `waiting`.
    fn on_get_txs(&mut self, peer: PeerId, tx_ids: &[TxHash]) {
        let mut reply = TxsReply::default();
        for tx_id in tx_ids {
            // A transaction a proof authorized is not served: its signature was never verified
            // (design §2.3). Checked first, so such a body is never cloned.
            let served = match self.storage.proven_by(*tx_id) {
                Some(_) => None,
                None => self.held_tx(*tx_id),
            };
            match served {
                Some(transaction) => reply.txs.push(transaction),
                None => reply.not_found.push(*tx_id),
            }
        }
        self.send(peer, Message::Txs(reply));
    }

    /// Design §8.7, serving `GetBodies`: the body of every requested transaction the node
    /// holds, with or without its authorization, in `txs`, held for pending blocks, or in
    /// `waiting`. Any node serves bodies: a body is public, and the requester checks it by its
    /// hash.
    fn on_get_bodies(&mut self, peer: PeerId, tx_ids: &[TxHash]) {
        let mut reply = BodiesReply::default();
        for tx_id in tx_ids {
            match self.held_body(*tx_id) {
                Some(body) => reply.bodies.push(body),
                None => reply.not_found.push(*tx_id),
            }
        }
        self.send(peer, Message::Bodies(reply));
    }

    /// A transaction held as its body alone that no pending block lists and no block of the
    /// current chain includes: a copy of it whose signature verifies is still wanted, to
    /// replace that row and pool it (design §8.7).
    fn awaits_signature(&self, tx_id: TxHash) -> bool {
        self.storage.proven_by(tx_id).is_some()
            && !self.pending.lists(tx_id)
            && !self.is_included(tx_id)
    }

    fn on_txs(&mut self, peer: PeerId, reply: TxsReply, now: u64) {
        // If a transaction gets the peer banned or disconnected, its other requests move to
        // their fallbacks, and the rest of the reply no longer matches a request to this peer.
        for transaction in reply.txs {
            if self.on_interval_transaction(peer, &transaction, now) {
                continue;
            }
            self.on_tx_received(peer, transaction, now);
        }
        for tx_id in reply.not_found {
            self.on_interval_transaction_not_found(peer, tx_id, now);
            if self
                .in_flight
                .get(&tx_id)
                .is_some_and(|request| request.asked == peer)
            {
                self.retry_from_fallback(tx_id, now);
            }
        }
    }

    /// Design §4.4 steps 1–5, up to the authorization; the rest is [`Self::accept_verified`].
    fn on_tx_received(&mut self, peer: PeerId, transaction: Transaction, now: u64) {
        let tx_id = transaction.tx_hash();
        if !self
            .in_flight
            .get(&tx_id)
            .is_some_and(|request| request.asked == peer)
        {
            return;
        }
        self.known(peer, tx_id.0);
        if self.holds_usable_copy(tx_id) {
            self.in_flight.remove(&tx_id);
            return;
        }
        match self.check_offered_tx(&transaction) {
            // An honest node never forwards such a transaction.
            Err(NotAdmitted::NeverIncludable) => {
                self.in_flight.remove(&tx_id);
                self.disconnect(peer, DisconnectReason::NeverIncludableTx, now);
                return;
            }
            // A refusal is no violation, and nothing is cached.
            Err(NotAdmitted::Refused(_)) => {
                self.in_flight.remove(&tx_id);
                return;
            }
            // E2. The ban is this node's policy (design §4.8). Banning forgets the peer, which
            // moves its requests to their fallbacks. An invalid authorization is never held:
            // the ID covers the body alone, so it would stand in for the real transaction in
            // every block that lists the ID.
            Err(NotAdmitted::InvalidSignature) => {
                self.ban(peer, now);
                return;
            }
            Ok(()) => {}
        }
        self.in_flight.remove(&tx_id);
        let offer = Offer {
            from: Some(peer),
            announce: true,
            seen: now,
        };
        self.accept_verified(transaction, offer, now);
    }

    /// The stateless limits a transaction must be within to ever be in a block (design §4.4
    /// step 2): the network's signature scheme, no account definition (not supported in the
    /// first version), positive amounts (the Amount rule), and at most `gas_max` of gas where
    /// every recipient has a record, which is the least its gas can be.
    fn is_includable(&self, transaction: &Transaction) -> bool {
        transaction.authorization.scheme() == self.config.signature_scheme
            && self.is_body_includable(&transaction.body)
    }

    /// [`Self::is_includable`] of a body without its authorization (design §8.7): everything
    /// but the scheme, which the authorization names.
    fn is_body_includable(&self, body: &TxBody) -> bool {
        body.definition.is_none()
            && body.has_positive_amounts()
            && tx_min_gas(body) <= self.config.gas_max
    }

    /// The state checks of admission (design §4.4 step 4) against the tip: the nonce, the gas
    /// and the balance. They read a few records, so they come before the authorization.
    /// Returns the transaction's gas at the tip's state.
    fn check_state(&self, transaction: &Transaction) -> Result<u64, Refusal> {
        match self
            .executor
            .check_transaction(&self.storage, transaction, self.config.gas_max)
        {
            TxStateCheck::Valid { gas } => Ok(gas),
            TxStateCheck::Expired => Err(Refusal::Expired),
            TxStateCheck::NonceAhead { .. } => Err(Refusal::NonceAhead),
            TxStateCheck::GasAboveMax => Err(Refusal::GasAboveMax),
            TxStateCheck::BalanceNotCovered => Err(Refusal::BalanceNotCovered),
        }
    }

    /// Design §4.4 steps 2 to 5 for a transaction the node does not hold, whoever offers it:
    /// a peer in a reply or the node's own user. One function, so that the two cannot come
    /// to disagree; what each does with a transaction that is not admitted is its own.
    ///
    /// Step 2: one no block can ever include is not admitted. Step 4: the state checks and
    /// the replacement margin, which cost little, come before the authorization. They are
    /// skipped for a transaction a pending block lists (step 3): the block needs it whatever
    /// the tip's state says of it. They are skipped too for one whose signing keys fail the
    /// check that reads no state ([`Transaction::check_signer_keys`]), so that step 5 judges
    /// it an invalid signature and not a state refusal. Step 5 (and step 3): the
    /// authorization. An invalid one is
    /// never held: the ID covers the body alone, so it would stand in for the real
    /// transaction in every block that lists the ID. `metrics.txs_refused` and
    /// `metrics.invalid_signatures` are counted here.
    fn check_offered_tx(&mut self, transaction: &Transaction) -> Result<(), NotAdmitted> {
        if !self.is_includable(transaction) {
            return Err(NotAdmitted::NeverIncludable);
        }
        if !self.pending.lists(transaction.tx_hash())
            && transaction.check_signer_keys().is_ok()
            && let Err(refusal) = self.check_before_authorization(transaction)
        {
            self.metrics.txs_refused += 1;
            return Err(NotAdmitted::Refused(refusal));
        }
        if !self.authorization_verifies(transaction) {
            self.metrics.invalid_signatures += 1;
            return Err(NotAdmitted::InvalidSignature);
        }
        Ok(())
    }

    /// What admission checks before the authorization (design §4.4 step 4): the
    /// state checks, then the replacement margin. A transaction with the nonce of its sender's
    /// pool transaction goes on only if it would replace that one; any other is refused here,
    /// with its authorization not looked at.
    fn check_before_authorization(&self, transaction: &Transaction) -> Result<(), Refusal> {
        self.check_state(transaction)?;
        if self.replaces_pool_tx(&transaction.body) == Some(false) {
            return Err(Refusal::MarginNotMet);
        }
        Ok(())
    }

    /// Whether `body` would replace its sender's pool transaction: both `price` and `priority`
    /// higher by the margin, the fields themselves and not what the two
    /// transactions would pay. `None` when the pool holds no transaction of the sender.
    fn replaces_pool_tx(&self, body: &TxBody) -> Option<bool> {
        let pooled = self.pool.get(self.pool.of_sender(body.sender)?)?;
        Some(self.bumps(*body.price, pooled.price) && self.bumps(*body.priority, pooled.priority))
    }

    /// The Authorization rule (design §4.1): the sender's definition accepts the body and the
    /// authorization. Every account has the default definition, so the public key must hash to
    /// the sender's address and the signature must verify on the transaction hash under it.
    /// Checked once, on arrival; the verdict is kept (across a reorg: design §4.9, open).
    ///
    /// A transaction that carries no signature has nothing to verify: it passes, and is
    /// neither counted nor given a verdict. `metrics.signatures_verified` counts each
    /// signature of one that is verified.
    fn authorization_verifies(&mut self, transaction: &Transaction) -> bool {
        let num_signatures = transaction.num_signatures();
        if num_signatures == 0 {
            return true;
        }
        let verdict_key = (transaction.tx_hash(), authorization_digest(transaction));
        if self.invalid_signatures.contains(&verdict_key) {
            return false;
        }
        // A metric: a count of signatures, at most two for each transaction.
        self.metrics.signatures_verified += num_signatures as u64;
        let signatures_valid = transaction.verify_signatures().is_ok();
        if !signatures_valid {
            self.invalid_signatures.insert(verdict_key);
        }
        signatures_valid
    }

    /// E1 for a transaction whose authorization verified: the hold for the pending blocks that
    /// list it, those blocks' validation, and its place against the state.
    fn accept_verified(&mut self, transaction: Transaction, offer: Offer, now: u64) -> Placement {
        let tx_id = transaction.tx_hash();
        // A copy held as its body alone gives way to this one, whose signature verified
        // (design §8.7): it is then pooled and served like any verified transaction.
        if self.storage.proven_by(tx_id).is_some() {
            self.storage.write(vec![WriteOp::PutTx {
                transaction: transaction.clone(),
            }]);
        }
        // A transaction a pending block lists is held for that block's validation whatever
        // happens next (design §4.4 step 3): a competing branch may need it. In memory, as the
        // block is: it reaches `txs` with the block, or with the pool.
        if self.pending.lists(tx_id) && !self.storage.has_tx(tx_id) {
            self.pending.hold(transaction.clone());
        }
        // The blocks that waited for it go first: if one of them joins the chain, the
        // transaction is included, and is neither pooled nor announced on its own.
        for block_hash in self.pending.tx_arrived(tx_id) {
            self.try_validate(block_hash, now);
        }
        if self.is_included(tx_id) {
            return Placement::Refused(Refusal::Expired);
        }
        self.place(transaction, offer, now)
    }

    /// Design §4.4 steps 4 and 5: where a verified transaction goes, judged against the state
    /// at the tip. An account has a single live transaction, the one with its next free nonce:
    /// the pool holds it, and a verified same-nonce transaction that does not replace it waits.
    /// A nonce ahead is refused. A transaction that arrives on its own does not get here unless
    /// it would replace the pool's ([`Self::check_before_authorization`]); the ones that wait
    /// were verified for another reason.
    fn place(&mut self, transaction: Transaction, offer: Offer, now: u64) -> Placement {
        let tx_id = transaction.tx_hash();
        if self.pool.contains(tx_id) {
            return Placement::Pool;
        }
        let body = &transaction.body;
        let sender = body.sender;
        let placement = match self.check_state(&transaction) {
            Err(refusal) => Placement::Refused(refusal),
            Ok(gas) => {
                let entry = PoolEntry {
                    sender,
                    nonce: *body.nonce,
                    gas,
                    price: *body.price,
                    priority: *body.priority,
                    size_bytes: size_bytes(&transaction),
                    first_seen: offer.seen,
                    announced_by: offer.from.into_iter().collect(),
                };
                if let Some(pool_tx) = self.pool.of_sender(sender) {
                    let replaces = self.replaces_pool_tx(body) == Some(true);
                    if replaces {
                        // The replaced transaction is valid too: another producer may put
                        // it in a block, so it waits.
                        let replaced = self.storage.tx(pool_tx);
                        let replaced_entry = self.remove_from_pool(pool_tx);
                        if let (Some(replaced), Some(replaced_entry)) = (replaced, replaced_entry) {
                            self.waiting.insert(
                                replaced,
                                replaced_entry.sender,
                                replaced_entry.first_seen,
                            );
                        }
                        self.enter_pool(transaction, entry, offer, now)
                    } else {
                        self.wait(transaction, sender, offer.seen)
                    }
                } else {
                    let fee = self.pool.priority_fee(entry.price, entry.priority);
                    match self.pool.room_for(entry.size_bytes, fee) {
                        None => Placement::Refused(Refusal::PoolFull),
                        Some(evicted) => {
                            // E7: an evicted transaction is dropped, not moved to `waiting`.
                            let mut ops = Vec::new();
                            for evicted_tx in evicted {
                                if self.pool.evict(evicted_tx).is_some() {
                                    self.push_pool_deletion_ops(evicted_tx, &mut ops);
                                }
                            }
                            if !ops.is_empty() {
                                self.storage.write(ops);
                            }
                            self.enter_pool(transaction, entry, offer, now)
                        }
                    }
                }
            }
        };
        match placement {
            Placement::Pool => self.metrics.txs_pooled += 1,
            Placement::Waiting => self.metrics.txs_waiting += 1,
            Placement::Refused(_) => self.metrics.txs_refused += 1,
        }
        placement
    }

    /// Whether `new` is above `old` by at least the replacement margin (`replace_bump`).
    fn bumps(&self, new: u128, old: u128) -> bool {
        is_bumped(new, old, self.config.replace_bump_percent)
    }

    /// Puts a transaction in the pool: memory, tables, the announcement and the template.
    fn enter_pool(
        &mut self,
        transaction: Transaction,
        entry: PoolEntry,
        offer: Offer,
        now: u64,
    ) -> Placement {
        let tx_id = transaction.tx_hash();
        // In the pool, the copy in `txs` is the one that counts.
        self.waiting.remove(tx_id);
        self.pending.unhold(tx_id);
        self.storage.write(vec![
            WriteOp::PutTx { transaction },
            WriteOp::PutPoolMember {
                tx_id,
                first_seen: entry.first_seen,
            },
        ]);
        self.pool.insert(tx_id, entry);
        if offer.announce {
            for peer in self.pool_peers(offer.from, tx_id.0) {
                self.send(peer, Message::TxAnnounce(vec![tx_id]));
            }
        }
        self.template_may_change(now);
        Placement::Pool
    }

    /// Puts a verified transaction of account `sender` in `waiting`, received at `received`.
    fn wait(&mut self, transaction: Transaction, sender: Address, received: u64) -> Placement {
        if self.waiting.contains(transaction.tx_hash())
            || self.waiting.insert(transaction, sender, received)
        {
            Placement::Waiting
        } else {
            Placement::Refused(Refusal::WaitingFull)
        }
    }

    /// A verified transaction the node holds: held for pending blocks, in `txs`, or in
    /// `waiting`. The held map is read first: it and `txs` never share a transaction, and a
    /// held one then costs no storage read.
    fn held_tx(&self, tx_id: TxHash) -> Option<Transaction> {
        self.pending
            .held(tx_id)
            .cloned()
            .or_else(|| self.storage.tx(tx_id))
            .or_else(|| self.waiting.get(tx_id).cloned())
    }

    /// The body of a transaction the node holds, with or without its authorization (design
    /// §8.7): what the stateless block rules and execution read.
    pub(crate) fn held_body(&self, tx_id: TxHash) -> Option<TxBody> {
        self.pending
            .held(tx_id)
            .map(|transaction| transaction.body.clone())
            .or_else(|| self.storage.tx_body(tx_id))
            .or_else(|| {
                self.waiting
                    .get(tx_id)
                    .map(|transaction| transaction.body.clone())
            })
    }

    fn is_held(&self, tx_id: TxHash) -> bool {
        self.is_stored_or_held(tx_id) || self.waiting.contains(tx_id)
    }

    /// Whether the node holds the transaction outside `waiting`: in `txs`, or for pending
    /// blocks.
    fn is_stored_or_held(&self, tx_id: TxHash) -> bool {
        self.pending.holds(tx_id) || self.storage.has_tx(tx_id)
    }

    /// Whether the node holds a copy of the transaction that needs no other: any copy, except
    /// one held on a proof alone that awaits a body whose signature verifies
    /// ([`Self::awaits_signature`], design §8.7).
    fn holds_usable_copy(&self, tx_id: TxHash) -> bool {
        self.is_held(tx_id) && !self.awaits_signature(tx_id)
    }

    /// A transaction held with its authorization only for a pending block or with a side-chain
    /// block: verified, but neither in the pool nor in a block of the current chain. Offered to
    /// the pool when it is submitted locally or announced by a peer. `None` for one held as its
    /// body alone, on a proof (design §8.7).
    fn held_only(&self, tx_id: TxHash) -> Option<Transaction> {
        if let Some(held) = self.pending.held(tx_id) {
            return Some(held.clone());
        }
        if self.pool.contains(tx_id) || self.is_included(tx_id) {
            return None;
        }
        self.storage.tx(tx_id)
    }

    /// Whether a block of the current chain includes the transaction.
    fn is_included(&self, tx_id: TxHash) -> bool {
        self.storage
            .blocks_including(tx_id)
            .into_iter()
            .any(|block| self.chain.is_on_main_chain(block))
    }

    /// Removes a transaction from the pool and its rows from the tables.
    fn remove_from_pool(&mut self, tx_id: TxHash) -> Option<PoolEntry> {
        let entry = self.pool.remove(tx_id)?;
        let mut ops = Vec::new();
        self.push_pool_deletion_ops(tx_id, &mut ops);
        self.storage.write(ops);
        Some(entry)
    }

    /// The writes that take a transaction already removed from the pool off the tables: its
    /// pool membership, and its data unless a stored block references it (design §5.1). If a
    /// pending block lists it, it is held for that block in memory from here on.
    fn push_pool_deletion_ops(&mut self, tx_id: TxHash, ops: &mut Vec<WriteOp>) {
        ops.push(WriteOp::DeletePoolMember { tx_id });
        if self.storage.blocks_including(tx_id).is_empty() {
            if self.pending.lists(tx_id)
                && let Some(transaction) = self.storage.tx(tx_id)
            {
                self.pending.hold(transaction);
            }
            ops.push(WriteOp::DeleteTx { tx_id });
        }
    }

    /// The time limits (design §5.3 E6, Age): `waiting_ttl` and `pool_tx_ttl`. Housekeeping,
    /// not expiry: a dropped transaction is still valid if another producer includes it.
    /// Returns whether the pool changed.
    fn age_out(&mut self, now: u64) -> bool {
        self.waiting
            .drop_received_before(now.saturating_sub(self.waiting.limits().ttl_secs));
        let old = self
            .pool
            .first_seen_before(now.saturating_sub(self.config.pool_tx_ttl_secs));
        for tx_id in &old {
            self.remove_from_pool(*tx_id);
        }
        self.pool.release_eviction_fee_if_room();
        !old.is_empty()
    }

    /// Asks `peer` for those of `tx_ids` the node holds no usable copy of
    /// ([`Self::holds_usable_copy`]), registering each in `in_flight`. A transaction already
    /// in flight gets `peer` as a fallback instead.
    fn request_txs(&mut self, peer: PeerId, tx_ids: Vec<TxHash>, now: u64) {
        let not_held_tx_ids: Vec<TxHash> = tx_ids
            .into_iter()
            .filter(|tx_id| !self.holds_usable_copy(*tx_id))
            .collect();
        self.request_txs_not_held(peer, not_held_tx_ids, now);
    }

    /// [`Self::request_txs`] for transactions the caller knows the node does not hold, such as
    /// the missing set of a pending block. It reads memory only, so a peer that repeats a
    /// message cannot make the node read its storage once for every transaction of a block.
    fn request_txs_not_held(&mut self, peer: PeerId, tx_ids: Vec<TxHash>, now: u64) {
        let mut fresh: Vec<TxHash> = Vec::new();
        for tx_id in tx_ids {
            if fresh.contains(&tx_id) {
                continue;
            }
            if let Some(request) = self.in_flight.get_mut(&tx_id) {
                request.add_fallback(peer);
                continue;
            }
            fresh.push(tx_id);
        }
        let deadline = now.saturating_add(self.config.request_timeout_secs);
        for chunk in fresh.chunks(MAX_TX_IDS_PER_REQUEST) {
            for tx_id in chunk {
                self.in_flight
                    .insert(*tx_id, InFlightRequest::new(peer, deadline));
            }
            self.send(peer, Message::GetTxs(chunk.to_vec()));
        }
    }

    /// `peer` showed that it has a block that is pending here, by announcing it or by listing
    /// its header in a sync: it is another source of the block's transactions (design §4.5
    /// step 1). The transactions still missing are asked of it; for one whose request is in
    /// flight it becomes a fallback instead. Without the request, a block whose first request
    /// was given up (`NotFound`, a timeout, a disconnect) would stay pending until forgotten.
    fn fetch_missing_from(&mut self, peer: PeerId, block_hash: BlockHash, now: u64) {
        let Some(pending) = self.pending.get_mut(block_hash) else {
            return;
        };
        if !pending.announcers.contains(&peer) {
            pending.announcers.push(peer);
        }
        // `txs_asked_at` stays: a peer that repeats its announcement would otherwise put off,
        // for as long as it likes, the time the other announcers are asked again.
        // A missing transaction is not held: it leaves the set when it arrives.
        let missing_tx_ids: Vec<TxHash> = pending.missing.iter().copied().collect();
        self.request_txs_not_held(peer, missing_tx_ids, now);
    }

    /// Asks the announcers of the announced blocks that still lack transactions for them
    /// again, each block once `request_timeout_secs` have passed since it arrived or since
    /// this last asked for it (design §4.5 step 5). A peer forwards a block before it holds the
    /// block's transactions (§2.5 step 6) and answers `NotFound` until it has fetched them,
    /// and nothing tells the node when that is: the transaction that completes the block
    /// there joins the chain with it and is not announced on its own. With no other announcer
    /// the request was given up, and the block stayed pending until it was forgotten.
    ///
    /// The earliest announcer still connected is asked and the later ones are its fallbacks;
    /// a transaction with a request in flight only gets them as fallbacks. A block that came
    /// by a header sync is left to its sync, which asks within its window.
    ///
    /// One call asks for at most `max_sync_txs_per_pass` transactions, in the order of the
    /// blocks' heights, so that a chain of pending blocks does not fill a peer's send queue;
    /// the first block is asked for whatever it lacks, and the rest wait for the next tick.
    fn ask_announcers_again(&mut self, now: u64) {
        let mut due: Vec<(Height, BlockHash)> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                pending.origin == BlockOrigin::Announce
                    && !pending.missing.is_empty()
                    && now.saturating_sub(pending.txs_asked_at) >= self.config.request_timeout_secs
            })
            .map(|(block_hash, pending)| (pending.height, *block_hash))
            .collect();
        due.sort_unstable();
        let mut num_requested = 0;
        for (_, block_hash) in due {
            let Some(pending) = self.pending.get_mut(block_hash) else {
                continue;
            };
            if num_requested > 0
                && num_requested + pending.missing.len() > self.config.max_sync_txs_per_pass
            {
                break;
            }
            num_requested += pending.missing.len();
            pending.txs_asked_at = now;
            let missing_tx_ids: Vec<TxHash> = pending.missing.iter().copied().collect();
            let announcers = pending.announcers.clone();
            for announcer in announcers {
                if self.peers.contains_key(&announcer) {
                    self.request_txs_not_held(announcer, missing_tx_ids.clone(), now);
                }
            }
        }
    }

    /// `peer` listed, in a header sync, a block that is pending here: it is another source of
    /// the block's transactions (design §4.5 step 1). The block joins the peer's sync window,
    /// so what it lacks is asked of the peer as the window allows, `max_blocks_in_flight_per_peer`
    /// blocks at a time ([`Self::schedule_sync`]), like a block the sync brought itself.
    /// `num_asked_again` counts the blocks one listing has put back at the head of the queue.
    ///
    /// A peer's headers can cover every pending block at once, a thousand of them on a devnet
    /// node that catches up. Asking for all they lack in one go queued more messages than a
    /// peer's send queue holds: the service dropped the peer, at every redial.
    fn sync_pending_from(
        &mut self,
        peer: PeerId,
        block_hash: BlockHash,
        num_asked_again: &mut usize,
    ) {
        let Some(pending) = self.pending.get_mut(block_hash) else {
            return;
        };
        if !pending.announcers.contains(&peer) {
            pending.announcers.push(peer);
        }
        if pending.missing.is_empty() {
            return;
        }
        let is_requested = pending
            .missing
            .iter()
            .any(|tx_id| self.in_flight.contains_key(tx_id));
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        if state.sync_in_flight.contains(&block_hash) {
            // In the peer's window already. If no request is left for what it lacks, every one
            // was given up (`NotFound`, a timeout, a disconnect of the peer asked): the block
            // goes back to the head of the queue, behind those this listing put there before
            // it, so that the peer is asked again first for it, in chain order, and within
            // the caps of a pass like any other block.
            if !is_requested {
                state.sync_in_flight.remove(&block_hash);
                let position = (*num_asked_again).min(state.sync_queue.len());
                state.sync_queue.insert(position, block_hash);
                *num_asked_again += 1;
            }
        } else if !state.sync_queue.contains(&block_hash) {
            state.sync_queue.push_back(block_hash);
        }
    }

    /// Moves a request to its next connected fallback announcer, or drops it (design §5.3
    /// E10).
    fn retry_from_fallback(&mut self, tx_id: TxHash, now: u64) {
        let Some(request) = self.in_flight.get_mut(&tx_id) else {
            return;
        };
        while let Some(next) = request.fallbacks.pop_front() {
            if self.peers.contains_key(&next) {
                request.asked = next;
                request.deadline = now.saturating_add(self.config.request_timeout_secs);
                self.send(next, Message::GetTxs(vec![tx_id]));
                return;
            }
        }
        self.in_flight.remove(&tx_id);
    }

    // ---------------------------------------------------------------------------------------
    // Blocks (design §2.5, §4.5)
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
        if self.pending.contains(block_hash) {
            self.fetch_missing_from(peer, block_hash, now);
            return BlockOutcome::Known;
        }

        // Step 2: unknown parent. A parent that failed stateless validation was never
        // stored: its child is invalid too, with no penalty.
        let Some(parent) = self.block_view(header.parent_hash) else {
            if self.invalid_blocks.contains(&header.parent_hash) {
                self.mark_invalid(block_hash);
                return BlockOutcome::Rejected;
            }
            return self.unknown_parent(peer, origin, now);
        };
        let height = parent.height + 1;

        // Step 3: a parent marked invalid makes the block invalid too; no penalty.
        if parent.status == BlockStatus::StateInvalid {
            self.mark_invalid(block_hash);
            return BlockOutcome::Rejected;
        }
        // Cheap header checks; any failure is a protocol violation. Those that do not read the
        // IDs come first (the size check takes only their count), the proof of work among them.
        if block.tx_ids.len() > self.config.max_txs_per_block {
            self.disconnect(
                peer,
                DisconnectReason::TooManyTxs {
                    count: block.tx_ids.len(),
                },
                now,
            );
            return BlockOutcome::Rejected;
        }
        let header_check =
            self.check_header(&header, &block.seal, &parent, &|hash| self.block_view(hash));
        match header_check {
            Ok(()) => {}
            Err(HeaderRefusal::Violation(reason)) => {
                self.disconnect(peer, reason, now);
                return BlockOutcome::Rejected;
            }
            // The block hangs from headers this node does not hold, as one with an unknown
            // parent does.
            Err(HeaderRefusal::UnknownAncestor) => {
                return self.unknown_parent(peer, origin, now);
            }
        }
        // The IDs themselves are read only now: hashing them and looking for a repeat grow with
        // the block, and until here the header could have cost its sender nothing.
        if tx_list_root(&block.tx_ids) != header.tx_list_commitment {
            self.disconnect(peer, DisconnectReason::CommitmentMismatch, now);
            return BlockOutcome::Rejected;
        }
        let mut listed: HashSet<TxHash> = HashSet::new();
        if !block.tx_ids.iter().all(|tx_id| listed.insert(*tx_id)) {
            self.disconnect(peer, DisconnectReason::DuplicateTxId, now);
            return BlockOutcome::Rejected;
        }
        // After every check a failure of which is the peer's fault: a block ahead of the clock
        // is not excused from them.
        if self.is_too_new(&header, now) {
            return BlockOutcome::TooNew;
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

        // Steps 4 and 5 in one pass, so that each listed transaction is looked up once. Step 4:
        // the rules that can be checked with the transactions already held; a failure is
        // invalid, no penalty. Step 5: the missing transactions. One held only in `waiting`
        // counts as held, and is held for the block too (step 7) so that it outlives
        // `waiting_ttl` while the block is around.
        let (from_waiting, missing) = match self.check_held_and_find_missing(&header, &block.tx_ids)
        {
            Ok(held_and_missing) => held_and_missing,
            Err(failure) => {
                debug_assert_ne!(failure, BlockRuleFailure::MissingTx);
                self.mark_invalid(block_hash);
                return BlockOutcome::Rejected;
            }
        };

        // Step 6: forward to pool peers if first at its height. A block the chain already has
        // at this height came before this one, whatever the map says: the map is empty after
        // a restart and has no entry for a block that came by header sync.
        let mut forwarded = false;
        if origin == BlockOrigin::Announce {
            if self.chain.main_chain_at(height).is_none()
                && let Entry::Vacant(first_seen) = self.first_seen_at_height.entry(height)
            {
                first_seen.insert(block_hash);
                forwarded = true;
            }
            if forwarded {
                self.announced.insert(block_hash);
                for other in self.pool_peers(Some(peer), block_hash.0) {
                    self.send(other, Message::BlockAnnounce(block.clone()));
                }
            }
            self.relay.insert(
                block_hash,
                if forwarded {
                    Relay::ForwardedToPoolPeers
                } else {
                    Relay::NotForwarded
                },
            );
        }

        // Step 7: pending.
        let total_work = parent.total_work.plus(header.difficulty_target.work());
        let parent_pending = self.pending.contains(header.parent_hash);
        self.pending.insert(
            block_hash,
            PendingBlock {
                header,
                seal: block.seal,
                tx_ids: block.tx_ids,
                height,
                total_work,
                missing: missing.iter().copied().collect(),
                announcers: vec![peer],
                first_received: now,
                txs_asked_at: now,
                origin,
                forwarded,
            },
            parent_pending,
        );
        // Held now, so no other pending block misses them either.
        let mut complete = Vec::new();
        for transaction in from_waiting {
            let tx_id = transaction.tx_hash();
            if self.pending.hold(transaction) {
                complete.extend(self.pending.tx_arrived(tx_id));
            }
        }
        if origin == BlockOrigin::Announce && !missing.is_empty() {
            // Just found missing: nothing to look up again.
            self.request_txs_not_held(peer, missing.clone(), now);
        }
        if origin == BlockOrigin::Sync
            && let Some(state) = self.peers.get_mut(&peer)
        {
            state.best_header_work = state.best_header_work.max(total_work);
            state.sync_queue.push_back(block_hash);
        }
        for other in complete {
            self.try_validate(other, now);
        }
        if missing.is_empty() && !parent_pending {
            self.try_validate(block_hash, now);
        }
        BlockOutcome::Accepted
    }

    /// Step 9: stateless validation completes once nothing is missing; then E3, releasing
    /// the children, and fork choice with state validation (step 10).
    fn try_validate(&mut self, block_hash: BlockHash, now: u64) {
        // A stack in place of recursion: a chain of pending blocks behind `block_hash` is as
        // long as the pending caps of every peer allow, which is deeper than a thread's stack.
        let mut released = vec![block_hash];
        while let Some(block_hash) = released.pop() {
            if self.store_if_complete(block_hash, now) {
                // Reversed, so the children are taken in the order `take_children` gives.
                released.extend(self.pending.take_children(block_hash).into_iter().rev());
            }
        }
    }

    /// [`Self::try_validate`] for one block, without its children. `true` if the block was
    /// stored, which releases them.
    fn store_if_complete(&mut self, block_hash: BlockHash, now: u64) -> bool {
        let Some(pending) = self.pending.get(block_hash) else {
            return false;
        };
        if !pending.missing.is_empty() {
            return false;
        }
        let Some(parent) = self.chain.get(pending.header.parent_hash) else {
            return false;
        };
        let header = pending.header;
        let height = pending.height;
        let tx_ids = pending.tx_ids.clone();
        let valid = parent.status != BlockStatus::StateInvalid
            && self.check_block_rules(&header, &tx_ids).is_ok();
        if !valid {
            self.drop_pending_subtree(block_hash, true, now);
            return false;
        }

        // E3: the block reaches the tables, with the transactions held for it in memory. Its
        // state is not validated yet.
        let mut ops: Vec<WriteOp> = tx_ids
            .iter()
            .filter_map(|tx_id| self.pending.unhold(*tx_id))
            .map(|transaction| WriteOp::PutTx { transaction })
            .collect();
        let removed = self.pending.remove(block_hash).expect("present");
        debug_assert!(
            removed.released.is_empty(),
            "its held transactions were taken above"
        );
        let stored = StoredHeader {
            header,
            height,
            total_work: removed.block.total_work,
            status: BlockStatus::Stored,
        };
        ops.push(WriteOp::PutBlock {
            block_hash,
            stored,
            seal: Some(removed.block.seal),
            tx_ids,
        });
        self.storage.write(ops);
        self.chain.insert(block_hash, stored);

        self.activate_best_chain(block_hash, now);
        self.pending_resolved(block_hash, now);
        true
    }

    /// Announces the tip once if it was never announced: for a tip reached by sync, once the
    /// node is caught up (design §3.6).
    fn announce_tip_once(&mut self) {
        let tip = self.chain.tip();
        if tip.height == Height::GENESIS || self.announced.contains(&tip.hash) {
            return;
        }
        self.announced.insert(tip.hash);
        let block = self.relayed(tip.hash);
        for peer in self.handshaken_peers(Some(tip.hash.0)) {
            self.send(peer, Message::BlockAnnounce(block.clone()));
        }
    }

    /// A stored block other than genesis as relayed.
    fn relayed(&self, block_hash: BlockHash) -> RelayedBlock {
        RelayedBlock {
            header: self.chain.get(block_hash).expect("a stored block").header,
            seal: Box::new(
                self.storage
                    .seal(block_hash)
                    .expect("every stored block but genesis has a seal"),
            ),
            tx_ids: self.storage.block_txs(block_hash).unwrap_or_default(),
        }
    }

    /// The stateless rules that read a block's transactions (design §4.1), over the whole
    /// block (§4.5 step 9): the second half of the Price rule and the Amount rule, with every
    /// transaction held. The Gas rule needs the state, so it waits for state validation; only
    /// the header's `gas` against the limit is checked here.
    fn check_block_rules(
        &self,
        header: &BlockHeader,
        tx_ids: &[TxHash],
    ) -> Result<(), BlockRuleFailure> {
        if header.gas > self.config.block_gas_limit {
            return Err(BlockRuleFailure::GasAboveLimit);
        }
        for tx_id in tx_ids {
            let Some(body) = self.held_body(*tx_id) else {
                return Err(BlockRuleFailure::MissingTx);
            };
            check_tx_rules(header, &body)?;
        }
        Ok(())
    }

    /// The rules of [`Self::check_block_rules`] over the transactions held (design §4.5 step 4)
    /// and, from the same lookups, what step 5 needs: the transactions held only in `waiting`,
    /// to be held for the block too (step 7), and the IDs of the transactions not held, in the
    /// block's order. A listed transaction held for pending blocks costs no storage read; any
    /// other costs one, or two for one held without its authorization or not held at all, which
    /// `txs` does not have (design §8.7).
    fn check_held_and_find_missing(
        &self,
        header: &BlockHeader,
        tx_ids: &[TxHash],
    ) -> Result<(Vec<Transaction>, Vec<TxHash>), BlockRuleFailure> {
        if header.gas > self.config.block_gas_limit {
            return Err(BlockRuleFailure::GasAboveLimit);
        }
        let mut from_waiting = Vec::new();
        let mut missing = Vec::new();
        for tx_id in tx_ids {
            // A row that holds the body alone is held (design §8.7).
            if let Some(held) = self.pending.held(*tx_id) {
                check_tx_rules(header, &held.body)?;
            } else if let Some(body) = self.storage.tx_body(*tx_id) {
                check_tx_rules(header, &body)?;
            } else if let Some(waiting) = self.waiting.get(*tx_id) {
                check_tx_rules(header, &waiting.body)?;
                from_waiting.push(waiting.clone());
            } else {
                missing.push(*tx_id);
            }
        }
        Ok((from_waiting, missing))
    }

    /// Design §4.5 step 2: a block that hangs from headers this node does not hold. An
    /// announced one starts a header sync with `peer`; one of a sync ends that sync, which its
    /// caller does.
    fn unknown_parent(&mut self, peer: PeerId, origin: BlockOrigin, now: u64) -> BlockOutcome {
        if origin == BlockOrigin::Announce {
            self.request_headers(peer, now);
        }
        BlockOutcome::UnknownParent
    }

    /// Records that `block_hash` failed stateless validation (design §4.5 steps 4 and 9).
    fn mark_invalid(&mut self, block_hash: BlockHash) {
        self.relay.remove(&block_hash);
        if self.invalid_blocks.insert(block_hash) {
            self.metrics.invalid_blocks += 1;
        }
    }

    /// Removes a pending block and its pending descendants, marking them invalid if
    /// `invalid`; otherwise they are merely forgotten (design §4.5 step 8). A transaction the
    /// removed blocks alone held is offered to the pool once.
    fn drop_pending_subtree(&mut self, block_hash: BlockHash, invalid: bool, now: u64) {
        let mut released = Vec::new();
        let mut removed_hashes = Vec::new();
        for hash in self.pending.with_descendants(block_hash) {
            if let Some(removed) = self.pending.remove(hash) {
                if invalid {
                    self.mark_invalid(hash);
                } else {
                    self.relay.remove(&hash);
                }
                released.extend(removed.released);
                removed_hashes.push(hash);
            }
        }
        // Design §4.5 step 8: a transaction the dropped blocks alone held is offered to the
        // pool once; refused, it is dropped. It was only in memory.
        released.sort_by_cached_key(Transaction::tx_hash);
        for transaction in released {
            let offer = Offer {
                from: None,
                announce: true,
                seen: now,
            };
            self.place(transaction, offer, now);
        }
        // Their places in the sync windows are freed only now: none goes to a block about to
        // be removed with them, nor asks for a released transaction the pool took meanwhile.
        for hash in removed_hashes {
            self.pending_resolved(hash, now);
        }
    }

    /// Forgets pending blocks, with their descendants, in [`PendingBlocks::forget_order`]
    /// (deepest first, then oldest), until the transactions held for pending blocks fit
    /// `max_held_bytes` (design §4.5 step 8), a header sync's blocks too: a sync that loses
    /// one ends when an ID list it asked for finds the parent gone (§3.5 step 4). It forgets
    /// only blocks that list a held transaction
    /// ([`PendingBlocks::lists_held`]), alone or shared: one that holds nothing would go for
    /// nothing, and a peer that makes its blocks share their bytes gains no shelter by it.
    /// Called last in every entry point that can hold more (a message, a tick, a submission,
    /// an own block), so between two calls the held bytes can pass the
    /// cap by what one of those brings.
    fn forget_past_held_cap(&mut self, now: u64) {
        // Under the cap, which is the usual case, this costs one comparison: the pending blocks
        // are sorted only when some must go.
        // Placing what a forgotten block released can evict pool transactions that other
        // pending blocks list into `held`, after the order was read: the order is read again
        // until the bytes fit, or a pass forgets nothing.
        while self.pending.held_bytes() > self.config.max_held_bytes {
            let mut forgot_any = false;
            for block_hash in self.pending.forget_order() {
                if self.pending.held_bytes() <= self.config.max_held_bytes {
                    return;
                }
                if self.pending.lists_held(block_hash) {
                    self.drop_pending_subtree(block_hash, false, now);
                    forgot_any = true;
                }
            }
            if !forgot_any {
                return;
            }
        }
    }

    /// A pending block was stored or dropped: unblock the sync windows that held it.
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
    // Fork choice, state validation and the chain events (design §4.5 step 10, §4.6,
    // §5.3 E4–E6, E8)
    // ---------------------------------------------------------------------------------------

    /// Moves the node to the stored chain with the most work that holds no invalid block,
    /// validating the state of every block it connects (design §4.6). A block that fails is
    /// marked invalid with its descendants and fork choice runs again over all stored chains;
    /// it ends because every round marks at least one block.
    ///
    /// `stored_block` is the block just stored, the reason fork choice runs. The tip was the
    /// best stored block when fork choice last ended, so `stored_block` is the only one that
    /// can beat it now, and the stored blocks are not searched. If a block of its branch then
    /// fails, the node goes back to where it stood, again without a search: nothing else had
    /// more work, and the failed block takes `stored_block` with it. Only the first fork
    /// choice after a start searches, when the tip is not yet known to be the best.
    fn activate_best_chain(&mut self, stored_block: BlockHash, now: u64) {
        let start = self.chain.tip().hash;
        let mut moved = false;
        let mut reorged = false;
        let mut connected = Vec::new();
        let tip_was_best_stored_block = self.tip_is_best_stored_block;
        let mut best = if !tip_was_best_stored_block {
            self.best_stored_block(start)
        } else if self.chain.beats_tip(stored_block) {
            stored_block
        } else {
            start
        };
        debug_assert_eq!(
            best,
            self.chain.best_block(Some(start)),
            "the block just stored and the tip are the only candidates"
        );
        while let Some(path) = self.chain.path_to(best) {
            reorged |= !path.disconnect.is_empty();
            moved |= !path.disconnect.is_empty();
            for block_hash in path.disconnect {
                self.disconnect_block(block_hash);
            }
            let mut failed = false;
            for block_hash in path.connect {
                if self.connect_block(block_hash, now) {
                    connected.push(block_hash);
                    moved = true;
                } else {
                    failed = true;
                    break;
                }
            }
            if !failed {
                break;
            }
            best = if tip_was_best_stored_block {
                // The switch was to the branch of `stored_block`. The failed block is marked
                // invalid with its descendants, `stored_block` among them. What is left of
                // the branch was stored before and did not beat `start` then, and a tie goes
                // to `start`.
                debug_assert_eq!(
                    start,
                    self.chain.best_block(Some(start)),
                    "after a failed switch the block the node stood on is the best again"
                );
                start
            } else {
                // The first fork choice after a start: the search may have chosen a branch
                // other than that of `stored_block`, and what the failed block left of it,
                // or a third branch, can still beat `start`. So the search runs again.
                self.best_stored_block(start)
            };
        }
        self.tip_is_best_stored_block = true;
        if !moved {
            return;
        }
        let new_tip = self.chain.tip().hash != start;
        if reorged && new_tip {
            self.metrics.reorgs += 1;
        }
        // Design §2.5 step 7, once for the whole switch: a block that joined the chain goes to
        // non-pool peers if it was forwarded on arrival, to all peers if it was not.
        for block_hash in connected {
            if !self.chain.is_on_main_chain(block_hash) {
                continue;
            }
            let Some(relay) = self.relay.remove(&block_hash) else {
                continue;
            };
            self.announced.insert(block_hash);
            let block = self.relayed(block_hash);
            let peers = match relay {
                Relay::ForwardedToPoolPeers => self.non_pool_peers(block_hash.0),
                Relay::NotForwarded => self.handshaken_peers(Some(block_hash.0)),
            };
            for peer in peers {
                self.send(peer, Message::BlockAnnounce(block.clone()));
            }
        }
        self.tip_changed(new_tip, now);
    }

    /// The best stored block by a search of all of them, preferring `stood_on` among equals
    /// ([`ChainIndex::best_block`]).
    fn best_stored_block(&mut self, stood_on: BlockHash) -> BlockHash {
        self.metrics.stored_block_scans += 1;
        self.chain.best_block(Some(stood_on))
    }

    /// The ordered transaction IDs of a stored block.
    fn stored_block_tx_ids(&self, block_hash: BlockHash) -> Vec<TxHash> {
        self.storage
            .block_txs(block_hash)
            .expect("a stored block's list of transaction IDs is stored with it")
    }

    /// The bodies of `tx_ids`, a stored block's transactions, in the same order: what
    /// executing the block reads. Some are held without their authorization (design §8.7).
    fn block_bodies(&self, tx_ids: &[TxHash]) -> Vec<TxBody> {
        // Read in one go: a block holds up to thousands.
        self.storage
            .tx_bodies(tx_ids)
            .into_iter()
            .map(|body| body.expect("a stored block's transactions are stored"))
            .collect()
    }

    /// E5: reverts the tip block and takes it off the current chain.
    fn disconnect_block(&mut self, block_hash: BlockHash) {
        let tip = self.chain.tip();
        assert_eq!(tip.hash, block_hash, "disconnect: not the tip");
        let header = self
            .chain
            .get(block_hash)
            .expect("the tip is stored")
            .header;
        let tx_ids = self.stored_block_tx_ids(block_hash);
        // The executor reads no node storage: the undo record is read here and handed to it.
        let undo = self
            .storage
            .block_undo(block_hash)
            .expect("disconnect: a block of the current chain has an undo record");
        // The accounts the reversal changes are those of the rows it writes back.
        self.touched
            .extend(undo.rows_before.iter().filter_map(touched_address));
        let mut ops = self.executor.revert(&header, undo);
        self.undone_since_tip_change = true;
        // What the block takes with it of the proven chain (design §8.6), in the same write.
        let proven_drops = self.proven_drops_at_disconnect(tip.height);
        let drops_proven_rows = !proven_drops.is_empty();
        ops.extend(proven_drops);
        self.chain.disconnect_tip();
        ops.push(WriteOp::DisconnectTip {
            new_tip: self.chain.tip(),
        });
        self.storage.write(ops);
        if drops_proven_rows {
            self.proven_chain_cut_back();
        }
        self.metrics.blocks_disconnected += 1;
        self.metrics.txs_disconnected += tx_ids.len() as u64;
        self.returning.extend(tx_ids);
    }

    /// E4: applies a stored child of the tip, which is its state validation, and makes it the
    /// tip. Returns false if the block fails (E8): it is marked invalid with its descendants
    /// and the state is unchanged.
    fn connect_block(&mut self, block_hash: BlockHash, now: u64) -> bool {
        let stored = *self.chain.get(block_hash).expect("a stored block");
        let header = stored.header;
        let tx_ids = self.stored_block_tx_ids(block_hash);
        let bodies = self.block_bodies(&tx_ids);
        let limits = GasLimits {
            gas_max: self.config.gas_max,
            block_gas_limit: self.config.block_gas_limit,
        };
        let applied: Result<Vec<WriteOp>, StateFailure> =
            self.executor
                .apply(&self.storage, &self.rules, limits, &header, &bodies);
        let Ok(mut ops) = applied else {
            self.state_invalid(block_hash, now);
            return false;
        };
        // The accounts the block changes are those of the state rows it writes: its
        // senders, its recipients and the address its reward goes to.
        self.touched.extend(ops.iter().filter_map(|op| match op {
            WriteOp::PutStateRow(row) => touched_address(row),
            _ => None,
        }));
        self.chain.connect(block_hash);
        ops.push(WriteOp::ConnectTip {
            tip: self.chain.tip(),
        });
        for tx_id in tx_ids.iter().copied() {
            if self.pool.remove(tx_id).is_some() {
                ops.push(WriteOp::DeletePoolMember { tx_id });
            }
            self.waiting.remove(tx_id);
        }
        self.storage.write(ops);
        self.metrics.blocks_connected += 1;
        self.metrics.txs_connected += tx_ids.len() as u64;
        true
    }

    /// E8: a block failed state validation. The verdict is permanent: it depends only on the
    /// block and its ancestors.
    fn state_invalid(&mut self, block_hash: BlockHash, now: u64) {
        self.metrics.state_invalid_blocks += 1;
        let marked = self.chain.mark_invalid(block_hash);
        self.storage.write(
            marked
                .iter()
                .map(|hash| WriteOp::SetBlockStatus {
                    block_hash: *hash,
                    status: BlockStatus::StateInvalid,
                })
                .collect(),
        );
        for hash in marked {
            self.relay.remove(&hash);
            for child in self.pending.take_children(hash) {
                self.drop_pending_subtree(child, true, now);
            }
        }
    }

    /// E6: the chain moved, by one block or by a whole switch. `new_tip` is false when a
    /// failed switch brought the node back to the tip it started from: the pool is settled
    /// all the same, but nobody is told of a tip change.
    fn tip_changed(&mut self, new_tip: bool, now: u64) {
        let tip = self.chain.tip();

        // Step 1: place again the transactions of every changed account, against the new
        // state: its pool transaction, its waiting transactions, and its returning
        // transactions that no block of the new chain includes; together, in nonce order.
        let mut returning: BTreeMap<Address, Vec<Transaction>> = BTreeMap::new();
        let mut seen: HashSet<TxHash> = HashSet::new();
        for tx_id in std::mem::take(&mut self.returning) {
            if !seen.insert(tx_id) || self.pool.contains(tx_id) || self.is_included(tx_id) {
                continue;
            }
            // A transaction that names no sender is placed under no account.
            if let Some(transaction) = self.storage.tx(tx_id)
                && let Some(sender) = transaction.sender()
            {
                returning.entry(sender).or_default().push(transaction);
            }
        }
        // The pool's order is by the priority fee at the next block's base price.
        let tip_header = self.chain.get(tip.hash).expect("tip is stored").header;
        self.pool
            .set_base_price(u128::from(self.rules.next_base_price(&tip_header)));
        let mut accounts = std::mem::take(&mut self.touched);
        accounts.extend(returning.keys().copied());
        if std::mem::take(&mut self.undone_since_tip_change) {
            // Undoing a block can remove a recipient's record, which raises the gas of a
            // transaction that pays it: every pool and waiting transaction is checked again.
            accounts.extend(self.pool.senders());
            accounts.extend(self.waiting.senders());
        }
        for account in accounts {
            let returned = returning.remove(&account).unwrap_or_default();
            self.place_again(account, returned, now);
        }

        // Steps 3–4: the time limits.
        self.age_out(now);

        self.first_seen_at_height
            .retain(|height, _| height.plus(FIRST_SEEN_RETENTION) >= tip.height);
        let (chain, pending) = (&self.chain, &self.pending);
        self.relay.retain(|hash, _| {
            let height = chain
                .get(*hash)
                .map(|stored| stored.height)
                .or_else(|| pending.get(*hash).map(|block| block.height));
            height.is_some_and(|height| height.plus(FIRST_SEEN_RETENTION) >= tip.height)
        });
        if new_tip {
            self.actions.push(Action::TipChanged(tip));
        }
        // A miner's candidates were for the tip before.
        let mut candidate_dropped = false;
        for state in self.peers.values_mut() {
            candidate_dropped |= state.candidate.take().is_some();
        }
        if candidate_dropped {
            self.emit_candidates();
        }
        self.rebuild_template(now, true);
    }

    /// E6 step 1 for one account.
    fn place_again(&mut self, account: Address, returned: Vec<Transaction>, now: u64) {
        let pool_tx = self.pool.of_sender(account);
        if returned.is_empty() && !self.waiting.has_sender(account) {
            // The common case: nothing but, at most, a pool transaction.
            let Some(pool_tx) = pool_tx else {
                return;
            };
            let gas = self
                .storage
                .tx(pool_tx)
                .and_then(|transaction| self.check_state(&transaction).ok());
            if let Some(gas) = gas {
                self.pool.set_gas(pool_tx, gas);
                return;
            }
        }
        // (transaction, offer): the pool's own is not announced again, a waiting one is
        // announced when it enters the pool, a returning one is not (one-shot propagation).
        let mut offers: Vec<(Transaction, Offer)> = Vec::new();
        if let Some(pool_tx) = pool_tx {
            let transaction = self.storage.tx(pool_tx);
            let entry = self.remove_from_pool(pool_tx);
            if let (Some(transaction), Some(entry)) = (transaction, entry) {
                offers.push((
                    transaction,
                    Offer {
                        from: None,
                        announce: false,
                        seen: entry.first_seen,
                    },
                ));
            }
        }
        for waiting in self.waiting.take_sender(account) {
            offers.push((
                waiting.transaction,
                Offer {
                    from: None,
                    announce: true,
                    seen: waiting.received,
                },
            ));
        }
        for transaction in returned {
            offers.push((
                transaction,
                Offer {
                    from: None,
                    announce: false,
                    seen: now,
                },
            ));
        }
        // Within a nonce the pool's own goes first: a tip change is no new offer, so another of
        // the sender's takes the slot only by the replacement margin, as on arrival.
        offers.sort_by_key(|(transaction, _)| {
            let body = &transaction.body;
            let tx_id = transaction.tx_hash();
            let is_not_the_pool_tx = pool_tx != Some(tx_id);
            (
                body.nonce,
                is_not_the_pool_tx,
                core::cmp::Reverse(body.priority),
                tx_id,
            )
        });
        for (transaction, offer) in offers {
            self.place(transaction, offer, now);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Header sync (design §3)
    // ---------------------------------------------------------------------------------------

    /// When a `GetHeaders` or `GetBlockTxIds` sent at `now` is given up on.
    const fn sync_reply_deadline(&self, now: u64) -> u64 {
        now.saturating_add(self.config.request_timeout_secs)
    }

    fn request_headers(&mut self, peer: PeerId, now: u64) {
        // The peer an interval is being synced from is asked for that interval's headers
        // alone: a second request would be answered on the same connection, and its page
        // taken for the interval's.
        if self
            .interval_sync
            .as_ref()
            .is_some_and(|sync| sync.peer == peer)
        {
            return;
        }
        let deadline = self.sync_reply_deadline(now);
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        if state.headers_in_flight {
            return;
        }
        state.headers_in_flight = true;
        state.headers_deadline = deadline;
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
        // The blocks after a fork point: genesis, which has no seal, is never among them.
        let headers: Vec<SealedHeader> = self
            .chain
            .main_chain_after(
                fork_point,
                request.stop_hash,
                self.config.max_headers_per_reply,
            )
            .into_iter()
            .map(|hash| SealedHeader {
                header: self.chain.get(hash).expect("on main chain").header,
                seal: self
                    .storage
                    .seal(hash)
                    .expect("every stored block but genesis has a seal"),
            })
            .collect();
        self.send(peer, Message::Headers(headers));
    }

    /// Design §2.4: the ID list of every requested block the node stores or holds as pending.
    fn on_get_block_tx_ids(&mut self, peer: PeerId, block_hashes: &[BlockHash]) {
        let mut reply = BlockTxIdsReply::default();
        for block_hash in block_hashes {
            let tx_ids = self.storage.block_txs(*block_hash).or_else(|| {
                self.pending
                    .get(*block_hash)
                    .map(|pending| pending.tx_ids.clone())
            });
            match tx_ids {
                Some(tx_ids) => reply.blocks.push(BlockTxIds {
                    block_hash: *block_hash,
                    tx_ids,
                }),
                None => reply.not_found.push(*block_hash),
            }
        }
        self.send(peer, Message::BlockTxIds(reply));
    }

    /// The checks of a header that need its parent and nothing of its transactions: the
    /// target its ancestors prescribe, `seal` as that target's worth of work on the header, and
    /// the base price (design §4.5 step 3, §3.5 step 1). The block hash does not cover the
    /// seal, so a seal that fails says nothing about the block: the caller must not mark the
    /// block invalid for it. `ancestor` resolves the headers before
    /// `parent`, for a difficulty rule that looks at several blocks. A failure is a
    /// [`HeaderRefusal`]. One function for a relayed block and for a header of a sync, so that
    /// the two cannot come to disagree.
    ///
    /// Last of them, the timestamp must be after the parent's (design §6.3). Whether it is too
    /// far ahead of the clock is not checked here: that is no refusal of the header
    /// ([`Self::is_too_new`]).
    ///
    /// A target the rule cannot give ([`HeaderRefusal::UnknownAncestor`]) is reported last: the
    /// seal is checked against the target the header carries, and the base price and the
    /// timestamp against the parent's, none of which needs the missing ancestor, so a header
    /// that fails any of them is a violation all the same.
    fn check_header(
        &self,
        header: &BlockHeader,
        seal: &Seal,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Result<(), HeaderRefusal> {
        let target_check = self.check_target(header, parent, ancestor);
        if let Err(HeaderRefusal::Violation(_)) = target_check {
            return target_check;
        }
        if seal
            .check(
                &header.hash(),
                self.rules.chain_id(),
                header.difficulty_target,
            )
            .is_err()
        {
            return Err(HeaderRefusal::Violation(
                DisconnectReason::InvalidProofOfWork,
            ));
        }
        self.check_base_price(header, parent)?;
        check_timestamp(header, parent)?;
        target_check
    }

    /// [`Self::check_header`] for a block candidate, which has no seal yet: the same checks in
    /// the same order, but for the work.
    fn check_header_without_seal(
        &self,
        header: &BlockHeader,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Result<(), HeaderRefusal> {
        let target_check = self.check_target(header, parent, ancestor);
        if let Err(HeaderRefusal::Violation(_)) = target_check {
            return target_check;
        }
        self.check_base_price(header, parent)?;
        check_timestamp(header, parent)?;
        target_check
    }

    /// Whether `header` is stamped further ahead of the local clock than the node accepts.
    /// Unlike the other header checks this one depends on when it is made, so it marks nothing
    /// invalid and penalizes nobody: clocks disagree, and the same header passes later.
    const fn is_too_new(&self, header: &BlockHeader, now: u64) -> bool {
        header.timestamp > now.saturating_add(self.config.max_future_timestamp_secs)
    }

    fn check_target(
        &self,
        header: &BlockHeader,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Result<(), HeaderRefusal> {
        let Some(target) = self.rules.next_target(parent, ancestor) else {
            return Err(HeaderRefusal::UnknownAncestor);
        };
        if header.difficulty_target != target {
            return Err(HeaderRefusal::Violation(DisconnectReason::WrongTarget));
        }
        Ok(())
    }

    fn check_base_price(
        &self,
        header: &BlockHeader,
        parent: &StoredHeader,
    ) -> Result<(), HeaderRefusal> {
        if header.base_price != self.rules.next_base_price(&parent.header) {
            return Err(HeaderRefusal::Violation(DisconnectReason::WrongBasePrice));
        }
        Ok(())
    }

    /// Headers a peer's sync holds: queued, awaiting their ID lists, or pending blocks.
    fn sync_backlog(&self, peer: PeerId) -> usize {
        let queued = self.peers.get(&peer).map_or(0, |state| {
            state.header_queue.len() + state.tx_ids_in_flight.len()
        });
        queued + self.pending.count_from(peer)
    }

    /// Design §3.5 steps 1–3: the headers must chain from a block we know, and each must
    /// pass [`Self::check_header`]: the prescribed target, the proof of work against it, the
    /// base price its parent prescribes and a timestamp after its parent's. They are queued
    /// until their transaction-ID lists are fetched (step 4). A header stamped too far ahead of
    /// the clock ends the listing there, with no penalty (design §6.3).
    fn on_headers(&mut self, peer: PeerId, headers: Vec<SealedHeader>, now: u64) {
        if self.on_interval_headers(peer, &headers, now) {
            return;
        }
        // The peer's headers not yet turned into blocks, for the first link and for the
        // ancestor lookups of the difficulty rule; and whether the page was asked for before
        // the sync ended, so that, continuing from where it was, it may not link.
        let (mut views, excused): (HashMap<BlockHash, StoredHeader>, bool) = {
            let state = self.peers.get_mut(&peer).expect("checked by caller");
            if !state.headers_in_flight {
                return;
            }
            state.headers_in_flight = false;
            let views = state
                .header_queue
                .iter()
                .chain(&state.tx_ids_in_flight)
                .chain(&state.last_header)
                .map(|stored| (stored.header.hash(), *stored))
                .collect();
            (views, std::mem::take(&mut state.excuse_unlinked_headers))
        };
        let full = headers.len() >= self.config.max_headers_per_reply;
        let cap = self.config.max_pending_headers_per_peer;
        let mut previous: Option<StoredHeader> = None;
        let mut last_received: Option<StoredHeader> = None;
        let mut cap_reached = false;
        let mut too_new = false;
        // Pending blocks of this listing that went back to the head of the peer's sync queue.
        let mut num_asked_again = 0;
        for SealedHeader { header, seal } in headers {
            let parent = match previous {
                Some(previous) => {
                    (header.parent_hash == previous.header.hash()).then_some(previous)
                }
                None => views
                    .get(&header.parent_hash)
                    .copied()
                    .or_else(|| self.block_view(header.parent_hash)),
            };
            let Some(parent) = parent else {
                if excused && previous.is_none() {
                    // No fault of the peer's: the page is dropped, and with it nothing of the
                    // ended sync is left.
                    self.schedule_sync(peer, now);
                } else {
                    self.disconnect(peer, DisconnectReason::HeadersNotLinked, now);
                }
                return;
            };
            let header_check = self.check_header(&header, &seal, &parent, &|hash| {
                views.get(&hash).copied().or_else(|| self.block_view(hash))
            });
            match header_check {
                Ok(()) => {}
                Err(HeaderRefusal::Violation(reason)) => {
                    self.disconnect(peer, reason, now);
                    return;
                }
                Err(HeaderRefusal::UnknownAncestor) => {
                    // The header's parent is known; an ancestor the difficulty rule reads is
                    // not: a pending block this node forgot since, by age or past the
                    // held-bytes cap (§4.5 step 8). No fault of the peer's. As when a queued
                    // header's parent is gone, the sync ends here; the peer's next
                    // announcement of a heavier chain starts another.
                    self.abandon_header_queue(peer);
                    self.schedule_sync(peer, now);
                    return;
                }
            }
            if self.is_too_new(&header, now) {
                // Its descendants are stamped later still.
                too_new = true;
                break;
            }
            let block_hash = header.hash();
            let view = StoredHeader {
                header,
                height: parent.height + 1,
                total_work: parent.total_work.plus(header.difficulty_target.work()),
                status: BlockStatus::Stored,
            };
            views.insert(block_hash, view);
            previous = Some(view);
            self.known(peer, block_hash.0);
            // A pending block is not queued again for its ID list, and the peer is a source of
            // what it lacks.
            self.sync_pending_from(peer, block_hash, &mut num_asked_again);
            let known = self.chain.contains(block_hash)
                || self.pending.contains(block_hash)
                || self.invalid_blocks.contains(&block_hash);
            if !known && self.sync_backlog(peer) >= cap {
                cap_reached = true;
                break;
            }
            let state = self.peers.get_mut(&peer).expect("still connected");
            state.best_header_work = state.best_header_work.max(view.total_work);
            if !known {
                state.header_queue.push_back(view);
                state.queued_seals.insert(block_hash, seal);
            }
            last_received = Some(view);
        }
        let state = self.peers.get_mut(&peer).expect("still connected");
        if last_received.is_some() {
            state.last_header = last_received;
        }
        if cap_reached {
            // The rest is asked for again from the last accepted header once the backlog
            // drains (`schedule_sync`); the peer is not synced yet.
            state.headers_paused = true;
        } else if too_new {
            // No further page is asked for, and the work the peer claimed is not held against
            // it: the claim counts headers this node does not accept yet. They are listed
            // again when the peer next announces a block this node cannot link. The peer is
            // not `headers_synced`: it holds headers past the ones taken here.
        } else if full && let Some(last) = last_received {
            if self.sync_backlog(peer) < cap {
                let locator = self.chain.locator_from(last.header.hash());
                let deadline = self.sync_reply_deadline(now);
                let state = self.peers.get_mut(&peer).expect("still connected");
                state.headers_in_flight = true;
                state.headers_deadline = deadline;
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
            // The peer's tip is reached: its header chain must hold the work it claimed
            // (design §3.8).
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

    /// Design §3.5 step 4, first half: the transaction-ID lists of synced headers. Each block
    /// is then handled like an announced one, in chain order.
    fn on_block_tx_ids(&mut self, peer: PeerId, reply: BlockTxIdsReply, now: u64) {
        if self.on_interval_block_tx_ids(peer, &reply, now) {
            return;
        }
        let mut expected = {
            let state = self.peers.get_mut(&peer).expect("checked by caller");
            std::mem::take(&mut state.tx_ids_in_flight)
        };
        if expected.is_empty() {
            return;
        }
        let mut lists: HashMap<BlockHash, Vec<TxHash>> = reply
            .blocks
            .into_iter()
            .map(|block| (block.block_hash, block.tx_ids))
            .collect();
        while let Some(queued) = expected.pop_front() {
            let header = queued.header;
            let block_hash = header.hash();
            let Some(tx_ids) = lists.remove(&block_hash) else {
                // The peer no longer holds the block: its chain changed. Start over from our
                // locator.
                self.abandon_header_queue(peer);
                self.request_headers(peer, now);
                break;
            };
            let queued_seal = self
                .peers
                .get(&peer)
                .and_then(|state| state.queued_seals.get(&block_hash).cloned());
            let Some(seal) = queued_seal else {
                // The header was queued twice and its first copy already became a block.
                continue;
            };
            let outcome = self.on_block(
                peer,
                RelayedBlock {
                    header,
                    seal: Box::new(seal),
                    tx_ids,
                },
                BlockOrigin::Sync,
                now,
            );
            if !matches!(outcome, BlockOutcome::PendingCapReached)
                && let Some(state) = self.peers.get_mut(&peer)
            {
                state.queued_seals.remove(&block_hash);
            }
            match outcome {
                BlockOutcome::Known | BlockOutcome::Accepted => {}
                BlockOutcome::Rejected | BlockOutcome::TooNew => {
                    // Its descendants cannot be accepted either.
                    self.abandon_header_queue(peer);
                    break;
                }
                BlockOutcome::PendingCapReached => {
                    if let Some(state) = self.peers.get_mut(&peer) {
                        expected.push_front(queued);
                        while let Some(queued) = expected.pop_back() {
                            state.header_queue.push_front(queued);
                        }
                    }
                    break;
                }
                BlockOutcome::UnknownParent => {
                    // Its headers linked when they arrived (design §3.5 step 1), so the parent,
                    // or an ancestor the difficulty rule reads, is a pending block this node
                    // forgot since, by age or past the held-bytes cap (§4.5 step 8): no fault
                    // of the peer's. The sync ends here; the peer's
                    // next announcement of a heavier chain starts another. A page already
                    // asked for continues from the old position and may not link: if so, it
                    // is dropped when it arrives.
                    self.abandon_header_queue(peer);
                    if let Some(state) = self.peers.get_mut(&peer)
                        && state.headers_in_flight
                    {
                        state.excuse_unlinked_headers = true;
                    }
                    break;
                }
            }
            if !self.peers.contains_key(&peer) {
                return;
            }
        }
        self.schedule_sync(peer, now);
    }

    /// Forgets the headers queued from a peer's sync.
    fn abandon_header_queue(&mut self, peer: PeerId) {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.header_queue.clear();
            state.tx_ids_in_flight.clear();
            state.queued_seals.clear();
            state.headers_paused = false;
            state.last_header = None;
        }
    }

    /// Drives a peer's sync: requests the ID lists of queued headers, then transactions block
    /// by block (design §3.5 step 4), and resumes a paused header sync once the backlog
    /// drained. Every caller is a step of the peer's sync, so a peer found idle here has just
    /// finished it.
    fn schedule_sync(&mut self, peer: PeerId, now: u64) {
        let Some(state) = self.peers.get(&peer) else {
            return;
        };
        let cap = self.config.max_pending_headers_per_peer;

        // Transaction-ID lists, one request at a time.
        let count = state
            .header_queue
            .iter()
            .take(MAX_BLOCKS_PER_TX_IDS_REQUEST)
            .count();
        if state.tx_ids_in_flight.is_empty() && count > 0 && self.pending.count_from(peer) < cap {
            let deadline = self.sync_reply_deadline(now);
            let state = self.peers.get_mut(&peer).expect("checked above");
            let batch: Vec<StoredHeader> = state.header_queue.drain(..count).collect();
            let block_hashes = batch.iter().map(|queued| queued.header.hash()).collect();
            state.tx_ids_in_flight.extend(batch);
            state.tx_ids_deadline = deadline;
            self.send(peer, Message::GetBlockTxIds(block_hashes));
        }

        // Transactions, block by block. One pass asks for at most `max_sync_txs_per_pass`
        // transactions, so that a window of full blocks does not fill the peer's send queue
        // either; the blocks left are asked for as those in flight are stored. The first
        // block of a pass is asked for whatever it lacks: a block is never split.
        let mut num_requested = 0;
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
            let missing: Vec<TxHash> = pending.missing.iter().copied().collect();
            if missing.is_empty() {
                continue;
            }
            if num_requested > 0
                && num_requested + missing.len() > self.config.max_sync_txs_per_pass
            {
                state.sync_queue.push_front(block_hash);
                break;
            }
            state.sync_in_flight.insert(block_hash);
            num_requested += missing.len();
            self.request_txs(peer, missing, now);
        }
        if self
            .peers
            .get(&peer)
            .is_some_and(|state| state.headers_paused)
            && self.sync_backlog(peer) < cap
        {
            let deadline = self.sync_reply_deadline(now);
            let state = self.peers.get_mut(&peer).expect("checked above");
            state.headers_paused = false;
            let locator = state.last_header.map_or_else(
                || self.chain.locator(),
                |last| self.chain.locator_from(last.header.hash()),
            );
            state.headers_in_flight = true;
            state.headers_deadline = deadline;
            self.send(
                peer,
                Message::GetHeaders(GetHeaders {
                    locator,
                    stop_hash: None,
                }),
            );
        }

        let Some(state) = self.peers.get(&peer) else {
            return;
        };
        if !state.is_syncing() {
            if self.is_synced() {
                self.announce_tip_once();
            }
            self.rebuild_template(now, true);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Block production (design §6)
    // ---------------------------------------------------------------------------------------

    /// The pool changed: rebuild now if allowed, else at the next tick (design §6.5, at most
    /// once per rebuild interval).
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

    /// The timestamp of a block this node would build on the tip at `now`, both in seconds
    /// since the Unix epoch: `now`, or one second after the tip's where the tip is stamped at
    /// `now` or ahead of it, since every header is stamped after its parent.
    fn next_block_timestamp(&self, now: u64) -> u64 {
        let tip_header = self
            .chain
            .get(self.chain.tip().hash)
            .expect("tip is stored")
            .header;
        // A tip stamped `u64::MAX` has no later second: the result is then the tip's own
        // timestamp, far past the bound on a block's timestamp, so nothing is built on it.
        now.max(tip_header.timestamp.saturating_add(1))
    }

    /// Builds the next template and emits it if it changed, or if `force` (a new tip or
    /// timestamp). Emits `Template(None)` when block production must stop: while the node is
    /// not synced, when the difficulty rule cannot say the target of the tip's child, or while
    /// a block on the tip would be stamped further ahead of the clock than nodes accept.
    ///
    /// The selection is made again every time; the block's gas and the root of its ID list
    /// are read and computed only when the tip or the selection changed, since they are
    /// functions of the two alone. A clock tick, and block production that resumes after a peer's sync,
    /// then cost no storage read.
    fn rebuild_template(&mut self, now: u64, force: bool) {
        let Some(producer_config) = self.config.producer else {
            return;
        };
        let Some(producer) = &self.producer else {
            return;
        };
        let tip = self.chain.tip();
        let tip_header = self.chain.get(tip.hash).expect("tip is stored");
        // A tip stamped ahead of this node's clock moves the block ahead with it; past the
        // bound no node would take the block yet, this one included, so none is built until
        // the clock catches up.
        let timestamp = self.next_block_timestamp(now);
        let stamped_in_bound =
            timestamp <= now.saturating_add(self.config.max_future_timestamp_secs);
        let shared = (self.is_synced() && stamped_in_bound)
            .then_some(())
            .and_then(|()| {
                let base_price = self.rules.next_base_price(&tip_header.header);
                // Every ancestor of the tip is in the chain, so only a rule that reads further
                // than genesis gives no target here. There is then no block to build.
                let target = self
                    .rules
                    .next_target(tip_header, &|hash| self.chain.get(hash).copied())?;
                // Design §6.2: pool transactions that are mature and eligible, their `price` at
                // or above the base price. Each is valid on the tip's state and the pool has one
                // per sender, so any selection passes the Nonce and Balance rules.
                let mature_before = now.saturating_sub(producer_config.maturity_secs);
                let candidates: Vec<TemplateCandidate> = self
                    .pool
                    .iter()
                    .filter(|(_, entry)| entry.first_seen <= mature_before)
                    .filter_map(|(tx_id, entry)| {
                        let priority_fee =
                            priority_fee(entry.price, entry.priority, u128::from(base_price))?;
                        Some(TemplateCandidate {
                            tx_id: *tx_id,
                            gas: entry.gas,
                            priority_fee,
                            first_seen: entry.first_seen,
                        })
                    })
                    .collect();
                let priority_fee_by_id: HashMap<TxHash, u128> = candidates
                    .iter()
                    .map(|candidate| (candidate.tx_id, candidate.priority_fee))
                    .collect();
                let (tx_ids, _) = select_transactions(
                    candidates,
                    self.config.block_gas_limit,
                    self.config.max_txs_per_block,
                );
                let built_before = producer
                    .last_shared
                    .as_ref()
                    .and_then(|built| built.content_for(tip.hash, &tx_ids));
                let content = built_before.unwrap_or_else(|| {
                    // The header's gas is exact: the selection executed in order, each
                    // transaction against the state after the previous one (two that pay one
                    // new address do not both create it). It is at most the sum the selection
                    // was bounded by.
                    let selected: Vec<Transaction> = tx_ids
                        .iter()
                        .map(|tx_id| {
                            self.storage
                                .tx(*tx_id)
                                .expect("a pool transaction is stored")
                        })
                        .collect();
                    let bodies: Vec<&TxBody> = selected
                        .iter()
                        .map(|transaction| &transaction.body)
                        .collect();
                    let gas_of_each = self.executor.gas_of_each_in_order(&self.storage, &bodies);
                    let gas_and_priority_fee: Vec<(u64, u128)> = tx_ids
                        .iter()
                        .zip(&gas_of_each)
                        .map(|(tx_id, gas)| {
                            let priority_fee = priority_fee_by_id
                                .get(tx_id)
                                .expect("a selected transaction was offered with its fee");
                            (*gas, *priority_fee)
                        })
                        .collect();
                    BlockContent {
                        gas: gas_of_each
                            .iter()
                            .fold(0u64, |total, gas| total.saturating_add(*gas)),
                        tx_list_commitment: tx_list_root(&tx_ids),
                        priority_fees: priority_fees(&gas_and_priority_fee),
                    }
                });
                Some(Arc::new(SharedTemplate::new(
                    tip, base_price, target, tx_ids, content,
                )))
            });
        let template = shared.as_ref().map(|shared| {
            SharedTemplate::clone(shared).into_template(producer_config.reward_address, timestamp)
        });
        let changed = match (&producer.template, &template) {
            (None, None) => false,
            (Some(old), Some(new)) => !old.same_block(new),
            _ => true,
        };
        let producer = self.producer.as_mut().expect("checked above");
        // A block held back for the clock is tried again at the next tick: nothing else
        // would rebuild a template that is not there.
        producer.dirty = !stamped_in_bound;
        if changed || force {
            producer
                .announced
                .retain(|announced| announced.header.parent_hash == tip.hash);
            // The candidates made for reward addresses are of the tip they were made on, and
            // of a producer that produces (design §6.5, §6.8).
            let on_the_same_tip = producer
                .last_shared
                .as_ref()
                .is_some_and(|last_shared| last_shared.parent_hash == tip.hash);
            if template.is_none() || !on_the_same_tip {
                producer.candidates.clear();
            }
            let mut candidate = None;
            if let Some(template) = &template {
                producer.last_shared = shared;
                producer.template = Some(template.clone());
                if !producer.announced.contains(template) {
                    if producer.announced.len() == MAX_REMEMBERED_CANDIDATES {
                        producer.announced.pop_front();
                    }
                    producer.announced.push_back(template.clone());
                    candidate = Some(template.header);
                }
            } else {
                producer.announced.clear();
                producer.template = None;
            }
            producer.last_rebuild = now;
            self.actions.push(Action::Template(template));
            if let Some(header) = candidate {
                let miner_peers = self.miner_peers();
                self.send_candidate(miner_peers, header);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Lookups
    // ---------------------------------------------------------------------------------------

    /// A stored or pending block as a header with height and work.
    fn block_view(&self, block_hash: BlockHash) -> Option<StoredHeader> {
        if let Some(stored) = self.chain.get(block_hash) {
            return Some(*stored);
        }
        self.pending.get(block_hash).map(|pending| StoredHeader {
            header: pending.header,
            height: pending.height,
            total_work: pending.total_work,
            status: BlockStatus::Stored,
        })
    }

    // ---------------------------------------------------------------------------------------
    // Peers and sending
    // ---------------------------------------------------------------------------------------

    fn send(&mut self, peer: PeerId, message: Message) {
        let hashes: Vec<Digest> = match &message {
            Message::TxAnnounce(tx_ids) => tx_ids.iter().map(|tx_id| tx_id.0).collect(),
            Message::BlockAnnounce(block) => vec![block.hash().0],
            Message::Txs(reply) => reply.txs.iter().map(|tx| tx.tx_hash().0).collect(),
            _ => Vec::new(),
        };
        debug_assert!(
            !matches!(&message, Message::TxAnnounce(tx_ids) if tx_ids.len() > MAX_TX_IDS_PER_ANNOUNCE)
        );
        if let Some(state) = self.peers.get_mut(&peer) {
            for hash in hashes {
                state.known_inventory.insert(hash);
            }
        }
        if message.channel() == Channel::Control {
            // A transaction announcement or request joins the control message queued to the
            // peer just before it, up to the list's limit (design §2, "One message for
            // many IDs"). One event can announce or ask for many transactions one at a time: a
            // reply of a block's transactions puts each in the pool, and a peer that goes away
            // hands each of its requests to a fallback. One message per transaction fills the
            // peer's send queue, and the service drops a peer whose queue is full. Only
            // consecutive messages join, so the order stays as sent.
            if let Some(&index) = self.last_control_send.get(&peer)
                && let Some(Action::Send {
                    message: queued, ..
                }) = self.actions.get_mut(index)
                && append_tx_ids(queued, &message)
            {
                return;
            }
            self.last_control_send.insert(peer, self.actions.len());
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

    /// Pool peers other than `except` not known to have `hash`, in id order.
    fn pool_peers(&self, except: Option<PeerId>, hash: Digest) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(id, peer)| Some(**id) != except && peer.is_pool_peer())
            .filter(|(_, peer)| !peer.known_inventory.contains(&hash))
            .map(|(id, _)| *id)
            .collect();
        peers.sort();
        peers
    }

    /// Handshaken peers without a pool not known to have `hash`, in id order.
    fn non_pool_peers(&self, hash: Digest) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                peer.is_handshaken()
                    && !peer.is_pool_peer()
                    && !peer.known_inventory.contains(&hash)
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

    /// Design §4.8, ban: only for an invalid authorization, and the peer that sent it. The
    /// node's policy, not a protocol rule.
    fn ban(&mut self, peer: PeerId, now: u64) {
        let Some(state) = self.peers.get(&peer) else {
            return;
        };
        let ip = state.ip;
        self.bans.insert(ip, now);
        self.storage
            .write(vec![WriteOp::PutBan { ip, banned_at: now }]);
        self.actions.push(Action::Ban {
            peer,
            ip,
            until: Self::ban_end(&self.config, now),
        });
        self.remove_peer(peer, now);
    }

    /// Forgets a peer: its in-flight requests move to their fallbacks.
    fn remove_peer(&mut self, peer: PeerId, now: u64) {
        let Some(removed) = self.peers.remove(&peer) else {
            return;
        };
        if removed.candidate.is_some() {
            self.emit_candidates();
        }
        let mut to_retry = Vec::new();
        for (tx_id, request) in &mut self.in_flight {
            request.forget(peer);
            if request.asked == peer {
                to_retry.push(*tx_id);
            }
        }
        for tx_id in to_retry {
            self.retry_from_fallback(tx_id, now);
        }
        self.forget_proven_ranges_peer(peer);
        self.forget_interval_sync_peer(peer, now);
        if self.producer.is_some() && self.is_synced() {
            self.rebuild_template(now, false);
        }
    }
}

/// Appends the IDs of `message` to `queued` when both are transaction announcements or both
/// transaction requests, and the IDs fit under the kind's limit ([`MAX_TX_IDS_PER_ANNOUNCE`],
/// [`MAX_TX_IDS_PER_REQUEST`]). Returns whether they were appended; `queued` is unchanged
/// otherwise.
fn append_tx_ids(queued: &mut Message, message: &Message) -> bool {
    let (queued_ids, tx_ids, limit) = match (queued, message) {
        (Message::TxAnnounce(queued_ids), Message::TxAnnounce(tx_ids)) => {
            (queued_ids, tx_ids, MAX_TX_IDS_PER_ANNOUNCE)
        }
        (Message::GetTxs(queued_ids), Message::GetTxs(tx_ids)) => {
            (queued_ids, tx_ids, MAX_TX_IDS_PER_REQUEST)
        }
        _ => return false,
    };
    if queued_ids.len() + tx_ids.len() > limit {
        return false;
    }
    queued_ids.extend_from_slice(tx_ids);
    true
}

/// The account a block's application or reversal changes by writing `row`: the address the
/// row is under. `None` for a row of the queue of delayed transfers and for its counter, which
/// are under no address, and which no block a node applies writes yet.
fn touched_address(row: &StateRow) -> Option<Address> {
    match row {
        StateRow::Account(address, _) | StateRow::AccountConfig(address, _) => Some(*address),
        StateRow::DelayedTransfer(..) | StateRow::DelayedSequence(_) => None,
    }
}

/// Timestamps strictly increase along a chain, so the chain's time never goes back and a
/// difficulty period never measures a negative time.
fn check_timestamp(header: &BlockHeader, parent: &StoredHeader) -> Result<(), HeaderRefusal> {
    if header.timestamp <= parent.header.timestamp {
        return Err(HeaderRefusal::Violation(
            DisconnectReason::TimestampNotAfterParent,
        ));
    }
    Ok(())
}

/// The stateless rules one transaction of a block must meet (design §4.1): the second half of
/// the Price rule and the Amount rule.
fn check_tx_rules(header: &BlockHeader, body: &TxBody) -> Result<(), BlockRuleFailure> {
    if *body.price < u128::from(header.base_price) {
        return Err(BlockRuleFailure::PriceBelowBase);
    }
    if !body.has_positive_amounts() {
        return Err(BlockRuleFailure::NonPositiveAmount);
    }
    Ok(())
}

/// Whether `new` is above `old` by at least `bump_percent` percent, and strictly above it:
/// `new − old ≥ ⌈old × bump_percent / 100⌉`, computed exactly for every `u128`. A `priority` is
/// not bounded by the sender's balance, so the values can be too large to multiply by 100.
fn is_bumped(new: u128, old: u128, bump_percent: u64) -> bool {
    let Some(increase) = new.checked_sub(old).filter(|increase| *increase > 0) else {
        return false;
    };
    let bump_percent = u128::from(bump_percent);
    // old × bump / 100 = (old / 100) × bump + (old % 100) × bump / 100; the second term is
    // below 100 × 2^64, and only it has a fraction to round up.
    let whole = (old / 100).checked_mul(bump_percent);
    let rounded_up_rest = (old % 100 * bump_percent).div_ceil(100);
    // A required increase beyond a `u128` is one no `new` reaches.
    whole
        .and_then(|whole| whole.checked_add(rounded_up_rest))
        .is_some_and(|required_increase| increase >= required_increase)
}

#[cfg(test)]
#[path = "node_test.rs"]
mod tests;
