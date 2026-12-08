//! The service loop: runs a [`Node`] on real sockets. It accepts and dials peers through the
//! [`PeerManager`], reads messages into the node, carries out its actions, and exposes the
//! node to the rest of the process through a [`NodeHandle`].

use core::fmt;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::chain_proof::ChainProof;
use starknet_pq_p2p::hash::{Address, BlockHash, TxHash};
use starknet_pq_p2p::message::{Channel, Message};
use starknet_pq_p2p::node::{
    Action, ExtendProvenChainError, Node, NodeMetrics, OwnBlockError, ProvenTip, SubmitOutcome,
};
use starknet_pq_p2p::peer::Direction;
use starknet_pq_p2p::producer::Template;
use starknet_pq_p2p::proof_verifier::ProofVerifier;
use starknet_pq_p2p::proven_ranges_reply::RangeListing;
use starknet_pq_p2p::rules::ConsensusRules;
use starknet_pq_p2p::seal::Seal;
use starknet_pq_p2p::storage::{AccountRecord, ChainTip, Storage, StoredHeader};
use starknet_pq_p2p::transaction::{Transaction, TxBody};
use starknet_pq_p2p::tx_placement::TxPlacement;
use starknet_pq_p2p::units::{Height, NetworkId, PeerId};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::framing::{read_message, write_message};
use crate::message_stats::{MessageKindStats, MessageStats, NUM_MESSAGE_KINDS};
use crate::peer_manager::{PeerManager, PeerManagerConfig};
use crate::transport::{Acceptor, PeerLink, SessionAuthenticator, dial};

/// Messages queued to a peer's control connection before it is considered stalled.
const CONTROL_QUEUE: usize = 256;
/// Replies queued to a peer's bulk connection, written or not, before the node stops reading
/// the peer's requests (design §2, "One message for many IDs"): a peer may ask for more than
/// this at once, and is then served as fast as it reads.
const BULK_QUEUE: usize = 64;
/// Events kept for a slow subscriber before it starts missing some.
const EVENT_QUEUE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Where to accept peers; `None` for a dial-only node.
    pub listen: Option<SocketAddr>,
    pub network: NetworkId,
    pub peer_manager: PeerManagerConfig,
    pub dial_timeout: Duration,
    /// How long a connection has to send its preamble and be joined by its other half.
    pub pairing_timeout: Duration,
    /// How often the node's clock ticks and free outbound slots are refilled.
    pub tick_interval: Duration,
}

impl ServiceConfig {
    /// Listens on `listen` with default limits.
    pub fn new(network: NetworkId, listen: Option<SocketAddr>) -> Self {
        Self {
            listen,
            network,
            peer_manager: PeerManagerConfig::default(),
            dial_timeout: Duration::from_secs(5),
            pairing_timeout: Duration::from_secs(5),
            tick_interval: Duration::from_secs(1),
        }
    }
}

/// What the node reports to the process around it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    TipChanged(ChainTip),
    /// The producer's template changed: its header went to the miner peers as a block
    /// candidate. `None` when block production stopped.
    Template(Option<Template>),
    PeerConnected {
        peer: PeerId,
        addr: SocketAddr,
        direction: Direction,
    },
    PeerDisconnected {
        peer: PeerId,
        addr: SocketAddr,
    },
    /// A miner's block candidates changed: all it may seal now, one per peer, in peer-ID
    /// order. Empty when the tip changed.
    BlockCandidates(Vec<(PeerId, BlockHeader)>),
}

/// An account as the node holds it at its tip, read in one turn of the service: the record and
/// the pool transaction belong to `tip`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountAtTip {
    pub tip: ChainTip,
    pub record: AccountRecord,
    /// The account's transaction in the pool, if it has one: the pool holds at most one per
    /// account.
    pub pool_tx: Option<TxHash>,
}

/// The tip with its header, and the base price of the block after it, read in one turn of the
/// service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TipWithHeader {
    pub tip: ChainTip,
    pub header: BlockHeader,
    /// The base price the next block will carry, from the consensus rules.
    pub next_base_price: u128,
}

/// Where the node holds a transaction, and the tip it looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxStatus {
    pub tip: ChainTip,
    pub placement: TxPlacement,
}

/// Which stored block a read is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSelector {
    /// The tip.
    Tip,
    /// The block with this hash, on the current chain or off it.
    Hash(BlockHash),
    /// The current chain's block at this height.
    Height(Height),
}

/// A stored block: its header and transaction list, and its transactions' bodies when they
/// were asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockContents {
    pub hash: BlockHash,
    pub stored: StoredHeader,
    pub tx_ids: Vec<TxHash>,
    /// The bodies, in block order: `None` when not asked for, or when the node does not hold
    /// them all.
    pub bodies: Option<Vec<TxBody>>,
}

/// Whether the node has caught up with its peers, for a health check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncState {
    pub tip_height: Height,
    /// Whether no header sync or block download from a peer is under way
    /// ([`Node::is_synced`]): what a producer waits for before it produces.
    pub synced: bool,
    /// Whether the tip is the best block the node stores
    /// ([`Node::tip_is_best_stored_block`]): not after a start that found a stored block it
    /// had not connected, until the next stored block makes fork choice run.
    pub tip_is_best_stored_block: bool,
    pub num_peers: usize,
}

/// What became of a transaction handed to the node, with its sender's account read in the same
/// turn of the service: after a refusal, the record and the pool transaction are those the
/// refusal was decided against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitReport {
    pub outcome: SubmitOutcome,
    pub sender_account: AccountAtTip,
}

/// The service stopped, so the handle's request could not be served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceStopped;

impl fmt::Display for ServiceStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the node service stopped")
    }
}

impl std::error::Error for ServiceStopped {}

/// A warning for an unreachable static peer is repeated every this many failed dials.
const STATIC_PEER_WARN_EVERY: u32 = 12;

enum Command {
    SubmitTransaction(Box<Transaction>, oneshot::Sender<SubmitOutcome>),
    SubmitTransactionTo(Box<Transaction>, PeerId, oneshot::Sender<SubmitOutcome>),
    SubmitTransactionReporting(Box<Transaction>, oneshot::Sender<SubmitReport>),
    PoolPeers(oneshot::Sender<Vec<(PeerId, SocketAddr)>>),
    RemoveStaticPeer(SocketAddr),
    RebroadcastTransaction(TxHash, oneshot::Sender<bool>),
    OwnBlockFound(
        BlockHeader,
        Box<Seal>,
        oneshot::Sender<Result<BlockHash, OwnBlockError>>,
    ),
    BlockCandidates(oneshot::Sender<Vec<(PeerId, BlockHeader)>>),
    SubmitSeal(PeerId, BlockHash, Box<Seal>, oneshot::Sender<bool>),
    Seal(BlockHash, oneshot::Sender<Option<Seal>>),
    AddCandidate(SocketAddr),
    AddStaticPeer(SocketAddr),
    Tip(oneshot::Sender<ChainTip>),
    Metrics(oneshot::Sender<NodeMetrics>),
    NumPeers(oneshot::Sender<usize>),
    HasTx(TxHash, oneshot::Sender<bool>),
    Account(Address, oneshot::Sender<AccountRecord>),
    AccountAtTip(Address, oneshot::Sender<AccountAtTip>),
    TipWithHeader(oneshot::Sender<Option<TipWithHeader>>),
    TxStatus(TxHash, oneshot::Sender<TxStatus>),
    BlockContents(BlockSelector, bool, oneshot::Sender<Option<BlockContents>>),
    SyncState(oneshot::Sender<SyncState>),
    Template(oneshot::Sender<Option<Template>>),
    Header(BlockHash, oneshot::Sender<Option<StoredHeader>>),
    NumBlockTxs(BlockHash, oneshot::Sender<Option<usize>>),
    PoolSize(oneshot::Sender<usize>),
    WaitingSize(oneshot::Sender<usize>),
    MainChainAt(Height, oneshot::Sender<Option<BlockHash>>),
    BlockTransactions(BlockHash, oneshot::Sender<Option<Vec<Transaction>>>),
    SetProofVerifier(Box<dyn ProofVerifier + Send>),
    ProvenTip(oneshot::Sender<ProvenTip>),
    ChainProof(oneshot::Sender<Option<ChainProof>>),
    ProvenEndProof(oneshot::Sender<Option<ChainProof>>),
    RewindProvenChain(oneshot::Sender<ProvenTip>),
    ExtendProvenChain(
        BlockHash,
        Box<RangeListing>,
        oneshot::Sender<Result<(), ExtendProvenChainError>>,
    ),
    Shutdown,
}

/// A handle to a running service; cheap to clone.
#[derive(Clone)]
pub struct NodeHandle {
    commands: mpsc::Sender<Command>,
    events: broadcast::Sender<NodeEvent>,
    local_addr: Option<SocketAddr>,
    message_stats: Arc<MessageStats>,
}

impl NodeHandle {
    /// What the service's connections carried and what handling it cost since it started, at
    /// each kind's [`Message::kind`].
    pub fn message_stats(&self) -> [MessageKindStats; NUM_MESSAGE_KINDS] {
        self.message_stats.snapshot()
    }

    /// The address peers can dial, if the service listens.
    pub const fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Events from now on. A subscriber that falls behind misses the oldest events.
    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    async fn ask<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, ServiceStopped> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.commands
            .send(make(reply_tx))
            .await
            .map_err(|_| ServiceStopped)?;
        reply_rx.await.map_err(|_| ServiceStopped)
    }

    async fn tell(&self, command: Command) -> Result<(), ServiceStopped> {
        self.commands
            .send(command)
            .await
            .map_err(|_| ServiceStopped)
    }

    /// Hands the node a transaction locally (a wallet's entry point): verified and placed
    /// like one fetched from a peer, and announced if it enters the pool.
    pub async fn submit_transaction(
        &self,
        transaction: Transaction,
    ) -> Result<SubmitOutcome, ServiceStopped> {
        self.ask(|reply| Command::SubmitTransaction(Box::new(transaction), reply))
            .await
    }

    /// [`Self::submit_transaction`], also returning the sender's account as it stood in the
    /// same turn of the service, after the node placed or refused the transaction.
    pub async fn submit_transaction_reporting(
        &self,
        transaction: Transaction,
    ) -> Result<SubmitReport, ServiceStopped> {
        self.ask(|reply| Command::SubmitTransactionReporting(Box::new(transaction), reply))
            .await
    }

    /// Hands the node a transaction to announce to `peer` alone; see
    /// [`Node::submit_transaction_to`].
    pub async fn submit_transaction_to(
        &self,
        transaction: Transaction,
        peer: PeerId,
    ) -> Result<SubmitOutcome, ServiceStopped> {
        self.ask(|reply| Command::SubmitTransactionTo(Box::new(transaction), peer, reply))
            .await
    }

    /// The connected peers that keep a pool, with their addresses, in address order.
    pub async fn pool_peers(&self) -> Result<Vec<(PeerId, SocketAddr)>, ServiceStopped> {
        self.ask(Command::PoolPeers).await
    }

    /// Announces a transaction of this node's pool to every pool peer again; `false` if it is
    /// not in the pool. For the transaction's originator when it is not included after a while.
    pub async fn rebroadcast_transaction(&self, tx_id: TxHash) -> Result<bool, ServiceStopped> {
        self.ask(|reply| Command::RebroadcastTransaction(tx_id, reply))
            .await
    }

    /// Reports a seal of `header`, a block candidate this producer announced on its tip: what
    /// a miner peer's `CandidateSeal` does, from the process itself.
    pub async fn own_block_found(
        &self,
        header: BlockHeader,
        seal: Seal,
    ) -> Result<Result<BlockHash, OwnBlockError>, ServiceStopped> {
        self.ask(|reply| Command::OwnBlockFound(header, Box::new(seal), reply))
            .await
    }

    /// The block candidates a miner may seal now, one per peer, in peer-ID order. Empty on a
    /// node that is not a miner.
    pub async fn block_candidates(&self) -> Result<Vec<(PeerId, BlockHeader)>, ServiceStopped> {
        self.ask(Command::BlockCandidates).await
    }

    /// Sends `seal` for the block `block_hash` to `peer`, and to nobody else, if the miner
    /// still holds that candidate from it. Returns whether it was sent.
    pub async fn submit_seal(
        &self,
        peer: PeerId,
        block_hash: BlockHash,
        seal: Seal,
    ) -> Result<bool, ServiceStopped> {
        self.ask(|reply| Command::SubmitSeal(peer, block_hash, Box::new(seal), reply))
            .await
    }

    /// The seal a stored block came with; `None` for genesis and for a block not stored.
    pub async fn seal(&self, block_hash: BlockHash) -> Result<Option<Seal>, ServiceStopped> {
        self.ask(|reply| Command::Seal(block_hash, reply)).await
    }

    /// Offers an address to dial, e.g. a bootnode or a discovered peer.
    pub async fn add_candidate(&self, addr: SocketAddr) -> Result<(), ServiceStopped> {
        self.tell(Command::AddCandidate(addr)).await
    }

    /// Names a peer the operator configured. Unlike a discovered address, it is dialed again
    /// every few seconds for as long as it is not connected, so the order in which the
    /// processes of a network start does not matter.
    pub async fn add_static_peer(&self, addr: SocketAddr) -> Result<(), ServiceStopped> {
        self.tell(Command::AddStaticPeer(addr)).await
    }

    /// Takes back [`Self::add_static_peer`], e.g. when the peer's name resolves to another
    /// address now.
    pub async fn remove_static_peer(&self, addr: SocketAddr) -> Result<(), ServiceStopped> {
        self.tell(Command::RemoveStaticPeer(addr)).await
    }

    pub async fn tip(&self) -> Result<ChainTip, ServiceStopped> {
        self.ask(Command::Tip).await
    }

    pub async fn metrics(&self) -> Result<NodeMetrics, ServiceStopped> {
        self.ask(Command::Metrics).await
    }

    pub async fn num_peers(&self) -> Result<usize, ServiceStopped> {
        self.ask(Command::NumPeers).await
    }

    /// Whether the node's tables hold the transaction: in the pool, in a stored block, or held
    /// for a pending block.
    pub async fn has_tx(&self, tx_id: TxHash) -> Result<bool, ServiceStopped> {
        self.ask(|reply| Command::HasTx(tx_id, reply)).await
    }

    /// The account's balance and nonce at the tip.
    pub async fn account(&self, address: Address) -> Result<AccountRecord, ServiceStopped> {
        self.ask(|reply| Command::Account(address, reply)).await
    }

    /// The account's record and its pool transaction, with the tip they belong to.
    pub async fn account_at_tip(&self, address: Address) -> Result<AccountAtTip, ServiceStopped> {
        self.ask(|reply| Command::AccountAtTip(address, reply))
            .await
    }

    /// The tip, its header and the next block's base price; `None` only if the tip's header
    /// is missing from the node's index, which a sound node never has.
    pub async fn tip_with_header(&self) -> Result<Option<TipWithHeader>, ServiceStopped> {
        self.ask(Command::TipWithHeader).await
    }

    /// Where the node holds the transaction ([`Node::tx_placement`]), with the tip it looked
    /// at.
    pub async fn tx_status(&self, tx_id: TxHash) -> Result<TxStatus, ServiceStopped> {
        self.ask(|reply| Command::TxStatus(tx_id, reply)).await
    }

    /// The selected stored block with its transaction list, and the bodies if `with_bodies`;
    /// `None` for a block the node does not store, or a height above the tip.
    pub async fn block_contents(
        &self,
        selector: BlockSelector,
        with_bodies: bool,
    ) -> Result<Option<BlockContents>, ServiceStopped> {
        self.ask(|reply| Command::BlockContents(selector, with_bodies, reply))
            .await
    }

    /// Whether the node has caught up with its peers, and how many it has.
    pub async fn sync_state(&self) -> Result<SyncState, ServiceStopped> {
        self.ask(Command::SyncState).await
    }

    pub async fn template(&self) -> Result<Option<Template>, ServiceStopped> {
        self.ask(Command::Template).await
    }

    /// A stored block's header; `None` for an unknown or still pending block.
    pub async fn header(
        &self,
        block_hash: BlockHash,
    ) -> Result<Option<StoredHeader>, ServiceStopped> {
        self.ask(|reply| Command::Header(block_hash, reply)).await
    }

    /// The number of transactions in a stored block.
    pub async fn num_block_txs(
        &self,
        block_hash: BlockHash,
    ) -> Result<Option<usize>, ServiceStopped> {
        self.ask(|reply| Command::NumBlockTxs(block_hash, reply))
            .await
    }

    /// Transactions in the pool: valid on the tip's state, one per sender.
    pub async fn pool_size(&self) -> Result<usize, ServiceStopped> {
        self.ask(Command::PoolSize).await
    }

    /// Transactions in the waiting cache.
    pub async fn waiting_size(&self) -> Result<usize, ServiceStopped> {
        self.ask(Command::WaitingSize).await
    }

    /// The hash of the current chain's block at `height`; `None` above the tip.
    pub async fn main_chain_at(&self, height: Height) -> Result<Option<BlockHash>, ServiceStopped> {
        self.ask(|reply| Command::MainChainAt(height, reply)).await
    }

    /// A stored block's transactions, in block order, each with the authorization the node
    /// holds; `None` for a block not stored, or one whose transactions are not all held with
    /// their authorization (a row may hold the body alone: design §8.7).
    pub async fn block_transactions(
        &self,
        block_hash: BlockHash,
    ) -> Result<Option<Vec<Transaction>>, ServiceStopped> {
        self.ask(|reply| Command::BlockTransactions(block_hash, reply))
            .await
    }

    /// Gives the node the verifier of its network's proof format (design §8.8). Until then it
    /// extends its proven chain by no listing.
    pub async fn set_proof_verifier(
        &self,
        verifier: Box<dyn ProofVerifier + Send>,
    ) -> Result<(), ServiceStopped> {
        self.tell(Command::SetProofVerifier(verifier)).await
    }

    /// Where the node's proven chain ends, and how much of it lies past its last checkpoint
    /// (design §8.4).
    pub async fn proven_tip(&self) -> Result<ProvenTip, ServiceStopped> {
        self.ask(Command::ProvenTip).await
    }

    /// The node's latest chain proof, if it holds one (design §8.4): its bytes included,
    /// about 173 KB under the standard format, so not for a caller that polls.
    pub async fn chain_proof(&self) -> Result<Option<ChainProof>, ServiceStopped> {
        self.ask(Command::ChainProof).await
    }

    /// The chain proof that ends where the node's proven chain does, if it holds one
    /// ([`Node::proven_end_proof`]): what a prover folds its next range onto.
    pub async fn proven_end_proof(&self) -> Result<Option<ChainProof>, ServiceStopped> {
        self.ask(Command::ProvenEndProof).await
    }

    /// Takes the node's proven chain back to its last checkpoint
    /// ([`Node::rewind_proven_chain_to_last_checkpoint`]), and returns where it then ends: for
    /// a prover that holds no chain proof at the proven chain's end.
    pub async fn rewind_proven_chain_to_last_checkpoint(
        &self,
    ) -> Result<ProvenTip, ServiceStopped> {
        self.ask(Command::RewindProvenChain).await
    }

    /// Extends the node's proven chain by `listing`, whose first range starts after the block
    /// `after` (design §8.4): a prover's entry point. The node verifies the listing as it
    /// would a peer's ([`Node::extend_proven_chain`]).
    pub async fn extend_proven_chain(
        &self,
        after: BlockHash,
        listing: RangeListing,
    ) -> Result<Result<(), ExtendProvenChainError>, ServiceStopped> {
        self.ask(|reply| Command::ExtendProvenChain(after, Box::new(listing), reply))
            .await
    }

    /// Stops the service; peers are dropped.
    pub async fn shutdown(&self) -> Result<(), ServiceStopped> {
        self.tell(Command::Shutdown).await
    }
}

enum Inbound {
    /// A message a peer sent. One from its control connection comes with the place in the
    /// peer's bulk queue that its reader reserved for the reply.
    Message(PeerId, Box<Message>, Option<mpsc::OwnedPermit<Message>>),
    Gone(PeerId),
}

enum LinkEvent {
    /// A peer whose connections are paired and authenticated.
    Ready(PeerLink),
    DialFailed {
        addr: SocketAddr,
        failures: u32,
    },
    InboundFailed {
        addr: SocketAddr,
    },
}

struct ConnectedPeer {
    addr: SocketAddr,
    control: mpsc::Sender<Message>,
    bulk: mpsc::Sender<Message>,
    tasks: Vec<JoinHandle<()>>,
}

impl ConnectedPeer {
    fn close(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Seconds since the Unix epoch.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

/// Starts the service around `node`; returns its handle and the task running it.
pub async fn start<S, R, A>(
    node: Node<S, R>,
    config: ServiceConfig,
    authenticator: A,
) -> io::Result<(NodeHandle, JoinHandle<()>)>
where
    S: Storage + Send + 'static,
    R: ConsensusRules + Send + 'static,
    A: SessionAuthenticator,
{
    let acceptor = match config.listen {
        Some(listen) => Some(Acceptor::bind(listen, config.network, config.pairing_timeout).await?),
        None => None,
    };
    let local_addr = acceptor.as_ref().map(Acceptor::local_addr);
    let (commands_tx, commands_rx) = mpsc::channel(64);
    let (events_tx, _) = broadcast::channel(EVENT_QUEUE);
    let (inbound_tx, inbound_rx) = mpsc::channel(1024);
    let (links_tx, links_rx) = mpsc::channel(64);
    let message_stats = Arc::new(MessageStats::default());
    // The node loaded its bans from storage; the manager, which chooses whom to dial and whom
    // to let in, starts with none and hears of a ban only when it is made.
    let mut manager = PeerManager::new(config.peer_manager);
    for (ip, until) in node.active_bans(now_secs()) {
        manager.ban(ip, until);
    }
    let service = Service {
        node,
        config,
        manager,
        authenticator: Arc::new(authenticator),
        next_peer_id: 1,
        peers: HashMap::new(),
        inbound_tx,
        inbound_rx,
        commands_rx,
        events: events_tx.clone(),
        links_tx,
        links_rx,
        acceptor,
        message_stats: Arc::clone(&message_stats),
    };
    let task = tokio::spawn(service.run());
    Ok((
        NodeHandle {
            commands: commands_tx,
            events: events_tx,
            local_addr,
            message_stats,
        },
        task,
    ))
}

struct Service<S, R, A> {
    node: Node<S, R>,
    config: ServiceConfig,
    manager: PeerManager,
    authenticator: Arc<A>,
    next_peer_id: u64,
    peers: HashMap<PeerId, ConnectedPeer>,
    inbound_tx: mpsc::Sender<Inbound>,
    inbound_rx: mpsc::Receiver<Inbound>,
    commands_rx: mpsc::Receiver<Command>,
    events: broadcast::Sender<NodeEvent>,
    links_tx: mpsc::Sender<LinkEvent>,
    links_rx: mpsc::Receiver<LinkEvent>,
    acceptor: Option<Acceptor>,
    message_stats: Arc<MessageStats>,
}

impl<S, R, A> Service<S, R, A>
where
    S: Storage + Send + 'static,
    R: ConsensusRules + Send + 'static,
    A: SessionAuthenticator,
{
    async fn run(mut self) {
        let mut ticker = tokio::time::interval(self.config.tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.dispatch_actions(None);
        loop {
            let reply_slot = tokio::select! {
                Some(inbound) = self.inbound_rx.recv() => match inbound {
                    Inbound::Message(peer, message, reply_slot) => {
                        let kind = message.kind();
                        let started = Instant::now();
                        self.node.handle_message(peer, *message, now_secs());
                        self.message_stats.record_handling(kind, started.elapsed());
                        reply_slot.map(|reply_slot| (peer, reply_slot))
                    }
                    Inbound::Gone(peer) => {
                        self.peer_gone(peer);
                        None
                    }
                },
                Some(command) = self.commands_rx.recv() => {
                    if !self.handle_command(command) {
                        break;
                    }
                    None
                }
                Some(link) = self.links_rx.recv() => {
                    self.handle_link_event(link);
                    None
                }
                Some(link) = accept(self.acceptor.as_mut()) => {
                    self.on_inbound(link);
                    None
                }
                _ = ticker.tick() => {
                    self.node.tick(now_secs());
                    self.refill_dials();
                    None
                }
            };
            self.dispatch_actions(reply_slot);
        }
        for (_, peer) in self.peers.drain() {
            peer.close();
        }
        info!(target: "net::service", "stopped");
    }

    /// The account at `address` as the node holds it now.
    fn account_at_tip(&self, address: Address) -> AccountAtTip {
        AccountAtTip {
            tip: self.node.tip(),
            record: self.node.account(address),
            pool_tx: self.node.pool().of_sender(address),
        }
    }

    /// The stored block `selector` names, for [`NodeHandle::block_contents`].
    fn block_contents(&self, selector: BlockSelector, with_bodies: bool) -> Option<BlockContents> {
        let chain = self.node.chain();
        let hash = match selector {
            BlockSelector::Tip => chain.tip().hash,
            BlockSelector::Hash(hash) => hash,
            BlockSelector::Height(height) => chain.main_chain_at(height)?,
        };
        let stored = *chain.get(hash)?;
        let storage = self.node.storage();
        let tx_ids = storage.block_txs(hash)?;
        let bodies = if with_bodies {
            storage
                .tx_bodies(&tx_ids)
                .into_iter()
                .collect::<Option<Vec<_>>>()
        } else {
            None
        };
        Some(BlockContents {
            hash,
            stored,
            tx_ids,
            bodies,
        })
    }

    /// Returns `false` on shutdown.
    fn handle_command(&mut self, command: Command) -> bool {
        let now = now_secs();
        match command {
            Command::SubmitTransaction(transaction, reply) => {
                let _ = reply.send(self.node.submit_transaction(*transaction, now));
            }
            Command::SubmitTransactionReporting(transaction, reply) => {
                let sender = transaction.body.sender;
                let outcome = self.node.submit_transaction(*transaction, now);
                let _ = reply.send(SubmitReport {
                    outcome,
                    sender_account: self.account_at_tip(sender),
                });
            }
            Command::SubmitTransactionTo(transaction, peer, reply) => {
                let _ = reply.send(self.node.submit_transaction_to(*transaction, peer, now));
            }
            Command::PoolPeers(reply) => {
                let mut peers: Vec<(PeerId, SocketAddr)> = self
                    .node
                    .pool_peer_ids()
                    .into_iter()
                    .filter_map(|peer| Some((peer, self.peers.get(&peer)?.addr)))
                    .collect();
                peers.sort_by_key(|(_, addr)| *addr);
                let _ = reply.send(peers);
            }
            Command::RemoveStaticPeer(addr) => self.manager.remove_static_peer(addr),
            Command::RebroadcastTransaction(tx_id, reply) => {
                let _ = reply.send(self.node.rebroadcast_transaction(tx_id));
            }
            Command::OwnBlockFound(header, seal, reply) => {
                let _ = reply.send(self.node.own_block_found(header, *seal, now));
            }
            Command::BlockCandidates(reply) => {
                let _ = reply.send(self.node.block_candidates());
            }
            Command::SubmitSeal(peer, block_hash, seal, reply) => {
                let _ = reply.send(self.node.submit_seal(peer, block_hash, *seal));
            }
            Command::Seal(block_hash, reply) => {
                let _ = reply.send(self.node.storage().seal(block_hash));
            }
            Command::AddCandidate(addr) => {
                self.manager.add_candidate(addr, now);
                self.refill_dials();
            }
            Command::AddStaticPeer(addr) => {
                self.manager.add_static_peer(addr);
                self.refill_dials();
            }
            Command::Tip(reply) => {
                let _ = reply.send(self.node.tip());
            }
            Command::Metrics(reply) => {
                let _ = reply.send(self.node.metrics());
            }
            Command::NumPeers(reply) => {
                let _ = reply.send(self.node.num_peers());
            }
            Command::HasTx(tx_id, reply) => {
                let _ = reply.send(self.node.storage().has_tx(tx_id));
            }
            Command::Account(address, reply) => {
                let _ = reply.send(self.node.account(address));
            }
            Command::AccountAtTip(address, reply) => {
                let _ = reply.send(self.account_at_tip(address));
            }
            Command::TipWithHeader(reply) => {
                let tip = self.node.tip();
                let _ = reply.send(self.node.chain().get(tip.hash).map(|stored| TipWithHeader {
                    tip,
                    header: stored.header,
                    next_base_price: self.node.pool().base_price(),
                }));
            }
            Command::TxStatus(tx_id, reply) => {
                let _ = reply.send(TxStatus {
                    tip: self.node.tip(),
                    placement: self.node.tx_placement(tx_id),
                });
            }
            Command::BlockContents(selector, with_bodies, reply) => {
                let _ = reply.send(self.block_contents(selector, with_bodies));
            }
            Command::SyncState(reply) => {
                let _ = reply.send(SyncState {
                    tip_height: self.node.tip().height,
                    synced: self.node.is_synced(),
                    tip_is_best_stored_block: self.node.tip_is_best_stored_block(),
                    num_peers: self.node.num_peers(),
                });
            }
            Command::Template(reply) => {
                let _ = reply.send(self.node.template().cloned());
            }
            Command::Header(block_hash, reply) => {
                let _ = reply.send(self.node.chain().get(block_hash).copied());
            }
            Command::NumBlockTxs(block_hash, reply) => {
                let num_txs = self.node.storage().block_txs(block_hash);
                let _ = reply.send(num_txs.map(|tx_ids| tx_ids.len()));
            }
            Command::PoolSize(reply) => {
                let _ = reply.send(self.node.pool().len());
            }
            Command::WaitingSize(reply) => {
                let _ = reply.send(self.node.waiting().len());
            }
            Command::MainChainAt(height, reply) => {
                let _ = reply.send(self.node.chain().main_chain_at(height));
            }
            Command::BlockTransactions(block_hash, reply) => {
                // One read of all of a block's rows, which may be thousands, on the service task.
                let storage = self.node.storage();
                let transactions = storage.block_txs(block_hash).and_then(|tx_ids| {
                    storage.txs(&tx_ids).into_iter().collect::<Option<Vec<_>>>()
                });
                let _ = reply.send(transactions);
            }
            Command::SetProofVerifier(verifier) => self.node.set_proof_verifier(verifier),
            Command::ProvenTip(reply) => {
                let _ = reply.send(self.node.proven_tip());
            }
            Command::ChainProof(reply) => {
                let _ = reply.send(self.node.storage().chain_proof());
            }
            Command::ProvenEndProof(reply) => {
                let _ = reply.send(self.node.proven_end_proof());
            }
            Command::RewindProvenChain(reply) => {
                self.node.rewind_proven_chain_to_last_checkpoint();
                let _ = reply.send(self.node.proven_tip());
            }
            Command::ExtendProvenChain(after, listing, reply) => {
                // Verifying a proof takes tens of milliseconds, on the service task: a prover
                // gives its node one listing per range.
                let _ = reply.send(self.node.extend_proven_chain(after, &listing));
            }
            Command::Shutdown => return false,
        }
        true
    }

    fn refill_dials(&mut self) {
        let now = now_secs();
        for (addr, failures) in self.manager.next_dials(now) {
            let network = self.config.network;
            let timeout = self.config.dial_timeout;
            let authenticator = Arc::clone(&self.authenticator);
            let links_tx = self.links_tx.clone();
            tokio::spawn(async move {
                let event = match dial(addr, network, timeout).await {
                    Ok(mut link) => match authenticator
                        .authenticate(&mut link.control, Direction::Outbound)
                        .await
                    {
                        Ok(()) => LinkEvent::Ready(link),
                        Err(error) => {
                            debug!(target: "net::service", %addr, %error, "session authentication failed");
                            LinkEvent::DialFailed {
                                addr,
                                failures: failures + 1,
                            }
                        }
                    },
                    Err(error) => {
                        debug!(target: "net::service", %addr, %error, "dial failed");
                        LinkEvent::DialFailed {
                            addr,
                            failures: failures + 1,
                        }
                    }
                };
                let _ = links_tx.send(event).await;
            });
        }
    }

    fn on_inbound(&mut self, mut link: PeerLink) {
        let now = now_secs();
        if !self.manager.accept_inbound(link.addr, now) {
            debug!(target: "net::service", addr = %link.addr, "inbound refused");
            return;
        }
        if self.node.is_banned(link.addr.ip(), now) {
            self.manager.disconnected(link.addr, now);
            return;
        }
        let authenticator = Arc::clone(&self.authenticator);
        let links_tx = self.links_tx.clone();
        tokio::spawn(async move {
            let event = match authenticator
                .authenticate(&mut link.control, Direction::Inbound)
                .await
            {
                Ok(()) => LinkEvent::Ready(link),
                Err(error) => {
                    debug!(target: "net::service", addr = %link.addr, %error, "session authentication failed");
                    LinkEvent::InboundFailed { addr: link.addr }
                }
            };
            let _ = links_tx.send(event).await;
        });
    }

    fn handle_link_event(&mut self, event: LinkEvent) {
        let now = now_secs();
        match event {
            LinkEvent::Ready(link) => {
                if link.direction == Direction::Outbound {
                    self.manager.dial_succeeded(link.addr);
                }
                self.register(link);
            }
            LinkEvent::DialFailed { addr, failures } => {
                // Once at the first failure, then once a minute at the static interval.
                if self.manager.is_static_peer(addr)
                    && (failures == 1 || failures % STATIC_PEER_WARN_EVERY == 0)
                {
                    warn!(target: "net::service", %addr, attempts = failures, "configured peer unreachable");
                }
                self.manager.dial_failed(addr, now, failures)
            }
            LinkEvent::InboundFailed { addr } => self.manager.disconnected(addr, now),
        }
    }

    /// Spawns the reader and writer tasks of a paired peer and tells the node.
    fn register(&mut self, link: PeerLink) {
        let peer = PeerId(self.next_peer_id);
        self.next_peer_id += 1;
        let (control_reader, control_writer) = link.control.into_split();
        let (bulk_reader, bulk_writer) = link.bulk.into_split();
        let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE);
        let (bulk_tx, bulk_rx) = mpsc::channel(BULK_QUEUE);
        let tasks = vec![
            // Requests arrive on the control connection and their replies leave on the bulk
            // one. The bulk reader reserves nothing: it carries the peer's replies, and two
            // nodes that each waited for the other's bulk queue would wait forever.
            tokio::spawn(reader_task(
                peer,
                control_reader,
                self.inbound_tx.clone(),
                Arc::clone(&self.message_stats),
                Some(bulk_tx.clone()),
            )),
            tokio::spawn(reader_task(
                peer,
                bulk_reader,
                self.inbound_tx.clone(),
                Arc::clone(&self.message_stats),
                None,
            )),
            tokio::spawn(writer_task(
                peer,
                control_writer,
                control_rx,
                self.inbound_tx.clone(),
                Arc::clone(&self.message_stats),
            )),
            tokio::spawn(writer_task(
                peer,
                bulk_writer,
                bulk_rx,
                self.inbound_tx.clone(),
                Arc::clone(&self.message_stats),
            )),
        ];
        self.peers.insert(
            peer,
            ConnectedPeer {
                addr: link.addr,
                control: control_tx,
                bulk: bulk_tx,
                tasks,
            },
        );
        debug!(target: "net::service", %peer, addr = %link.addr, direction = ?link.direction, "connected");
        let _ = self.events.send(NodeEvent::PeerConnected {
            peer,
            addr: link.addr,
            direction: link.direction,
        });
        self.node
            .peer_connected(peer, link.addr.ip(), link.direction, now_secs());
    }

    /// A reader or writer task ended: the connection is gone.
    fn peer_gone(&mut self, peer: PeerId) {
        if self.close_peer(peer) {
            self.node.peer_disconnected(peer, now_secs());
        }
    }

    /// Closes a peer's connections; `false` if it was already closed.
    fn close_peer(&mut self, peer: PeerId) -> bool {
        let Some(connected) = self.peers.remove(&peer) else {
            return false;
        };
        self.manager.disconnected(connected.addr, now_secs());
        let addr = connected.addr;
        connected.close();
        let _ = self.events.send(NodeEvent::PeerDisconnected { peer, addr });
        true
    }

    /// Carries out what the node asked for. `reply_slot` is the place reserved in a peer's bulk
    /// queue for the reply to the message just handled, when that message was a peer's on its
    /// control connection: the reply takes it, and a message that has none frees it here.
    fn dispatch_actions(&mut self, mut reply_slot: Option<(PeerId, mpsc::OwnedPermit<Message>)>) {
        for action in self.node.drain_actions() {
            match action {
                Action::Send { peer, message } => {
                    let Some(connected) = self.peers.get(&peer) else {
                        continue;
                    };
                    let queued = match message.channel() {
                        Channel::Control => connected.control.try_send(message),
                        Channel::Bulk => match reply_slot.take_if(|(asker, _)| *asker == peer) {
                            Some((_, reserved)) => {
                                reserved.send(message);
                                Ok(())
                            }
                            None => connected.bulk.try_send(message),
                        },
                    };
                    if let Err(error) = queued {
                        warn!(target: "net::service", %peer, %error, "send queue stalled, dropping peer");
                        self.peer_gone(peer);
                    }
                }
                Action::Disconnect { peer, reason } => {
                    info!(target: "net::service", %peer, ?reason, "disconnecting");
                    self.close_peer(peer);
                }
                Action::Ban { peer, ip, until } => {
                    warn!(target: "net::service", %peer, %ip, until, "banning");
                    self.manager.ban(ip, until);
                    self.close_peer(peer);
                }
                Action::Template(template) => {
                    let _ = self.events.send(NodeEvent::Template(template));
                }
                Action::TipChanged(tip) => {
                    let _ = self.events.send(NodeEvent::TipChanged(tip));
                }
                Action::BlockCandidates(candidates) => {
                    let _ = self.events.send(NodeEvent::BlockCandidates(candidates));
                }
            }
        }
    }
}

/// `acceptor.accept()`, or pending forever without a listener (so `select!` skips it).
async fn accept(acceptor: Option<&mut Acceptor>) -> Option<PeerLink> {
    match acceptor {
        Some(acceptor) => acceptor.accept().await,
        None => std::future::pending().await,
    }
}

async fn reader_task(
    peer: PeerId,
    mut reader: tokio::net::tcp::OwnedReadHalf,
    inbound: mpsc::Sender<Inbound>,
    message_stats: Arc<MessageStats>,
    reply_queue: Option<mpsc::Sender<Message>>,
) {
    loop {
        // A place in `reply_queue` is reserved before each message is read, whatever the
        // message: its bulk reply takes the place, and a message that has none frees it once
        // handled. So a peer that asks faster than it reads the replies is read more slowly,
        // not dropped, and while the queue is full none of its messages here is read.
        let reply_slot = match &reply_queue {
            Some(reply_queue) => match reply_queue.clone().reserve_owned().await {
                Ok(reply_slot) => Some(reply_slot),
                // The writer of the replies ended, and reported the peer gone.
                Err(_) => return,
            },
            None => None,
        };
        match read_message(&mut reader).await {
            Ok((message, frame_bytes)) => {
                message_stats.record_received(message.kind(), frame_bytes);
                if inbound
                    .send(Inbound::Message(peer, Box::new(message), reply_slot))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(error) => {
                debug!(target: "net::service", %peer, %error, "read ended");
                let _ = inbound.send(Inbound::Gone(peer)).await;
                return;
            }
        }
    }
}

async fn writer_task(
    peer: PeerId,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut outbound: mpsc::Receiver<Message>,
    inbound: mpsc::Sender<Inbound>,
    message_stats: Arc<MessageStats>,
) {
    while let Some(message) = outbound.recv().await {
        match write_message(&mut writer, &message).await {
            Ok(frame_bytes) => message_stats.record_sent(message.kind(), frame_bytes),
            Err(error) => {
                debug!(target: "net::service", %peer, %error, "write ended");
                let _ = inbound.send(Inbound::Gone(peer)).await;
                return;
            }
        }
    }
}
