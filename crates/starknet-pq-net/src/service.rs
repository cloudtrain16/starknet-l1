//! The service loop: runs a [`Node`] on real sockets. It accepts and dials peers through the
//! [`PeerManager`], reads messages into the node, carries out its actions, and exposes the
//! node to the rest of the process through a [`NodeHandle`].

use core::fmt;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
use starknet_pq_p2p::proof_verifier::{ProofCheckId, ProofVerifier};
use starknet_pq_p2p::proven_ranges_reply::RangeListing;
use starknet_pq_p2p::rules::ConsensusRules;
use starknet_pq_p2p::seal::Seal;
use starknet_pq_p2p::storage::{AccountRecord, ChainTip, Storage, StoredHeader};
use starknet_pq_p2p::transaction::{Transaction, TxBody};
use starknet_pq_p2p::tx_placement::TxPlacement;
use starknet_pq_p2p::units::{Height, NetworkId, PeerId};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::fee_receipt::{self, FeeReceipt};
use crate::framing::{encode_frame, read_message};
use crate::message_stats::{MessageKindStats, MessageStats, NUM_MESSAGE_KINDS};
use crate::peer_manager::{PeerManager, PeerManagerConfig};
use crate::proof_check_stats::{ProofCheckCounts, ProofCheckStats};
use crate::transport::{PeerLink, SessionAuthenticator, accept_peer, accept_stream, dial};

/// Messages queued to a peer before it is considered stalled, and dropped.
const SEND_QUEUE: usize = 256;
/// From this many bytes queued to a peer and not yet written, or
/// [`SEND_QUEUE_BUSY_MESSAGES`] messages, the peer's send queue is busy: the node does not
/// handle the peer's next request until the peer has read enough to bring the queue under
/// both (design §2, "Replies wait for the peer to read"). A message the node sends waits
/// behind what is queued, so this is the most that an announcement waits for, with the one
/// reply that took the queue past it: a megabyte is 80 ms at 100 Mbit/s and 0.8 s at
/// 10 Mbit/s. Bitcoin Core stops at the same size.
const SEND_QUEUE_BUSY_BYTES: usize = 1 << 20;
const SEND_QUEUE_BUSY_MESSAGES: usize = 64;
/// Control messages from a peer that wait for its send queue not to be busy, at most this many,
/// holding at most [`BACKLOG_BYTES`] on the wire (a single message may exceed them when it is
/// alone). A peer that is further ahead of what it reads is dropped. An honest peer asks for
/// no more than a sync pass names, which is a few hundred requests of about a kilobyte.
const BACKLOG_MESSAGES: usize = 4096;
const BACKLOG_BYTES: usize = 8 << 20;
/// Events kept for a slow subscriber before it starts missing some.
const EVENT_QUEUE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Where to accept peers; `None` for a dial-only node.
    pub listen: Option<SocketAddr>,
    pub network: NetworkId,
    pub peer_manager: PeerManagerConfig,
    pub dial_timeout: Duration,
    /// How long an accepted connection has to send its preamble.
    pub preamble_timeout: Duration,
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
            preamble_timeout: Duration::from_secs(5),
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
    /// The fees paid at this inclusion, when the node holds the execution data.
    pub receipt: Option<FeeReceipt>,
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
    /// Receipts in transaction order, when bodies were requested and the block was executed
    /// on the current chain.
    pub receipts: Option<Vec<FeeReceipt>>,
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
    SetProofVerifier(Box<dyn ProofVerifier + Send + Sync>),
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
    proof_check_stats: Arc<ProofCheckStats>,
}

impl NodeHandle {
    /// The authorization proofs the service verified for its node since it started, and the
    /// time that took.
    pub fn proof_check_counts(&self) -> ProofCheckCounts {
        self.proof_check_stats.snapshot()
    }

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
    /// extends its proven chain by no listing. The service verifies each proof on a thread
    /// of its own, so the verifier is shared between threads.
    pub async fn set_proof_verifier(
        &self,
        verifier: Box<dyn ProofVerifier + Send + Sync>,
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
    /// would a peer's ([`Node::begin_extend_proven_chain`]): the proof on a thread of its
    /// own, while the service goes on, and this returns once the verdict is in.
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
    /// A message a peer sent. A control message comes with what its gate waits for before it
    /// passes the peer's next one: the service drops it once it has handled the message and
    /// queued what the node sends in answer.
    Message(PeerId, Box<Message>, Option<OwnedSemaphorePermit>),
    Gone(PeerId),
}

/// What a peer's reader hands its gate.
enum Backlogged {
    /// A control message and the bytes its frame took on the wire. Boxed: a message that
    /// carries a header is far larger than the other variant.
    Message(Box<Message>, usize),
    /// The connection ended, for its reader or for its writer. The gate reports it once it
    /// has passed on the messages before.
    Closed,
}

/// What waits between a peer's reader and its gate: the count and the wire bytes of the control
/// messages, which the reader adds and the gate takes off.
#[derive(Debug, Default)]
struct Backlog {
    num_messages: AtomicUsize,
    num_bytes: AtomicUsize,
}

impl Backlog {
    /// Counts a message in, unless the backlog is over its limits with others in it.
    fn try_add(&self, wire_bytes: usize) -> bool {
        let num_messages = self.num_messages.load(Ordering::Relaxed);
        let num_bytes = self.num_bytes.load(Ordering::Relaxed);
        if num_messages > 0
            && (num_messages >= BACKLOG_MESSAGES || num_bytes + wire_bytes > BACKLOG_BYTES)
        {
            return false;
        }
        self.num_messages.fetch_add(1, Ordering::Relaxed);
        self.num_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
        true
    }

    fn remove(&self, wire_bytes: usize) {
        self.num_messages.fetch_sub(1, Ordering::Relaxed);
        self.num_bytes.fetch_sub(wire_bytes, Ordering::Relaxed);
    }
}

/// A message in a peer's send queue.
struct Outgoing {
    /// The message's [`Message::kind`].
    kind: usize,
    /// The message's frame, as it goes on the wire.
    frame: Vec<u8>,
    queued_at: Instant,
}

impl Outgoing {
    fn new(message: &Message) -> Self {
        Self {
            kind: message.kind(),
            frame: encode_frame(message),
            queued_at: Instant::now(),
        }
    }
}

/// What is queued to a peer and not yet written, the message being written included: the
/// count and the wire bytes, which the service adds and the peer's writer takes off.
#[derive(Debug, Default)]
struct SendLoad {
    num_messages: AtomicUsize,
    num_bytes: AtomicUsize,
    /// The connection ended, for its reader or for its writer: nobody waits for the queue any
    /// more.
    ended: AtomicBool,
    /// Told each time the writer takes a message off, and when the connection ends.
    lighter: Notify,
}

impl SendLoad {
    fn add(&self, wire_bytes: usize) {
        self.num_messages.fetch_add(1, Ordering::Relaxed);
        self.num_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
    }

    fn remove(&self, wire_bytes: usize) {
        self.num_messages.fetch_sub(1, Ordering::Relaxed);
        self.num_bytes.fetch_sub(wire_bytes, Ordering::Relaxed);
        self.lighter.notify_one();
    }

    /// Whether the queue is at one of its limits, [`SEND_QUEUE_BUSY_BYTES`] or
    /// [`SEND_QUEUE_BUSY_MESSAGES`].
    fn is_busy(&self) -> bool {
        self.num_bytes.load(Ordering::Relaxed) >= SEND_QUEUE_BUSY_BYTES
            || self.num_messages.load(Ordering::Relaxed) >= SEND_QUEUE_BUSY_MESSAGES
    }

    /// The connection ended: a wait for the queue ends too.
    fn end(&self) {
        self.ended.store(true, Ordering::Relaxed);
        self.lighter.notify_one();
    }

    /// The writer ended and what was queued will not be written: it no longer counts. What the
    /// node queues from here on is counted, and not written either, so the queue turns busy
    /// again after as much as it ever holds.
    fn forget_queued(&self) {
        self.num_messages.store(0, Ordering::Relaxed);
        self.num_bytes.store(0, Ordering::Relaxed);
    }

    /// Waits for the queue not to be busy. Returns `false` if the connection ended first, or
    /// has ended already, with the queue busy: a peer that is gone does not read it down. For
    /// one waiter, the peer's gate: `notify_one` keeps a wake-up that comes between the check
    /// and the wait.
    async fn wait_for_room(&self) -> bool {
        loop {
            if !self.is_busy() {
                return true;
            }
            if self.ended.load(Ordering::Relaxed) {
                return false;
            }
            self.lighter.notified().await;
        }
    }
}

enum LinkEvent {
    /// A peer whose connection is established and authenticated.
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
    send_queue: mpsc::Sender<Outgoing>,
    send_load: Arc<SendLoad>,
    tasks: Vec<JoinHandle<()>>,
}

impl ConnectedPeer {
    /// Queues `message` to the peer. Returns `false` if its send queue is full: the peer is
    /// stalled. A queue whose writer ended on a failed write takes nothing and is not stalled:
    /// the peer's gate reports the end, after the messages already read from the peer.
    fn queue(&self, message: &Message) -> bool {
        let outgoing = Outgoing::new(message);
        // Counted before it is queued: the writer takes it off once written.
        self.send_load.add(outgoing.frame.len());
        !matches!(
            self.send_queue.try_send(outgoing),
            Err(mpsc::error::TrySendError::Full(_))
        )
    }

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
    let listener = match config.listen {
        Some(listen) => Some(TcpListener::bind(listen).await?),
        None => None,
    };
    let local_addr = listener.as_ref().map(TcpListener::local_addr).transpose()?;
    let (commands_tx, commands_rx) = mpsc::channel(64);
    let (events_tx, _) = broadcast::channel(EVENT_QUEUE);
    let (inbound_tx, inbound_rx) = mpsc::channel(1024);
    let (links_tx, links_rx) = mpsc::channel(64);
    let message_stats = Arc::new(MessageStats::default());
    let proof_check_stats = Arc::new(ProofCheckStats::default());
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
        listener,
        message_stats: Arc::clone(&message_stats),
        delayed_tx_requests: BinaryHeap::new(),
        proof_check_stats: Arc::clone(&proof_check_stats),
        proof_checks: JoinSet::new(),
        listing_replies: HashMap::new(),
    };
    let task = tokio::spawn(service.run());
    Ok((
        NodeHandle {
            commands: commands_tx,
            events: events_tx,
            local_addr,
            message_stats,
            proof_check_stats,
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
    listener: Option<TcpListener>,
    message_stats: Arc<MessageStats>,
    /// The node's batches of delayed transaction requests, each with the time its delay ends,
    /// the earliest first.
    delayed_tx_requests: BinaryHeap<Reverse<(tokio::time::Instant, u64)>>,
    proof_check_stats: Arc<ProofCheckStats>,
    /// The proofs being verified for the node ([`Action::VerifyProof`]), each on a blocking
    /// thread: verifying one takes tens of milliseconds, which the service task does not
    /// spend. The node asks for few at a time, so this starts few threads.
    proof_checks: JoinSet<ProofChecked>,
    /// Who waits for the result of each listing a caller gave ([`Command::ExtendProvenChain`]),
    /// by the check of its proof.
    listing_replies: HashMap<ProofCheckId, oneshot::Sender<Result<(), ExtendProvenChainError>>>,
}

/// A proof the node asked to have verified, once it was.
struct ProofChecked {
    check: ProofCheckId,
    verifies: bool,
    /// How long verifying took.
    elapsed: Duration,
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
        self.dispatch_actions();
        loop {
            // Held until what the node sends in answer is queued: the peer's gate then looks at
            // the send queue with the answer in it.
            let being_handled = tokio::select! {
                Some(inbound) = self.inbound_rx.recv() => match inbound {
                    Inbound::Message(peer, message, being_handled) => {
                        let kind = message.kind();
                        let started = Instant::now();
                        self.node.handle_message(peer, *message, now_secs());
                        self.message_stats.record_handling(kind, started.elapsed());
                        being_handled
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
                (stream, addr) = accept(self.listener.as_ref()) => {
                    self.on_inbound(stream, addr);
                    None
                }
                batch = next_due(&mut self.delayed_tx_requests) => {
                    self.node.delayed_tx_requests_due(batch, now_secs());
                    None
                }
                Some(joined) = self.proof_checks.join_next() => {
                    self.on_proof_checked(joined);
                    None
                }
                _ = ticker.tick() => {
                    self.node.tick(now_secs());
                    self.refill_dials();
                    None
                }
            };
            self.dispatch_actions();
            drop(being_handled);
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
        let receipts = bodies.as_deref().and_then(|bodies| {
            if !chain.is_on_main_chain(hash) {
                return None;
            }
            let undo = if bodies.is_empty() {
                None
            } else {
                storage.block_undo(hash)
            };
            fee_receipt::for_block(&stored.header, bodies, undo)
        });
        Some(BlockContents {
            hash,
            stored,
            tx_ids,
            bodies,
            receipts,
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
                let placement = self.node.tx_placement(tx_id);
                let receipt = match placement {
                    TxPlacement::Included {
                        block_hash,
                        position,
                        ..
                    } => self
                        .block_contents(BlockSelector::Hash(block_hash), true)
                        .and_then(|block| block.receipts)
                        .and_then(|receipts| receipts.get(position).copied()),
                    _ => None,
                };
                let _ = reply.send(TxStatus {
                    tip: self.node.tip(),
                    placement,
                    receipt,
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
                match self.node.begin_extend_proven_chain(after, &listing) {
                    // The caller is answered with the verdict of the proof.
                    Ok(check) => {
                        self.listing_replies.insert(check, reply);
                    }
                    Err(error) => {
                        let _ = reply.send(Err(error));
                    }
                }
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
                        .authenticate(&mut link.stream, Direction::Outbound)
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

    /// A connection was accepted. Whether it may stay (its IP is not banned, and the caps on
    /// connections leave room) is decided here, before a byte is read from it; only then does a
    /// task wait for its preamble. The connection holds its place from here on, so the number
    /// of tasks waiting on strangers is bounded by the caps.
    fn on_inbound(&mut self, stream: TcpStream, addr: SocketAddr) {
        let now = now_secs();
        if !self.manager.accept_inbound(addr, now) {
            debug!(target: "net::service", %addr, "inbound refused");
            return;
        }
        if self.node.is_banned(addr.ip(), now) {
            self.manager.disconnected(addr, now);
            return;
        }
        let network = self.config.network;
        let preamble_timeout = self.config.preamble_timeout;
        let authenticator = Arc::clone(&self.authenticator);
        let links_tx = self.links_tx.clone();
        tokio::spawn(async move {
            let event = match accept_peer(stream, addr, network, preamble_timeout).await {
                Ok(mut link) => match authenticator
                    .authenticate(&mut link.stream, Direction::Inbound)
                    .await
                {
                    Ok(()) => LinkEvent::Ready(link),
                    Err(error) => {
                        debug!(target: "net::service", %addr, %error, "session authentication failed");
                        LinkEvent::InboundFailed { addr }
                    }
                },
                Err(error) => {
                    debug!(target: "net::service", %addr, %error, "inbound refused at its preamble");
                    LinkEvent::InboundFailed { addr }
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

    /// Spawns the tasks of an authenticated peer (a reader, a gate and a writer) and tells the
    /// node.
    fn register(&mut self, link: PeerLink) {
        let peer = PeerId(self.next_peer_id);
        self.next_peer_id += 1;
        let (reader, writer) = link.stream.into_split();
        let (send_queue_tx, send_queue_rx) = mpsc::channel(SEND_QUEUE);
        let send_load = Arc::new(SendLoad::default());
        let (backlog_tx, backlog_rx) = mpsc::unbounded_channel();
        let backlog = Arc::new(Backlog::default());
        let tasks = vec![
            tokio::spawn(reader_task(
                peer,
                reader,
                self.inbound_tx.clone(),
                backlog_tx.clone(),
                Arc::clone(&backlog),
                Arc::clone(&send_load),
                Arc::clone(&self.message_stats),
            )),
            tokio::spawn(gate_task(
                peer,
                backlog_rx,
                backlog,
                self.inbound_tx.clone(),
                Arc::clone(&send_load),
            )),
            tokio::spawn(writer_task(
                peer,
                writer,
                send_queue_rx,
                Arc::clone(&send_load),
                backlog_tx,
                Arc::clone(&self.message_stats),
            )),
        ];
        self.peers.insert(
            peer,
            ConnectedPeer {
                addr: link.addr,
                send_queue: send_queue_tx,
                send_load,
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

    /// Carries out what the node asked for.
    fn dispatch_actions(&mut self) {
        for action in self.node.drain_actions() {
            match action {
                Action::Send { peer, message } => {
                    let Some(connected) = self.peers.get(&peer) else {
                        continue;
                    };
                    if !connected.queue(&message) {
                        warn!(target: "net::service", %peer, "send queue stalled, dropping peer");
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
                Action::DelayTxRequests {
                    batch,
                    delay_millis,
                } => {
                    let due = tokio::time::Instant::now() + Duration::from_millis(delay_millis);
                    self.delayed_tx_requests.push(Reverse((due, batch)));
                }
                Action::VerifyProof {
                    check,
                    proof,
                    output,
                } => {
                    let verifier = self
                        .node
                        .proof_verifier()
                        .expect("a node asks for a proof to be verified only with a verifier");
                    self.proof_checks.spawn_blocking(move || {
                        let started = Instant::now();
                        let verifies = verifier.verifies(&proof, &output);
                        ProofChecked {
                            check,
                            verifies,
                            elapsed: started.elapsed(),
                        }
                    });
                }
            }
        }
    }

    /// Tells the node the verdict of a proof it asked to have verified, and the caller that
    /// gave the listing, if one did, the listing's result.
    fn on_proof_checked(&mut self, joined: Result<ProofChecked, JoinError>) {
        let ProofChecked {
            check,
            verifies,
            elapsed,
        } = match joined {
            Ok(checked) => checked,
            // A verifier that panics is a bug, here as on any thread: the service stops with
            // it, as it did when it verified on its own task.
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            // Only a runtime that is shutting down cancels a blocking task.
            Err(_) => return,
        };
        debug!(target: "net::service", check = check.0, verifies, ?elapsed, "proof verified");
        self.proof_check_stats.record(verifies, elapsed);
        let result = self.node.proof_verified(check, verifies, now_secs());
        if let Some(reply) = self.listing_replies.remove(&check) {
            let result = result.expect("the node returns the result of a listing a caller gave");
            let _ = reply.send(result);
        }
    }
}

/// The batch whose delay ends first, once it has ended; pending forever with no batch (so
/// `select!` skips it).
async fn next_due(delayed: &mut BinaryHeap<Reverse<(tokio::time::Instant, u64)>>) -> u64 {
    let Some(Reverse((due, batch))) = delayed.peek().copied() else {
        return std::future::pending().await;
    };
    tokio::time::sleep_until(due).await;
    delayed.pop();
    batch
}

/// `listener.accept()`, or pending forever without a listener (so `select!` skips it).
async fn accept(listener: Option<&TcpListener>) -> (TcpStream, SocketAddr) {
    match listener {
        Some(listener) => accept_stream(listener).await,
        None => std::future::pending().await,
    }
}

/// Reads a peer's messages off its connection.
///
/// A bulk message is a reply, and goes straight to the service. A control message may be a
/// request, which the node handles only while the peer's send queue is not busy (design §2,
/// "Replies wait for the peer to read"): it goes to the peer's [`gate_task`], which waits for
/// that, so this task never does. That matters because the connection is shared: the peer's
/// replies to us arrive on it too, and a reader that waited for our send queue to drain would
/// not read them, while the peer, in the same state, would not read ours: two nodes that each
/// waited for the other's replies would stop.
///
/// When the connection ends it tells the gate, which reports the end after the messages read
/// before it.
async fn reader_task<R: AsyncRead + Unpin>(
    peer: PeerId,
    mut reader: R,
    inbound: mpsc::Sender<Inbound>,
    gate: mpsc::UnboundedSender<Backlogged>,
    backlog: Arc<Backlog>,
    send_load: Arc<SendLoad>,
    message_stats: Arc<MessageStats>,
) {
    loop {
        match read_message(&mut reader).await {
            Ok((message, wire_bytes)) => {
                message_stats.record_received(message.kind(), wire_bytes);
                match message.channel() {
                    Channel::Bulk => {
                        if inbound
                            .send(Inbound::Message(peer, Box::new(message), None))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Channel::Control => {
                        if !backlog.try_add(wire_bytes) {
                            warn!(target: "net::service", %peer, "peer is too far ahead of what it reads, dropping it");
                            let _ = inbound.send(Inbound::Gone(peer)).await;
                            return;
                        }
                        if gate
                            .send(Backlogged::Message(Box::new(message), wire_bytes))
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            Err(error) => {
                debug!(target: "net::service", %peer, %error, "read ended");
                send_load.end();
                let _ = gate.send(Backlogged::Closed);
                return;
            }
        }
    }
}

/// Passes a peer's control messages to the service in order and one at a time: the next goes
/// once the service has handled the one before, and queued its reply, and the peer's send
/// queue is not busy ([`SendLoad::is_busy`]). So a peer that asks faster than it reads the
/// replies is served as fast as it reads, not dropped; what is queued to it stays near
/// [`SEND_QUEUE_BUSY_BYTES`], whatever it asked for; and its next control message waits here.
///
/// It is also where a connection's end is reported, after the control messages read before
/// it: a peer may send a message and close. Once the connection has ended, a message that
/// finds the send queue busy is not waited for, since a peer that is gone does not read the
/// queue down: the end is reported in its place, and the messages behind it are dropped.
async fn gate_task(
    peer: PeerId,
    mut backlogged: mpsc::UnboundedReceiver<Backlogged>,
    backlog: Arc<Backlog>,
    inbound: mpsc::Sender<Inbound>,
    send_load: Arc<SendLoad>,
) {
    let one_at_a_time = Arc::new(Semaphore::new(1));
    while let Some(item) = backlogged.recv().await {
        match item {
            Backlogged::Message(message, wire_bytes) => {
                let being_handled = Arc::clone(&one_at_a_time)
                    .acquire_owned()
                    .await
                    .expect("this task holds the semaphore and never closes it");
                if !send_load.wait_for_room().await {
                    let _ = inbound.send(Inbound::Gone(peer)).await;
                    return;
                }
                backlog.remove(wire_bytes);
                if inbound
                    .send(Inbound::Message(peer, message, Some(being_handled)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Backlogged::Closed => {
                let _ = inbound.send(Inbound::Gone(peer)).await;
                return;
            }
        }
    }
}

/// Writes a peer's send queue to its connection, each message whole and in the order queued.
///
/// A write that fails ends the connection. The writer tells the gate, and does not report the
/// end itself: the control messages the reader has read are handled first, as they would be
/// had the connection ended for the reader.
async fn writer_task<W: AsyncWrite + Unpin>(
    peer: PeerId,
    mut writer: W,
    mut send_queue: mpsc::Receiver<Outgoing>,
    send_load: Arc<SendLoad>,
    gate: mpsc::UnboundedSender<Backlogged>,
    message_stats: Arc<MessageStats>,
) {
    while let Some(outgoing) = send_queue.recv().await {
        if let Err(error) = writer.write_all(&outgoing.frame).await {
            debug!(target: "net::service", %peer, %error, "write ended");
            send_load.forget_queued();
            send_load.end();
            let _ = gate.send(Backlogged::Closed);
            return;
        }
        send_load.remove(outgoing.frame.len());
        message_stats.record_sent(
            outgoing.kind,
            outgoing.frame.len(),
            outgoing.queued_at.elapsed(),
        );
    }
}

#[cfg(test)]
mod tests {
    use starknet_pq_p2p::message::{BlockTxIds, BlockTxIdsReply, TxsReply};
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::framing::write_message;

    const PEER: PeerId = PeerId(1);
    const WAIT: Duration = Duration::from_secs(5);
    /// Long enough for a task that could run to have run.
    const SETTLE: Duration = Duration::from_millis(100);

    fn tx_id(byte: u8) -> TxHash {
        TxHash::from([byte; 32])
    }

    /// A control message, which a node may answer with a bulk one.
    fn request() -> Message {
        Message::GetTxs(vec![tx_id(1)])
    }

    fn small_reply() -> Message {
        Message::Txs(TxsReply {
            txs: vec![],
            not_found: vec![tx_id(2)],
        })
    }

    /// A message of a few hundred kilobytes: the ID list of a block of 8,192 transactions.
    fn big_reply() -> Message {
        Message::BlockTxIds(BlockTxIdsReply {
            blocks: vec![BlockTxIds {
                block_hash: BlockHash::from([1; 32]),
                tx_ids: (0..8_192).map(|i| tx_id(i as u8)).collect(),
            }],
            not_found: vec![],
        })
    }

    async fn next<T>(receiver: &mut mpsc::Receiver<T>) -> T {
        tokio::time::timeout(WAIT, receiver.recv())
            .await
            .expect("timed out")
            .expect("closed")
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_batches_are_due_in_the_order_of_their_times_and_not_before() {
        let start = tokio::time::Instant::now();
        let mut delayed = BinaryHeap::new();
        delayed.push(Reverse((start + Duration::from_millis(300), 7)));
        delayed.push(Reverse((start + Duration::from_millis(100), 8)));

        assert_eq!(next_due(&mut delayed).await, 8);
        assert_eq!(start.elapsed(), Duration::from_millis(100));
        assert_eq!(next_due(&mut delayed).await, 7);
        assert_eq!(start.elapsed(), Duration::from_millis(300));
        // With no batch it never completes.
        assert!(
            tokio::time::timeout(WAIT, next_due(&mut delayed))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_writer_keeps_the_order_queued_frees_the_load_and_counts_what_it_wrote() {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let (send_queue, queued) = mpsc::channel(8);
        let (gate_tx, _gate_rx) = mpsc::unbounded_channel();
        let send_load = Arc::new(SendLoad::default());
        let stats = Arc::new(MessageStats::default());
        let messages = [
            request(),
            big_reply(),
            Message::TxAnnounce(vec![tx_id(3)]),
            small_reply(),
            request(),
        ];
        let mut queued_bytes = 0;
        for message in &messages {
            let outgoing = Outgoing::new(message);
            queued_bytes += outgoing.frame.len();
            send_load.add(outgoing.frame.len());
            send_queue.send(outgoing).await.unwrap();
        }
        assert_eq!(send_load.num_messages.load(Ordering::Relaxed), 5);
        assert_eq!(send_load.num_bytes.load(Ordering::Relaxed), queued_bytes);
        let writer = tokio::spawn(writer_task(
            PEER,
            near,
            queued,
            Arc::clone(&send_load),
            gate_tx,
            Arc::clone(&stats),
        ));

        let mut wire_bytes = 0;
        for expected in &messages {
            let (message, bytes) = read_message(&mut far).await.unwrap();
            assert_eq!(&message, expected);
            wire_bytes += bytes;
        }
        assert_eq!(wire_bytes, queued_bytes);
        // Counted when a message is out, which can be after it is read.
        tokio::time::timeout(WAIT, async {
            loop {
                let sent: u64 = stats.snapshot().iter().map(|kind| kind.sent_bytes).sum();
                if sent == wire_bytes as u64 {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the writer counted the bytes it wrote");
        assert_eq!(send_load.num_messages.load(Ordering::Relaxed), 0);
        assert_eq!(send_load.num_bytes.load(Ordering::Relaxed), 0);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot[request().kind()].num_sent, 2);
        // Every message written is in one bucket of its kind's waits.
        for kind in snapshot {
            assert_eq!(kind.send_wait_counts.iter().sum::<u64>(), kind.num_sent);
        }
        writer.abort();
    }

    #[tokio::test]
    async fn a_message_waits_for_the_whole_of_the_one_queued_before_it() {
        // A connection that holds less than the big message, so the writer is in the middle of
        // it when the announcement is queued.
        let (near, mut far) = tokio::io::duplex(16 << 10);
        let (send_queue, queued) = mpsc::channel(8);
        let (gate_tx, _gate_rx) = mpsc::unbounded_channel();
        let writer = tokio::spawn(writer_task(
            PEER,
            near,
            queued,
            Arc::new(SendLoad::default()),
            gate_tx,
            Arc::new(MessageStats::default()),
        ));
        let announce = Message::TxAnnounce(vec![tx_id(7)]);
        send_queue.send(Outgoing::new(&big_reply())).await.unwrap();
        send_queue.send(Outgoing::new(&announce)).await.unwrap();
        assert_eq!(read_message(&mut far).await.unwrap().0, big_reply());
        assert_eq!(read_message(&mut far).await.unwrap().0, announce);
        writer.abort();
    }

    #[test]
    fn the_send_queue_is_busy_from_its_limit_of_bytes_or_of_messages() {
        let send_load = SendLoad::default();
        assert!(!send_load.is_busy());
        send_load.add(SEND_QUEUE_BUSY_BYTES - 1);
        assert!(!send_load.is_busy());
        send_load.add(1);
        assert!(send_load.is_busy());
        send_load.remove(1);
        assert!(!send_load.is_busy());
        send_load.remove(SEND_QUEUE_BUSY_BYTES - 1);

        // One message of any size is queued, and then the queue is busy until it is out.
        send_load.add(SEND_QUEUE_BUSY_BYTES * 40);
        assert!(send_load.is_busy());
        send_load.remove(SEND_QUEUE_BUSY_BYTES * 40);
        assert!(!send_load.is_busy());

        for _ in 0..SEND_QUEUE_BUSY_MESSAGES - 1 {
            send_load.add(1);
        }
        assert!(!send_load.is_busy());
        send_load.add(1);
        assert!(send_load.is_busy());
        send_load.remove(1);
        assert!(!send_load.is_busy());
    }

    /// The pieces of a peer's receive side, over a connection the test writes to: its reader
    /// and gate tasks, the service's inbound queue, and the load of the peer's send queue,
    /// which the test raises so that the gate has to wait.
    struct ReceiveSide {
        peer_writes: tokio::io::DuplexStream,
        inbound: mpsc::Receiver<Inbound>,
        send_load: Arc<SendLoad>,
        /// What a writer of this peer tells the gate through.
        gate: mpsc::UnboundedSender<Backlogged>,
        tasks: Vec<JoinHandle<()>>,
    }

    fn receive_side() -> ReceiveSide {
        let (peer_writes, reads) = tokio::io::duplex(1 << 20);
        let (inbound_tx, inbound) = mpsc::channel(64);
        let (gate_tx, gate_rx) = mpsc::unbounded_channel();
        let send_load = Arc::new(SendLoad::default());
        let backlog = Arc::new(Backlog::default());
        let stats = Arc::new(MessageStats::default());
        let tasks = vec![
            tokio::spawn(reader_task(
                PEER,
                reads,
                inbound_tx.clone(),
                gate_tx.clone(),
                Arc::clone(&backlog),
                Arc::clone(&send_load),
                stats,
            )),
            tokio::spawn(gate_task(
                PEER,
                gate_rx,
                backlog,
                inbound_tx,
                Arc::clone(&send_load),
            )),
        ];
        ReceiveSide {
            peer_writes,
            inbound,
            send_load,
            gate: gate_tx,
            tasks,
        }
    }

    impl ReceiveSide {
        async fn peer_sends(&mut self, message: &Message) {
            write_message(&mut self.peer_writes, message).await.unwrap();
        }

        async fn next_inbound(&mut self) -> Inbound {
            next(&mut self.inbound).await
        }

        /// Nothing reaches the service within [`SETTLE`]: a fixed wait, to show that the gate
        /// holds back what it has.
        async fn nothing_arrives(&mut self) {
            assert!(
                tokio::time::timeout(SETTLE, self.inbound.recv())
                    .await
                    .is_err(),
                "a message went through"
            );
        }
    }

    impl Drop for ReceiveSide {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// The deadlock the shared connection would bring: a node whose send queue is busy must
    /// still read what the peer sends it, its replies above all, since the peer may be waiting
    /// to hand them over before it reads ours.
    #[tokio::test]
    async fn a_busy_send_queue_holds_up_control_messages_but_not_replies() {
        let mut side = receive_side();
        // A megabyte is queued to the peer, and nobody writes it.
        side.send_load.add(SEND_QUEUE_BUSY_BYTES);

        side.peer_sends(&request()).await;
        side.peer_sends(&small_reply()).await;
        // The reply passes the request, which waits.
        match side.next_inbound().await {
            Inbound::Message(PEER, message, None) => assert_eq!(*message, small_reply()),
            _ => panic!("expected the reply first"),
        }
        side.nothing_arrives().await;

        // One byte under the limit, and the request goes through.
        side.send_load.remove(1);
        match side.next_inbound().await {
            Inbound::Message(PEER, message, Some(_being_handled)) => {
                assert_eq!(*message, request());
            }
            _ => panic!("expected the request"),
        }
    }

    /// What keeps the queue near its limit: the reply to a request is queued, and counted,
    /// before the gate looks at the load for the next request.
    #[tokio::test]
    async fn the_next_control_message_waits_until_the_one_before_is_handled() {
        let mut side = receive_side();
        let announce = Message::TxAnnounce(vec![tx_id(5)]);
        side.peer_sends(&request()).await;
        side.peer_sends(&announce).await;
        let being_handled = match side.next_inbound().await {
            Inbound::Message(PEER, message, Some(being_handled)) => {
                assert_eq!(*message, request());
                being_handled
            }
            _ => panic!("expected the request"),
        };
        side.nothing_arrives().await;

        // The service queues a reply that makes the queue busy, and is done with the request.
        side.send_load.add(SEND_QUEUE_BUSY_BYTES);
        drop(being_handled);
        side.nothing_arrives().await;

        // The writer has written the reply.
        side.send_load.remove(SEND_QUEUE_BUSY_BYTES);
        match side.next_inbound().await {
            Inbound::Message(PEER, message, Some(_)) => assert_eq!(*message, announce),
            _ => panic!("expected the announcement"),
        }
    }

    #[tokio::test]
    async fn control_messages_reach_the_service_in_order_and_the_end_comes_after_them() {
        let mut side = receive_side();
        let announce = Message::TxAnnounce(vec![tx_id(5)]);
        side.peer_sends(&request()).await;
        side.peer_sends(&announce).await;
        side.peer_sends(&request()).await;
        side.peer_writes.shutdown().await.unwrap();
        for expected in [request(), announce, request()] {
            match side.next_inbound().await {
                Inbound::Message(PEER, message, Some(_)) => assert_eq!(*message, expected),
                _ => panic!("expected a control message"),
            }
        }
        assert!(matches!(side.next_inbound().await, Inbound::Gone(PEER)));
    }

    /// A peer that asks for much, stops reading and closes its side never reads the queue
    /// down: its end is not held back behind the request that waits for that.
    #[tokio::test]
    async fn the_end_of_a_connection_is_reported_at_once_when_its_send_queue_is_busy() {
        let mut side = receive_side();
        // A megabyte is queued to the peer, and nobody writes it.
        side.send_load.add(SEND_QUEUE_BUSY_BYTES);
        side.peer_sends(&request()).await;
        side.nothing_arrives().await;

        side.peer_writes.shutdown().await.unwrap();
        // The end, and not the request, which the peer cannot be answered.
        assert!(matches!(side.next_inbound().await, Inbound::Gone(PEER)));
        assert!(side.inbound.try_recv().is_err());
    }

    /// The largest load that is not busy lets a message through after the end; the first busy
    /// one reports the end in its place.
    #[tokio::test]
    async fn after_the_end_a_message_goes_through_only_while_the_send_queue_is_not_busy() {
        let send_load = SendLoad::default();
        send_load.add(SEND_QUEUE_BUSY_BYTES - 1);
        send_load.end();
        assert!(send_load.wait_for_room().await);
        send_load.add(1);
        assert!(!send_load.wait_for_room().await);

        // A writer that ended drops what was queued; the node's answers from then on count,
        // so it answers a dead peer no more than a queue's worth.
        send_load.forget_queued();
        assert!(send_load.wait_for_room().await);
        for _ in 0..SEND_QUEUE_BUSY_MESSAGES {
            send_load.add(1);
        }
        assert!(!send_load.wait_for_room().await);
    }

    /// A write that fails does not overtake the control messages the reader has read: the
    /// peer's last announcement before it closed is handled, and then the end is reported.
    #[tokio::test]
    async fn a_failed_write_is_reported_after_the_control_messages_already_read() {
        let mut side = receive_side();
        let announce = Message::TxAnnounce(vec![tx_id(5)]);
        // The queue is busy when the write fails, as it is while a large reply goes out.
        side.send_load.add(SEND_QUEUE_BUSY_BYTES);
        side.peer_sends(&announce).await;
        side.peer_sends(&request()).await;
        side.nothing_arrives().await;

        // The peer's end of the connection we write to is gone, so the write fails.
        let (near, far) = tokio::io::duplex(64);
        drop(far);
        let (send_queue, queued) = mpsc::channel(8);
        send_queue.send(Outgoing::new(&big_reply())).await.unwrap();
        let writer = tokio::spawn(writer_task(
            PEER,
            near,
            queued,
            Arc::clone(&side.send_load),
            side.gate.clone(),
            Arc::new(MessageStats::default()),
        ));
        tokio::time::timeout(WAIT, writer)
            .await
            .expect("the writer ends on the failed write")
            .unwrap();

        for expected in [announce, request()] {
            match side.next_inbound().await {
                Inbound::Message(PEER, message, Some(_)) => assert_eq!(*message, expected),
                _ => panic!("expected the messages read before the write failed"),
            }
        }
        assert!(matches!(side.next_inbound().await, Inbound::Gone(PEER)));
    }

    #[tokio::test]
    async fn a_peer_is_stalled_when_its_send_queue_is_full_not_when_its_writer_has_ended() {
        let connected = |send_queue| ConnectedPeer {
            addr: SocketAddr::from(([127, 0, 0, 1], 1)),
            send_queue,
            send_load: Arc::new(SendLoad::default()),
            tasks: Vec::new(),
        };
        // A queue of one message, which nobody writes: the second does not fit.
        let (send_queue, _queued) = mpsc::channel(1);
        let full = connected(send_queue);
        assert!(full.queue(&request()));
        assert!(!full.queue(&request()));

        // The writer ended, and its end of the queue with it. The message goes nowhere, is
        // counted, and the peer is left to its gate.
        let (send_queue, queued) = mpsc::channel(1);
        drop(queued);
        let ended = connected(send_queue);
        assert!(ended.queue(&request()));
        assert_eq!(ended.send_load.num_messages.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_peer_far_ahead_of_what_it_reads_is_dropped() {
        let mut side = receive_side();
        side.send_load.add(SEND_QUEUE_BUSY_BYTES);
        // Every request waits for the busy queue, which nobody writes.
        for _ in 0..BACKLOG_MESSAGES + 2 {
            side.peer_sends(&request()).await;
        }
        assert!(matches!(side.next_inbound().await, Inbound::Gone(PEER)));
        // Not one of them went through.
        assert!(side.inbound.try_recv().is_err());
    }

    #[test]
    fn the_backlog_admits_one_message_of_any_size_and_then_stops_at_its_limits() {
        let backlog = Backlog::default();
        assert!(backlog.try_add(BACKLOG_BYTES * 2));
        assert!(!backlog.try_add(1));
        backlog.remove(BACKLOG_BYTES * 2);
        assert!(backlog.try_add(BACKLOG_BYTES - 1));
        assert!(backlog.try_add(1));
        assert!(!backlog.try_add(1));
        backlog.remove(BACKLOG_BYTES);
        backlog.remove(0);

        let backlog = Backlog::default();
        for _ in 0..BACKLOG_MESSAGES {
            assert!(backlog.try_add(1));
        }
        assert!(!backlog.try_add(1));
        backlog.remove(1);
        assert!(backlog.try_add(1));
    }
}
