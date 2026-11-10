//! The service loop: runs a [`Node`] on real sockets. It accepts and dials peers through the
//! [`PeerManager`], reads messages into the node, carries out its actions, and exposes the
//! node to the rest of the process through a [`NodeHandle`].

use core::fmt;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starknet_pq_p2p::hash::{BatchHash, BlockHash};
use starknet_pq_p2p::message::{Channel, Message};
use starknet_pq_p2p::node::{Action, Node, NodeMetrics, OwnBlockError};
use starknet_pq_p2p::peer::Direction;
use starknet_pq_p2p::producer::Template;
use starknet_pq_p2p::rules::{ConsensusRules, ProofVerifier};
use starknet_pq_p2p::store::{ChainTip, Store, StoredHeader};
use starknet_pq_p2p::types::{Batch, BlockHeader, ExecutionResult, NetworkId, PeerId};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::framing::{read_message, write_message};
use crate::peer_manager::{PeerManager, PeerManagerConfig};
use crate::transport::{Acceptor, PeerLink, SessionAuthenticator, dial};

/// Messages queued to a peer's control connection before it is considered stalled.
const CONTROL_QUEUE: usize = 256;
/// Messages queued to a peer's bulk connection before it is considered stalled.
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
    /// The template to mine; `None` stops the nonce search.
    Template(Option<Template>),
    PeerConnected {
        peer: PeerId,
        addr: SocketAddr,
        direction: Direction,
    },
    PeerDisconnected {
        peer: PeerId,
    },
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

enum Command {
    SubmitBatch(Batch, oneshot::Sender<bool>),
    OwnBlockFound(
        BlockHeader,
        oneshot::Sender<Result<BlockHash, OwnBlockError>>,
    ),
    BlockExecuted(BlockHash, ExecutionResult),
    AddCandidate(SocketAddr),
    Tip(oneshot::Sender<ChainTip>),
    Metrics(oneshot::Sender<NodeMetrics>),
    NumPeers(oneshot::Sender<usize>),
    HasBatch(BatchHash, oneshot::Sender<bool>),
    Template(oneshot::Sender<Option<Template>>),
    Header(BlockHash, oneshot::Sender<Option<StoredHeader>>),
    PoolSize(oneshot::Sender<usize>),
    Shutdown,
}

/// A handle to a running service; cheap to clone.
#[derive(Clone)]
pub struct NodeHandle {
    commands: mpsc::Sender<Command>,
    events: broadcast::Sender<NodeEvent>,
    local_addr: Option<SocketAddr>,
}

impl NodeHandle {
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

    /// Hands the node a batch, e.g. from the aggregator role; `true` if it is now held.
    pub async fn submit_batch(&self, batch: Batch) -> Result<bool, ServiceStopped> {
        self.ask(|reply| Command::SubmitBatch(batch, reply)).await
    }

    /// Reports a header the miner found for the current template.
    pub async fn own_block_found(
        &self,
        header: BlockHeader,
    ) -> Result<Result<BlockHash, OwnBlockError>, ServiceStopped> {
        self.ask(|reply| Command::OwnBlockFound(header, reply))
            .await
    }

    /// The executor's state root after `block_hash` and its paid gas.
    pub async fn block_executed(
        &self,
        block_hash: BlockHash,
        result: ExecutionResult,
    ) -> Result<(), ServiceStopped> {
        self.tell(Command::BlockExecuted(block_hash, result)).await
    }

    /// Offers an address to dial, e.g. a bootnode or a discovered peer.
    pub async fn add_candidate(&self, addr: SocketAddr) -> Result<(), ServiceStopped> {
        self.tell(Command::AddCandidate(addr)).await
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

    pub async fn has_batch(&self, batch_hash: BatchHash) -> Result<bool, ServiceStopped> {
        self.ask(|reply| Command::HasBatch(batch_hash, reply)).await
    }

    pub async fn template(&self) -> Result<Option<Template>, ServiceStopped> {
        self.ask(Command::Template).await
    }

    /// A fully validated block's header; `None` for an unknown or still pending block.
    pub async fn header(
        &self,
        block_hash: BlockHash,
    ) -> Result<Option<StoredHeader>, ServiceStopped> {
        self.ask(|reply| Command::Header(block_hash, reply)).await
    }

    /// Batches in the pool: held, verified and not included by the current chain.
    pub async fn pool_size(&self) -> Result<usize, ServiceStopped> {
        self.ask(Command::PoolSize).await
    }

    /// Stops the service; peers are dropped.
    pub async fn shutdown(&self) -> Result<(), ServiceStopped> {
        self.tell(Command::Shutdown).await
    }
}

enum Inbound {
    Message(PeerId, Box<Message>),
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
pub async fn start<S, V, R, A>(
    node: Node<S, V, R>,
    config: ServiceConfig,
    authenticator: A,
) -> io::Result<(NodeHandle, JoinHandle<()>)>
where
    S: Store + Send + 'static,
    V: ProofVerifier + Send + 'static,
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
    let service = Service {
        node,
        config,
        manager: PeerManager::new(config.peer_manager),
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
    };
    let task = tokio::spawn(service.run());
    Ok((
        NodeHandle {
            commands: commands_tx,
            events: events_tx,
            local_addr,
        },
        task,
    ))
}

struct Service<S, V, R, A> {
    node: Node<S, V, R>,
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
}

impl<S, V, R, A> Service<S, V, R, A>
where
    S: Store + Send + 'static,
    V: ProofVerifier + Send + 'static,
    R: ConsensusRules + Send + 'static,
    A: SessionAuthenticator,
{
    async fn run(mut self) {
        let mut ticker = tokio::time::interval(self.config.tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.dispatch_actions();
        loop {
            tokio::select! {
                Some(inbound) = self.inbound_rx.recv() => match inbound {
                    Inbound::Message(peer, message) => {
                        self.node.handle_message(peer, *message, now_secs());
                    }
                    Inbound::Gone(peer) => self.peer_gone(peer),
                },
                Some(command) = self.commands_rx.recv() => {
                    if !self.handle_command(command) {
                        break;
                    }
                }
                Some(link) = self.links_rx.recv() => self.handle_link_event(link),
                Some(link) = accept(self.acceptor.as_mut()) => self.on_inbound(link),
                _ = ticker.tick() => {
                    self.node.tick(now_secs());
                    self.refill_dials();
                }
            }
            self.dispatch_actions();
        }
        for (_, peer) in self.peers.drain() {
            peer.close();
        }
        info!(target: "net::service", "stopped");
    }

    /// Returns `false` on shutdown.
    fn handle_command(&mut self, command: Command) -> bool {
        let now = now_secs();
        match command {
            Command::SubmitBatch(batch, reply) => {
                let _ = reply.send(self.node.submit_batch(batch, now));
            }
            Command::OwnBlockFound(header, reply) => {
                let _ = reply.send(self.node.own_block_found(header, now));
            }
            Command::BlockExecuted(block_hash, result) => {
                self.node.block_executed(block_hash, result, now)
            }
            Command::AddCandidate(addr) => {
                self.manager.add_candidate(addr, now);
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
            Command::HasBatch(batch_hash, reply) => {
                let _ = reply.send(self.node.store().has_batch(batch_hash));
            }
            Command::Template(reply) => {
                let _ = reply.send(self.node.template().cloned());
            }
            Command::Header(block_hash, reply) => {
                let _ = reply.send(self.node.chain().get(block_hash).copied());
            }
            Command::PoolSize(reply) => {
                let _ = reply.send(self.node.pool().len());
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
            tokio::spawn(reader_task(peer, control_reader, self.inbound_tx.clone())),
            tokio::spawn(reader_task(peer, bulk_reader, self.inbound_tx.clone())),
            tokio::spawn(writer_task(
                peer,
                control_writer,
                control_rx,
                self.inbound_tx.clone(),
            )),
            tokio::spawn(writer_task(
                peer,
                bulk_writer,
                bulk_rx,
                self.inbound_tx.clone(),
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
        info!(target: "net::service", %peer, addr = %link.addr, direction = ?link.direction, "connected");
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
        connected.close();
        let _ = self.events.send(NodeEvent::PeerDisconnected { peer });
        true
    }

    fn dispatch_actions(&mut self) {
        for action in self.node.drain_actions() {
            match action {
                Action::Send { peer, message } => {
                    let Some(connected) = self.peers.get(&peer) else {
                        continue;
                    };
                    let queue = match message.channel() {
                        Channel::Control => &connected.control,
                        Channel::Bulk => &connected.bulk,
                    };
                    if let Err(error) = queue.try_send(message) {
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
) {
    loop {
        match read_message(&mut reader).await {
            Ok(message) => {
                if inbound
                    .send(Inbound::Message(peer, Box::new(message)))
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
) {
    while let Some(message) = outbound.recv().await {
        if let Err(error) = write_message(&mut writer, &message).await {
            debug!(target: "net::service", %peer, %error, "write ended");
            let _ = inbound.send(Inbound::Gone(peer)).await;
            return;
        }
    }
}
