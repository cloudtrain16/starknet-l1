//! One block producer as a process: the service with its peers, the miner for a producer and the chain
//! watch, with the status that sums them up. The consensus rules and the
//! `NodeConfig` (genesis included) are the caller's.

use core::fmt;
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starknet_pq_net::service::{NodeEvent, NodeHandle, ServiceConfig, ServiceStopped, start};
use starknet_pq_net::transport::NoSessionAuth;
use starknet_pq_p2p::authorization_proof::{
    AuthorizationProofSettings, AuthorizationProofVerifier,
};
use starknet_pq_p2p::config::NodeConfig;
use starknet_pq_p2p::hash::{Address, BlockHash};
use starknet_pq_p2p::node::Node;
use starknet_pq_p2p::producer::Template;
use starknet_pq_p2p::rules::ConsensusRules;
use starknet_pq_p2p::storage::{ChainTip, MemoryStorage, Storage};
use starknet_pq_p2p::units::Height;
use tokio::sync::Mutex;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::chain_watch::{ChainBlock, ChainWatch};
use crate::miner::{self, MinerStats};

/// Where the producer listens and whom it dials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    pub listen: SocketAddr,
    /// Peers to dial; more arrive through them only if discovery is wired, which it is not.
    pub peers: Vec<SocketAddr>,
    /// Peers to dial by `host:port` name. A name is resolved again every few seconds, so a peer
    /// whose address changes (a restarted pod) is found again.
    pub peer_names: Vec<String>,
}

/// How often a peer's name is resolved again.
const RESOLVE_INTERVAL: Duration = Duration::from_secs(5);
/// A warning for a name that does not resolve is repeated every this many attempts.
const RESOLVE_WARN_EVERY: u32 = 12;

/// A launched producer and the tasks around it.
pub struct RunningProducer {
    pub handle: NodeHandle,
    reward_address: Option<Address>,
    miner_stats: Arc<MinerStats>,
    chain_watch: Arc<Mutex<ChainWatch>>,
    tasks: Vec<JoinHandle<()>>,
}

/// The figures of a running producer at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub height: Height,
    pub tip: BlockHash,
    pub num_peers: usize,
    /// Transactions in the pool, waiting for a block.
    pub pool_size: usize,
    /// Own blocks the producer accepted.
    pub blocks_found: u64,
    /// Own blocks still on the main chain.
    pub own_in_chain: u64,
    pub num_reorgs: u64,
    pub max_reorg_depth: u64,
    pub blocks_with_txs: u64,
    /// Transactions that entered the pool.
    pub txs_pooled: u64,
    pub hashes: u64,
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tip = self.tip.to_string();
        write!(
            formatter,
            "h={} tip={} peers={} pool={} mined={} in-chain={} stale={} reorgs={} (max depth {}) \
             blocks-with-txs={} txs-pooled={} hashes={}",
            self.height,
            &tip[..12],
            self.num_peers,
            self.pool_size,
            self.blocks_found,
            self.own_in_chain,
            self.blocks_found.saturating_sub(self.own_in_chain),
            self.num_reorgs,
            self.max_reorg_depth,
            self.blocks_with_txs,
            self.txs_pooled,
            self.hashes,
        )
    }
}

/// Why a producer could not be launched or stopped early.
#[derive(Debug)]
pub enum RunError {
    /// The listen socket could not be bound, the miner thread could not be started, or the
    /// status could not be written.
    Io(io::Error),
    /// The producer service stopped on its own.
    Stopped,
}

impl fmt::Display for RunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "{error}"),
            Self::Stopped => write!(formatter, "{ServiceStopped}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<io::Error> for RunError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ServiceStopped> for RunError {
    fn from(ServiceStopped: ServiceStopped) -> Self {
        Self::Stopped
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// [`launch_on_storage`] on a new [`MemoryStorage`]: a producer that starts from genesis and
/// keeps nothing when it stops.
///
/// # Errors
///
/// See [`launch_on_storage`].
pub async fn launch<R>(
    config: NodeConfig,
    rules: R,
    run: &RunConfig,
) -> Result<RunningProducer, RunError>
where
    R: ConsensusRules + Clone + Send + 'static,
{
    launch_on_storage(config, MemoryStorage::new(), rules, run).await
}

/// An authorization proof verifier for the node, and its settings (design §8). The block
/// producer library supplies none: the caller does, as it supplies the consensus rules.
pub struct ProofVerification {
    pub verifier: Box<dyn AuthorizationProofVerifier + Send>,
    pub settings: AuthorizationProofSettings,
}

/// Starts the service on `run.listen` with a producer of `config` on `storage`, dials
/// `run.peers`, and starts the chain watch and, when `config.producer` is set, the miner under
/// `rules`. A `storage` that already holds a chain is continued from its tip and state.
///
/// # Errors
///
/// The listen socket could not be bound, the miner thread could not be started, or the
/// service stopped before the peers were offered to it.
pub async fn launch_on_storage<S, R>(
    config: NodeConfig,
    storage: S,
    rules: R,
    run: &RunConfig,
) -> Result<RunningProducer, RunError>
where
    S: Storage + Send + 'static,
    R: ConsensusRules + Clone + Send + 'static,
{
    launch_on_storage_with(config, storage, rules, run, None).await
}

/// [`launch_on_storage`] for a node that verifies, stores and serves authorization proofs with
/// `proofs`' verifier when it is given (design §8).
///
/// # Errors
///
/// See [`launch_on_storage`].
pub async fn launch_on_storage_with<S, R>(
    config: NodeConfig,
    storage: S,
    rules: R,
    run: &RunConfig,
    proofs: Option<ProofVerification>,
) -> Result<RunningProducer, RunError>
where
    S: Storage + Send + 'static,
    R: ConsensusRules + Clone + Send + 'static,
{
    let reward_address = config.producer.map(|producer| producer.reward_address);
    let network = config.network;
    let mut node = Node::new(config, storage, rules.clone(), now_secs());
    if let Some(proofs) = proofs {
        node = node.with_authorization_proofs(proofs.verifier, proofs.settings);
    }
    // Read before the service starts: where the storage left the chain, nothing synced yet.
    // The watch starts on that chain, so the status is right before the first new block.
    let start_tip = node.tip();
    let stored_chain = (0..=start_tip.height.0)
        .map(|height| {
            let chain = node.chain();
            let hash = chain
                .main_chain_at(Height(height))
                .expect("the main chain has a block at every height up to the tip");
            let header = chain
                .get(hash)
                .expect("a main-chain block is stored")
                .header;
            ChainBlock {
                hash,
                reward_address: header.reward_address,
                gas: header.gas,
                timestamp: header.timestamp,
            }
        })
        .collect();
    let service_config = ServiceConfig::new(network, Some(run.listen));
    let (handle, service_task) = start(node, service_config, NoSessionAuth).await?;
    for peer in &run.peers {
        handle.add_static_peer(*peer).await?;
    }
    let miner_stats = Arc::new(MinerStats::default());
    let chain_watch = Arc::new(Mutex::new(ChainWatch::from_main_chain(stored_chain)));
    let mut tasks = vec![
        service_task,
        spawn_event_log(handle.clone(), Arc::clone(&chain_watch), reward_address),
    ];
    if !run.peer_names.is_empty() {
        tasks.push(spawn_peer_resolver(handle.clone(), run.peer_names.clone()));
    }
    if reward_address.is_some() {
        tasks.push(miner::spawn(
            handle.clone(),
            rules,
            Arc::clone(&miner_stats),
        )?);
    }
    let listen = handle
        .local_addr()
        .map_or_else(|| "none".to_string(), |addr| addr.to_string());
    match reward_address {
        Some(reward_address) => info!(
            target: "producer::runner",
            %listen,
            network = network.0,
            height = start_tip.height.0,
            tip = %short(start_tip.hash),
            reward_address = %short_address(reward_address),
            "block producer started"
        ),
        None => info!(
            target: "producer::runner",
            %listen,
            network = network.0,
            height = start_tip.height.0,
            tip = %short(start_tip.hash),
            "started without mining"
        ),
    }
    Ok(RunningProducer {
        handle,
        reward_address,
        miner_stats,
        chain_watch,
        tasks,
    })
}

/// Keeps the service's static peers on the addresses `names` resolve to now: a new address is
/// added, one a name no longer resolves to is taken back. While a name does not resolve, its
/// last addresses stay.
fn spawn_peer_resolver(handle: NodeHandle, names: Vec<String>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut resolved = vec![BTreeSet::new(); names.len()];
        let mut failures = vec![0u32; names.len()];
        let mut ticker = tokio::time::interval(RESOLVE_INTERVAL);
        loop {
            ticker.tick().await;
            for (index, name) in names.iter().enumerate() {
                let now: BTreeSet<SocketAddr> = match tokio::net::lookup_host(name.as_str()).await {
                    Ok(addrs) => addrs.collect(),
                    Err(error) => {
                        failures[index] += 1;
                        if failures[index] == 1
                            || failures[index].is_multiple_of(RESOLVE_WARN_EVERY)
                        {
                            warn!(target: "producer::peers", %name, %error, attempts = failures[index], "peer name not resolved");
                        }
                        continue;
                    }
                };
                failures[index] = 0;
                for gone in resolved[index].difference(&now) {
                    if handle.remove_static_peer(*gone).await.is_err() {
                        return;
                    }
                }
                for addr in now.difference(&resolved[index]) {
                    info!(target: "producer::peers", %name, %addr, "peer name resolved");
                    if handle.add_static_peer(*addr).await.is_err() {
                        return;
                    }
                }
                resolved[index] = now;
            }
        }
    })
}

/// The first 12 hex digits of a hash or an address, as the status line shows a tip.
fn short(hash: impl fmt::Display) -> String {
    let mut text = hash.to_string();
    text.truncate(12);
    text
}

/// An address with its two ends, since a devnet reward address differs only at its end.
fn short_address(address: Address) -> String {
    let text = address.to_string();
    format!("{}..{}", &text[..6], &text[text.len() - 6..])
}

/// Logs the producer's events and keeps the chain watch on its tip.
///
/// One line per tip the producer settles on: a burst of tip changes (a sync, a reorg of
/// several blocks) is waited out and logged as one line that counts the blocks. The tip the
/// producer started at is in the start line and not logged again: the watch is already on it.
fn spawn_event_log(
    handle: NodeHandle,
    chain_watch: Arc<Mutex<ChainWatch>>,
    reward_address: Option<Address>,
) -> JoinHandle<()> {
    let mut events = handle.subscribe();
    tokio::spawn(async move {
        // Whether the producer had a template to mine at the last template event.
        let mut mining = true;
        // An event taken out of the channel while skipping through a burst of tip changes.
        let mut taken = None;
        loop {
            let event = match taken.take() {
                Some(event) => event,
                None => events.recv().await,
            };
            match event {
                Ok(NodeEvent::TipChanged(mut tip)) => {
                    let mut template = None;
                    loop {
                        match events.try_recv() {
                            Ok(NodeEvent::TipChanged(newer)) => tip = newer,
                            // Every tip change comes with a template; only the last counts.
                            Ok(NodeEvent::Template(newer)) => template = Some(newer),
                            Ok(other) => {
                                taken = Some(Ok(other));
                                break;
                            }
                            Err(TryRecvError::Lagged(missed)) => {
                                taken = Some(Err(RecvError::Lagged(missed)));
                                break;
                            }
                            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                        }
                    }
                    log_tip(&handle, &chain_watch, reward_address, tip).await;
                    if let Some(template) = template {
                        log_template(template.as_ref(), &mut mining);
                    }
                }
                Ok(NodeEvent::Template(template)) => log_template(template.as_ref(), &mut mining),
                Ok(NodeEvent::PeerConnected {
                    peer,
                    addr,
                    direction,
                }) => {
                    let peers = handle.num_peers().await.unwrap_or(0);
                    info!(target: "producer::peers", %peer, %addr, ?direction, peers, "peer connected");
                }
                Ok(NodeEvent::PeerDisconnected { peer, addr }) => {
                    let peers = handle.num_peers().await.unwrap_or(0);
                    info!(target: "producer::peers", %peer, %addr, peers, "peer disconnected");
                }
                Err(RecvError::Lagged(missed)) => {
                    warn!(target: "producer::chain", missed, "event log fell behind")
                }
                Err(RecvError::Closed) => break,
            }
        }
    })
}

/// Moves the chain watch to `tip` and logs what the move did: whose block the tip is and how
/// many transactions it has, and for a reorg how many blocks left the chain.
async fn log_tip(
    handle: &NodeHandle,
    chain_watch: &Mutex<ChainWatch>,
    reward_address: Option<Address>,
    tip: ChainTip,
) {
    let switch = chain_watch
        .lock()
        .await
        .tip_changed(tip, |block_hash| {
            let handle = handle.clone();
            async move { handle.header(block_hash).await.unwrap_or(None) }
        })
        .await;
    let switch = match switch {
        Ok(switch) => switch,
        Err(error) => {
            warn!(target: "producer::chain", %error, "tip not followed");
            return;
        }
    };
    if switch.added == 0 && switch.dropped == 0 {
        return;
    }
    let txs = handle
        .num_block_txs(tip.hash)
        .await
        .unwrap_or(None)
        .unwrap_or(0);
    let miner = match handle.header(tip.hash).await.unwrap_or(None) {
        Some(stored) if Some(stored.header.reward_address) == reward_address => "own".to_string(),
        Some(stored) => short_address(stored.header.reward_address),
        None => "unknown".to_string(),
    };
    let (height, tip, added) = (switch.height.0, short(tip.hash), switch.added);
    if switch.dropped > 0 {
        info!(
            target: "producer::chain",
            height, %tip, dropped = switch.dropped, added, txs, %miner, "reorg"
        );
    } else {
        info!(target: "producer::chain", height, %tip, added, txs, %miner, "new tip");
    }
}

/// Logs when mining stops for lack of a template (the producer is syncing) and when it
/// starts again, once each; `mining` is the state at the last call.
fn log_template(template: Option<&Template>, mining: &mut bool) {
    match template {
        None if *mining => info!(target: "producer::chain", "mining paused: no template"),
        Some(template) if !*mining => {
            info!(target: "producer::chain", height = %template.height, "mining resumed");
        }
        Some(template) => debug!(
            target: "producer::chain",
            height = %template.height,
            txs = template.tx_ids.len(),
            "new template"
        ),
        None => {}
    }
    *mining = template.is_some();
}

impl RunningProducer {
    /// The producer's figures now.
    ///
    /// # Errors
    ///
    /// The service stopped.
    pub async fn status(&self) -> Result<Status, ServiceStopped> {
        let num_peers = self.handle.num_peers().await?;
        let pool_size = self.handle.pool_size().await?;
        let metrics = self.handle.metrics().await?;
        let chain_watch = self.chain_watch.lock().await;
        let tip = chain_watch.tip();
        Ok(Status {
            height: chain_watch.height(),
            tip: tip.hash,
            num_peers,
            pool_size,
            blocks_found: self.miner_stats.blocks_found.load(Ordering::Relaxed),
            own_in_chain: self
                .reward_address
                .map_or(0, |address| chain_watch.blocks_by(address)),
            num_reorgs: chain_watch.num_reorgs(),
            max_reorg_depth: chain_watch.max_reorg_depth(),
            blocks_with_txs: chain_watch.blocks_with_txs(),
            txs_pooled: metrics.txs_pooled,
            hashes: self.miner_stats.hashes.load(Ordering::Relaxed),
        })
    }

    /// The main chain as the producer reported it; held while the guard lives, so keep it short.
    pub async fn chain_watch(&self) -> tokio::sync::MutexGuard<'_, ChainWatch> {
        self.chain_watch.lock().await
    }

    /// Stops the service and everything around it. When it returns, the storage is closed, so
    /// a producer can be launched on the same storage file right away.
    pub async fn shutdown(self) {
        let _ = self.handle.shutdown().await;
        let mut tasks = self.tasks.into_iter();
        // The first task is the service, which owns the node and its storage: they are dropped
        // when it ends, not when it is told to.
        if let Some(service_task) = tasks.next() {
            let _ = service_task.await;
        }
        for task in tasks {
            task.abort();
        }
    }
}
