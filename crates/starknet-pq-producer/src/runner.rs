//! One block producer as a process: the service with its peers, the miner for a producer and the chain
//! watch, with the status that sums them up. The proof verifier, the consensus rules and the
//! `NodeConfig` (genesis included) are the caller's.

use core::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use starknet_pq_net::service::{NodeEvent, NodeHandle, ServiceConfig, ServiceStopped, start};
use starknet_pq_net::transport::NoSessionAuth;
use starknet_pq_p2p::config::NodeConfig;
use starknet_pq_p2p::hash::{BlockHash, Digest};
use starknet_pq_p2p::node::Node;
use starknet_pq_p2p::rules::{ConsensusRules, ProofVerifier};
use starknet_pq_p2p::store::MemoryStore;
use starknet_pq_p2p::types::Height;
use tokio::sync::Mutex;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::chain_watch::ChainWatch;
use crate::miner::{self, MinerStats};

/// Where the producer listens and whom it dials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    pub listen: SocketAddr,
    /// Peers to dial; more arrive through them only if discovery is wired, which it is not.
    pub peers: Vec<SocketAddr>,
}

/// A launched producer and the tasks around it.
pub struct RunningProducer {
    pub handle: NodeHandle,
    reward_address: Option<Digest>,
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
    /// Batches in the pool, waiting for a block.
    pub pool_size: usize,
    /// Own blocks the producer accepted.
    pub blocks_found: u64,
    /// Own blocks still on the main chain.
    pub own_in_chain: u64,
    pub num_reorgs: u64,
    pub max_reorg_depth: u64,
    pub blocks_with_batches: u64,
    pub batches_admitted: u64,
    pub hashes: u64,
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tip = self.tip.to_string();
        write!(
            formatter,
            "h={} tip={} peers={} pool={} mined={} in-chain={} stale={} reorgs={} (max depth {}) \
             blocks-with-batches={} batches-admitted={} hashes={}",
            self.height,
            &tip[..12],
            self.num_peers,
            self.pool_size,
            self.blocks_found,
            self.own_in_chain,
            self.blocks_found.saturating_sub(self.own_in_chain),
            self.num_reorgs,
            self.max_reorg_depth,
            self.blocks_with_batches,
            self.batches_admitted,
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

/// Starts the service on `run.listen` with a producer of `config`, dials `run.peers`, and starts
/// the chain watch and, when `config.producer` is set, the miner under `rules`.
///
/// # Errors
///
/// The listen socket could not be bound, the miner thread could not be started, or the
/// service stopped before the peers were offered to it.
pub async fn launch<V, R>(
    config: NodeConfig,
    verifier: V,
    rules: R,
    run: &RunConfig,
) -> Result<RunningProducer, RunError>
where
    V: ProofVerifier + Send + 'static,
    R: ConsensusRules + Clone + Send + 'static,
{
    let reward_address = config.producer.map(|producer| producer.reward_address);
    let genesis = config.genesis;
    let network = config.network;
    let node = Node::new(
        config,
        MemoryStore::new(),
        verifier,
        rules.clone(),
        now_secs(),
    );
    let service_config = ServiceConfig::new(network, Some(run.listen));
    let (handle, service_task) = start(node, service_config, NoSessionAuth).await?;
    for peer in &run.peers {
        handle.add_candidate(*peer).await?;
    }
    let miner_stats = Arc::new(MinerStats::default());
    let chain_watch = Arc::new(Mutex::new(ChainWatch::new(&genesis)));
    let mut tasks = vec![
        service_task,
        spawn_event_log(handle.clone(), Arc::clone(&chain_watch)),
    ];
    if reward_address.is_some() {
        tasks.push(miner::spawn(
            handle.clone(),
            rules,
            Arc::clone(&miner_stats),
        )?);
    }
    info!(
        target: "producer::runner",
        listen = ?handle.local_addr(),
        network = network.0,
        reward_address = reward_address.map(|address| address.to_string()),
        "producer started"
    );
    Ok(RunningProducer {
        handle,
        reward_address,
        miner_stats,
        chain_watch,
        tasks,
    })
}

/// Logs the producer's events and keeps the chain watch on its tip.
fn spawn_event_log(handle: NodeHandle, chain_watch: Arc<Mutex<ChainWatch>>) -> JoinHandle<()> {
    let mut events = handle.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(NodeEvent::TipChanged(tip)) => {
                    let switch = chain_watch
                        .lock()
                        .await
                        .tip_changed(tip, |block_hash| {
                            let handle = handle.clone();
                            async move { handle.header(block_hash).await.unwrap_or(None) }
                        })
                        .await;
                    match switch {
                        Ok(switch) if switch.dropped > 0 => info!(
                            target: "producer::chain",
                            height = %switch.height,
                            tip = %tip.hash,
                            dropped = switch.dropped,
                            added = switch.added,
                            "switched tip"
                        ),
                        Ok(switch) => info!(
                            target: "producer::chain",
                            height = %switch.height,
                            tip = %tip.hash,
                            added = switch.added,
                            "new tip"
                        ),
                        Err(error) => warn!(target: "producer::chain", %error, "tip not followed"),
                    }
                }
                Ok(NodeEvent::Template(None)) => {
                    info!(target: "producer::chain", "mining paused: no template")
                }
                Ok(NodeEvent::Template(Some(template))) => debug!(
                    target: "producer::chain",
                    height = %template.height,
                    batches = template.batch_ids.len(),
                    "new template"
                ),
                Ok(NodeEvent::PeerConnected {
                    peer,
                    addr,
                    direction,
                }) => info!(target: "producer::peers", %peer, %addr, ?direction, "peer connected"),
                Ok(NodeEvent::PeerDisconnected { peer }) => {
                    info!(target: "producer::peers", %peer, "peer disconnected")
                }
                Err(RecvError::Lagged(missed)) => {
                    warn!(target: "producer::chain", missed, "event log fell behind")
                }
                Err(RecvError::Closed) => break,
            }
        }
    })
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
            blocks_with_batches: chain_watch.blocks_with_batches(),
            batches_admitted: metrics.batches_admitted,
            hashes: self.miner_stats.hashes.load(Ordering::Relaxed),
        })
    }

    /// The main chain as the producer reported it; held while the guard lives, so keep it short.
    pub async fn chain_watch(&self) -> tokio::sync::MutexGuard<'_, ChainWatch> {
        self.chain_watch.lock().await
    }

    /// Stops the service and everything around it.
    pub async fn shutdown(self) {
        let _ = self.handle.shutdown().await;
        for task in self.tasks {
            task.abort();
        }
    }
}
