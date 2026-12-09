//! A development-network process: the real producer composed with the devnet's parameters and
//! funded accounts; or, in place of producing blocks, a miner that seals the producers'
//! candidates or a wallet that pays from those accounts; and the run loop of the binary.

use core::fmt;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starknet_pq_api::api_server::{ApiLimits, ApiServer};
use starknet_pq_api::network_info::{API_VERSION, NetworkInfo, TxFormat};
use starknet_pq_miner::sealing_loop::{self, MinerStats, SealingConfig};
use starknet_pq_net::service::{NodeHandle, ServiceStopped};
use starknet_pq_p2p::config::NodeConfig;
use starknet_pq_p2p::storage::{MemoryStorage, Storage};
use starknet_pq_p2p::units::Height;
use starknet_pq_producer::chain_watch::ChainWatch;
use starknet_pq_producer::runner::{
    RunConfig, RunError, RunningProducer, Status, launch_on_storage,
};
use starknet_pq_proof_verifier::{FormatVerifier, ProofFormat};
use starknet_pq_storage::redb_storage::RedbStorage;
use starknet_pq_wallet::wallet::{Wallet, WalletConfig, WalletStats};
use starknet_pq_wallet::wallet_loop::{self, Routing, SharedWallet};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{MutexGuard, Semaphore};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::chain_params::{
    ChainParams, FundedAccounts, MAX_FUTURE_TIMESTAMP_SECS, network_params, reward_address,
};
use crate::difficulty_adjustment::DifficultyAdjustment;
use crate::fake_payments::{FakePayments, MIN_PAYMENT_INTERVAL, fake_payment_gas};
use crate::metrics_endpoint::{
    MAX_CONCURRENT_SCRAPES, MetricsSnapshot, ProcessInfo, Role, WalletLoad, answer_scrape, render,
};

/// A wallet announces a transaction again if it is not included after this many block
/// intervals.
pub const REBROADCAST_AFTER_INTERVALS: u64 = 6;
/// A wallet remembers the transactions it sent this many nonces back, for reorgs.
pub const WALLET_KEEP_NONCES: u64 = 16;
/// How long the metrics endpoint waits after a connection it could not accept.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
/// The database file inside a process's data directory.
pub const STORAGE_FILE_NAME: &str = "chain.redb";

/// Everything one devnet process takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetConfig {
    pub listen: SocketAddr,
    pub peers: Vec<SocketAddr>,
    /// Peers to dial by `host:port` name, resolved again every few seconds.
    pub peer_names: Vec<String>,
    pub params: ChainParams,
    /// Whether the node keeps a transaction pool and peers announce transactions to it. A
    /// producer does; a wallet's node does not.
    pub relay_txs: bool,
    /// The producer's number, which its reward address is made from; `None` to not produce
    /// blocks.
    pub producer_id: Option<u64>,
    /// Whether the process is a miner: it seals the block candidates its peers send it.
    pub miner: bool,
    /// How often a miner draws the candidate it seals again while the tip stands.
    pub job_refresh: Duration,
    /// The time between two payments the process's wallet sends, from the accounts the genesis
    /// funds, [`MIN_PAYMENT_INTERVAL`] at least; `None` for no wallet.
    pub payment_interval: Option<Duration>,
    /// Whether the wallet announces each account's payments to one producer only, the accounts
    /// dealt out over the producers it is connected to; otherwise to all of them.
    pub split_accounts: bool,
    /// The seed of the wallet's fabricated payments and of a miner's draws.
    pub seed: u64,
    /// Where the node keeps its chain, state and pool across runs; `None` keeps them in
    /// memory, so every run starts from genesis.
    pub data_dir: Option<PathBuf>,
    /// Where [`run`] answers `GET /metrics` in the Prometheus text format; `None` for no
    /// metrics endpoint.
    pub metrics_listen: Option<SocketAddr>,
    /// Where [`run`] serves the JSON-RPC API for wallets ([`starknet_pq_api`]); `None` for no
    /// API.
    pub api_listen: Option<SocketAddr>,
    /// How many of the funded accounts the process's wallet pays between, the first ones, 2
    /// at least; `None` for all of them. The others are left to people: the wallet neither
    /// spends from them nor pays them.
    pub wallet_accounts: Option<u64>,
    pub status_interval: Duration,
    /// How long [`run`] runs; `None` until interrupted.
    pub run_for: Option<Duration>,
    pub verbose: bool,
    /// The proof format of the network (design §8.1): the node is given the verifier of its
    /// proofs (design §8.8), and asks its peers for proven ranges. `None` for a node with no
    /// verifier, which accepts no proof and asks for none.
    pub proof_format: Option<ProofFormat>,
    /// The node's [`NodeConfig::replace_proven_signatures`].
    ///
    /// [`NodeConfig::replace_proven_signatures`]: starknet_pq_p2p::config::NodeConfig::replace_proven_signatures
    pub replace_proven_signatures: bool,
}

impl DevnetConfig {
    /// The configuration of a miner of this configuration's network that dials `peers`, on a
    /// port the operating system picks, with its chain in memory and nothing else of this
    /// process (no pool, producer, wallet or metrics).
    pub fn miner_of_network(&self, peers: Vec<SocketAddr>) -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            peers,
            peer_names: Vec::new(),
            relay_txs: false,
            producer_id: None,
            miner: true,
            payment_interval: None,
            split_accounts: false,
            data_dir: None,
            metrics_listen: None,
            api_listen: None,
            wallet_accounts: None,
            // A miner seals candidates; it serves no chain.
            proof_format: None,
            replace_proven_signatures: false,
            ..self.clone()
        }
    }
}

/// A launched devnet process: the real producer's node, and the wallet or the miner if it has
/// one.
pub struct DevnetProducer {
    pub producer: RunningProducer,
    /// The accounts the network's genesis funds, with their keys.
    pub accounts: Arc<FundedAccounts>,
    wallet: Option<(SharedWallet, JoinHandle<()>)>,
    miner: Option<(Arc<MinerStats>, JoinHandle<()>)>,
    /// The database file, for a process that keeps its chain on disk.
    storage_path: Option<PathBuf>,
}

/// A miner's figures at one moment, counted since it started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinerStatus {
    /// Seals found and sent to the producer whose candidate they seal.
    pub seals_sent: u64,
    /// Seals found too late: the node no longer held the candidate.
    pub seals_stale: u64,
    /// Draws of a candidate to seal.
    pub jobs_started: u64,
    /// Proof-of-work hashes computed.
    pub hashes: u64,
}

impl fmt::Display for MinerStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "sealed={} stale={} jobs={} hashes={}",
            self.seals_sent, self.seals_stale, self.jobs_started, self.hashes,
        )
    }
}

/// The node's status, and the wallet's or the miner's if the process has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevnetStatus {
    pub producer: Status,
    pub wallet: Option<WalletStats>,
    pub miner: Option<MinerStatus>,
}

impl fmt::Display for DevnetStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.producer)?;
        if let Some(wallet) = &self.wallet {
            write!(formatter, " | wallet: {wallet}")?;
        }
        if let Some(miner) = &self.miner {
            write!(formatter, " | miner: {miner}")?;
        }
        Ok(())
    }
}

/// Launches the real producer's node with the devnet's configuration, rules and funded
/// accounts, the wallet when payments are asked for, and the sealing loop for a miner.
///
/// # Errors
///
/// See [`launch_on_storage`]. A wallet limited to fewer than two accounts
/// (`config.wallet_accounts`) has nobody to pay. With a data directory also: the directory or its database file
/// could not be created or opened, another process holds the file, or the file holds the chain
/// of a network with another genesis block, signature scheme, funded accounts or difficulty
/// adjustment.
pub async fn launch(config: &DevnetConfig) -> Result<DevnetProducer, RunError> {
    let params = config.params;
    let with_wallet = config.payment_interval.is_some();
    // Deriving the keys takes a moment under the hash-based schemes.
    let accounts = tokio::task::spawn_blocking(move || FundedAccounts::new(&params))
        .await
        .map_err(|error| RunError::Io(std::io::Error::other(error)))?;
    let accounts = Arc::new(accounts);
    // The accounts the wallet pays between: the first ones, all of them unless told otherwise.
    let num_wallet_accounts = config
        .wallet_accounts
        .and_then(|wallet_accounts| usize::try_from(wallet_accounts).ok())
        .map_or(accounts.len(), |wallet_accounts| {
            wallet_accounts.min(accounts.len())
        });
    if with_wallet && num_wallet_accounts < 2 {
        return Err(RunError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a wallet needs two accounts to pay between, and has {num_wallet_accounts}"),
        )));
    }
    let payers = with_wallet.then(|| {
        let mut payers = accounts.wallet_accounts();
        payers.truncate(num_wallet_accounts);
        payers
    });
    let producer = config
        .producer_id
        .map(|producer_id| ChainParams::producer_config(reward_address(producer_id)));
    let mut node_config =
        config
            .params
            .node_config(accounts.genesis_accounts(), config.relay_txs, producer);
    node_config.seals_candidates = config.miner;
    node_config.replace_proven_signatures = config.replace_proven_signatures;
    let sealing = config.miner.then_some(SealingConfig {
        job_refresh: config.job_refresh,
        seed: config.seed,
    });
    let rules = config.params.rules();
    let run = RunConfig {
        listen: config.listen,
        peers: config.peers.clone(),
        peer_names: config.peer_names.clone(),
    };
    let verifier = config
        .proof_format
        .map(|format| Box::new(FormatVerifier::new(format)) as _);
    let producer = match &config.data_dir {
        None => launch_on_storage(node_config, MemoryStorage::new(), rules, verifier, &run).await?,
        Some(data_dir) => {
            let storage = open_storage(
                data_dir,
                &node_config,
                config.params.difficulty_adjustment(),
            )?;
            launch_on_storage(node_config, storage, rules, verifier, &run).await?
        }
    };
    let wallet = payers
        .zip(config.payment_interval)
        .map(|(payers, payment_interval)| {
            let wallet: SharedWallet = Arc::new(Mutex::new(Wallet::new(
                payers,
                WalletConfig {
                    rebroadcast_after_secs: REBROADCAST_AFTER_INTERVALS
                        .saturating_mul(params.block_interval_secs),
                    keep_nonces: WALLET_KEEP_NONCES,
                },
            )));
            let payments =
                FakePayments::new(Arc::clone(&accounts), num_wallet_accounts, config.seed);
            let task = wallet_loop::spawn(
                producer.handle.clone(),
                Arc::clone(&wallet),
                move |account, nonce| payments.payment(account, nonce),
                payment_interval.max(MIN_PAYMENT_INTERVAL),
                if config.split_accounts {
                    Routing::OnePeerPerAccount
                } else {
                    Routing::AllPeers
                },
            );
            (wallet, task)
        });
    let miner = match sealing {
        Some(sealing) => {
            let stats = Arc::new(MinerStats::default());
            let task = sealing_loop::spawn(producer.handle.clone(), sealing, Arc::clone(&stats))?;
            info!(
                target: "devnet::miner",
                job_refresh_secs = sealing.job_refresh.as_secs_f64(),
                "miner started"
            );
            Some((stats, task))
        }
        None => None,
    };
    Ok(DevnetProducer {
        producer,
        accounts,
        wallet,
        miner,
        storage_path: config
            .data_dir
            .as_ref()
            .map(|data_dir| data_dir.join(STORAGE_FILE_NAME)),
    })
}

/// Opens the database in `data_dir`, creating the directory and the file on the first run.
///
/// # Errors
///
/// The directory or the file could not be created or opened, another process holds the file,
/// or the file holds the chain of a network with another genesis block (another `--network` or
/// `--difficulty`), signature scheme (`--scheme`), funded accounts (`--funded-accounts`) or
/// difficulty adjustment (`--block-interval-secs` with an adjustment, `--fixed-difficulty`
/// without).
fn open_storage(
    data_dir: &Path,
    node_config: &NodeConfig,
    difficulty_adjustment: Option<DifficultyAdjustment>,
) -> io::Result<RedbStorage> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(STORAGE_FILE_NAME);
    let mut storage = RedbStorage::open(&path)
        .map_err(|error| io::Error::other(format!("{}: {error}", path.display())))?;
    let genesis_hash = node_config.genesis.hash();
    match storage.tip() {
        Some(tip) => info!(
            target: "devnet::storage",
            path = %path.display(),
            height = tip.height.0,
            "continuing from the stored chain"
        ),
        None => info!(target: "devnet::storage", path = %path.display(), "new storage"),
    }
    if let Some(stored) = storage.main_chain_at(Height::GENESIS)
        && stored != genesis_hash
    {
        return Err(io::Error::other(format!(
            "{}: holds the chain of another network (genesis {stored}, this network's is \
             {genesis_hash})",
            path.display()
        )));
    }
    // The genesis block does not say which signature scheme the accounts use or which
    // accounts the state started with.
    let params = network_params(node_config, difficulty_adjustment);
    storage
        .bind_to_network(params.as_bytes())
        .map_err(|other| {
            io::Error::other(format!(
                "{}: holds the chain of a network with other parameters ({}), this run's are \
                 {params}",
                path.display(),
                String::from_utf8_lossy(&other.stored)
            ))
        })?;
    Ok(storage)
}

impl DevnetProducer {
    pub const fn handle(&self) -> &NodeHandle {
        &self.producer.handle
    }

    /// The process's figures now.
    ///
    /// # Errors
    ///
    /// The service stopped.
    pub async fn status(&self) -> Result<DevnetStatus, ServiceStopped> {
        Ok(DevnetStatus {
            producer: self.producer.status().await?,
            wallet: self
                .wallet
                .as_ref()
                .map(|(wallet, _)| wallet_loop::stats(wallet)),
            miner: self.miner.as_ref().map(|(stats, _)| MinerStatus {
                seals_sent: stats.seals_sent.load(Ordering::Relaxed),
                seals_stale: stats.seals_stale.load(Ordering::Relaxed),
                jobs_started: stats.jobs_started.load(Ordering::Relaxed),
                hashes: stats.hashes.load(Ordering::Relaxed),
            }),
        })
    }

    /// The process's figures now, for a scrape of its metrics.
    ///
    /// # Errors
    ///
    /// The service stopped.
    pub async fn metrics_snapshot(&self) -> Result<MetricsSnapshot, ServiceStopped> {
        let status = self.status().await?;
        let handle = self.handle();
        let node = handle.metrics().await?;
        let waiting_size = handle.waiting_size().await?;
        // The header of the status's tip, which the chain may have left since.
        let tip_header = handle
            .header(status.producer.tip)
            .await?
            .map(|stored| stored.header);
        let storage_file_bytes = self
            .storage_path
            .as_ref()
            .and_then(|storage_path| std::fs::metadata(storage_path).ok())
            .map(|metadata| metadata.len());
        let wallet_timings = self
            .wallet
            .as_ref()
            .map(|(wallet, _)| wallet_loop::timings(wallet));
        let chain_watch = self.chain_watch().await;
        Ok(MetricsSnapshot {
            status,
            node,
            waiting_size,
            blocks_dropped: chain_watch.blocks_dropped(),
            chain_gas: chain_watch.gas_used(),
            tip_header,
            block_intervals: chain_watch.block_intervals().clone(),
            messages: handle.message_stats(),
            proof_checks: handle.proof_check_counts(),
            storage_file_bytes,
            wallet_timings,
        })
    }

    /// Serves the JSON-RPC API on `listener`, for the node of this process on the network
    /// `params` describes. The API runs until the returned server is stopped or dropped.
    ///
    /// # Errors
    ///
    /// The listener could not be handed to the server.
    pub fn serve_api(&self, params: &ChainParams, listener: TcpListener) -> io::Result<ApiServer> {
        starknet_pq_api::api_server::serve(
            listener,
            self.handle().clone(),
            api_network_info(params),
            ApiLimits::default(),
        )
    }

    /// The main chain as the producer reported it; held while the guard lives, so keep it short.
    pub async fn chain_watch(&self) -> MutexGuard<'_, ChainWatch> {
        self.producer.chain_watch().await
    }

    /// Stops the wallet, the miner and the node.
    pub async fn shutdown(self) {
        if let Some((_, wallet_task)) = self.wallet {
            wallet_task.abort();
        }
        if let Some((_, miner_task)) = self.miner {
            // The sealing thread ends with the task: its channel closes.
            miner_task.abort();
        }
        self.producer.shutdown().await;
    }
}

/// The commit the binary was built from, when the build named one in `SPQ_NODE_COMMIT` (the
/// image build does: see the `Dockerfile`).
pub const NODE_COMMIT: Option<&str> = option_env!("SPQ_NODE_COMMIT");

/// What the API's `spq_getNetwork` answers for the devnet `params` describe.
pub fn api_network_info(params: &ChainParams) -> NetworkInfo {
    NetworkInfo {
        api_version: API_VERSION,
        network_id: params.network.0,
        genesis_hash: params.genesis().hash(),
        scheme: params.scheme.name(),
        tx_format: TxFormat::Transfer,
        block_interval_secs: params.block_interval_secs,
        max_future_timestamp_secs: MAX_FUTURE_TIMESTAMP_SECS,
        funded_accounts: Some(params.num_funded_accounts),
        // An empty value is a build that was given no commit.
        node_commit: NODE_COMMIT.filter(|commit| !commit.is_empty()),
    }
}

/// Metrics lines a process built on the devnet adds to the endpoint's, in the Prometheus text
/// format, each with its `# HELP` and `# TYPE` lines.
pub type ExtraMetrics = Arc<dyn Fn() -> String + Send + Sync>;

/// Why a task started by [`OnLaunch`] returned.
pub type TaskStopped = Box<dyn std::error::Error + Send + Sync>;

/// Work a process built on the devnet starts once its node runs, given the node's handle. It is
/// meant to run as long as the node: [`run_with`] stops it with the node, and if it returns or
/// panics first the run ends with an error, since the process no longer does its work.
pub type OnLaunch = Box<dyn FnOnce(NodeHandle) -> JoinHandle<TaskStopped> + Send>;

/// What a process built on the devnet, such as a prover, adds to [`run`].
#[derive(Default)]
pub struct RunExtras {
    /// The role the metrics name, in place of the one `config` implies.
    pub role: Option<Role>,
    pub extra_metrics: Option<ExtraMetrics>,
    pub on_launch: Option<OnLaunch>,
}

/// What `config` makes of the process, for its metrics.
fn process_info(config: &DevnetConfig) -> ProcessInfo {
    let role = if config.payment_interval.is_some() {
        Role::Wallet
    } else if config.miner {
        Role::Miner
    } else if config.producer_id.is_some() {
        Role::Producer
    } else {
        Role::Relay
    };
    ProcessInfo {
        network: config.params.network,
        scheme: config.params.scheme,
        role,
        difficulty: config.params.difficulty,
        block_interval_secs: config.params.block_interval_secs,
        start_time_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
        wallet_load: config.payment_interval.map(|payment_interval| WalletLoad {
            // As the wallet loop in `launch` paces them.
            payment_interval: payment_interval.max(MIN_PAYMENT_INTERVAL),
            payment_gas: fake_payment_gas(),
        }),
    }
}

/// Why `task` ended, once it has; never, without a task.
async fn task_end(task: Option<&mut JoinHandle<TaskStopped>>) -> String {
    match task {
        Some(task) => match task.await {
            Ok(stopped) => stopped.to_string(),
            Err(join_error) => join_error.to_string(),
        },
        None => std::future::pending().await,
    }
}

/// The next connection to the metrics endpoint; never, without an endpoint.
async fn next_scrape(metrics_listener: Option<&TcpListener>) -> io::Result<tokio::net::TcpStream> {
    match metrics_listener {
        Some(metrics_listener) => metrics_listener.accept().await.map(|(stream, _)| stream),
        None => std::future::pending().await,
    }
}

/// Launches the producer, writes a status line to `out` every `config.status_interval` for
/// `config.run_for` (or until Ctrl-C or SIGTERM), and returns the last status. With
/// `config.metrics_listen`, answers scrapes of the metrics there meanwhile, each with the
/// figures at that moment.
///
/// # Errors
///
/// [`launch`] failed, the metrics address could not be bound, the service stopped, or `out`
/// could not be written.
pub async fn run(
    config: &DevnetConfig,
    out: &mut (impl Write + ?Sized),
) -> Result<DevnetStatus, RunError> {
    run_with(config, out, RunExtras::default()).await
}

/// [`run`] with what `extras` adds: another role and more lines
/// in the metrics, and a task started with the node's handle and stopped with the node. The
/// task and the node are stopped however the run ends, an error included.
///
/// # Errors
///
/// See [`run`]; also [`RunError::Io`] if the task returned or panicked before the run ended.
pub async fn run_with(
    config: &DevnetConfig,
    out: &mut (impl Write + ?Sized),
    extras: RunExtras,
) -> Result<DevnetStatus, RunError> {
    // Bound before the launch, so a taken metrics port fails before any storage is opened.
    let metrics_listener = match config.metrics_listen {
        Some(metrics_listen) => Some(TcpListener::bind(metrics_listen).await?),
        None => None,
    };
    // Bound before the launch too: a taken API port fails as early.
    let api_listener = match config.api_listen {
        Some(api_listen) => Some(TcpListener::bind(api_listen).await?),
        None => None,
    };
    let mut info = process_info(config);
    if let Some(role) = extras.role {
        info.role = role;
    }
    let scrape_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
    let producer = launch(config).await?;
    let mut extra_task = extras
        .on_launch
        .map(|on_launch| on_launch(producer.handle().clone()));
    let extra_metrics = extras.extra_metrics;
    let api_server = match api_listener {
        Some(api_listener) => match producer.serve_api(&config.params, api_listener) {
            Ok(api_server) => Some(api_server),
            Err(error) => {
                if let Some(extra_task) = extra_task {
                    extra_task.abort();
                }
                producer.shutdown().await;
                return Err(error.into());
            }
        },
        None => None,
    };
    // Every exit from here on, an error included, passes the cleanup below.
    let served = async {
        if let Some(local_addr) = producer.handle().local_addr() {
            writeln!(out, "listening on {local_addr}")?;
        }
        if let Some(metrics_listener) = &metrics_listener {
            writeln!(out, "metrics on {}", metrics_listener.local_addr()?)?;
        }
        if let Some(api_server) = &api_server {
            writeln!(out, "api on {}", api_server.local_addr())?;
        }
        let deadline = config.run_for.map(|run_for| Instant::now() + run_for);
        let until_deadline = async move {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                None => std::future::pending().await,
            }
        };
        let interrupted = tokio::signal::ctrl_c();
        // What a service manager or Kubernetes sends to stop a process.
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::pin!(until_deadline, interrupted);
        let mut ticker = tokio::time::interval(config.status_interval);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let status = producer.status().await?;
                    writeln!(out, "{status}")?;
                }
                scrape = next_scrape(metrics_listener.as_ref()) => match scrape {
                    Ok(stream) => {
                        // Beyond the slots the connection is dropped: the scraper asks again.
                        if let Ok(slot) = Arc::clone(&scrape_slots).try_acquire_owned() {
                            let mut metrics = render(&info, &producer.metrics_snapshot().await?);
                            if let Some(extra_metrics) = &extra_metrics {
                                metrics.push_str(&extra_metrics());
                            }
                            tokio::spawn(async move {
                                answer_scrape(stream, metrics).await;
                                drop(slot);
                            });
                        }
                    }
                    Err(error) => {
                        warn!(target: "devnet::metrics", %error, "metrics connection not accepted");
                        // An accept that fails for lack of file descriptors fails again at once.
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    }
                },
                stopped = task_end(extra_task.as_mut()) => {
                    return Err(RunError::Io(io::Error::other(format!(
                        "the process's task stopped: {stopped}"
                    ))));
                }
                () = &mut until_deadline => break,
                _ = &mut interrupted => break,
                _ = terminate.recv() => break,
            }
        }
        let status = producer.status().await?;
        writeln!(out, "{status}")?;
        Ok::<DevnetStatus, RunError>(status)
    }
    .await;
    if let Some(extra_task) = extra_task {
        extra_task.abort();
    }
    // Before the node: a call in flight is answered or fails, and none starts on a stopped node.
    if let Some(api_server) = api_server {
        api_server.stop().await;
    }
    producer.shutdown().await;
    served
}
