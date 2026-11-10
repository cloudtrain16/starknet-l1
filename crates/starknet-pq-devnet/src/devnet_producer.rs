//! A development-network block producer: the real producer composed with the devnet's
//! parameters, the mock proof verifier and a stream of fabricated batches, and the run loop of
//! the binary.

use core::fmt;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use starknet_pq_net::service::{NodeHandle, ServiceStopped};
use starknet_pq_p2p::mock_proof_verifier::MockProofVerifier;
use starknet_pq_producer::chain_watch::ChainWatch;
use starknet_pq_producer::runner::{
    RunConfig, RunError, RunningProducer, Status, launch as launch_producer,
};
use tokio::sync::MutexGuard;
use tokio::task::JoinHandle;

use crate::chain_params::{ChainParams, reward_address};
use crate::fake_batches::{self, FakeBatches, InjectorStats};

/// Everything one devnet block producer run takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetConfig {
    pub listen: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub params: ChainParams,
    /// The producer's number, which its reward address is made from; `None` to relay without
    /// mining.
    pub producer_id: Option<u64>,
    /// Fabricated batches submitted per minute; 0 for none.
    pub batches_per_minute: u64,
    /// The seed of the fabricated batches.
    pub seed: u64,
    pub status_interval: Duration,
    /// How long [`run`] runs; `None` until interrupted.
    pub run_for: Option<Duration>,
    pub verbose: bool,
}

/// A launched devnet block producer: the real producer plus the batch injector.
pub struct DevnetProducer {
    pub producer: RunningProducer,
    injector_stats: Arc<InjectorStats>,
    injector: Option<JoinHandle<()>>,
}

/// The producer's status plus the injector's count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevnetStatus {
    pub producer: Status,
    /// Fabricated batches the producer admitted.
    pub batches_injected: u64,
}

impl fmt::Display for DevnetStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} injected={}",
            self.producer, self.batches_injected
        )
    }
}

/// Launches the real producer with the devnet's configuration, rules and mock verifier, and the
/// injector when batches are asked for.
///
/// # Errors
///
/// See [`launch_producer`].
pub async fn launch(config: &DevnetConfig) -> Result<DevnetProducer, RunError> {
    let producer = config
        .producer_id
        .map(|producer_id| ChainParams::producer_config(reward_address(producer_id)));
    let producer = launch_producer(
        config.params.node_config(producer),
        MockProofVerifier,
        config.params.rules(),
        &RunConfig {
            listen: config.listen,
            peers: config.peers.clone(),
        },
    )
    .await?;
    let injector_stats = Arc::new(InjectorStats::default());
    let injector = (config.batches_per_minute > 0).then(|| {
        fake_batches::spawn(
            producer.handle.clone(),
            FakeBatches::new(config.seed, config.params.genesis_root()),
            config.batches_per_minute,
            Arc::clone(&injector_stats),
        )
    });
    Ok(DevnetProducer {
        producer,
        injector_stats,
        injector,
    })
}

impl DevnetProducer {
    pub const fn handle(&self) -> &NodeHandle {
        &self.producer.handle
    }

    /// The producer's figures now.
    ///
    /// # Errors
    ///
    /// The service stopped.
    pub async fn status(&self) -> Result<DevnetStatus, ServiceStopped> {
        Ok(DevnetStatus {
            producer: self.producer.status().await?,
            batches_injected: self.injector_stats.admitted.load(Ordering::Relaxed),
        })
    }

    /// The main chain as the producer reported it; held while the guard lives, so keep it short.
    pub async fn chain_watch(&self) -> MutexGuard<'_, ChainWatch> {
        self.producer.chain_watch().await
    }

    /// Stops the injector and the producer.
    pub async fn shutdown(self) {
        if let Some(injector) = self.injector {
            injector.abort();
        }
        self.producer.shutdown().await;
    }
}

/// Launches the producer, writes a status line to `out` every `config.status_interval` for
/// `config.run_for` (or until Ctrl-C), and returns the last status.
///
/// # Errors
///
/// [`launch`] failed, the service stopped, or `out` could not be written.
pub async fn run(
    config: &DevnetConfig,
    out: &mut (impl Write + ?Sized),
) -> Result<DevnetStatus, RunError> {
    let producer = launch(config).await?;
    if let Some(local_addr) = producer.handle().local_addr() {
        writeln!(out, "listening on {local_addr}")?;
    }
    let deadline = config.run_for.map(|run_for| Instant::now() + run_for);
    let until_deadline = async move {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
            None => std::future::pending().await,
        }
    };
    let interrupted = tokio::signal::ctrl_c();
    tokio::pin!(until_deadline, interrupted);
    let mut ticker = tokio::time::interval(config.status_interval);
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let status = producer.status().await?;
                writeln!(out, "{status}")?;
            }
            () = &mut until_deadline => break,
            _ = &mut interrupted => break,
        }
    }
    let status = producer.status().await?;
    writeln!(out, "{status}")?;
    producer.shutdown().await;
    Ok(status)
}
