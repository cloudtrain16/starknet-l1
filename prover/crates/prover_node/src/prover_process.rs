//! The `spq-prover prove` process: a devnet node that does not mine, with the verifier of its
//! proof format and the prover loop beside it.

use core::fmt;
use std::io::Write;
use std::net::SocketAddr;

use starknet_pq_devnet::devnet_producer::{
    DevnetConfig, DevnetStatus, RunExtras, TaskStopped, run_with,
};
use starknet_pq_devnet::metrics_endpoint::Role;
use starknet_pq_producer::runner::RunError;
use starknet_pq_proof_verifier::{FormatVerifier, ProofFormat};

use crate::chain_prover::{
    ChainProver, DEFAULT_FAILURE_BACKOFF, DEFAULT_POLL_INTERVAL, ProverStopped,
};
use crate::range_policy::RangePolicy;
use crate::worker_pool::WorkerPool;

/// Everything `spq-prover prove` takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveConfig {
    pub format: ProofFormat,
    pub policy: RangePolicy,
    /// The address the prover listens on for its proving workers.
    pub workers_listen: SocketAddr,
    /// Closed ranges that wait for their proofs at once.
    pub max_ranges_in_flight: usize,
    /// Blocks back from the tip for which the prover keeps the chain proof at every range
    /// end (and the last one at or before them), of the proof it last read from its node and
    /// those it made since.
    pub reorg_depth: u64,
    /// The prover's node.
    pub devnet: DevnetConfig,
}

/// Why a prover process stopped.
#[derive(Debug)]
pub enum ProverError {
    /// The address for proving workers could not be bound.
    WorkersListen(std::io::Error),
    /// The node failed, or the prover loop stopped; see [`run_with`].
    Run(RunError),
}

impl fmt::Display for ProverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WorkersListen(error) => {
                write!(formatter, "the address for proving workers: {error}")
            }
            Self::Run(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ProverError {}

/// Runs the prover `config` describes until `config.devnet.run_for` ends, or Ctrl-C or
/// SIGTERM: its node, which is given the verifier of `config.format`, and the loop that
/// proves the node's chain on the workers that connect to `config.workers_listen`. Without a
/// worker nothing is proven.
///
/// # Errors
///
/// The address for proving workers could not be bound, or the node failed.
pub async fn run(
    config: &ProveConfig,
    out: &mut (impl Write + ?Sized),
) -> Result<DevnetStatus, ProverError> {
    let format = config.format;
    let pool = WorkerPool::listen(config.workers_listen, format.tag())
        .await
        .map_err(ProverError::WorkersListen)?;
    writeln!(out, "proving workers on {}", pool.local_addr())
        .map_err(|error| ProverError::Run(RunError::Io(error)))?;
    let policy = config.policy;
    let max_ranges_in_flight = config.max_ranges_in_flight;
    let reorg_depth = config.reorg_depth;
    let extras = RunExtras {
        role: Some(Role::Prover),
        extra_metrics: None,
        on_launch: Some(Box::new(move |handle| {
            tokio::spawn(async move {
                // Before the first listing: the node verifies what its prover gives it.
                if handle
                    .set_proof_verifier(Box::new(FormatVerifier::new(format)))
                    .await
                    .is_err()
                {
                    return TaskStopped::from(ProverStopped::ServiceStopped);
                }
                let prover = ChainProver {
                    handle,
                    pool,
                    policy,
                    format,
                    max_ranges_in_flight,
                    reorg_depth,
                    poll_interval: DEFAULT_POLL_INTERVAL,
                    failure_backoff: DEFAULT_FAILURE_BACKOFF,
                };
                // The loop returns only on a fault: the run then ends with it, so the process
                // exits instead of serving on without proving.
                TaskStopped::from(prover.run().await)
            })
        })),
    };
    run_with(&config.devnet, out, extras)
        .await
        .map_err(ProverError::Run)
}
