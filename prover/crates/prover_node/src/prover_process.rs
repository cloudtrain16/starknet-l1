//! The `spq-prover` process: a devnet node with the stwo verifier, and in `prove` mode the
//! prover loop beside it and its lines in the metrics.

use core::fmt;
use std::io::Write;
use std::sync::Arc;

use starknet_pq_devnet::devnet_producer::{DevnetStatus, RunExtras, TaskStopped, run_with};
use starknet_pq_devnet::metrics_endpoint::Role;
use starknet_pq_p2p::authorization_proof::AuthorizationProofSettings;
use starknet_pq_producer::runner::{ProofVerification, RunError};

use crate::chain_proof_loop::ChainProofLoop;
use crate::cli::{Mode, ProverConfig};
use crate::proof_format::{DataDirFormatError, bind_data_dir};
use crate::prover_loop::{DEFAULT_FAILURE_BACKOFF, DEFAULT_POLL_INTERVAL, ProverLoop};
use crate::prover_metrics::ProverMetrics;
use crate::proving_worker::{ProvingWorker, StartError};
use crate::range_prover::RangeProver;
use crate::stwo_verifier::StwoProofVerifier;
use crate::worker_pool::WorkerPool;

/// Why a prover process stopped.
#[derive(Debug)]
pub enum ProverError {
    /// The verifier's circuits did not build: a fault of this build.
    Verifier(circuit_proofs::SetupError),
    /// The proving thread did not start.
    Worker(StartError),
    /// The address for proving workers could not be bound.
    WorkersListen(std::io::Error),
    /// The data directory keeps the proofs of another format, or its format file could not
    /// be read or written.
    DataDir(DataDirFormatError),
    /// The node failed, or the prover loop stopped (its proving thread died); see
    /// [`run_with`].
    Run(RunError),
}

impl fmt::Display for ProverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verifier(error) => write!(formatter, "the verifier did not build: {error}"),
            Self::Worker(error) => write!(formatter, "{error}"),
            Self::WorkersListen(error) => {
                write!(formatter, "the address for proving workers: {error}")
            }
            Self::DataDir(error) => write!(formatter, "{error}"),
            Self::Run(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ProverError {}

/// Runs the process `config` describes until `config.devnet.run_for` ends, or Ctrl-C or
/// SIGTERM. The verifier, and the circuits of a prover that proves in its own process, are
/// built before the node starts: seconds, and their memory from then on. A prover with
/// `config.workers` builds none of its own and listens for proving workers instead.
///
/// # Errors
///
/// The data directory keeps the proofs of another format, a circuit did not build, the
/// proving thread did not start or stopped, the address for proving workers could not be
/// bound, or the node failed.
pub async fn run(
    config: &ProverConfig,
    out: &mut (impl Write + ?Sized),
) -> Result<DevnetStatus, ProverError> {
    let format = config.format;
    if let Some(data_dir) = &config.devnet.data_dir {
        bind_data_dir(data_dir, format).map_err(ProverError::DataDir)?;
    }
    let verifier = tokio::task::spawn_blocking(move || StwoProofVerifier::new(format))
        .await
        .map_err(|error| ProverError::Run(RunError::Io(std::io::Error::other(error))))?
        .map_err(ProverError::Verifier)?;
    let mut extras = RunExtras {
        proofs: Some(ProofVerification {
            verifier: Box::new(verifier),
            settings: AuthorizationProofSettings {
                // A prover keeps the authorizations of what it proved, to prove it again after
                // a reorg drops the proof (design §8.8); a syncing node discards them.
                discard_proven_authorizations: config.mode == Mode::Sync,
                ..AuthorizationProofSettings::DEFAULT
            },
        }),
        ..RunExtras::default()
    };
    if config.mode == Mode::Prove {
        let prover = if let Some(workers) = config.workers {
            let pool = WorkerPool::listen(workers.listen, format.tag())
                .await
                .map_err(ProverError::WorkersListen)?;
            RangeProver::on_workers(pool, workers.max_ranges_in_flight)
        } else {
            let worker = tokio::task::spawn_blocking(move || ProvingWorker::start(format.config()))
                .await
                .map_err(|error| ProverError::Run(RunError::Io(std::io::Error::other(error))))?
                .map_err(ProverError::Worker)?;
            RangeProver::on_thread(worker)
        };
        let combiner = prover.combiner();
        let metrics = Arc::new(ProverMetrics::default());
        let rendered = Arc::clone(&metrics);
        let policy = config.policy;
        let chain_proof_depth = config.chain_proof_depth;
        extras.role = Some(Role::Prover);
        extras.extra_metrics = Some(Arc::new(move || rendered.render()));
        extras.on_launch = Some(Box::new(move |handle| {
            tokio::spawn(async move {
                let chain_proofs = ChainProofLoop {
                    handle: handle.clone(),
                    combiner,
                    format,
                    metrics: Arc::clone(&metrics),
                    depth: chain_proof_depth,
                    poll_interval: DEFAULT_POLL_INTERVAL,
                    failure_backoff: DEFAULT_FAILURE_BACKOFF,
                };
                let prover = ProverLoop {
                    handle,
                    prover,
                    policy,
                    format,
                    metrics,
                    poll_interval: DEFAULT_POLL_INTERVAL,
                    failure_backoff: DEFAULT_FAILURE_BACKOFF,
                };
                // Either loop returns only on a fault, the proving thread's or the node's: the
                // run then ends with it, so the process exits instead of serving on without
                // proving.
                let stopped = tokio::select! {
                    stopped = prover.run() => stopped,
                    stopped = chain_proofs.run() => stopped,
                };
                TaskStopped::from(stopped)
            })
        }));
    }
    run_with(&config.devnet, out, extras)
        .await
        .map_err(ProverError::Run)
}
