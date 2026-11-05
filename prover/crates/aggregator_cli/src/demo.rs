//! The demo: fake transactions, each with a real proof of the placeholder transaction circuit, go
//! through admission and batching; each batch is proven with the stwo circuit prover, whose batch
//! circuit verifies every transaction proof inside it, and self-checked by the aggregator; a
//! producer verifies every batch it receives with the circuit verifier.

use core::fmt;
use std::cell::Cell;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use aggregator::{
    Admission, AdmissionError, Aggregator, AggregatorConfig, BatchNetwork, BatchProver,
    BatchProvingJob, BatchSeq, NamerError, NetworkError, PipelineError, ProveError, SeededNamer,
};
use circuit_proofs::{
    CircuitBatchProver, CircuitProofSystem, MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES,
    TxProofSizeError, circuit_allowed_programs, prove_tx,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::ProofSystem;
use ledger_core::{Address, Batch, Digest, Encode, ProofEnvelope, Transaction};

/// The aggregator account the demo runs as.
const DEMO_AGGREGATOR: Address = Address(Digest([0xa9; 32]));

/// Most transactions one demo run submits: a guard against a mistyped count, not a limit of the
/// aggregator.
pub const MAX_DEMO_TXS: usize = 10_000;

/// What the demo runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DemoConfig {
    /// Transactions to submit; at most [`MAX_DEMO_TXS`]. With 0 the demo publishes nothing.
    pub num_txs: usize,
    /// Most transactions in one batch; between 1 and `MAX_CIRCUIT_TXS`. A batch also closes before
    /// its output passes `MAX_PROVABLE_OUTPUT_BYTES`, so every batch is one the circuit proves.
    pub max_batch_txs: usize,
    /// Seed for the fake transactions and the fee-note names.
    pub seed: u64,
}

impl Default for DemoConfig {
    fn default() -> Self {
        Self {
            num_txs: 4,
            max_batch_txs: 2,
            seed: 2026,
        }
    }
}

/// One published batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchReport {
    pub batch_seq: BatchSeq,
    pub num_txs: usize,
    /// Length of the batch output's canonical encoding, in bytes.
    pub output_bytes: usize,
    /// Length of the batch proof, in bytes.
    pub proof_bytes: usize,
    /// How long the circuit prover took.
    pub prove_time: Duration,
    /// How long the producer took to verify the proof.
    pub verify_time: Duration,
}

/// What the demo did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemoSummary {
    /// Transactions admitted to the pool. A submission accepted as already pooled or already
    /// batched is not counted.
    pub num_admitted: usize,
    /// The published batches, in order.
    pub batches: Vec<BatchReport>,
}

/// Why the demo stopped.
#[derive(Debug)]
pub enum DemoError {
    /// A generated transaction's proof came out over the proof cap.
    TxProof(TxProofSizeError),
    /// A generated transaction was not admitted.
    Admission(AdmissionError),
    /// No fee-note name was left for a batch.
    Namer(NamerError),
    /// A batch was not proven, self-checked or published.
    Pipeline(PipelineError),
    /// Writing the progress log failed.
    Io(io::Error),
}

impl fmt::Display for DemoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TxProof(error) => write!(formatter, "transaction not proven: {error}"),
            Self::Admission(error) => write!(formatter, "transaction not admitted: {error}"),
            Self::Namer(error) => write!(formatter, "no fee-note name: {error}"),
            Self::Pipeline(error) => write!(formatter, "batch not published: {error}"),
            Self::Io(error) => write!(formatter, "cannot write the log: {error}"),
        }
    }
}

impl std::error::Error for DemoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TxProof(error) => Some(error),
            Self::Admission(error) => Some(error),
            Self::Namer(error) => Some(error),
            Self::Pipeline(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for DemoError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Runs the demo, writing one line per step to `log`.
///
/// # Errors
///
/// If a generated transaction cannot be proven or is not admitted, a batch cannot be named,
/// proven, self-checked or published, or `log` cannot be written. With `config` within its
/// documented bounds, nothing the config controls fails: what can still fail is writing `log`, a
/// transaction proof over the proof cap ([`DemoError::TxProof`]), or a batch the proving backend
/// fails on ([`ProveError::ProvingFailed`]), whose proof comes out over the proof cap
/// ([`ProveError::ProofTooLarge`]), or whose proof fails the aggregator's own check
/// ([`PipelineError::SelfCheck`]), each as [`DemoError::Pipeline`].
///
/// # Panics
///
/// If `config.num_txs` is above [`MAX_DEMO_TXS`], or `config.max_batch_txs` is 0 or above
/// `MAX_CIRCUIT_TXS`.
pub fn run_demo(config: &DemoConfig, log: &mut dyn Write) -> Result<DemoSummary, DemoError> {
    assert!(
        config.num_txs <= MAX_DEMO_TXS,
        "num_txs must be at most MAX_DEMO_TXS"
    );
    assert!(
        config.max_batch_txs <= MAX_CIRCUIT_TXS,
        "max_batch_txs must be at most MAX_CIRCUIT_TXS"
    );
    let mut aggregator = Aggregator::new(
        AggregatorConfig {
            address: DEMO_AGGREGATOR,
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: circuit_allowed_programs(),
            max_pool_txs: config.num_txs.max(1),
            max_batch_txs: config.max_batch_txs,
            max_batch_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
        },
        CircuitProofSystem,
        SeededNamer::new(namer_seed(config.seed), DEMO_AGGREGATOR),
    );
    let mut generator = FakeTxGenerator::new(config.seed, DEMO_AGGREGATOR);
    let mut num_admitted = 0;
    for tx_index in 0..config.num_txs {
        let output = generator.output();
        let start = Instant::now();
        let tx = Transaction {
            proof: prove_tx(&output.tx_hash()).map_err(DemoError::TxProof)?,
            output,
        };
        writeln!(
            log,
            "transaction {tx_index}: proven in {:.1} s ({}-byte proof)",
            start.elapsed().as_secs_f64(),
            tx.proof.bytes.len()
        )?;
        let admission = aggregator
            .submit_bytes(&tx.encode())
            .map_err(DemoError::Admission)?;
        if matches!(admission, Admission::Pooled { .. }) {
            num_admitted += 1;
        }
    }
    writeln!(
        log,
        "admitted {num_admitted} {} paying at least the price of {}, each proof checked with the \
         circuit verifier",
        noun(num_admitted, "transaction", "transactions"),
        aggregator.config().price_per_tx
    )?;

    let prover = TimedProver::new(CircuitBatchProver);
    let mut producer = VerifyingProducer::default();
    let mut batches = Vec::new();
    while let Some(batch) = aggregator.close_batch().map_err(DemoError::Namer)? {
        let num_txs = batch.output.txs().len();
        let output_bytes = batch.output.encode().len();
        writeln!(
            log,
            "batch {}: proving {num_txs} {} ({output_bytes}-byte output)",
            batch.batch_seq.0,
            noun(num_txs, "transaction", "transactions")
        )?;
        let published = aggregator
            .prove_and_publish(batch, &prover, &mut producer)
            .map_err(|failed| DemoError::Pipeline(failed.error))?;
        let report = BatchReport {
            batch_seq: published.batch_seq,
            num_txs,
            output_bytes,
            proof_bytes: producer.last_proof_bytes,
            prove_time: prover.last_time.get(),
            verify_time: producer.last_verify_time,
        };
        writeln!(
            log,
            "batch {}: proven in {:.1} s ({}-byte proof), verified by the producer in {:.1} s",
            report.batch_seq.0,
            report.prove_time.as_secs_f64(),
            report.proof_bytes,
            report.verify_time.as_secs_f64()
        )?;
        batches.push(report);
    }
    let num_published_txs: usize = batches.iter().map(|batch| batch.num_txs).sum();
    writeln!(
        log,
        "published {} {} holding {num_published_txs} {}; the producer verified every batch proof \
         with the circuit verifier",
        batches.len(),
        noun(batches.len(), "batch", "batches"),
        noun(num_published_txs, "transaction", "transactions")
    )?;
    Ok(DemoSummary {
        num_admitted,
        batches,
    })
}

/// The fee-note namer's seed: `seed` as 8 little-endian bytes, then zeros.
fn namer_seed(seed: u64) -> [u8; 32] {
    let mut namer_seed = [0; 32];
    namer_seed[..8].copy_from_slice(&seed.to_le_bytes());
    namer_seed
}

/// A batch prover that records how long its last proof took.
struct TimedProver<P> {
    inner: P,
    last_time: Cell<Duration>,
}

impl<P> TimedProver<P> {
    fn new(inner: P) -> Self {
        Self {
            inner,
            last_time: Cell::new(Duration::ZERO),
        }
    }
}

impl<W, P: BatchProver<W>> BatchProver<W> for TimedProver<P> {
    fn max_output_bytes(&self) -> usize {
        self.inner.max_output_bytes()
    }

    fn max_txs(&self) -> usize {
        self.inner.max_txs()
    }

    fn prove(&self, job: &BatchProvingJob<'_, W>) -> Result<ProofEnvelope, ProveError> {
        let start = Instant::now();
        let proof = self.inner.prove(job);
        self.last_time.set(start.elapsed());
        proof
    }
}

/// A block producer reduced to what the demo shows: it verifies each batch's proof against the
/// hash of the output it received, with the circuit verifier, and bans the sender of an invalid
/// one.
#[derive(Default)]
struct VerifyingProducer {
    sender_banned: bool,
    last_proof_bytes: usize,
    last_verify_time: Duration,
}

impl BatchNetwork for VerifyingProducer {
    fn publish(&mut self, batch: &Batch) -> Result<(), NetworkError> {
        if self.sender_banned {
            return Err(NetworkError::Banned);
        }
        let start = Instant::now();
        let verdict = CircuitProofSystem.verify_batch(
            &batch.proof,
            &batch.output,
            &circuit_allowed_programs(),
        );
        self.last_verify_time = start.elapsed();
        if verdict.is_err() {
            self.sender_banned = true;
            return Err(NetworkError::Banned);
        }
        self.last_proof_bytes = batch.proof.bytes.len();
        Ok(())
    }
}

/// `singular` for a count of one, `plural` for any other count, zero included.
fn noun(count: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 { singular } else { plural }
}

#[cfg(test)]
#[path = "demo_test.rs"]
mod demo_test;
