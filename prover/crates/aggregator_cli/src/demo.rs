//! The demo: fake accounts sign transactions with SLH-BLAKE2s-128s and are funded in an in-memory
//! state;
//! the aggregator verifies each signature and checks each sender's nonce and balance at the
//! anchor, batches the transactions, signs each batch, proves it with the stwo circuit prover and
//! checks the proof; a producer verifies every batch it receives with the circuit verifier.
//!
//! The batch circuit verifies every signature and that the senders are distinct; the prover also
//! checks the nonces and balances natively, which the circuit does not prove yet. Every key here,
//! the aggregator's included, comes from the seed and protects nothing.

use core::fmt;
use std::cell::Cell;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use aggregator::{
    Admission, AdmissionError, Aggregator, AggregatorConfig, BatchNetwork, BatchProver, BatchSeq,
    CloseError, ClosedBatch, NetworkError, PipelineError, ProveError, StateSnapshot,
};
use circuit_proofs::{
    CircuitBatchProver, CircuitProofSystem, MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES,
    circuit_allowed_programs,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE};
use ledger_core::{
    BLOCK_GAS_LIMIT, Batch, DIGEST_LEN, Digest, DomainTag, Encode, LedgerHash, LedgerHasher,
    ProofEnvelope, ProofSystem, SignatureScheme, SigningError, SigningKey, StateRoot,
};

/// Most transactions one demo run submits: a guard against a mistyped count, not a limit of the
/// aggregator.
pub const MAX_DEMO_TXS: usize = 10_000;

/// Domain tag of the demo's derivations from its seed: the aggregator's key seed and the anchor.
const DEMO_SEED_TAG: DomainTag = DomainTag::new("SNPQ/DEMO-SEED/v0");

/// What the demo runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DemoConfig {
    /// Transactions to submit; at most [`MAX_DEMO_TXS`]. With 0 the demo publishes nothing.
    pub num_txs: usize,
    /// Most transactions in one batch; between 1 and `MAX_CIRCUIT_TXS`. A batch also closes before
    /// its output passes `MAX_PROVABLE_OUTPUT_BYTES`, so every batch is one the circuit proves.
    pub max_batch_txs: usize,
    /// Seed for the fake accounts, the aggregator's key and the anchor.
    pub seed: u64,
}

/// The signature scheme of the demo's accounts and aggregator: the one the batch circuit verifies.
const DEMO_SCHEME: SignatureScheme = SignatureScheme::SlhBlake2s128s;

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
    /// How long the circuit prover took, including its native check of the batch statement.
    pub prove_time: Duration,
    /// How long the producer took to verify the proof.
    pub verify_time: Duration,
}

/// What the demo did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemoSummary {
    /// Transactions admitted to the pool. A submission accepted as already pooled is not counted.
    pub num_admitted: usize,
    /// The published batches, in order.
    pub batches: Vec<BatchReport>,
}

/// Why the demo stopped.
#[derive(Debug)]
pub enum DemoError {
    /// A fake account could not sign its transaction.
    Signing(SigningError),
    /// A generated transaction was not admitted.
    Admission(AdmissionError),
    /// A batch could not be closed.
    Close(CloseError),
    /// A batch was not proven, self-checked or published.
    Pipeline(PipelineError),
    /// Writing the progress log failed.
    Io(io::Error),
}

impl fmt::Display for DemoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signing(error) => write!(formatter, "transaction not signed: {error}"),
            Self::Admission(error) => write!(formatter, "transaction not admitted: {error}"),
            Self::Close(error) => write!(formatter, "batch not closed: {error}"),
            Self::Pipeline(error) => write!(formatter, "batch not published: {error}"),
            Self::Io(error) => write!(formatter, "cannot write the log: {error}"),
        }
    }
}

impl std::error::Error for DemoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signing(error) => Some(error),
            Self::Admission(error) => Some(error),
            Self::Close(error) => Some(error),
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
/// If a transaction cannot be signed or is not admitted, a batch cannot be closed, proven,
/// self-checked or published, or `log` cannot be written. With `config` within its documented
/// bounds, nothing the config controls fails, and signing does not fail either, since the demo
/// signs with SLH-BLAKE2s-128s: what can still fail is writing `log`, or a batch the proving
/// backend fails on ([`ProveError::ProvingFailed`]), whose proof comes out over the proof cap
/// ([`ProveError::ProofTooLarge`]), or whose proof fails the aggregator's own check
/// ([`PipelineError::SelfCheck`]).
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
    let signing_key = SigningKey::from_seed(
        DEMO_SCHEME,
        &derive(config.seed, b"aggregator key", DEMO_SCHEME.seed_bytes()),
    )
    .expect("derive returns the scheme's seed length");
    let aggregator_address = signing_key.address();
    let mut aggregator = Aggregator::new(
        AggregatorConfig {
            accepted_schemes: vec![DEMO_SCHEME],
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: circuit_allowed_programs(),
            max_pool_txs: config.num_txs.max(1),
            max_batch_txs: config.max_batch_txs,
            max_batch_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
            max_batch_gas: BLOCK_GAS_LIMIT,
        },
        CircuitProofSystem,
        signing_key,
    );
    let mut chain = StateSnapshot::new(
        StateRoot(Digest(
            derive(config.seed, b"anchor", 32)
                .try_into()
                .expect("derive returns 32 bytes"),
        )),
        MIN_FAKE_PRICE,
    );
    let mut generator = FakeTxGenerator::with_scheme(config.seed, aggregator_address, DEMO_SCHEME);
    let mut num_admitted = 0;
    for tx_index in 0..config.num_txs {
        let fake = generator.transaction().map_err(DemoError::Signing)?;
        chain.set_account(fake.transaction.body.sender, fake.sender_record);
        writeln!(
            log,
            "transaction {tx_index}: {}-byte body from {}, signed with a {}-byte {} signature",
            fake.transaction.body.encoded_len(),
            fake.transaction.body.sender,
            DEMO_SCHEME.signature_bytes(),
            DEMO_SCHEME
        )?;
        let admission = aggregator
            .submit_bytes(&fake.transaction.encode(), &chain)
            .map_err(DemoError::Admission)?;
        if matches!(admission, Admission::Pooled { .. }) {
            num_admitted += 1;
        }
    }
    writeln!(
        log,
        "admitted {num_admitted} {} paying at least the price of {}, each signature verified and \
         each sender's nonce and balance checked at the anchor",
        noun(num_admitted, "transaction", "transactions"),
        aggregator.config().price_per_tx
    )?;

    let prover = TimedProver::new(CircuitBatchProver);
    let mut producer = VerifyingProducer::default();
    let mut batches = Vec::new();
    while let Some(batch) = aggregator.close_batch(&chain).map_err(DemoError::Close)? {
        let num_txs = batch.output.txs().len();
        let output_bytes = batch.output.encoded_len();
        writeln!(
            log,
            "batch {}: signed by the aggregator, proving {num_txs} {} ({output_bytes}-byte \
             output)",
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

/// `num_bytes` bytes derived from the demo's `seed` for `purpose`: block `i` (counting from 0) is
/// H(`DEMO_SEED_TAG`, seed as 8 little-endian bytes, `i` as one byte, then `purpose`), and the
/// blocks are concatenated and cut to `num_bytes`. Not secret.
///
/// # Panics
///
/// If `num_bytes` is over [`MAX_DERIVED_BYTES`]: a one-byte index counts 256 blocks.
pub(crate) fn derive(seed: u64, purpose: &[u8], num_bytes: usize) -> Vec<u8> {
    assert!(
        num_bytes <= MAX_DERIVED_BYTES,
        "derive gives at most MAX_DERIVED_BYTES"
    );
    let mut bytes = Vec::with_capacity(num_bytes.next_multiple_of(DIGEST_LEN));
    for block_index in 0..=u8::MAX {
        if bytes.len() >= num_bytes {
            break;
        }
        let mut preimage = seed.to_le_bytes().to_vec();
        preimage.push(block_index);
        preimage.extend_from_slice(purpose);
        bytes.extend_from_slice(LedgerHasher::hash(DEMO_SEED_TAG, &preimage).as_bytes());
    }
    bytes.truncate(num_bytes);
    bytes
}

/// The most bytes [`derive`] gives: 256 blocks of one digest each.
pub(crate) const MAX_DERIVED_BYTES: usize = 256 * DIGEST_LEN;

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

impl<P: BatchProver> BatchProver for TimedProver<P> {
    fn prove(&self, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
        let start = Instant::now();
        let proof = self.inner.prove(batch);
        self.last_time.set(start.elapsed());
        proof
    }

    fn max_output_bytes(&self) -> usize {
        self.inner.max_output_bytes()
    }

    fn max_txs(&self) -> usize {
        self.inner.max_txs()
    }

    fn proves_scheme(&self, scheme: SignatureScheme) -> bool {
        self.inner.proves_scheme(scheme)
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
