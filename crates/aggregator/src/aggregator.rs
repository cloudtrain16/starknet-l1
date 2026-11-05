//! The aggregator itself: its configuration, admission entry points, batch closing, and the
//! prove, self-check and publish pipeline.

use std::collections::HashMap;

use core::fmt;

use ledger_core::output::{BATCH_OUTPUT_HEADER_BYTES, MAX_TX_BODY_BYTES};
use ledger_core::{
    Address, AllowedPrograms, Amount, Batch, BatchHash, BatchOutput, DIGEST_LEN, Encode,
    ProofEnvelope, ProofError, ProofSystem, Transaction, TxHash, decode_exact,
};

use crate::admission::{self, Admission, AdmissionError, MalformedReason};
use crate::batch_network::{BatchNetwork, NetworkError};
use crate::batch_prover::{BatchProver, BatchProvingJob, ProveError};
use crate::fee_note::{BatchSeq, FeeNoteNamer, NamerError};
use crate::pool::Pool;

/// What an aggregator is configured with.
#[derive(Clone, Debug)]
pub struct AggregatorConfig {
    /// The account address transactions must name.
    pub address: Address,
    /// The aggregator fee every transaction must pay at least, in STRK base units. Wallets read it
    /// here before proving, since the fee is fixed in the proven output. Zero accepts any fee.
    pub price_per_tx: Amount,
    /// The transaction programs whose proofs admission accepts, and the batch programs whose
    /// proofs the self-check accepts.
    pub allowed_programs: AllowedPrograms,
    /// Most transactions the pool holds; a full pool rejects new ones.
    pub max_pool_txs: usize,
    /// Most transactions in one batch; at least 1 and at most `MAX_BATCH_TXS`.
    pub max_batch_txs: usize,
    /// Longest batch output, in encoded bytes; at least [`MIN_BATCH_OUTPUT_BYTES`], so that
    /// every admissible transaction fits a batch on its own. Batches close before they would
    /// exceed it, so a prover with a size limit is only given batches it can prove.
    pub max_batch_output_bytes: usize,
}

/// The smallest allowed [`AggregatorConfig::max_batch_output_bytes`]: a batch output holding one
/// transaction of the largest body admission accepts.
pub const MIN_BATCH_OUTPUT_BYTES: usize = BATCH_OUTPUT_HEADER_BYTES + MAX_TX_BODY_BYTES;

/// A batch taken from the pool, named and hashed, waiting to be proven.
///
/// Holds no secret: the fee-note witness is re-derived from the namer when proving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedBatch {
    /// The sequence number the namer reserved for this batch's fee-note name.
    pub batch_seq: BatchSeq,
    /// What the batch publishes: aggregator, fee-note name and transaction bodies.
    pub output: BatchOutput,
    /// The transaction proofs, in batch order. Kept until the batch is published.
    pub tx_proofs: Vec<ProofEnvelope>,
}

/// A batch that reached the batch network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedBatch {
    pub batch_seq: BatchSeq,
    /// The hash of the published output, which the proof was checked against.
    pub batch_hash: BatchHash,
    pub num_txs: usize,
}

/// Why a batch was not published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PipelineError {
    /// The prover refused the batch statement.
    Prove(ProveError),
    /// The batch proof failed the aggregator's own check, so it was never published.
    SelfCheck(ProofError),
    /// The batch network refused the batch.
    Network(NetworkError),
    /// The prover proves batch outputs of at most `max_output_bytes`, shorter than the
    /// `max_batch_output_bytes` the aggregator closes batches up to, so it was not asked to prove.
    ProverTooSmall {
        max_output_bytes: usize,
        max_batch_output_bytes: usize,
    },
    /// The prover proves batches of at most `max_txs` transactions, fewer than the
    /// `max_batch_txs` the aggregator closes batches up to, so it was not asked to prove.
    ProverTooFewTxs {
        max_txs: usize,
        max_batch_txs: usize,
    },
}

impl fmt::Display for PipelineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prove(error) => write!(formatter, "proving failed: {error}"),
            Self::SelfCheck(error) => {
                write!(formatter, "batch proof failed the self-check: {error}")
            }
            Self::Network(error) => write!(formatter, "publishing failed: {error}"),
            Self::ProverTooSmall {
                max_output_bytes,
                max_batch_output_bytes,
            } => write!(
                formatter,
                "the prover proves outputs of at most {max_output_bytes} bytes, below \
                 max_batch_output_bytes ({max_batch_output_bytes})"
            ),
            Self::ProverTooFewTxs {
                max_txs,
                max_batch_txs,
            } => write!(
                formatter,
                "the prover's limit of {max_txs} per batch is below max_batch_txs \
                 ({max_batch_txs})"
            ),
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Prove(error) => Some(error),
            Self::SelfCheck(error) => Some(error),
            Self::Network(error) => Some(error),
            Self::ProverTooSmall { .. } | Self::ProverTooFewTxs { .. } => None,
        }
    }
}

/// A batch that was not published, returned whole. Its transactions are marked as batched and are
/// in no pool, so dropping it loses them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedBatch {
    /// Why the batch was not published.
    pub error: PipelineError,
    /// The batch, unchanged. Pass it to [`Aggregator::prove_and_publish`] again to retry under the
    /// same fee-note name. Boxed to keep the error small.
    pub batch: Box<ClosedBatch>,
}

impl fmt::Display for FailedBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "batch {} failed: {}",
            self.batch.batch_seq, self.error
        )
    }
}

impl std::error::Error for FailedBatch {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The aggregator.
#[derive(Debug)]
pub struct Aggregator<P, N> {
    config: AggregatorConfig,
    proof_system: P,
    namer: N,
    pool: Pool,
    /// Transactions in closed batches, so they are never batched twice. Lives as long as
    /// the aggregator until lifecycle tracking can tell when a batch is final.
    batched: HashMap<TxHash, BatchSeq>,
}

impl<P: ProofSystem, N: FeeNoteNamer> Aggregator<P, N> {
    /// An aggregator with an empty pool.
    ///
    /// # Panics
    ///
    /// If `config.max_batch_txs` is 0 or above `MAX_BATCH_TXS`, if
    /// `config.max_batch_output_bytes` is below [`MIN_BATCH_OUTPUT_BYTES`], or if `namer` names
    /// fee notes for an aggregator other than `config.address`: no batch proof could then show
    /// that its fee note opens to this aggregator.
    pub fn new(config: AggregatorConfig, proof_system: P, namer: N) -> Self {
        assert!(
            (1..=ledger_core::output::MAX_BATCH_TXS).contains(&config.max_batch_txs),
            "max_batch_txs must be between 1 and MAX_BATCH_TXS"
        );
        assert!(
            config.max_batch_output_bytes >= MIN_BATCH_OUTPUT_BYTES,
            "max_batch_output_bytes must be at least MIN_BATCH_OUTPUT_BYTES"
        );
        assert_eq!(
            namer.aggregator(),
            config.address,
            "the namer must name fee notes for the configured aggregator"
        );
        Self {
            config,
            proof_system,
            namer,
            pool: Pool::default(),
            batched: HashMap::new(),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &AggregatorConfig {
        &self.config
    }

    /// The pool of admitted transactions, in arrival order.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The fee-note namer.
    pub fn namer(&self) -> &N {
        &self.namer
    }

    /// Admits a transaction from its canonical encoding: the size gate and decoding, then the
    /// checks of [`Self::submit`]. Decoding already caps the output, so an oversized output fails
    /// here as `Malformed(Decode(..))` (code 1001), never as `OutputTooLarge`.
    pub fn submit_bytes(&mut self, transaction_bytes: &[u8]) -> Result<Admission, AdmissionError> {
        admission::check_size(transaction_bytes)?;
        let transaction = decode_exact::<Transaction>(transaction_bytes)
            .map_err(|error| AdmissionError::Malformed(MalformedReason::Decode(error)))?;
        self.submit(transaction)
    }

    /// Admits a decoded transaction. Runs the checks that need no view of the chain, with every
    /// cheap check before the proof verification, so an invalid proof is verified only after
    /// everything else passed:
    ///
    /// 1. the encoded output is within `MAX_TX_OUTPUT_BYTES`;
    /// 2. the output names this aggregator;
    /// 3. the proof claims an allowed transaction program;
    /// 4. an already-pooled or already-batched transaction returns its status instead of
    ///    failing;
    /// 5. the fee part has a WriteOnce and no repeated cell;
    /// 6. the aggregator fee is at least `price_per_tx`;
    /// 7. the pool has room;
    /// 8. the proof verifies against the tx_hash.
    pub fn submit(&mut self, transaction: Transaction) -> Result<Admission, AdmissionError> {
        let encoded_output = transaction.output.encode();
        admission::check_output_size(encoded_output.len())?;
        let tx_hash = TxHash::of_encoded_output(&encoded_output);
        // An encoded output is the aggregator's address, DIGEST_LEN bytes, then the body.
        let num_body_bytes = encoded_output.len() - DIGEST_LEN;
        self.admit(transaction, tx_hash, num_body_bytes)
    }

    /// Checks 2 to 8 of [`Self::submit`]. `tx_hash` is the hash of `transaction.output`, and
    /// `num_body_bytes` the length of its encoded body.
    fn admit(
        &mut self,
        transaction: Transaction,
        tx_hash: TxHash,
        num_body_bytes: usize,
    ) -> Result<Admission, AdmissionError> {
        admission::check_binding(&transaction.output, &self.config.address)?;
        admission::check_envelope(&transaction.proof, &self.config.allowed_programs)?;
        if self.pool.contains(&tx_hash) {
            return Ok(Admission::AlreadyPooled { tx_hash });
        }
        if let Some(batch_seq) = self.batched.get(&tx_hash) {
            return Ok(Admission::AlreadyBatched {
                tx_hash,
                batch_seq: *batch_seq,
            });
        }
        admission::check_fee_part(&transaction.output)?;
        admission::check_fee_agg(&transaction.output, self.accepted_price())?;
        if self.pool.len() >= self.config.max_pool_txs {
            return Err(AdmissionError::PoolFull {
                capacity: self.config.max_pool_txs,
            });
        }
        self.proof_system
            .verify_tx(&transaction.proof, &tx_hash, &self.config.allowed_programs)
            .map_err(AdmissionError::InvalidProof)?;
        let inserted = self.pool.insert(tx_hash, transaction, num_body_bytes);
        debug_assert!(inserted, "containment was checked above under &mut self");
        Ok(Admission::Pooled { tx_hash })
    }

    /// The lowest aggregator fee admission accepts. The price is fixed for the aggregator's
    /// lifetime, so this is `price_per_tx`. A price that changes while running must keep accepting
    /// the previous price for a grace period, since a fee is fixed when the user proves; that
    /// rule belongs here.
    fn accepted_price(&self) -> Amount {
        self.config.price_per_tx
    }

    /// Closes a batch of the oldest pooled transactions: as many as fit both `max_batch_txs` and
    /// `max_batch_output_bytes`. Returns `None` when the pool is empty.
    ///
    /// Arrival order becomes execution order. The batch gets a fresh fee-note name, and its
    /// transactions are remembered so they are never batched again.
    ///
    /// The returned batch owns its transactions: they have left the pool and are marked batched.
    /// Dropping it strands them, since resubmitting one returns `AlreadyBatched`, and leaves its
    /// fee-note name unused.
    ///
    /// # Errors
    ///
    /// [`NamerError::SequenceExhausted`] when the namer has no name left. The name is reserved
    /// before the pool is touched, so the pool and the batched set are then unchanged.
    pub fn close_batch(&mut self) -> Result<Option<ClosedBatch>, NamerError> {
        if self.pool.is_empty() {
            return Ok(None);
        }
        let named = self.namer.next_name()?;
        let taken = self.pool.take_oldest(
            self.config.max_batch_txs,
            self.config.max_batch_output_bytes - BATCH_OUTPUT_HEADER_BYTES,
        );
        let mut bodies = Vec::with_capacity(taken.len());
        let mut tx_proofs = Vec::with_capacity(taken.len());
        for pooled in taken {
            let earlier_batch = self.batched.insert(pooled.tx_hash, named.batch_seq);
            debug_assert!(
                earlier_batch.is_none(),
                "admission keeps a batched transaction out of the pool"
            );
            bodies.push(pooled.transaction.output.body);
            tx_proofs.push(pooled.transaction.proof);
        }
        let output = BatchOutput::new(self.config.address, named.name, bodies).expect(
            "1 to max_batch_txs transactions, max_batch_txs <= MAX_BATCH_TXS, and admission \
                 keeps every output within MAX_TX_OUTPUT_BYTES, so every body is within \
                 MAX_TX_BODY_BYTES",
        );
        debug_assert!(
            output.encode().len() <= self.config.max_batch_output_bytes,
            "the pool took bodies within the budget, and max_batch_output_bytes >= \
             MIN_BATCH_OUTPUT_BYTES lets a single body of any admissible size through"
        );
        Ok(Some(ClosedBatch {
            batch_seq: named.batch_seq,
            output,
            tx_proofs,
        }))
    }

    /// Proves `batch`, checks the proof, and publishes it.
    ///
    /// The proof is verified locally before it is published, because producers ban a peer that
    /// sends an invalid proof. On success the batch, with its transaction proofs, is dropped. On
    /// failure it comes back unchanged in the [`FailedBatch`], so it can be retried: the fee-note
    /// name is spent only when a batch carrying it executes, and producers deduplicate a batch
    /// published twice.
    ///
    /// `batch` must come from [`Self::close_batch`] or be one handed back in a [`FailedBatch`].
    /// Only `close_batch` checks that no transaction is batched twice, so a batch put together any
    /// other way is proven and published as it is: a transaction in it twice fails its WriteOnce
    /// at execution.
    ///
    /// A prover that proves shorter outputs than `max_batch_output_bytes`, or fewer transactions
    /// than `max_batch_txs`, is not asked to prove: the batch comes back with
    /// [`PipelineError::ProverTooSmall`] or [`PipelineError::ProverTooFewTxs`], to retry with a
    /// prover that fits. See [`BatchProver::max_output_bytes`] and [`BatchProver::max_txs`].
    pub fn prove_and_publish<B, Net>(
        &self,
        batch: ClosedBatch,
        prover: &B,
        network: &mut Net,
    ) -> Result<PublishedBatch, FailedBatch>
    where
        B: BatchProver<N::Witness>,
        Net: BatchNetwork,
    {
        if let Err(error) = self.check_prover_fits(prover) {
            return Err(FailedBatch {
                error,
                batch: Box::new(batch),
            });
        }
        let proof = match self.prove_and_check(&batch, prover) {
            Ok(proof) => proof,
            Err(error) => {
                return Err(FailedBatch {
                    error,
                    batch: Box::new(batch),
                });
            }
        };
        // The hash of the output the proof was checked against.
        let published = PublishedBatch {
            batch_seq: batch.batch_seq,
            batch_hash: batch.output.batch_hash(),
            num_txs: batch.output.txs().len(),
        };
        let ClosedBatch {
            batch_seq,
            output,
            tx_proofs,
        } = batch;
        let wire_batch = Batch { output, proof };
        match network.publish(&wire_batch) {
            Ok(()) => Ok(published),
            Err(error) => Err(FailedBatch {
                error: PipelineError::Network(error),
                batch: Box::new(ClosedBatch {
                    batch_seq,
                    output: wire_batch.output,
                    tx_proofs,
                }),
            }),
        }
    }

    /// Proves `batch` and checks the proof with the aggregator's own verifier, against the output
    /// that will be published: a proof that does not verify fails here instead of getting the
    /// aggregator banned.
    fn prove_and_check<B>(
        &self,
        batch: &ClosedBatch,
        prover: &B,
    ) -> Result<ProofEnvelope, PipelineError>
    where
        B: BatchProver<N::Witness>,
    {
        let witness = self.namer.witness(batch.batch_seq);
        let job = BatchProvingJob {
            batch,
            fee_note_witness: &witness,
        };
        let proof = prover.prove(&job).map_err(PipelineError::Prove)?;
        self.proof_system
            .verify_batch(&proof, &batch.output, &self.config.allowed_programs)
            .map_err(PipelineError::SelfCheck)?;
        Ok(proof)
    }

    /// Checks that `prover` proves every batch output this aggregator can close.
    fn check_prover_fits<B: BatchProver<N::Witness>>(
        &self,
        prover: &B,
    ) -> Result<(), PipelineError> {
        let max_output_bytes = prover.max_output_bytes();
        if max_output_bytes < self.config.max_batch_output_bytes {
            return Err(PipelineError::ProverTooSmall {
                max_output_bytes,
                max_batch_output_bytes: self.config.max_batch_output_bytes,
            });
        }
        let max_txs = prover.max_txs();
        if max_txs < self.config.max_batch_txs {
            return Err(PipelineError::ProverTooFewTxs {
                max_txs,
                max_batch_txs: self.config.max_batch_txs,
            });
        }
        Ok(())
    }
}
