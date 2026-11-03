//! Batch proving.

use core::fmt;

use ledger_core::ProofEnvelope;

use crate::ClosedBatch;

/// Everything a batch prover needs: the closed batch with its transaction proofs, and the
/// witness that the fee note's owner commitment opens to the aggregator.
pub struct BatchProvingJob<'a, W> {
    pub batch: &'a ClosedBatch,
    pub fee_note_witness: &'a W,
}

/// Why a batch could not be proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The batch statement is false. `tx_index` names the transaction whose proof failed, or is
    /// `None` when the fee-note opening or the proof count is wrong.
    FalseStatement { tx_index: Option<usize> },
    /// The batch is too large for this prover: its output encodes to `output_bytes`, over the
    /// prover's limit of `max_output_bytes`.
    OutputTooLarge {
        output_bytes: usize,
        max_output_bytes: usize,
    },
    /// The batch has more transactions than this prover proves at once: `num_txs`, over its limit
    /// of `max_txs`.
    TooManyTxs { num_txs: usize, max_txs: usize },
    /// The prover accepted the statement but its proving backend failed on it.
    ProvingFailed,
    /// The proof came out at `proof_bytes` bytes, over [`ledger_core::MAX_PROOF_BYTES`].
    ProofTooLarge { proof_bytes: usize },
}

impl fmt::Display for ProveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FalseStatement {
                tx_index: Some(index),
            } => write!(formatter, "transaction {index} has no valid proof"),
            Self::FalseStatement { tx_index: None } => {
                write!(formatter, "batch statement is false")
            }
            Self::OutputTooLarge {
                output_bytes,
                max_output_bytes,
            } => write!(
                formatter,
                "batch output of {output_bytes} bytes is over the prover's limit of \
                 {max_output_bytes}"
            ),
            Self::TooManyTxs { num_txs, max_txs } => write!(
                formatter,
                "batch of {num_txs} transactions is over the prover's limit of {max_txs}"
            ),
            Self::ProvingFailed => write!(formatter, "the proving backend failed"),
            Self::ProofTooLarge { proof_bytes } => write!(
                formatter,
                "proof of {proof_bytes} bytes is over the proof cap of {} bytes",
                ledger_core::MAX_PROOF_BYTES
            ),
        }
    }
}

impl std::error::Error for ProveError {}

/// Produces the proof of a batch. `W` is the fee-note namer's witness type.
///
/// Synchronous and in-process: the aggregator waits for the proof. Proving remotely, or
/// overlapping it with the next batch, is left for later.
pub trait BatchProver<W> {
    /// A batch proof whose public statement is the batch hash of `job.batch.output`, or the reason
    /// the batch statement is false or cannot be proven. The aggregator checks the proof against
    /// that hash.
    fn prove(&self, job: &BatchProvingJob<'_, W>) -> Result<ProofEnvelope, ProveError>;

    /// The longest batch output this prover proves, in encoded bytes. The aggregator refuses to
    /// prove with a prover whose limit is below its `max_batch_output_bytes`, since it would close
    /// batches the prover can never prove.
    fn max_output_bytes(&self) -> usize;

    /// The most transactions in one batch this prover proves. The aggregator refuses to prove with
    /// a prover whose limit is below its `max_batch_txs`, since it would close batches the prover
    /// can never prove.
    fn max_txs(&self) -> usize;
}

#[cfg(test)]
#[path = "batch_prover_test.rs"]
mod batch_prover_test;
