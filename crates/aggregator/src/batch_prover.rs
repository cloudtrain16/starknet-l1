//! Batch proving.

use core::fmt;

use ledger_core::{ProofEnvelope, SignatureScheme};

use crate::ClosedBatch;
use crate::batch_statement::StatementDefect;

/// Why a batch could not be proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The batch statement is false, for the given reason.
    FalseStatement(StatementDefect),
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
    /// A signature in the batch is of `scheme`, which this prover does not prove.
    UnsupportedScheme { scheme: SignatureScheme },
}

impl fmt::Display for ProveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FalseStatement(defect) => {
                write!(formatter, "batch statement is false: {defect}")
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
            Self::UnsupportedScheme { scheme } => {
                write!(formatter, "the prover does not prove {scheme} signatures")
            }
        }
    }
}

impl std::error::Error for ProveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FalseStatement(defect) => Some(defect),
            Self::OutputTooLarge { .. }
            | Self::TooManyTxs { .. }
            | Self::ProvingFailed
            | Self::ProofTooLarge { .. }
            | Self::UnsupportedScheme { .. } => None,
        }
    }
}

/// Produces the proof of a batch.
///
/// Synchronous and in-process: the aggregator waits for the proof. Proving remotely, or
/// overlapping it with the next batch, is left for later.
pub trait BatchProver {
    /// A batch proof whose public statement is the batch hash of `batch.output`, proven from
    /// `batch`'s witness, or the reason the batch statement is false or cannot be proven. The
    /// aggregator checks the proof against that hash.
    fn prove(&self, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError>;

    /// The longest batch output this prover proves, in encoded bytes. The aggregator refuses to
    /// prove with a prover whose limit is below its `max_batch_output_bytes`, since it would close
    /// batches the prover can never prove.
    fn max_output_bytes(&self) -> usize;

    /// The most transactions in one batch this prover proves. The aggregator refuses to prove with
    /// a prover whose limit is below its `max_batch_txs`, since it would close batches the prover
    /// can never prove.
    fn max_txs(&self) -> usize;

    /// Whether this prover proves signatures of `scheme`. The aggregator refuses to prove with a
    /// prover that does not prove every scheme it accepts and its own key's scheme.
    fn proves_scheme(&self, scheme: SignatureScheme) -> bool;
}

#[cfg(test)]
#[path = "batch_prover_test.rs"]
mod batch_prover_test;
