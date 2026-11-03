//! Verification of StarknetPQ transaction and batch proofs.
//!
//! Circuit proofs expose exactly one public output, a digest: transactions and batches are
//! identified by hash, and nodes and producers recompute the digest from data they hold. A batch
//! verifier takes the batch output itself, not only its hash, because the circuit that proves a
//! batch is shaped by the output's layout; the public statement is still the batch hash.

use core::fmt;

use crate::envelope::{ProofEnvelope, ProofSystemId};
use crate::output::{BatchOutput, ProgramId, TxHash};

/// The programs whose proofs are accepted: the protocol pins them, and upgrades change them at
/// a height.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedPrograms {
    /// Transaction programs.
    pub tx: Vec<ProgramId>,
    /// Batch programs.
    pub batch: Vec<ProgramId>,
}

/// Why a proof was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// The envelope names a proof system this verifier does not verify.
    UnsupportedSystem { system: ProofSystemId },
    /// The envelope names a program this verifier does not accept for this kind of proof: one
    /// outside the allowed set, or an allowed program that is not the one this system verifies.
    UnknownProgram { program: ProgramId },
    /// The proof bytes are not a well-formed proof for the named system.
    Malformed,
    /// The proof does not prove the given statement: it is well-formed but proves another one, or
    /// the statement is one no proof of this system can prove, such as a batch over the system's
    /// size cap.
    StatementMismatch,
}

impl fmt::Display for ProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSystem { system } => {
                write!(formatter, "proof system {system:?} is not supported")
            }
            Self::UnknownProgram { program } => {
                write!(
                    formatter,
                    "program {program} is not accepted for this proof"
                )
            }
            Self::Malformed => write!(formatter, "malformed proof"),
            Self::StatementMismatch => write!(
                formatter,
                "proof does not prove the statement, or no proof of this system can prove it"
            ),
        }
    }
}

impl std::error::Error for ProofError {}

/// A proof system able to verify transaction and batch proofs.
///
/// An implementation verifies proofs of its own system only: it rejects an envelope whose
/// `system` names another with [`ProofError::UnsupportedSystem`], so a proof from one system
/// cannot verify under another.
pub trait ProofSystem: Send + Sync {
    /// Accepts `proof` only if it proves an allowed transaction program whose public statement
    /// is `tx_hash`.
    fn verify_tx(
        &self,
        proof: &ProofEnvelope,
        tx_hash: &TxHash,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError>;

    /// Accepts `proof` only if it proves an allowed batch program whose public statement is the
    /// batch hash of `batch`. The verifier may also use `batch`'s layout, such as its transaction
    /// lengths, to know which circuit the proof is for.
    ///
    /// The statement is `batch`'s own hash, so a caller that holds a batch hash from another
    /// source must compare it with `batch.batch_hash()` itself before relying on the proof.
    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError>;
}

#[cfg(test)]
#[path = "proof_system_test.rs"]
mod proof_system_test;
