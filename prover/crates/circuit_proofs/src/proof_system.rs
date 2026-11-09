//! The circuit proof system: batch proofs of the batch circuit, checked with the circuit verifier.

use ledger_core::{AllowedPrograms, ProofError, ProofSystem};
use ledger_core::{BatchOutput, ProofEnvelope, ProofSystemId};

use crate::batch_circuit::{
    BatchLayout, MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program, circuit_shape,
};
use crate::stwo_backend::verify_serialized;

/// Verifies batch circuit proofs.
#[derive(Clone, Copy, Debug, Default)]
pub struct CircuitProofSystem;

impl ProofSystem for CircuitProofSystem {
    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        if proof.system != ProofSystemId::StwoCircuit {
            return Err(ProofError::UnsupportedSystem {
                system: proof.system,
            });
        }
        // An envelope naming any other program is refused even when allowed: its bytes would be
        // checked against a circuit that is not its program's.
        if proof.program != batch_circuit_program() || !allowed.batch.contains(&proof.program) {
            return Err(ProofError::UnknownProgram {
                program: proof.program,
            });
        }
        verify_batch_proof(proof.bytes.as_slice(), batch)
    }
}

/// Verifies the bytes of a batch circuit proof of `batch`: the circuit is rebuilt from `batch`'s
/// layout, and the proof's public output must be `batch`'s batch hash.
///
/// # Errors
///
/// [`ProofError::StatementMismatch`] if `batch` has more than [`MAX_CIRCUIT_TXS`] transactions or
/// encodes to more than [`MAX_PROVABLE_OUTPUT_BYTES`], so no batch proof of it exists, or if the
/// circuit verifier rejects the proof, which includes a proof of another batch.
/// [`ProofError::Malformed`] if `proof_bytes` is not exactly one circuit proof for that circuit.
pub fn verify_batch_proof(proof_bytes: &[u8], batch: &BatchOutput) -> Result<(), ProofError> {
    if batch.txs().len() > MAX_CIRCUIT_TXS {
        return Err(ProofError::StatementMismatch);
    }
    // Computed without encoding, so an oversized output costs nothing here.
    if batch.encoded_len() > MAX_PROVABLE_OUTPUT_BYTES {
        return Err(ProofError::StatementMismatch);
    }
    let circuit = circuit_shape(&BatchLayout::of(batch));
    verify_serialized(
        proof_bytes,
        &circuit.preprocessed.preprocessed_trace.log_sizes(),
        circuit.pcs_config,
        || {
            circuit
                .preprocessed
                .preprocessed_root(circuit.pcs_config.fri_config.log_blowup_factor)
        },
        &batch.batch_hash().0,
    )
}

/// The allowed set for circuit-proven batches.
pub fn circuit_allowed_programs() -> AllowedPrograms {
    AllowedPrograms {
        batch: vec![batch_circuit_program()],
    }
}

#[cfg(test)]
#[path = "proof_system_test.rs"]
mod proof_system_test;
