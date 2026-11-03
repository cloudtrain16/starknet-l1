//! The circuit proof system: transaction proofs of the transaction circuit, and batch proofs of
//! the batch circuit, each checked with the circuit verifier.

use ledger_core::{AllowedPrograms, ProofError, ProofSystem};
use ledger_core::{BatchOutput, ProgramId, ProofEnvelope, ProofSystemId, TxHash};

use crate::batch_circuit::{BatchLayout, circuit_shape};
use crate::stwo_backend::verify_serialized;
use crate::{
    MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program, tx_circuit_program,
    verify_tx_proof,
};

/// Verifies transaction circuit proofs and batch circuit proofs.
#[derive(Clone, Copy, Debug, Default)]
pub struct CircuitProofSystem;

impl ProofSystem for CircuitProofSystem {
    fn verify_tx(
        &self,
        proof: &ProofEnvelope,
        tx_hash: &TxHash,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        check_envelope(proof, &allowed.tx, tx_circuit_program())?;
        verify_tx_proof(proof.bytes.as_slice(), tx_hash)
    }

    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        check_envelope(proof, &allowed.batch, batch_circuit_program())?;
        verify_batch_proof(proof.bytes.as_slice(), batch)
    }
}

/// Checks that `proof` is a stwo circuit proof of `circuit_program`, the one program its bytes are
/// verified against, and that `allowed_programs` allows it. An envelope naming any other program
/// is refused even when allowed: its bytes would be checked against a circuit that is not its
/// program's.
fn check_envelope(
    proof: &ProofEnvelope,
    allowed_programs: &[ProgramId],
    circuit_program: ProgramId,
) -> Result<(), ProofError> {
    if proof.system != ProofSystemId::StwoCircuit {
        return Err(ProofError::UnsupportedSystem {
            system: proof.system,
        });
    }
    if proof.program != circuit_program || !allowed_programs.contains(&proof.program) {
        return Err(ProofError::UnknownProgram {
            program: proof.program,
        });
    }
    Ok(())
}

/// Verifies the bytes of a batch circuit proof of `batch`: the circuit is rebuilt from `batch`'s
/// layout, and the proof's public output must be `batch`'s batch hash.
///
/// # Errors
///
/// [`ProofError::Malformed`] if `proof_bytes` is not exactly one circuit proof for that circuit.
/// [`ProofError::StatementMismatch`] if `batch` has more than [`MAX_CIRCUIT_TXS`] transactions or
/// encodes to more than [`MAX_PROVABLE_OUTPUT_BYTES`], so no batch proof of it exists, or if the
/// circuit verifier rejects the proof, which includes a proof of another batch.
pub fn verify_batch_proof(proof_bytes: &[u8], batch: &BatchOutput) -> Result<(), ProofError> {
    if batch.txs().len() > MAX_CIRCUIT_TXS {
        return Err(ProofError::StatementMismatch);
    }
    // Bounded: an oversized output is rejected without encoding all of it.
    if batch
        .encoded_len_within(MAX_PROVABLE_OUTPUT_BYTES)
        .is_none()
    {
        return Err(ProofError::StatementMismatch);
    }
    let layout = BatchLayout::of(batch);
    let circuit = circuit_shape(&layout);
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

/// The allowed set for circuit-proven batches of transaction circuit proofs.
pub fn circuit_allowed_programs() -> AllowedPrograms {
    AllowedPrograms {
        tx: vec![tx_circuit_program()],
        batch: vec![batch_circuit_program()],
    }
}

#[cfg(test)]
#[path = "proof_system_test.rs"]
mod proof_system_test;
