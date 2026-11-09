//! The batch prover: checks the batch statement natively, then builds the batch circuit with its
//! witness and proves it.

use aggregator::{BatchProver, ClosedBatch, ProveError, check_batch_statement};
use ledger_core::output::MAX_BATCH_TXS;
use ledger_core::{Encode, ProofBytes, ProofEnvelope, ProofSystemId};

use crate::batch_circuit::{
    MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program, circuit_with_witness,
};
use crate::stwo_backend::prove_and_serialize;

/// Proves batches with the stwo circuit prover.
///
/// It refuses a batch over [`MAX_PROVABLE_OUTPUT_BYTES`], then one whose statement is false, as
/// [`check_batch_statement`] finds it natively: the batch circuit is a placeholder that checks
/// none of the statement itself (see the `batch_circuit` module), so this check is what keeps an
/// honest aggregator from proving a false statement. It proves under [`batch_circuit_program`],
/// so an aggregator proving with it is configured with [`crate::circuit_allowed_programs`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CircuitBatchProver;

impl BatchProver for CircuitBatchProver {
    fn prove(&self, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
        let output_bytes = batch.output.encoded_len();
        if output_bytes > MAX_PROVABLE_OUTPUT_BYTES {
            return Err(ProveError::OutputTooLarge {
                output_bytes,
                max_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
            });
        }
        check_batch_statement(batch).map_err(ProveError::FalseStatement)?;
        let circuit = circuit_with_witness(&batch.output.encode());
        // The circuit holds for any bytes; a circuit that does not is a backend fault.
        if !circuit.context.is_circuit_valid() {
            return Err(ProveError::ProvingFailed);
        }
        let proof_bytes = prove_and_serialize(&circuit).map_err(|_| ProveError::ProvingFailed)?;
        batch_proof_envelope(proof_bytes)
    }

    fn max_output_bytes(&self) -> usize {
        MAX_PROVABLE_OUTPUT_BYTES
    }

    /// The circuit's size depends on the output's bytes, not on its transaction count, so it
    /// proves every count a batch output allows.
    fn max_txs(&self) -> usize {
        MAX_BATCH_TXS
    }
}

/// The envelope of a batch proof of the batch circuit, or [`ProveError::ProofTooLarge`] if
/// `proof_bytes` is over the proof cap. Batch proofs are under 1 MB, but their size depends on the
/// proving stack's revision, so it is checked rather than assumed.
pub(crate) fn batch_proof_envelope(proof_bytes: Vec<u8>) -> Result<ProofEnvelope, ProveError> {
    let num_proof_bytes = proof_bytes.len();
    Ok(ProofEnvelope {
        system: ProofSystemId::StwoCircuit,
        program: batch_circuit_program(),
        bytes: ProofBytes::new(proof_bytes).map_err(|_| ProveError::ProofTooLarge {
            proof_bytes: num_proof_bytes,
        })?,
    })
}

#[cfg(test)]
#[path = "batch_prover_test.rs"]
mod batch_prover_test;
