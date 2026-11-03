//! The batch prover: builds the batch circuit with its witness and proves it.

use aggregator::{
    BatchProver, BatchProvingJob, FeeNoteNamer, FeeNoteWitness, ProveError, SeededNamer,
};
use ledger_core::{ProofBytes, ProofEnvelope, ProofSystemId};

use crate::batch_circuit::{BatchLayout, circuit_with_witness};
use crate::stwo_backend::prove_and_serialize;
use crate::tx_circuit::parse_tx_proof;
use crate::{MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program, verify_tx_proof};

/// Proves batches with the stwo circuit prover. The batch circuit opens fee notes with the seeded
/// namer's commitment, so it proves batches named by [`SeededNamer`].
///
/// It refuses a batch whose statement is false, naming the transaction whose proof fails when it
/// can. The cheap checks (sizes, proof count, fee-note opening) run natively first; the
/// transaction proofs are checked by the circuit itself, and checked natively only to name the one
/// that fails.
///
/// The transaction program it accepts is fixed by the circuit, which verifies proofs of the
/// transaction circuit only; it is not taken from the aggregator's config. An aggregator proving
/// with it is configured with [`crate::circuit_allowed_programs`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CircuitBatchProver;

impl BatchProver<FeeNoteWitness> for CircuitBatchProver {
    fn max_output_bytes(&self) -> usize {
        MAX_PROVABLE_OUTPUT_BYTES
    }

    fn max_txs(&self) -> usize {
        MAX_CIRCUIT_TXS
    }

    fn prove(
        &self,
        job: &BatchProvingJob<'_, FeeNoteWitness>,
    ) -> Result<ProofEnvelope, ProveError> {
        let output = &job.batch.output;
        let num_txs = output.txs().len();
        if num_txs > MAX_CIRCUIT_TXS {
            return Err(ProveError::TooManyTxs {
                num_txs,
                max_txs: MAX_CIRCUIT_TXS,
            });
        }
        let layout = BatchLayout::of(output);
        if layout.encoded_output.len() > MAX_PROVABLE_OUTPUT_BYTES {
            return Err(ProveError::OutputTooLarge {
                output_bytes: layout.encoded_output.len(),
                max_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
            });
        }
        let no_index = ProveError::FalseStatement { tx_index: None };
        if job.batch.tx_proofs.len() != num_txs {
            return Err(no_index);
        }
        if !SeededNamer::verify_opening(
            output.aggregator(),
            output.note_fee(),
            job.fee_note_witness,
        ) {
            return Err(no_index);
        }
        let tx_proofs = job
            .batch
            .tx_proofs
            .iter()
            .enumerate()
            .map(|(tx_index, proof)| {
                parse_tx_proof(proof).ok_or(ProveError::FalseStatement {
                    tx_index: Some(tx_index),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tx_hashes = output.tx_hashes();
        let circuit =
            circuit_with_witness(layout, *job.fee_note_witness.salt(), tx_proofs, &tx_hashes);
        if !circuit.context.is_circuit_valid() {
            // Only a transaction proof can be wrong here: name the first that fails on its own.
            let tx_index =
                job.batch
                    .tx_proofs
                    .iter()
                    .zip(&tx_hashes)
                    .position(|(proof, tx_hash)| {
                        verify_tx_proof(proof.bytes.as_slice(), tx_hash).is_err()
                    });
            return Err(ProveError::FalseStatement { tx_index });
        }
        let proof_bytes = prove_and_serialize(&circuit).map_err(|_| ProveError::ProvingFailed)?;
        batch_proof_envelope(proof_bytes)
    }
}

/// The envelope of a batch proof of the batch circuit, or [`ProveError::ProofTooLarge`] if
/// `proof_bytes` is over the proof cap. Batch proofs are under 1 MB, but their size depends on the
/// proving stack's revision, so it is checked rather than assumed.
fn batch_proof_envelope(proof_bytes: Vec<u8>) -> Result<ProofEnvelope, ProveError> {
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
