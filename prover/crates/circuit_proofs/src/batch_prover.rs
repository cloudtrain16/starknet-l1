//! The batch prover: checks the batch statement natively, then builds the batch circuit with its
//! witness and proves it.

use aggregator::{BatchProver, ClosedBatch, ProveError, check_batch_statement};
use ledger_core::{Authorization, ProofBytes, ProofEnvelope, ProofSystemId, SignatureScheme};

use crate::batch_circuit::{
    BatchLayout, MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, SignerWitness, batch_circuit_program,
    circuit_with_witness,
};
use crate::stwo_backend::prove_and_serialize;

/// Proves batches with the stwo circuit prover.
///
/// It refuses a batch over [`MAX_CIRCUIT_TXS`] transactions or [`MAX_PROVABLE_OUTPUT_BYTES`]
/// bytes, one signed under a scheme other than SLH-BLAKE2s-128s, the only scheme the circuit
/// verifies, and one whose statement is false, as [`check_batch_statement`] finds it natively.
/// The circuit proves the authorizations and the distinct senders (see the `batch_circuit`
/// module); the native check also covers the nonces and balances, which it does not prove yet.
/// It proves under [`batch_circuit_program`], so an aggregator proving with it is configured with
/// [`crate::circuit_allowed_programs`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CircuitBatchProver;

impl BatchProver for CircuitBatchProver {
    fn prove(&self, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
        let num_txs = batch.output.txs().len();
        if num_txs > MAX_CIRCUIT_TXS {
            return Err(ProveError::TooManyTxs {
                num_txs,
                max_txs: MAX_CIRCUIT_TXS,
            });
        }
        let output_bytes = batch.output.encoded_len();
        if output_bytes > MAX_PROVABLE_OUTPUT_BYTES {
            return Err(ProveError::OutputTooLarge {
                output_bytes,
                max_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
            });
        }
        if let Some(authorization) = batch
            .authorizations
            .iter()
            .chain([&batch.aggregator_authorization])
            .find(|authorization| !self.proves_scheme(authorization.scheme()))
        {
            return Err(ProveError::UnsupportedScheme {
                scheme: authorization.scheme(),
            });
        }
        check_batch_statement(batch).map_err(ProveError::FalseStatement)?;
        let tx_signers = batch.authorizations.iter().map(signer_witness).collect();
        let circuit = circuit_with_witness(
            BatchLayout::of(&batch.output),
            tx_signers,
            signer_witness(&batch.aggregator_authorization),
        );
        // The statement holds, so the circuit does; one that does not is a fault of this crate.
        if !circuit.context.is_circuit_valid() {
            return Err(ProveError::ProvingFailed);
        }
        let proof_bytes = prove_and_serialize(&circuit).map_err(|_| ProveError::ProvingFailed)?;
        batch_proof_envelope(proof_bytes)
    }

    fn max_output_bytes(&self) -> usize {
        MAX_PROVABLE_OUTPUT_BYTES
    }

    fn max_txs(&self) -> usize {
        MAX_CIRCUIT_TXS
    }

    /// SLH-BLAKE2s-128s only: the circuit verifies no other scheme.
    fn proves_scheme(&self, scheme: SignatureScheme) -> bool {
        scheme == SignatureScheme::SlhBlake2s128s
    }
}

/// The circuit witness of an SLH-BLAKE2s-128s authorization: its key's 32 bytes and its signature
/// as little-endian words.
pub(crate) fn signer_witness(authorization: &Authorization) -> SignerWitness {
    SignerWitness {
        public_key: authorization
            .public_key()
            .as_bytes()
            .try_into()
            .expect("an SLH-BLAKE2s-128s key is 32 bytes"),
        signature_words: authorization
            .signature()
            .as_bytes()
            .chunks_exact(4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().expect("four bytes")))
            .collect(),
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
