//! A mock batch prover: it checks the batch statement natively, then emits a mock proof, which has
//! no soundness.

use std::marker::PhantomData;

use aggregator::{BatchProver, BatchProvingJob, FeeNoteNamer, ProveError};
use ledger_core::output::MAX_BATCH_TXS;
use ledger_core::{AllowedPrograms, ProgramId, ProofEnvelope, ProofSystem};

use crate::binding_mock::{
    BindingMock, mock_allowed_programs, mock_batch_program, mock_batch_proof,
};

/// A batch prover that checks the batch statement natively, then emits a mock proof of it.
///
/// It refuses false statements, so an aggregator bug that would make a real prover fail also
/// fails here: every transaction proof must verify against
/// H_tx(aggregator, o_j), the fee note must open to the aggregator, and the batch hash must
/// match the output.
///
/// It checks transaction proofs against the programs it is built with, so build it with the
/// aggregator's `allowed_programs`: [`Self::new`] uses the mock programs, and an aggregator that
/// allows others needs [`Self::for_programs`] with its own set. Otherwise every batch holding a
/// transaction proven under a program the prover does not know is refused as
/// [`ProveError::FalseStatement`].
pub struct MockBatchProver<N> {
    allowed_programs: AllowedPrograms,
    batch_program: ProgramId,
    namer: PhantomData<fn() -> N>,
}

impl<N: FeeNoteNamer> MockBatchProver<N> {
    /// A prover for the mock programs: it accepts transaction proofs of the programs in
    /// `mock_allowed_programs()`.
    pub fn new() -> Self {
        Self::for_programs(mock_allowed_programs())
    }

    /// A prover that accepts transaction proofs of the programs in `allowed_programs.tx`; pass
    /// the aggregator's `allowed_programs`. It proves batches under the mock batch program.
    pub fn for_programs(allowed_programs: AllowedPrograms) -> Self {
        Self {
            allowed_programs,
            batch_program: mock_batch_program(),
            namer: PhantomData,
        }
    }
}

impl<N: FeeNoteNamer> Default for MockBatchProver<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<N: FeeNoteNamer> BatchProver<N::Witness> for MockBatchProver<N> {
    /// A mock proof is a hash, so any batch output is provable.
    fn max_output_bytes(&self) -> usize {
        usize::MAX
    }

    /// Any number of transactions the batch output allows.
    fn max_txs(&self) -> usize {
        MAX_BATCH_TXS
    }

    fn prove(&self, job: &BatchProvingJob<'_, N::Witness>) -> Result<ProofEnvelope, ProveError> {
        let output = &job.batch.output;
        let no_index = ProveError::FalseStatement { tx_index: None };
        if job.batch.tx_proofs.len() != output.txs().len() {
            return Err(no_index);
        }
        for (tx_index, (body, proof)) in output.txs().iter().zip(&job.batch.tx_proofs).enumerate() {
            let tx_hash = body.tx_hash_under(output.aggregator());
            if BindingMock
                .verify_tx(proof, &tx_hash, &self.allowed_programs)
                .is_err()
            {
                return Err(ProveError::FalseStatement {
                    tx_index: Some(tx_index),
                });
            }
        }
        if !N::verify_opening(output.aggregator(), output.note_fee(), job.fee_note_witness) {
            return Err(no_index);
        }
        Ok(mock_batch_proof(self.batch_program, &output.batch_hash()))
    }
}
