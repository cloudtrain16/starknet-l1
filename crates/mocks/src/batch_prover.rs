//! A mock batch prover: it checks the batch statement natively, then emits a mock proof, which has
//! no soundness.

use aggregator::{BatchProver, ClosedBatch, ProveError, check_batch_statement};
use ledger_core::output::MAX_BATCH_TXS;
use ledger_core::{ProofEnvelope, SignatureScheme};

use crate::binding_mock::{mock_batch_program, mock_batch_proof};

/// A batch prover that checks the batch statement natively with
/// [`check_batch_statement`], then emits a mock proof of the batch hash under the mock batch
/// program.
///
/// It refuses false statements, so an aggregator bug that would make a real prover fail also
/// fails here.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockBatchProver;

impl BatchProver for MockBatchProver {
    fn prove(&self, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
        check_batch_statement(batch).map_err(ProveError::FalseStatement)?;
        Ok(mock_batch_proof(
            mock_batch_program(),
            &batch.output.batch_hash(),
        ))
    }

    /// A mock proof is a hash, so any batch output is provable.
    fn max_output_bytes(&self) -> usize {
        usize::MAX
    }

    /// Any number of transactions the batch output allows.
    fn max_txs(&self) -> usize {
        MAX_BATCH_TXS
    }

    /// Every scheme: the statement is checked natively.
    fn proves_scheme(&self, _scheme: SignatureScheme) -> bool {
        true
    }
}
