//! A mock block producer: it accepts batches whose binding-mock proof verifies.

use std::collections::HashSet;

use aggregator::{BatchNetwork, NetworkError};
use ledger_core::{Batch, BatchHash, ProofSystem};

use crate::binding_mock::{BindingMock, mock_allowed_programs};

/// A block producer's batch pool, reduced to what the MVP needs: it verifies each
/// batch's proof against the hash of its output, records valid batches once, and bans the
/// sender of an invalid proof.
#[derive(Debug, Default)]
pub struct MockProducer {
    received: Vec<Batch>,
    received_hashes: HashSet<BatchHash>,
    banned: bool,
}

impl MockProducer {
    /// A producer with an empty pool.
    pub fn new() -> Self {
        Self::default()
    }

    /// The valid batches received, in arrival order, each once.
    pub fn received(&self) -> &[Batch] {
        &self.received
    }

    /// Whether the aggregator has been banned.
    pub fn is_banned(&self) -> bool {
        self.banned
    }
}

impl BatchNetwork for MockProducer {
    fn publish(&mut self, batch: &Batch) -> Result<(), NetworkError> {
        if self.banned {
            return Err(NetworkError::Banned);
        }
        if BindingMock
            .verify_batch(&batch.proof, &batch.output, &mock_allowed_programs())
            .is_err()
        {
            self.banned = true;
            return Err(NetworkError::Banned);
        }
        let is_new = self.received_hashes.insert(batch.output.batch_hash());
        if is_new {
            self.received.push(batch.clone());
        }
        Ok(())
    }
}
