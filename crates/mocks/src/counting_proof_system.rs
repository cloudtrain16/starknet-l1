//! A proof system that counts transaction-proof verifications, for tests that pin when admission
//! verifies a proof and when it does not.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::binding_mock::BindingMock;
use ledger_core::{AllowedPrograms, ProofError, ProofSystem};
use ledger_core::{BatchOutput, ProofEnvelope, TxHash};

/// The binding mock, counting every transaction-proof verification. Clones share the count, so a
/// test keeps one clone and hands the other to the aggregator.
#[derive(Clone, Debug, Default)]
pub struct CountingProofSystem {
    num_tx_verifications: Arc<AtomicUsize>,
}

impl CountingProofSystem {
    /// Transaction proofs verified so far, by this value and every clone of it.
    pub fn num_tx_verifications(&self) -> usize {
        self.num_tx_verifications.load(Ordering::SeqCst)
    }
}

impl ProofSystem for CountingProofSystem {
    fn verify_tx(
        &self,
        proof: &ProofEnvelope,
        tx_hash: &TxHash,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        self.num_tx_verifications.fetch_add(1, Ordering::SeqCst);
        BindingMock.verify_tx(proof, tx_hash, allowed)
    }

    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        BindingMock.verify_batch(proof, batch, allowed)
    }
}

#[cfg(test)]
#[path = "counting_proof_system_test.rs"]
mod counting_proof_system_test;
