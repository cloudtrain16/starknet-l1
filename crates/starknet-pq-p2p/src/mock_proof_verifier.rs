//! A proof verifier that proves nothing, for tests and development networks. Built only with
//! the `mock-proofs` feature (or in this crate's tests), so that a production node cannot link
//! it by accident.

use crate::encoding::Encode;
use crate::hash::{DomainTag, ledger_hash};
use crate::rules::ProofVerifier;
use crate::types::{Batch, BatchOutput};

/// Domain tag of the mock proof.
pub const MOCK_PROOF_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-PROOF/v0");

/// A binding mock with no soundness: the proof of an output is `H(MOCK_PROOF_TAG, output)`.
/// For tests and development networks only.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockProofVerifier;

impl MockProofVerifier {
    /// The proof the mock accepts for `output`.
    pub fn prove(output: &BatchOutput) -> Vec<u8> {
        ledger_hash(MOCK_PROOF_TAG, &[&output.encode()])
            .as_bytes()
            .to_vec()
    }
}

impl ProofVerifier for MockProofVerifier {
    fn verify(&self, batch: &Batch) -> bool {
        batch.proof() == Self::prove(batch.output())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_support::{batch, root};

    #[test]
    fn mock_verifier_accepts_only_its_own_proof() {
        let wrong = batch(1, 1, 10, 100, root(1));
        assert!(!MockProofVerifier.verify(&wrong));
        let right = Batch::new(
            wrong.output().clone(),
            MockProofVerifier::prove(wrong.output()),
        )
        .unwrap();
        assert!(MockProofVerifier.verify(&right));
        let mut tampered = right.proof().to_vec();
        tampered[0] ^= 1;
        assert!(!MockProofVerifier.verify(&Batch::new(right.output().clone(), tampered).unwrap()));
        assert!(!MockProofVerifier.verify(&Batch::new(right.output().clone(), vec![]).unwrap()));
    }
}
