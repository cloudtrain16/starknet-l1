use crate::binding_mock::mock_allowed_programs;
use ledger_core::{Address, Digest};
use ledger_core::{ProofError, ProofSystem};

use fakes::FakeTxGenerator;

use crate::corrupt::with_tampered_proof;
use crate::counting_proof_system::CountingProofSystem;
use crate::transactions::MockTransactions;

#[test]
fn test_every_transaction_verification_is_counted_across_clones() {
    let counting = CountingProofSystem::default();
    let handed_out = counting.clone();
    let mut generator = FakeTxGenerator::new(3, Address(Digest([0xa9; 32])));
    let valid = generator.transaction();
    let tampered = with_tampered_proof(generator.transaction());
    let allowed = mock_allowed_programs();
    assert_eq!(
        handed_out.verify_tx(&valid.proof, &valid.output.tx_hash(), &allowed),
        Ok(())
    );
    assert_eq!(
        handed_out.verify_tx(&tampered.proof, &tampered.output.tx_hash(), &allowed),
        Err(ProofError::StatementMismatch)
    );
    assert_eq!(counting.num_tx_verifications(), 2);
}
