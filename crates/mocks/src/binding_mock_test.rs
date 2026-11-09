use crate::binding_mock::{
    BindingMock, MOCK_BATCH_PROOF_TAG, MOCK_PROGRAM_TAG, mock_allowed_programs, mock_batch_program,
    mock_batch_proof,
};
use ledger_core::{
    Address, Amount, BatchHash, BatchOutput, Digest, DomainTag, LedgerHash, LedgerHasher, Nonce,
    ProgramId, ProofBytes, ProofSystemId, StateRoot, Transfers, TxBody,
};
use ledger_core::{ProofError, ProofSystem};

#[test]
fn test_mock_tags_and_program_preimage_are_pinned() {
    // The tests below build expected proofs from these same constants, so they would stay green
    // if a tag or the program preimage changed. These literals pin what goes on the wire.
    assert_eq!(MOCK_BATCH_PROOF_TAG.as_str(), "SNPQ/MOCK-BATCH-PROOF/v0");
    assert_eq!(MOCK_PROGRAM_TAG.as_str(), "SNPQ/MOCK-PROGRAM/v0");
    assert_eq!(
        mock_batch_program(),
        ProgramId(LedgerHasher::hash(
            DomainTag::new("SNPQ/MOCK-PROGRAM/v0"),
            b"batch"
        ))
    );
}

#[test]
fn test_mock_batch_proof_is_the_tagged_hash_of_program_and_statement() {
    let batch_hash = BatchHash(Digest([2; 32]));
    let proof = mock_batch_proof(mock_batch_program(), &batch_hash);
    let mut preimage = mock_batch_program().0.as_bytes().to_vec();
    preimage.extend([2; 32]);
    assert_eq!(proof.system, ProofSystemId::Mock);
    assert_eq!(proof.program, mock_batch_program());
    assert_eq!(
        proof.bytes.as_slice(),
        LedgerHasher::hash(DomainTag::new("SNPQ/MOCK-BATCH-PROOF/v0"), &preimage).as_bytes()
    );
}

#[test]
fn test_valid_proof_verifies() {
    let batch = batch(2);
    let proof = mock_batch_proof(mock_batch_program(), &batch.batch_hash());
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
        Ok(())
    );
}

#[test]
fn test_proof_for_another_batch_is_rejected() {
    let proof = mock_batch_proof(mock_batch_program(), &batch(2).batch_hash());
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch(3), &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_tampered_proof_is_rejected() {
    let batch = batch(2);
    let mut proof = mock_batch_proof(mock_batch_program(), &batch.batch_hash());
    let mut bytes = proof.bytes.as_slice().to_vec();
    bytes[0] ^= 1;
    proof.bytes = ProofBytes::new(bytes).expect("32 bytes");
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_wrong_length_proof_is_malformed() {
    // Empty, one byte short and one byte long: each is malformed, never a statement mismatch.
    let batch = batch(2);
    for len in [0, 31, 33] {
        let mut proof = mock_batch_proof(mock_batch_program(), &batch.batch_hash());
        proof.bytes = ProofBytes::new(vec![0; len]).expect("within cap");
        assert_eq!(
            BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
            Err(ProofError::Malformed),
            "{len}-byte proof"
        );
    }
}

#[test]
fn test_proof_from_another_system_is_unsupported() {
    let batch = batch(2);
    let mut proof = mock_batch_proof(mock_batch_program(), &batch.batch_hash());
    proof.system = ProofSystemId::StwoCircuit;
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
        Err(ProofError::UnsupportedSystem {
            system: ProofSystemId::StwoCircuit
        })
    );
}

#[test]
fn test_proof_of_a_program_outside_the_allowed_set_is_rejected() {
    let batch = batch(2);
    let rogue = ProgramId(Digest([9; 32]));
    let proof = mock_batch_proof(rogue, &batch.batch_hash());
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
        Err(ProofError::UnknownProgram { program: rogue })
    );
}

/// A one-transaction batch whose aggregator, anchor and sender are filled with `byte`.
fn batch(byte: u8) -> BatchOutput {
    let aggregator = Address(Digest([byte; 32]));
    let body = TxBody {
        sender: Address(Digest([byte; 32])),
        nonce: Nonce(0),
        aggregator,
        fee_agg: Amount(1),
        price: Amount(1),
        transfers: Transfers::new(Vec::new()).expect("empty"),
        definition: None,
    };
    BatchOutput::new(aggregator, StateRoot(Digest([byte; 32])), vec![body])
        .expect("one transaction")
}
