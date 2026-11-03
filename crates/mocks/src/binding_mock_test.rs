use crate::binding_mock::{
    BindingMock, MOCK_BATCH_PROOF_TAG, MOCK_PROGRAM_TAG, MOCK_TX_PROOF_TAG, MockTxProver,
    mock_allowed_programs, mock_batch_program, mock_batch_proof, mock_tx_program,
};
use ledger_core::{
    ActionList, Address, Amount, BatchHash, BatchOutput, CellId, Digest, DomainTag, LedgerHash,
    LedgerHasher, OpenNoteName, ProgramId, ProofBytes, ProofSystemId, StateRoot, TxBody, TxHash,
};
use ledger_core::{ProofError, ProofSystem};

#[test]
fn test_mock_tags_and_program_preimages_are_pinned() {
    // The tests below build expected proofs from these same constants, so they would stay green
    // if a tag or a program preimage changed. These literals pin what goes on the wire.
    assert_eq!(MOCK_TX_PROOF_TAG.as_str(), "SNPQ/MOCK-TX-PROOF/v0");
    assert_eq!(MOCK_BATCH_PROOF_TAG.as_str(), "SNPQ/MOCK-BATCH-PROOF/v0");
    assert_eq!(MOCK_PROGRAM_TAG.as_str(), "SNPQ/MOCK-PROGRAM/v0");
    assert_eq!(
        mock_tx_program(),
        ProgramId(LedgerHasher::hash(
            DomainTag::new("SNPQ/MOCK-PROGRAM/v0"),
            b"transaction"
        ))
    );
    assert_eq!(
        mock_batch_program(),
        ProgramId(LedgerHasher::hash(
            DomainTag::new("SNPQ/MOCK-PROGRAM/v0"),
            b"batch"
        ))
    );
}

#[test]
fn test_mock_tx_proof_is_the_tagged_hash_of_program_and_statement() {
    let proof = MockTxProver::new().prove(&tx_hash(1));
    let mut preimage = mock_tx_program().0.as_bytes().to_vec();
    preimage.extend([1; 32]);
    assert_eq!(proof.system, ProofSystemId::Mock);
    assert_eq!(proof.program, mock_tx_program());
    assert_eq!(
        proof.bytes.as_slice(),
        LedgerHasher::hash(MOCK_TX_PROOF_TAG, &preimage).as_bytes()
    );
}

#[test]
fn test_mock_batch_proof_is_the_tagged_hash_of_program_and_statement() {
    let batch_hash = BatchHash(Digest([2; 32]));
    let proof = mock_batch_proof(mock_batch_program(), &batch_hash);
    let mut preimage = mock_batch_program().0.as_bytes().to_vec();
    preimage.extend([2; 32]);
    assert_eq!(
        proof.bytes.as_slice(),
        LedgerHasher::hash(MOCK_BATCH_PROOF_TAG, &preimage).as_bytes()
    );
}

#[test]
fn test_valid_proofs_verify() {
    let allowed = mock_allowed_programs();
    let proof = MockTxProver::new().prove(&tx_hash(1));
    assert_eq!(BindingMock.verify_tx(&proof, &tx_hash(1), &allowed), Ok(()));
    let batch = batch(2);
    let batch_proof = mock_batch_proof(mock_batch_program(), &batch.batch_hash());
    assert_eq!(
        BindingMock.verify_batch(&batch_proof, &batch, &allowed),
        Ok(())
    );
}

#[test]
fn test_proof_for_another_statement_is_rejected() {
    let proof = MockTxProver::new().prove(&tx_hash(1));
    assert_eq!(
        BindingMock.verify_tx(&proof, &tx_hash(2), &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_batch_proof_for_another_batch_is_rejected() {
    let batch_proof = mock_batch_proof(mock_batch_program(), &batch(2).batch_hash());
    assert_eq!(
        BindingMock.verify_batch(&batch_proof, &batch(3), &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_tampered_proof_is_rejected() {
    let mut proof = MockTxProver::new().prove(&tx_hash(1));
    let mut bytes = proof.bytes.as_slice().to_vec();
    bytes[0] ^= 1;
    proof.bytes = ProofBytes::new(bytes).expect("32 bytes");
    assert_eq!(
        BindingMock.verify_tx(&proof, &tx_hash(1), &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_wrong_length_proof_is_malformed() {
    // Empty, one byte short and one byte long: each is malformed, never a statement mismatch.
    for len in [0, 31, 33] {
        let mut proof = MockTxProver::new().prove(&tx_hash(1));
        proof.bytes = ProofBytes::new(vec![0; len]).expect("within cap");
        assert_eq!(
            BindingMock.verify_tx(&proof, &tx_hash(1), &mock_allowed_programs()),
            Err(ProofError::Malformed),
            "{len}-byte proof"
        );
    }
}

#[test]
fn test_proof_from_another_system_is_unsupported() {
    let mut proof = MockTxProver::new().prove(&tx_hash(1));
    proof.system = ProofSystemId::StwoCircuit;
    assert_eq!(
        BindingMock.verify_tx(&proof, &tx_hash(1), &mock_allowed_programs()),
        Err(ProofError::UnsupportedSystem {
            system: ProofSystemId::StwoCircuit
        })
    );
    let batch = batch(2);
    let mut batch_proof = mock_batch_proof(mock_batch_program(), &batch.batch_hash());
    batch_proof.system = ProofSystemId::StwoCircuit;
    assert_eq!(
        BindingMock.verify_batch(&batch_proof, &batch, &mock_allowed_programs()),
        Err(ProofError::UnsupportedSystem {
            system: ProofSystemId::StwoCircuit
        })
    );
}

#[test]
fn test_unknown_program_is_rejected() {
    let rogue_program = ProgramId(Digest([9; 32]));
    let proof = MockTxProver::for_program(rogue_program).prove(&tx_hash(1));
    assert_eq!(
        BindingMock.verify_tx(&proof, &tx_hash(1), &mock_allowed_programs()),
        Err(ProofError::UnknownProgram {
            program: rogue_program
        })
    );
}

#[test]
fn test_transaction_proof_cannot_pass_as_a_batch_proof() {
    // Same statement digest, but a transaction program is not an allowed batch program.
    let batch = batch(3);
    let proof = MockTxProver::new().prove(&TxHash(batch.batch_hash().0));
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
        Err(ProofError::UnknownProgram {
            program: mock_tx_program()
        })
    );
}

#[test]
fn test_batch_proof_under_the_transaction_program_is_rejected() {
    // A batch-tagged proof claiming the transaction program fails the transaction check.
    let statement = Digest([4; 32]);
    let proof = mock_batch_proof(mock_tx_program(), &BatchHash(statement));
    assert_eq!(
        BindingMock.verify_tx(&proof, &TxHash(statement), &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_transaction_proof_under_the_batch_program_is_rejected() {
    // A transaction-tagged proof claiming the batch program passes the program check and fails
    // the batch check on its tag alone: the statement digest is the same.
    let batch = batch(5);
    let proof =
        MockTxProver::for_program(mock_batch_program()).prove(&TxHash(batch.batch_hash().0));
    assert_eq!(proof.program, mock_batch_program());
    assert_eq!(
        BindingMock.verify_batch(&proof, &batch, &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

fn tx_hash(byte: u8) -> TxHash {
    TxHash(Digest([byte; 32]))
}

/// A one-transaction batch whose aggregator and fields are filled with `byte`.
fn batch(byte: u8) -> BatchOutput {
    let body = TxBody {
        anchor: StateRoot(Digest([byte; 32])),
        fee_agg: Amount(1),
        fee_cong: Amount(1),
        actions_fee: ActionList::new(Vec::new()).expect("empty is within the cap"),
        actions_main: ActionList::new(Vec::new()).expect("empty is within the cap"),
    };
    let note_fee = OpenNoteName {
        cell: CellId(Digest([byte; 32])),
        owner_commitment: Digest([byte; 32]),
    };
    BatchOutput::new(Address(Digest([byte; 32])), note_fee, vec![body]).expect("one transaction")
}
