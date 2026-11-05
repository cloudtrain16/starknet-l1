use aggregator::{
    Aggregator, AggregatorConfig, BatchProver, BatchProvingJob, BatchSeq, ClosedBatch,
    FEE_NOTE_OWNER_TAG, FeeNoteNamer, ProveError, SeededNamer,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::{
    ActionList, Address, AllowedPrograms, Amount, BatchOutput, CellId, CellValue, Digest,
    DomainTag, Encode, LedgerHash, LedgerHasher, MAX_PROOF_BYTES, ProgramId, ProofEnvelope,
    ProofError, ProofSystem, ProofSystemId, ServerAction, StateRoot, Transaction, TxBody, TxHash,
    TxOutput,
};
use mocks::{MockTransactions, MockTxProver, mock_tx_program};

use crate::batch_circuit::{MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program};
use crate::batch_prover::{CircuitBatchProver, batch_proof_envelope};
use crate::proof_system::{CircuitProofSystem, circuit_allowed_programs};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const NAMER_SEED: [u8; 32] = [0x31; 32];

#[test]
fn test_batch_proof_over_the_proof_cap_is_an_error() {
    assert_eq!(
        batch_proof_envelope(vec![0; MAX_PROOF_BYTES + 1]),
        Err(ProveError::ProofTooLarge {
            proof_bytes: MAX_PROOF_BYTES + 1
        })
    );
    let envelope = batch_proof_envelope(vec![7; MAX_PROOF_BYTES]).expect("at the cap");
    assert_eq!(envelope.system, ProofSystemId::StwoCircuit);
    assert_eq!(envelope.program, batch_circuit_program());
    assert_eq!(
        envelope.bytes.as_slice(),
        vec![7; MAX_PROOF_BYTES].as_slice()
    );
}

#[test]
fn test_circuit_prover_advertises_the_circuit_limits() {
    // The aggregator checks these before proving, so it never closes a batch the circuit refuses.
    assert_eq!(CircuitBatchProver.max_txs(), MAX_CIRCUIT_TXS);
    assert_eq!(
        CircuitBatchProver.max_output_bytes(),
        MAX_PROVABLE_OUTPUT_BYTES
    );
}

#[test]
fn test_batch_circuit_program_is_pinned_to_this_circuit_version() {
    // The circuit is unreleased, so its tag stays at v1 until a release. The literal here fails
    // when the tag changes; after a release, every circuit change bumps it by hand.
    assert_eq!(
        batch_circuit_program(),
        ProgramId(LedgerHasher::hash(
            DomainTag::new("SNPQ/BATCH-CIRCUIT-PROGRAM/v1"),
            b"batch"
        ))
    );
}

#[test]
fn test_fee_note_owner_tag_baked_into_the_circuit_is_pinned() {
    // The batch circuit constrains this tag's bytes, so changing it changes the circuit. Once the
    // circuit is released, that also bumps BATCH_CIRCUIT_PROGRAM_TAG.
    assert_eq!(FEE_NOTE_OWNER_TAG.as_str(), "SNPQ/FEE-NOTE-OWNER/v0");
}

#[test]
fn test_prover_names_the_transaction_without_a_valid_proof() {
    let mut aggregator = permissive_aggregator(4);
    let batch = closed_batch(&mut aggregator, 2);
    // The fake transactions carry mock proofs, which are not transaction circuit proofs.
    assert_eq!(
        prove(&aggregator, &batch, batch.batch_seq),
        Err(ProveError::FalseStatement { tx_index: Some(0) })
    );
}

#[test]
fn test_prover_refuses_a_missing_transaction_proof() {
    let mut aggregator = permissive_aggregator(4);
    let mut batch = closed_batch(&mut aggregator, 3);
    batch.tx_proofs.pop();
    assert_eq!(
        prove(&aggregator, &batch, batch.batch_seq),
        Err(ProveError::FalseStatement { tx_index: None })
    );
}

#[test]
fn test_prover_refuses_a_wrong_fee_note_witness() {
    let mut aggregator = permissive_aggregator(4);
    let batch = closed_batch(&mut aggregator, 3);
    assert_eq!(
        prove(&aggregator, &batch, BatchSeq(batch.batch_seq.0 + 1)),
        Err(ProveError::FalseStatement { tx_index: None })
    );
}

#[test]
fn test_prover_refuses_a_batch_with_too_many_transactions() {
    let num_txs = MAX_CIRCUIT_TXS + 1;
    let mut aggregator = permissive_aggregator(num_txs);
    let batch = closed_batch(&mut aggregator, num_txs);
    assert_eq!(
        prove(&aggregator, &batch, batch.batch_seq),
        Err(ProveError::TooManyTxs {
            num_txs,
            max_txs: MAX_CIRCUIT_TXS
        })
    );
}

#[test]
fn test_prover_declares_the_circuit_size_cap() {
    assert_eq!(
        CircuitBatchProver.max_output_bytes(),
        MAX_PROVABLE_OUTPUT_BYTES
    );
}

#[test]
fn test_prover_refuses_a_batch_over_the_size_cap() {
    // Six transactions of about 48 KB each: under the transaction cap, over the size cap.
    let mut aggregator = permissive_aggregator(6);
    for tx_index in 0..6 {
        aggregator
            .submit(large_transaction(tx_index))
            .expect("valid");
    }
    let batch = aggregator
        .close_batch()
        .expect("namer has room")
        .expect("pool is not empty");
    let output_bytes = batch.output.encode().len();
    assert!(output_bytes > MAX_PROVABLE_OUTPUT_BYTES, "{output_bytes}");
    assert_eq!(
        prove(&aggregator, &batch, batch.batch_seq),
        Err(ProveError::OutputTooLarge {
            output_bytes,
            max_output_bytes: MAX_PROVABLE_OUTPUT_BYTES
        })
    );
}

/// A transaction with three 16,000-byte main-part values, about 48 KB, and a mock proof.
fn large_transaction(tx_index: u8) -> Transaction {
    let write_once = |cell_byte: u8, num_bytes: usize| ServerAction::WriteOnce {
        cell: CellId(Digest([cell_byte; 32])),
        value: CellValue::new(vec![tx_index; num_bytes]).expect("within the cell value cap"),
    };
    let base = tx_index * 4;
    let output = TxOutput {
        aggregator: AGGREGATOR,
        body: TxBody {
            anchor: StateRoot(Digest([tx_index; 32])),
            fee_agg: MIN_FAKE_FEE_AGG,
            fee_cong: Amount(1),
            actions_fee: ActionList::new(vec![write_once(base, 1)]).expect("one action"),
            actions_main: ActionList::new(vec![
                write_once(base + 1, 16_000),
                write_once(base + 2, 16_000),
                write_once(base + 3, 16_000),
            ])
            .expect("three actions"),
        },
    };
    Transaction {
        proof: MockTxProver::new().prove(&output.tx_hash()),
        output,
    }
}

fn config(max_batch_txs: usize) -> AggregatorConfig {
    AggregatorConfig {
        address: AGGREGATOR,
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: circuit_allowed_programs(),
        max_pool_txs: 10_000,
        max_batch_txs,
        max_batch_output_bytes: usize::MAX,
    }
}

/// An aggregator that admits transactions with any proof, so that batches of fake transactions
/// can be closed without proving them.
fn permissive_aggregator(max_batch_txs: usize) -> Aggregator<AcceptAnyTxProof, SeededNamer> {
    let mut config = config(max_batch_txs);
    config.allowed_programs.tx.push(mock_tx_program());
    Aggregator::new(
        config,
        AcceptAnyTxProof,
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    )
}

fn closed_batch(
    aggregator: &mut Aggregator<AcceptAnyTxProof, SeededNamer>,
    num_txs: usize,
) -> ClosedBatch {
    let mut generator = FakeTxGenerator::new(7, AGGREGATOR);
    for _ in 0..num_txs {
        aggregator.submit(generator.transaction()).expect("valid");
    }
    aggregator
        .close_batch()
        .expect("namer has room")
        .expect("pool is not empty")
}

fn prove(
    aggregator: &Aggregator<AcceptAnyTxProof, SeededNamer>,
    batch: &ClosedBatch,
    witness_seq: BatchSeq,
) -> Result<ProofEnvelope, ProveError> {
    let witness = aggregator.namer().witness(witness_seq);
    CircuitBatchProver.prove(&BatchProvingJob {
        batch,
        fee_note_witness: &witness,
    })
}

/// Accepts every transaction proof; checks batch proofs with the circuit proof system.
struct AcceptAnyTxProof;

impl ProofSystem for AcceptAnyTxProof {
    fn verify_tx(
        &self,
        _proof: &ProofEnvelope,
        _tx_hash: &TxHash,
        _allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        Ok(())
    }

    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        CircuitProofSystem.verify_batch(proof, batch, allowed)
    }
}
