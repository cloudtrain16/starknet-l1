//! Closing batches from the pool: arrival order, the size limits, fresh fee-note names, and no
//! transaction in two batches within one aggregator run.

use std::collections::HashSet;

use aggregator::{
    Admission, AdmissionError, Aggregator, AggregatorConfig, BatchSeq, ClosedBatch, FeeNoteNamer,
    MIN_BATCH_OUTPUT_BYTES, NamerError, SeededNamer,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::ProofSystem;
use ledger_core::output::{
    BATCH_OUTPUT_HEADER_BYTES, MAX_BATCH_TXS, MAX_CELL_VALUE_BYTES, MAX_TX_BODY_BYTES,
};
use ledger_core::{
    ActionList, Address, BatchHash, BatchOutput, CellId, CellValue, Digest, DomainTag, Encode,
    LedgerHash, LedgerHasher, ProgramId, ServerAction, Transaction, TxHash,
};
use mocks::MockTransactions;
use mocks::{BindingMock, MockTxProver, mock_allowed_programs};
use mocks::{CountingProofSystem, with_tampered_proof, with_unknown_program};
use proptest::prelude::*;

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const NAMER_SEED: [u8; 32] = [0x5a; 32];

#[test]
fn test_empty_pool_closes_nothing_and_uses_no_name() {
    let mut aggregator = aggregator(4);
    assert_eq!(aggregator.close_batch(), Ok(None));
    submit_fresh(&mut aggregator, &mut FakeTxGenerator::new(1, AGGREGATOR));
    let batch = aggregator.close_batch().expect("room").expect("one pooled");
    assert_eq!(batch.batch_seq, BatchSeq(0));
}

#[test]
fn test_batches_take_the_oldest_transactions_up_to_the_limit() {
    let mut aggregator = aggregator(4);
    let mut generator = FakeTxGenerator::new(2, AGGREGATOR);
    let submitted: Vec<TxHash> = (0..10)
        .map(|_| submit_fresh(&mut aggregator, &mut generator))
        .collect();
    let batches = close_all(&mut aggregator);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|batch| batch.output.txs().len())
        .collect();
    assert_eq!(sizes, vec![4, 4, 2]);
    let seqs: Vec<BatchSeq> = batches.iter().map(|batch| batch.batch_seq).collect();
    assert_eq!(seqs, vec![BatchSeq(0), BatchSeq(1), BatchSeq(2)]);
    let batched: Vec<TxHash> = batches
        .iter()
        .flat_map(|batch| batch.output.tx_hashes())
        .collect();
    assert_eq!(batched, submitted);
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_closed_batch_is_named_hashed_and_carries_matching_proofs() {
    let mut aggregator = aggregator(3);
    let mut generator = FakeTxGenerator::new(3, AGGREGATOR);
    for _ in 0..3 {
        submit_fresh(&mut aggregator, &mut generator);
    }
    let batch = aggregator
        .close_batch()
        .expect("room")
        .expect("three pooled");
    let mut expected_namer = SeededNamer::new(NAMER_SEED, AGGREGATOR);
    let expected_name = expected_namer.next_name().expect("room");
    assert_eq!(batch.batch_seq, expected_name.batch_seq);
    assert_eq!(*batch.output.note_fee(), expected_name.name);
    assert_eq!(*batch.output.aggregator(), AGGREGATOR);
    assert_eq!(
        batch.output.batch_hash(),
        expected_batch_hash(&batch.output)
    );
    let tx_hashes = batch.output.tx_hashes();
    assert_eq!(batch.tx_proofs.len(), tx_hashes.len());
    for (proof, tx_hash) in batch.tx_proofs.iter().zip(&tx_hashes) {
        assert_eq!(
            BindingMock.verify_tx(proof, tx_hash, &mock_allowed_programs()),
            Ok(())
        );
    }
}

#[test]
fn test_resubmitting_a_batched_transaction_returns_its_batch() {
    let mut aggregator = aggregator(4);
    let tx = FakeTxGenerator::new(4, AGGREGATOR).transaction();
    aggregator.submit(tx.clone()).expect("valid");
    let batch = aggregator.close_batch().expect("room").expect("one pooled");
    assert_eq!(
        aggregator.submit(tx.clone()),
        Ok(Admission::AlreadyBatched {
            tx_hash: tx.output.tx_hash(),
            batch_seq: batch.batch_seq
        })
    );
    assert!(aggregator.pool().is_empty());
    assert_eq!(aggregator.close_batch(), Ok(None));
}

#[test]
fn test_batched_resubmission_is_still_checked_but_never_reverified() {
    let proof_system = CountingProofSystem::default();
    let config = config(4);
    let mut aggregator = Aggregator::new(
        config,
        proof_system.clone(),
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    );
    let tx = FakeTxGenerator::new(4, AGGREGATOR).transaction();
    aggregator.submit(tx.clone()).expect("valid");
    let batch = aggregator.close_batch().expect("room").expect("one pooled");
    let rogue = ProgramId(Digest([0x77; 32]));
    let error = aggregator
        .submit(with_unknown_program(tx.clone(), rogue))
        .expect_err("the program check runs before the batched lookup");
    assert_eq!(error, AdmissionError::UnsupportedProof { program: rogue });
    assert_eq!(error.code(), 1003);
    assert_eq!(
        aggregator.submit(with_tampered_proof(tx.clone())),
        Ok(Admission::AlreadyBatched {
            tx_hash: tx.output.tx_hash(),
            batch_seq: batch.batch_seq
        })
    );
    assert_eq!(proof_system.num_tx_verifications(), 1);
}

#[test]
fn test_exhausted_namer_closes_nothing_and_leaves_the_pool() {
    let config = config(4);
    let namer = SeededNamer::starting_at(NAMER_SEED, AGGREGATOR, None);
    let mut aggregator = Aggregator::new(config, BindingMock, namer);
    let mut generator = FakeTxGenerator::new(9, AGGREGATOR);
    let first = submit_fresh(&mut aggregator, &mut generator);
    submit_fresh(&mut aggregator, &mut generator);
    assert_eq!(aggregator.close_batch(), Err(NamerError::SequenceExhausted));
    assert_eq!(aggregator.pool().len(), 2);
    // The pool is unchanged, so resubmitting still finds the transaction pooled.
    let resubmission = FakeTxGenerator::new(9, AGGREGATOR).transaction();
    assert_eq!(resubmission.output.tx_hash(), first);
    assert_eq!(
        aggregator.submit(resubmission),
        Ok(Admission::AlreadyPooled { tx_hash: first })
    );
}

#[test]
#[should_panic(expected = "max_batch_txs must be between 1 and MAX_BATCH_TXS")]
fn test_zero_batch_size_is_rejected() {
    aggregator(0);
}

#[test]
fn test_batches_close_before_their_output_exceeds_the_byte_limit() {
    let mut aggregator = aggregator_with_byte_limit(4, MIN_BATCH_OUTPUT_BYTES);
    let mut generator = FakeTxGenerator::new(9, AGGREGATOR);
    // Two transactions with three 16000-byte values each cannot share a batch under the minimum
    // limit; one of them and two small ones can.
    let submitted: Vec<TxHash> = [16_000, 0, 0, 16_000, 16_000]
        .into_iter()
        .map(|value_len| {
            let transaction = with_main_values(generator.transaction(), &[value_len; 3]);
            submit(&mut aggregator, transaction)
        })
        .collect();
    let batches = close_all(&mut aggregator);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|batch| batch.output.txs().len())
        .collect();
    assert_eq!(sizes, vec![3, 1, 1]);
    for batch in &batches {
        let num_body_bytes: usize = batch
            .output
            .txs()
            .iter()
            .map(|body| body.encode().len())
            .sum();
        assert_eq!(
            batch.output.encode().len(),
            BATCH_OUTPUT_HEADER_BYTES + num_body_bytes
        );
        assert!(batch.output.encode().len() <= MIN_BATCH_OUTPUT_BYTES);
    }
    let batched: Vec<TxHash> = batches
        .iter()
        .flat_map(|batch| batch.output.tx_hashes())
        .collect();
    assert_eq!(batched, submitted);
}

#[test]
fn test_pooled_transactions_record_their_encoded_body_length_from_either_entry_point() {
    let mut aggregator = aggregator_with_byte_limit(4, MIN_BATCH_OUTPUT_BYTES);
    let mut generator = FakeTxGenerator::new(11, AGGREGATOR);
    let small = generator.transaction();
    let large = with_main_values(generator.transaction(), &[16_000; 3]);
    let expected_lens = vec![
        small.output.body.encode().len(),
        large.output.body.encode().len(),
    ];
    submit(&mut aggregator, small);
    let large_hash = large.output.tx_hash();
    assert_eq!(
        aggregator.submit_bytes(&large.encode()),
        Ok(Admission::Pooled {
            tx_hash: large_hash
        })
    );
    let recorded_lens: Vec<usize> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.num_body_bytes)
        .collect();
    assert_eq!(recorded_lens, expected_lens);
}

#[test]
fn test_largest_admissible_transaction_fills_a_minimum_size_batch_alone() {
    let mut aggregator = aggregator_with_byte_limit(4, MIN_BATCH_OUTPUT_BYTES);
    let mut generator = FakeTxGenerator::new(10, AGGREGATOR);
    let largest = largest_admissible(generator.transaction());
    assert_eq!(largest.output.body.encode().len(), MAX_TX_BODY_BYTES);
    let largest_hash = submit(&mut aggregator, largest);
    let small_hash = submit(&mut aggregator, generator.transaction());
    let first = aggregator.close_batch().expect("room").expect("two pooled");
    assert_eq!(first.output.tx_hashes(), vec![largest_hash]);
    assert_eq!(first.output.encode().len(), MIN_BATCH_OUTPUT_BYTES);
    let second = aggregator.close_batch().expect("room").expect("one pooled");
    assert_eq!(second.output.tx_hashes(), vec![small_hash]);
}

#[test]
fn test_minimum_byte_limit_is_the_header_plus_the_largest_body() {
    let aggregator = aggregator_with_byte_limit(4, MIN_BATCH_OUTPUT_BYTES);
    assert_eq!(
        aggregator.config().max_batch_output_bytes,
        BATCH_OUTPUT_HEADER_BYTES + MAX_TX_BODY_BYTES
    );
}

#[test]
fn test_largest_batch_size_is_accepted() {
    assert_eq!(
        aggregator(MAX_BATCH_TXS).config().max_batch_txs,
        MAX_BATCH_TXS
    );
}

#[test]
#[should_panic(expected = "max_batch_output_bytes must be at least MIN_BATCH_OUTPUT_BYTES")]
fn test_byte_limit_below_the_minimum_is_rejected() {
    aggregator_with_byte_limit(4, MIN_BATCH_OUTPUT_BYTES - 1);
}

#[test]
#[should_panic(expected = "max_batch_txs must be between 1 and MAX_BATCH_TXS")]
fn test_batch_size_over_the_cap_is_rejected() {
    aggregator(MAX_BATCH_TXS + 1);
}

#[test]
#[should_panic(expected = "the namer must name fee notes for the configured aggregator")]
fn test_namer_for_another_aggregator_is_rejected() {
    let config = config(4);
    let other_aggregator = Address(Digest([0x5e; 32]));
    Aggregator::new(
        config,
        BindingMock,
        SeededNamer::new(NAMER_SEED, other_aggregator),
    );
}

proptest! {
    #[test]
    fn test_batches_partition_submissions_in_order(
        max_batch_txs in 1usize..6,
        operations in prop::collection::vec(any::<bool>(), 0..60),
        seed in any::<u64>(),
    ) {
        // `true` submits a fresh transaction, `false` closes a batch; then everything left closes.
        let mut aggregator = aggregator(max_batch_txs);
        let mut generator = FakeTxGenerator::new(seed, AGGREGATOR);
        let mut submitted = Vec::new();
        let mut batches = Vec::new();
        for submit in operations {
            if submit {
                submitted.push(submit_fresh(&mut aggregator, &mut generator));
            } else if let Some(batch) = aggregator.close_batch().expect("room") {
                batches.push(batch);
            }
        }
        batches.extend(close_all(&mut aggregator));

        let batched: Vec<TxHash> = batches
            .iter()
            .flat_map(|batch| batch.output.tx_hashes())
            .collect();
        prop_assert_eq!(&batched, &submitted);
        let distinct: HashSet<&TxHash> = batched.iter().collect();
        prop_assert_eq!(distinct.len(), batched.len());
        for (index, batch) in batches.iter().enumerate() {
            prop_assert!((1..=max_batch_txs).contains(&batch.output.txs().len()));
            prop_assert_eq!(batch.batch_seq, BatchSeq(u64::try_from(index).expect("small")));
            prop_assert_eq!(batch.output.batch_hash(), expected_batch_hash(&batch.output));
        }
    }
}

fn aggregator(max_batch_txs: usize) -> Aggregator<BindingMock, SeededNamer> {
    aggregator_with_byte_limit(max_batch_txs, usize::MAX)
}

fn aggregator_with_byte_limit(
    max_batch_txs: usize,
    max_batch_output_bytes: usize,
) -> Aggregator<BindingMock, SeededNamer> {
    let config = AggregatorConfig {
        max_batch_output_bytes,
        ..config(max_batch_txs)
    };
    Aggregator::new(
        config,
        BindingMock,
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    )
}

/// The one test config: this file's aggregator, the mock programs, a large pool and no byte
/// limit.
fn config(max_batch_txs: usize) -> AggregatorConfig {
    AggregatorConfig {
        address: AGGREGATOR,
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: mock_allowed_programs(),
        max_pool_txs: 10_000,
        max_batch_txs,
        max_batch_output_bytes: usize::MAX,
    }
}

fn submit_fresh(
    aggregator: &mut Aggregator<BindingMock, SeededNamer>,
    generator: &mut FakeTxGenerator,
) -> TxHash {
    submit(aggregator, generator.transaction())
}

fn submit(
    aggregator: &mut Aggregator<BindingMock, SeededNamer>,
    transaction: Transaction,
) -> TxHash {
    let tx_hash = transaction.output.tx_hash();
    let admission = aggregator
        .submit(transaction)
        .expect("the transaction is valid");
    assert_eq!(admission, Admission::Pooled { tx_hash });
    tx_hash
}

/// `transaction` with its main part replaced by one WriteOnce per entry of `value_lens`, each
/// writing that many bytes, and a fresh mock proof. A length of 0 keeps the main part as is.
fn with_main_values(mut transaction: Transaction, value_lens: &[usize]) -> Transaction {
    if value_lens.iter().all(|value_len| *value_len == 0) {
        return transaction;
    }
    let actions: Vec<ServerAction> = value_lens
        .iter()
        .zip(0u8..)
        .map(|(value_len, index)| ServerAction::WriteOnce {
            cell: CellId(Digest([index; 32])),
            value: CellValue::new(vec![0x77; *value_len]).expect("1 to MAX_CELL_VALUE_BYTES"),
        })
        .collect();
    transaction.output.body.actions_main = ActionList::new(actions).expect("a few actions");
    transaction.proof = MockTxProver::new().prove(&transaction.output.tx_hash());
    transaction
}

/// `transaction` grown to the largest body admission accepts: [`MAX_TX_BODY_BYTES`] bytes.
fn largest_admissible(transaction: Transaction) -> Transaction {
    let full = [MAX_CELL_VALUE_BYTES; 3];
    let probe = with_main_values(transaction.clone(), &[full[0], full[1], full[2], 1]);
    let last_value_len = 1 + MAX_TX_BODY_BYTES - probe.output.body.encode().len();
    with_main_values(transaction, &[full[0], full[1], full[2], last_value_len])
}

/// The hash of `output` under the batch tag. It checks that `close_batch` stored the hash of the
/// output it closed, not the hash's definition: `ledger_core`'s
/// `test_batch_hash_is_the_tagged_hash_of_the_flat_encoding` pins that against a preimage built
/// byte by byte.
fn expected_batch_hash(output: &BatchOutput) -> BatchHash {
    BatchHash(LedgerHasher::hash(
        DomainTag::new("SNPQ/BATCH/v0"),
        &output.encode(),
    ))
}

fn close_all(aggregator: &mut Aggregator<BindingMock, SeededNamer>) -> Vec<ClosedBatch> {
    std::iter::from_fn(|| aggregator.close_batch().expect("namer has room")).collect()
}
