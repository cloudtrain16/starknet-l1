//! The aggregator MVP end to end: fake transactions with mock proofs are submitted, verified,
//! batched, proven, checked and published to a mock producer. Plus the pipeline's failure paths.

use std::collections::HashSet;

use aggregator::{
    Admission, Aggregator, AggregatorConfig, BatchNetwork, BatchProver, BatchProvingJob, BatchSeq,
    ClosedBatch, FailedBatch, FeeNoteNamer, FeeNoteWitness, MIN_BATCH_OUTPUT_BYTES, NetworkError,
    PipelineError, ProveError, PublishedBatch, SeededNamer,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::output::MAX_BATCH_TXS;
use ledger_core::{
    Address, Batch, BatchHash, Digest, Encode, ProgramId, ProofBytes, ProofEnvelope, TxHash,
};
use ledger_core::{ProofError, ProofSystem};
use mocks::MockTransactions;
use mocks::{
    BindingMock, MockTxProver, mock_allowed_programs, mock_batch_program, mock_batch_proof,
};
use mocks::{MockBatchProver, MockProducer};
use mocks::{
    with_empty_fee_part, with_repeated_fee_cell, with_tampered_proof, with_unknown_program,
};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const OTHER_AGGREGATOR: Address = Address(Digest([0x5e; 32]));
const NAMER_SEED: [u8; 32] = [0x5a; 32];

type MvpAggregator = Aggregator<BindingMock, SeededNamer>;

/// The definition of done for the MVP.
#[test]
fn test_fake_transactions_are_verified_batched_proven_and_published() {
    const NUM_VALID: usize = 25;
    const MAX_BATCH_TXS: usize = 4;
    let mut aggregator = aggregator(MAX_BATCH_TXS);
    let mut generator = FakeTxGenerator::new(2026, AGGREGATOR);

    // A stream of valid transactions, with an invalid or duplicate one after every fifth.
    let mut admitted = Vec::new();
    let mut rejected_codes = Vec::new();
    let mut num_duplicates = 0;
    for index in 0..NUM_VALID {
        let tx = generator.transaction();
        let admission = aggregator
            .submit_bytes(&tx.encode())
            .expect("valid transactions are admitted");
        assert_eq!(
            admission,
            Admission::Pooled {
                tx_hash: tx.output.tx_hash()
            }
        );
        admitted.push(tx.output.tx_hash());
        if index % 5 == 4 {
            let invalid = [
                generator.transaction_for(OTHER_AGGREGATOR),
                with_tampered_proof(generator.transaction()),
                with_unknown_program(generator.transaction(), ProgramId(Digest([0x0b; 32]))),
                with_empty_fee_part(generator.transaction()),
                with_repeated_fee_cell(generator.transaction()),
            ];
            let bad = invalid[index / 5].clone();
            let error = aggregator
                .submit_bytes(&bad.encode())
                .expect_err("invalid transactions are rejected");
            rejected_codes.push(error.code());
            assert_eq!(
                aggregator.submit_bytes(&tx.encode()),
                Ok(Admission::AlreadyPooled {
                    tx_hash: tx.output.tx_hash()
                })
            );
            num_duplicates += 1;
        }
    }
    assert_eq!(rejected_codes, vec![1002, 1013, 1003, 1005, 1005]);
    assert_eq!(num_duplicates, 5);

    let mut producer = MockProducer::new();
    let published = publish_every_batch(&mut aggregator, &mut producer);

    // 7 = ceil(25 / 4) batches: six of 4 and one of 1, with consecutive sequence numbers.
    let sizes: Vec<usize> = published.iter().map(|batch| batch.num_txs).collect();
    assert_eq!(sizes, vec![4, 4, 4, 4, 4, 4, 1]);
    let seqs: Vec<u64> = published.iter().map(|batch| batch.batch_seq.0).collect();
    assert_eq!(seqs, vec![0, 1, 2, 3, 4, 5, 6]);
    assert!(aggregator.pool().is_empty());

    // The producer holds exactly those batches, each proven for the hash of its own output.
    assert!(!producer.is_banned());
    let received = producer.received();
    assert_eq!(received.len(), 7);
    for (batch, summary) in received.iter().zip(&published) {
        let batch_hash = batch.output.batch_hash();
        assert_eq!(batch_hash, summary.batch_hash);
        assert_eq!(*batch.output.aggregator(), AGGREGATOR);
        assert_eq!(
            BindingMock.verify_batch(&batch.proof, &batch.output, &mock_allowed_programs()),
            Ok(())
        );
    }

    // Every valid transaction is in exactly one batch, in the order it was admitted.
    let batched: Vec<TxHash> = received
        .iter()
        .flat_map(|batch| batch.output.tx_hashes())
        .collect();
    assert_eq!(batched, admitted);

    // Every batch named a different fee note.
    let fee_note_cells: HashSet<_> = received
        .iter()
        .map(|batch| batch.output.note_fee().cell)
        .collect();
    assert_eq!(fee_note_cells.len(), 7);
}

#[test]
fn test_mock_batch_prover_proves_a_true_statement() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 3);
    assert_eq!(
        prove_directly(&aggregator, &batch, batch.batch_seq),
        Ok(mock_batch_proof(
            mock_batch_program(),
            &batch.output.batch_hash()
        ))
    );
}

#[test]
fn test_mock_batch_prover_checks_transactions_against_the_programs_it_is_given() {
    // An aggregator that also allows an upgraded transaction program admits a transaction proven
    // under it, and the prover proves that batch only when it is given the same programs.
    let upgraded_program = ProgramId(Digest([0x0b; 32]));
    let mut allowed_programs = mock_allowed_programs();
    allowed_programs.tx.push(upgraded_program);
    let config = AggregatorConfig {
        address: AGGREGATOR,
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: allowed_programs.clone(),
        max_pool_txs: 10_000,
        max_batch_txs: 4,
        max_batch_output_bytes: usize::MAX,
    };
    let mut aggregator = Aggregator::new(
        config,
        BindingMock,
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    );
    let mut tx = FakeTxGenerator::new(7, AGGREGATOR).transaction();
    tx.proof = MockTxProver::for_program(upgraded_program).prove(&tx.output.tx_hash());
    aggregator
        .submit(tx)
        .expect("the upgraded program is allowed");
    let batch = aggregator
        .close_batch()
        .expect("namer has room")
        .expect("pool is not empty");
    let witness = aggregator.namer().witness(batch.batch_seq);
    let job = BatchProvingJob {
        batch: &batch,
        fee_note_witness: &witness,
    };
    assert_eq!(
        MockBatchProver::<SeededNamer>::new().prove(&job),
        Err(ProveError::FalseStatement { tx_index: Some(0) })
    );
    assert_eq!(
        MockBatchProver::<SeededNamer>::for_programs(allowed_programs).prove(&job),
        Ok(mock_batch_proof(
            mock_batch_program(),
            &batch.output.batch_hash()
        ))
    );
}

#[test]
fn test_mock_batch_prover_names_the_transaction_with_a_bad_proof() {
    let mut aggregator = aggregator(4);
    let mut batch = one_closed_batch(&mut aggregator, 3);
    let mut bytes = batch.tx_proofs[1].bytes.as_slice().to_vec();
    bytes[0] ^= 1;
    batch.tx_proofs[1].bytes = ProofBytes::new(bytes).expect("same length");
    assert_eq!(
        prove_directly(&aggregator, &batch, batch.batch_seq),
        Err(ProveError::FalseStatement { tx_index: Some(1) })
    );
}

#[test]
fn test_mock_batch_prover_rejects_a_wrong_fee_note_witness() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 2);
    assert_eq!(
        prove_directly(&aggregator, &batch, BatchSeq(batch.batch_seq.0 + 1)),
        Err(ProveError::FalseStatement { tx_index: None })
    );
}

#[test]
fn test_mock_batch_prover_rejects_a_missing_transaction_proof() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 2);
    let mut missing_proof = batch.clone();
    missing_proof.tx_proofs.pop();
    assert_eq!(
        prove_directly(&aggregator, &missing_proof, batch.batch_seq),
        Err(ProveError::FalseStatement { tx_index: None })
    );
}

#[test]
fn test_a_proof_that_fails_the_self_check_is_never_published() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 2);
    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &LyingProver, &mut producer),
        Err(FailedBatch {
            error: PipelineError::SelfCheck(ProofError::StatementMismatch),
            batch: Box::new(batch),
        })
    );
    assert!(producer.received().is_empty());
    assert!(!producer.is_banned());
}

#[test]
fn test_a_batch_the_prover_refuses_comes_back_whole() {
    let mut aggregator = aggregator(4);
    let mut batch = one_closed_batch(&mut aggregator, 3);
    batch.tx_proofs[1] = mock_batch_proof(mock_batch_program(), &batch.output.batch_hash());
    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &prover(), &mut producer),
        Err(FailedBatch {
            error: PipelineError::Prove(ProveError::FalseStatement { tx_index: Some(1) }),
            batch: Box::new(batch),
        })
    );
    assert!(producer.received().is_empty());
}

#[test]
fn test_pipeline_errors_expose_their_cause() {
    let error = PipelineError::Network(NetworkError::Banned);
    let source = std::error::Error::source(&error).expect("wraps a network error");
    assert_eq!(source.to_string(), NetworkError::Banned.to_string());
}

#[test]
fn test_a_failed_batch_comes_back_whole_and_publishes_on_retry() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 3);

    let failed = aggregator
        .prove_and_publish(batch.clone(), &prover(), &mut RefusingAfter::new(0))
        .expect_err("the network refuses");
    assert_eq!(
        failed,
        FailedBatch {
            error: PipelineError::Network(NetworkError::Banned),
            batch: Box::new(batch.clone()),
        }
    );

    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(*failed.batch, &prover(), &mut producer),
        Ok(summary(&batch))
    );
    assert_eq!(producer.received().len(), 1);
    assert_eq!(producer.received()[0].output, batch.output);
}

#[test]
fn test_producer_bans_the_sender_of_an_invalid_proof() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 2);
    let valid = Batch {
        proof: mock_batch_proof(mock_batch_program(), &batch.output.batch_hash()),
        output: batch.output,
    };
    let mut invalid = valid.clone();
    invalid.proof = mock_batch_proof(mock_batch_program(), &BatchHash(Digest([0xee; 32])));

    let mut producer = MockProducer::new();
    assert_eq!(producer.publish(&invalid), Err(NetworkError::Banned));
    assert!(producer.is_banned());
    // Once banned, even a valid batch is refused.
    assert_eq!(producer.publish(&valid), Err(NetworkError::Banned));
    assert!(producer.received().is_empty());
}

#[test]
fn test_producer_records_a_republished_batch_once() {
    let mut aggregator = aggregator(4);
    let batch = one_closed_batch(&mut aggregator, 2);
    let valid = Batch {
        proof: mock_batch_proof(mock_batch_program(), &batch.output.batch_hash()),
        output: batch.output,
    };
    let mut producer = MockProducer::new();
    assert_eq!(producer.publish(&valid), Ok(()));
    assert_eq!(producer.publish(&valid), Ok(()));
    assert_eq!(producer.received(), std::slice::from_ref(&valid));
}

#[test]
fn test_a_prover_with_a_lower_transaction_limit_is_refused_before_proving() {
    // The aggregator closes batches of up to 4 transactions; the prover proves only one. A batch
    // handed to prove_and_publish comes back whole.
    let mut aggregator = aggregator(4);
    aggregator
        .submit(FakeTxGenerator::new(13, AGGREGATOR).transaction())
        .expect("valid");
    let too_few = PipelineError::ProverTooFewTxs {
        max_txs: 1,
        max_batch_txs: 4,
    };
    assert_eq!(
        too_few.to_string(),
        "the prover's limit of 1 per batch is below max_batch_txs (4)"
    );
    let batch = aggregator.close_batch().expect("room").expect("one pooled");
    let mut producer = MockProducer::default();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &OneTxProver, &mut producer),
        Err(FailedBatch {
            error: too_few,
            batch: Box::new(batch),
        })
    );
    assert!(producer.received().is_empty());
}

#[test]
fn test_prove_and_publish_refuses_a_prover_that_cannot_prove_every_batch() {
    // The batch comes back whole, so its transactions are not stranded: it publishes on a retry
    // with a prover that fits.
    let mut aggregator = aggregator(4);
    aggregator
        .submit(FakeTxGenerator::new(11, AGGREGATOR).transaction())
        .expect("valid");
    let batch = aggregator.close_batch().expect("room").expect("one pooled");
    let mut producer = MockProducer::default();
    let failed = aggregator
        .prove_and_publish(batch.clone(), &SmallProver, &mut producer)
        .expect_err("the prover is too small");
    assert_eq!(
        failed,
        FailedBatch {
            error: PipelineError::ProverTooSmall {
                max_output_bytes: MIN_BATCH_OUTPUT_BYTES,
                max_batch_output_bytes: usize::MAX,
            },
            batch: Box::new(batch.clone()),
        }
    );
    assert_eq!(
        failed.error.to_string(),
        format!(
            "the prover proves outputs of at most {MIN_BATCH_OUTPUT_BYTES} bytes, below \
             max_batch_output_bytes ({})",
            usize::MAX
        )
    );
    assert!(producer.received().is_empty());
    assert_eq!(
        aggregator.prove_and_publish(*failed.batch, &prover(), &mut producer),
        Ok(summary(&batch))
    );
}

#[test]
fn test_a_prover_whose_limit_matches_the_aggregator_is_accepted() {
    let mut aggregator = aggregator_with_byte_limit(4, MIN_BATCH_OUTPUT_BYTES);
    aggregator
        .submit(FakeTxGenerator::new(12, AGGREGATOR).transaction())
        .expect("valid");
    let batch = aggregator.close_batch().expect("room").expect("one pooled");
    let mut producer = MockProducer::default();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &SmallProver, &mut producer),
        Ok(summary(&batch))
    );
    assert_eq!(producer.received().len(), 1);
}

fn aggregator(max_batch_txs: usize) -> MvpAggregator {
    aggregator_with_byte_limit(max_batch_txs, usize::MAX)
}

fn aggregator_with_byte_limit(
    max_batch_txs: usize,
    max_batch_output_bytes: usize,
) -> MvpAggregator {
    let config = AggregatorConfig {
        address: AGGREGATOR,
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: mock_allowed_programs(),
        max_pool_txs: 10_000,
        max_batch_txs,
        max_batch_output_bytes,
    };
    Aggregator::new(
        config,
        BindingMock,
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    )
}

fn prover() -> MockBatchProver<SeededNamer> {
    MockBatchProver::new()
}

/// Closes, proves and publishes batches until the pool is empty, in order.
fn publish_every_batch(
    aggregator: &mut MvpAggregator,
    network: &mut impl BatchNetwork,
) -> Vec<PublishedBatch> {
    let mut published = Vec::new();
    while let Some(batch) = aggregator.close_batch().expect("names are not exhausted") {
        let summary = aggregator
            .prove_and_publish(batch, &prover(), network)
            .expect("every batch is proven and published");
        published.push(summary);
    }
    published
}

fn one_closed_batch(aggregator: &mut MvpAggregator, num_txs: usize) -> ClosedBatch {
    let mut generator = FakeTxGenerator::new(7, AGGREGATOR);
    for _ in 0..num_txs {
        aggregator.submit(generator.transaction()).expect("valid");
    }
    aggregator
        .close_batch()
        .expect("namer has room")
        .expect("pool is not empty")
}

fn prove_directly(
    aggregator: &MvpAggregator,
    batch: &ClosedBatch,
    witness_seq: BatchSeq,
) -> Result<ProofEnvelope, ProveError> {
    let witness: FeeNoteWitness = aggregator.namer().witness(witness_seq);
    prover().prove(&BatchProvingJob {
        batch,
        fee_note_witness: &witness,
    })
}

/// The mock prover, claiming to prove only outputs up to the minimum allowed batch limit.
struct SmallProver;

impl BatchProver<FeeNoteWitness> for SmallProver {
    fn max_output_bytes(&self) -> usize {
        MIN_BATCH_OUTPUT_BYTES
    }

    fn max_txs(&self) -> usize {
        MAX_BATCH_TXS
    }

    fn prove(
        &self,
        job: &BatchProvingJob<'_, FeeNoteWitness>,
    ) -> Result<ProofEnvelope, ProveError> {
        prover().prove(job)
    }
}

/// The mock prover, claiming to prove only one transaction per batch.
struct OneTxProver;

impl BatchProver<FeeNoteWitness> for OneTxProver {
    fn max_output_bytes(&self) -> usize {
        usize::MAX
    }

    fn max_txs(&self) -> usize {
        1
    }

    fn prove(
        &self,
        job: &BatchProvingJob<'_, FeeNoteWitness>,
    ) -> Result<ProofEnvelope, ProveError> {
        prover().prove(job)
    }
}

/// A prover that returns a well-formed proof of the wrong batch.
struct LyingProver;

impl BatchProver<FeeNoteWitness> for LyingProver {
    fn max_output_bytes(&self) -> usize {
        usize::MAX
    }

    fn max_txs(&self) -> usize {
        MAX_BATCH_TXS
    }

    fn prove(
        &self,
        _job: &BatchProvingJob<'_, FeeNoteWitness>,
    ) -> Result<ProofEnvelope, ProveError> {
        Ok(mock_batch_proof(
            mock_batch_program(),
            &BatchHash(Digest([0xee; 32])),
        ))
    }
}

/// A network that passes the first `num_accepted` batches to a producer and refuses the rest.
struct RefusingAfter {
    num_accepted: usize,
    producer: MockProducer,
}

impl RefusingAfter {
    fn new(num_accepted: usize) -> Self {
        Self {
            num_accepted,
            producer: MockProducer::new(),
        }
    }
}

impl BatchNetwork for RefusingAfter {
    fn publish(&mut self, batch: &Batch) -> Result<(), NetworkError> {
        if self.num_accepted == 0 {
            return Err(NetworkError::Banned);
        }
        self.num_accepted -= 1;
        self.producer.publish(batch)
    }
}

fn summary(batch: &ClosedBatch) -> PublishedBatch {
    PublishedBatch {
        batch_seq: batch.batch_seq,
        batch_hash: batch.output.batch_hash(),
        num_txs: batch.output.txs().len(),
    }
}
