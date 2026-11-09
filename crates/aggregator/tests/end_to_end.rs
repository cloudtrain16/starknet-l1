//! The aggregator end to end: signed fake transactions are submitted, verified, batched against
//! an anchored state, signed by the aggregator, proven, checked and published to a mock producer.
//! Plus the pipeline's failure paths.

use aggregator::{
    Admission, Aggregator, AggregatorConfig, BatchNetwork, BatchProver, ClosedBatch, FailedBatch,
    MIN_BATCH_OUTPUT_BYTES, NetworkError, PipelineError, ProveError, PublishedBatch, StateSnapshot,
    StatementDefect,
};
use fakes::{FakeTx, FakeTxGenerator, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE};
use ledger_core::output::MAX_BATCH_TXS;
use ledger_core::{
    Address, AuthorizationError, BLOCK_GAS_LIMIT, Batch, BatchHash, Digest, Encode, Nonce,
    ProofEnvelope, SignatureScheme, SigningKey, StateRoot, TxBody, TxHash,
};
use ledger_core::{ProofError, ProofSystem};
use mocks::{
    BindingMock, MockBatchProver, MockProducer, mock_allowed_programs, mock_batch_program,
    mock_batch_proof, with_authorization_of, with_tampered_signature,
};

const ANCHOR: StateRoot = StateRoot(Digest([0x99; 32]));

type TestAggregator = Aggregator<BindingMock>;

/// The definition of done: signed transactions in, proven batches out.
#[test]
fn test_signed_transactions_are_verified_batched_proven_and_published() {
    const NUM_VALID: usize = 25;
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);

    // A stream of valid transactions, with an invalid or duplicate one after every fifth.
    let mut admitted = Vec::new();
    let mut rejected_codes = Vec::new();
    for index in 0..NUM_VALID {
        let fake = funded(&mut chain, &mut generator);
        let tx_hash = fake.transaction.body.tx_hash();
        assert_eq!(
            aggregator.submit_bytes(&fake.transaction.encode(), &chain),
            Ok(Admission::Pooled { tx_hash })
        );
        admitted.push(tx_hash);
        if index % 5 == 4 {
            let invalid = match index / 5 {
                0 => {
                    generator
                        .transaction_for(Address(Digest([0x5e; 32])))
                        .expect("signs")
                        .transaction
                }
                1 => with_tampered_signature(funded(&mut chain, &mut generator).transaction),
                2 => with_authorization_of(
                    funded(&mut chain, &mut generator).transaction,
                    &fake.transaction,
                ),
                3 => {
                    // No record: nonce 0 matches, and the balance of zero covers nothing.
                    let account = generator.account();
                    let body = TxBody {
                        nonce: Nonce(0),
                        ..generator.body(account.address())
                    };
                    account.sign(body).expect("signs")
                }
                _ => {
                    let stale = funded(&mut chain, &mut generator);
                    let mut record = stale.sender_record.clone();
                    record.nonce = Nonce(*record.nonce + 1);
                    chain.set_account(stale.transaction.body.sender, record);
                    stale.transaction
                }
            };
            let error = aggregator
                .submit_bytes(&invalid.encode(), &chain)
                .expect_err("invalid transactions are rejected");
            rejected_codes.push(error.code());
            assert_eq!(
                aggregator.submit_bytes(&fake.transaction.encode(), &chain),
                Ok(Admission::AlreadyPooled { tx_hash })
            );
        }
    }
    // Wrong aggregator, bad signature, another account's key, no balance, used nonce.
    assert_eq!(rejected_codes, vec![1002, 1013, 1013, 1012, 1010]);

    let mut producer = MockProducer::new();
    let published = publish_every_batch(&mut aggregator, &chain, &mut producer);

    // 7 = ceil(25 / 4) batches: six of 4 and one of 1, with consecutive sequence numbers.
    let sizes: Vec<usize> = published.iter().map(|batch| batch.num_txs).collect();
    assert_eq!(sizes, vec![4, 4, 4, 4, 4, 4, 1]);
    let seqs: Vec<u64> = published.iter().map(|batch| batch.batch_seq.0).collect();
    assert_eq!(seqs, vec![0, 1, 2, 3, 4, 5, 6]);
    assert!(aggregator.pool().is_empty());

    // The producer holds exactly those batches, each anchored, bound to the aggregator, and
    // proven for the hash of its own output.
    assert!(!producer.is_banned());
    let received = producer.received();
    assert_eq!(received.len(), 7);
    for (batch, summary) in received.iter().zip(&published) {
        assert_eq!(batch.output.batch_hash(), summary.batch_hash);
        assert_eq!(*batch.output.aggregator(), aggregator.address());
        assert_eq!(*batch.output.anchor(), ANCHOR);
        assert_eq!(
            BindingMock.verify_batch(&batch.proof, &batch.output, &mock_allowed_programs()),
            Ok(())
        );
    }

    // Every valid transaction is in exactly one batch, in the order it was admitted, and no
    // signature reached the producer: a batch carries bodies only.
    let batched: Vec<TxHash> = received
        .iter()
        .flat_map(|batch| batch.output.tx_hashes())
        .collect();
    assert_eq!(batched, admitted);
}

#[test]
fn test_mock_batch_prover_proves_a_true_statement() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 3);
    assert_eq!(
        MockBatchProver.prove(&batch),
        Ok(mock_batch_proof(
            mock_batch_program(),
            &batch.output.batch_hash()
        ))
    );
}

#[test]
fn test_a_batch_with_a_false_statement_comes_back_whole() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let mut batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 3);
    batch.authorizations.swap(1, 2);
    let key_address = batch.output.txs()[2].sender;
    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &MockBatchProver, &mut producer),
        Err(FailedBatch {
            error: PipelineError::Prove(ProveError::FalseStatement(
                StatementDefect::Unauthorized {
                    tx_index: 1,
                    error: AuthorizationError::KeyMismatch { key_address }
                }
            )),
            batch: Box::new(batch),
        })
    );
    assert!(producer.received().is_empty());
}

#[test]
fn test_a_proof_that_fails_the_self_check_is_never_published() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 2);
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
fn test_pipeline_errors_expose_their_cause() {
    let error = PipelineError::Network(NetworkError::Banned);
    let source = std::error::Error::source(&error).expect("wraps a network error");
    assert_eq!(source.to_string(), NetworkError::Banned.to_string());
    let error = PipelineError::Prove(ProveError::ProvingFailed);
    let source = std::error::Error::source(&error).expect("wraps a prove error");
    assert_eq!(source.to_string(), "the proving backend failed");
}

#[test]
fn test_a_failed_batch_comes_back_whole_and_publishes_on_retry() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 3);

    let failed = aggregator
        .prove_and_publish(batch.clone(), &MockBatchProver, &mut RefusingNetwork)
        .expect_err("the network refuses");
    assert_eq!(
        failed,
        FailedBatch {
            error: PipelineError::Network(NetworkError::Banned),
            batch: Box::new(batch.clone()),
        }
    );
    assert_eq!(
        failed.to_string(),
        format!(
            "batch {} failed: publishing failed: banned by producers for an invalid proof",
            batch.batch_seq
        )
    );

    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(*failed.batch, &MockBatchProver, &mut producer),
        Ok(summary(&batch))
    );
    assert_eq!(producer.received().len(), 1);
    assert_eq!(producer.received()[0].output, batch.output);
}

#[test]
fn test_a_dropped_batch_is_never_proven_or_published() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 2);
    let failed = aggregator
        .prove_and_publish(batch.clone(), &MockBatchProver, &mut RefusingNetwork)
        .expect_err("the network refuses");
    assert_eq!(aggregator.drop_batch(batch.batch_seq), 2);
    // The failed batch's handle can no longer be retried.
    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(*failed.batch, &MockBatchProver, &mut producer),
        Err(FailedBatch {
            error: PipelineError::BatchNotOpen {
                batch_seq: batch.batch_seq
            },
            batch: Box::new(batch.clone()),
        })
    );
    assert!(producer.received().is_empty());
    assert_eq!(
        PipelineError::BatchNotOpen {
            batch_seq: batch.batch_seq
        }
        .to_string(),
        format!(
            "batch {} was dropped or its transactions have executed",
            batch.batch_seq
        )
    );
}

#[test]
fn test_a_batch_whose_transactions_all_executed_is_not_published_again() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 2);
    for body in batch.output.txs() {
        let mut record = batch.sender_records[0].clone();
        record.nonce = Nonce(*body.nonce + 1);
        chain.set_account(body.sender, record);
    }
    // Closing again sees the anchor past every transaction of the batch.
    assert_eq!(aggregator.close_batch(&chain), Ok(None));
    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator
            .prove_and_publish(batch.clone(), &MockBatchProver, &mut producer)
            .map_err(|failed| failed.error),
        Err(PipelineError::BatchNotOpen {
            batch_seq: batch.batch_seq
        })
    );
}

#[test]
fn test_a_batch_with_a_transaction_still_in_flight_publishes() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 2);
    let first = &batch.output.txs()[0];
    let mut record = batch.sender_records[0].clone();
    record.nonce = Nonce(*first.nonce + 1);
    chain.set_account(first.sender, record);
    assert_eq!(aggregator.close_batch(&chain), Ok(None));
    let mut producer = MockProducer::new();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &MockBatchProver, &mut producer),
        Ok(summary(&batch))
    );
}

#[test]
fn test_producer_bans_the_sender_of_an_invalid_proof() {
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 2);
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
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 2);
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
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 1);
    let too_few = PipelineError::ProverTooFewTxs {
        max_txs: 1,
        max_batch_txs: 4,
    };
    assert_eq!(
        too_few.to_string(),
        "the prover's limit of 1 per batch is below max_batch_txs (4)"
    );
    let mut producer = MockProducer::default();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &LimitedProver::one_tx(), &mut producer),
        Err(FailedBatch {
            error: too_few,
            batch: Box::new(batch),
        })
    );
    assert!(producer.received().is_empty());
}

#[test]
fn test_prove_and_publish_refuses_a_prover_that_cannot_prove_every_batch() {
    // The batch comes back whole, so it publishes on a retry with a prover that fits.
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 1);
    let mut producer = MockProducer::default();
    let failed = aggregator
        .prove_and_publish(batch.clone(), &LimitedProver::smallest(), &mut producer)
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
        aggregator.prove_and_publish(*failed.batch, &MockBatchProver, &mut producer),
        Ok(summary(&batch))
    );
}

#[test]
fn test_a_prover_lacking_an_accepted_scheme_is_refused_before_proving() {
    // The aggregator accepts every scheme; the prover proves ML-DSA-44 only.
    let (mut aggregator, mut chain, mut generator) = setup(4, usize::MAX);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 1);
    let mut producer = MockProducer::default();
    let failed = aggregator
        .prove_and_publish(batch.clone(), &LimitedProver::ml_dsa_only(), &mut producer)
        .expect_err("the prover lacks a scheme");
    assert_eq!(
        failed,
        FailedBatch {
            error: PipelineError::ProverLacksScheme {
                scheme: SignatureScheme::SlhDsaSha2_128s
            },
            batch: Box::new(batch),
        }
    );
    assert_eq!(
        failed.error.to_string(),
        "the prover does not prove SLH-DSA-SHA2-128s signatures"
    );
    assert!(producer.received().is_empty());
}

#[test]
fn test_a_prover_whose_limit_matches_the_aggregator_is_accepted() {
    let (mut aggregator, mut chain, mut generator) = setup(4, MIN_BATCH_OUTPUT_BYTES);
    let batch = one_closed_batch(&mut aggregator, &mut chain, &mut generator, 1);
    let mut producer = MockProducer::default();
    assert_eq!(
        aggregator.prove_and_publish(batch.clone(), &LimitedProver::smallest(), &mut producer),
        Ok(summary(&batch))
    );
    assert_eq!(producer.received().len(), 1);
}

fn setup(
    max_batch_txs: usize,
    max_batch_output_bytes: usize,
) -> (TestAggregator, StateSnapshot, FakeTxGenerator) {
    let signing_key = SigningKey::ml_dsa_44(&[0x0a; 32]);
    let generator = FakeTxGenerator::new(2026, signing_key.address());
    let aggregator = Aggregator::new(
        AggregatorConfig {
            accepted_schemes: SignatureScheme::ALL.to_vec(),
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: mock_allowed_programs(),
            max_pool_txs: 10_000,
            max_batch_txs,
            max_batch_output_bytes,
            max_batch_gas: BLOCK_GAS_LIMIT,
        },
        BindingMock,
        signing_key,
    );
    let chain = StateSnapshot::new(ANCHOR, MIN_FAKE_PRICE);
    (aggregator, chain, generator)
}

/// A fresh transaction whose sender `chain` funds exactly.
fn funded(chain: &mut StateSnapshot, generator: &mut FakeTxGenerator) -> FakeTx {
    let fake = generator.transaction().expect("signs");
    chain.set_account(fake.transaction.body.sender, fake.sender_record.clone());
    fake
}

/// Closes, proves and publishes batches until no ready transaction is left, in order.
fn publish_every_batch(
    aggregator: &mut TestAggregator,
    chain: &StateSnapshot,
    network: &mut impl BatchNetwork,
) -> Vec<PublishedBatch> {
    let mut published = Vec::new();
    while let Some(batch) = aggregator.close_batch(chain).expect("closes") {
        let summary = aggregator
            .prove_and_publish(batch, &MockBatchProver, network)
            .expect("every batch is proven and published");
        published.push(summary);
    }
    published
}

fn one_closed_batch(
    aggregator: &mut TestAggregator,
    chain: &mut StateSnapshot,
    generator: &mut FakeTxGenerator,
    num_txs: usize,
) -> ClosedBatch {
    for _ in 0..num_txs {
        let fake = funded(chain, generator);
        aggregator.submit(fake.transaction, &*chain).expect("valid");
    }
    aggregator
        .close_batch(&*chain)
        .expect("closes")
        .expect("ready transactions")
}

/// The mock prover, claiming smaller limits than it has.
struct LimitedProver {
    max_output_bytes: usize,
    max_txs: usize,
    schemes: Vec<SignatureScheme>,
}

impl LimitedProver {
    /// Proves outputs up to the minimum allowed batch limit only.
    fn smallest() -> Self {
        Self {
            max_output_bytes: MIN_BATCH_OUTPUT_BYTES,
            max_txs: MAX_BATCH_TXS,
            schemes: SignatureScheme::ALL.to_vec(),
        }
    }

    /// Proves one transaction per batch only.
    fn one_tx() -> Self {
        Self {
            max_output_bytes: usize::MAX,
            max_txs: 1,
            schemes: SignatureScheme::ALL.to_vec(),
        }
    }

    /// Proves ML-DSA-44 signatures only.
    fn ml_dsa_only() -> Self {
        Self {
            max_output_bytes: usize::MAX,
            max_txs: MAX_BATCH_TXS,
            schemes: vec![SignatureScheme::MlDsa44],
        }
    }
}

impl BatchProver for LimitedProver {
    fn prove(&self, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
        MockBatchProver.prove(batch)
    }

    fn proves_scheme(&self, scheme: SignatureScheme) -> bool {
        self.schemes.contains(&scheme)
    }

    fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    fn max_txs(&self) -> usize {
        self.max_txs
    }
}

/// A prover that returns a well-formed proof of the wrong batch.
struct LyingProver;

impl BatchProver for LyingProver {
    fn prove(&self, _batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
        Ok(mock_batch_proof(
            mock_batch_program(),
            &BatchHash(Digest([0xee; 32])),
        ))
    }

    fn proves_scheme(&self, _scheme: SignatureScheme) -> bool {
        true
    }

    fn max_output_bytes(&self) -> usize {
        usize::MAX
    }

    fn max_txs(&self) -> usize {
        MAX_BATCH_TXS
    }
}

/// A network that refuses every batch.
struct RefusingNetwork;

impl BatchNetwork for RefusingNetwork {
    fn publish(&mut self, _batch: &Batch) -> Result<(), NetworkError> {
        Err(NetworkError::Banned)
    }
}

fn summary(batch: &ClosedBatch) -> PublishedBatch {
    PublishedBatch {
        batch_seq: batch.batch_seq,
        batch_hash: batch.output.batch_hash(),
        num_txs: batch.output.txs().len(),
    }
}
