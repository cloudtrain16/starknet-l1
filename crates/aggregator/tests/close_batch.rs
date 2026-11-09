//! Closing batches: anchoring, the witness a batch carries, which pooled transactions go in, stay
//! or are evicted at the anchor, the batch limits, and the configuration bounds.

use aggregator::{
    Aggregator, AggregatorConfig, BatchSeq, ChainView, CloseError, ClosedBatch,
    MIN_BATCH_OUTPUT_BYTES, StateSnapshot, check_batch_statement,
};
use fakes::{FakeTx, FakeTxGenerator, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE, funded_record};
use ledger_core::gas::GAS_MAX;
use ledger_core::output::{
    BATCH_OUTPUT_HEADER_BYTES, MAX_BATCH_TXS, MAX_DEFINITION_BYTES, MAX_RECIPIENTS,
};
use ledger_core::{
    AccountRecord, Address, Amount, BLOCK_GAS_LIMIT, Definition, Digest, Nonce, SignatureScheme,
    SigningKey, StateRoot, Transfer, Transfers, TxBody, TxHash, tx_gas,
};
use mocks::{BindingMock, mock_allowed_programs};
use proptest::prelude::*;

const ANCHOR: StateRoot = StateRoot(Digest([0x99; 32]));

type TestAggregator = Aggregator<BindingMock>;

#[test]
fn test_empty_pool_closes_nothing_and_uses_no_sequence_number() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    assert_eq!(aggregator.close_batch(&chain), Ok(None));
    submit_fresh(&mut aggregator, &mut chain, &mut generator, 1);
    let batch = close(&mut aggregator, &chain);
    assert_eq!(batch.batch_seq, BatchSeq(0));
}

#[test]
fn test_batches_take_the_oldest_transactions_up_to_the_limit() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 10);
    let batches = close_all(&mut aggregator, &chain);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|batch| batch.output.txs().len())
        .collect();
    assert_eq!(sizes, vec![4, 4, 2]);
    let seqs: Vec<u64> = batches.iter().map(|batch| batch.batch_seq.0).collect();
    assert_eq!(seqs, vec![0, 1, 2]);
    let batched: Vec<TxHash> = batches
        .iter()
        .flat_map(|batch| batch.output.tx_hashes())
        .collect();
    assert_eq!(batched, hashes(&submitted));
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_a_closed_batch_is_anchored_signed_and_carries_its_witness() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 3);
    let aggregator_record = AccountRecord {
        balance: Amount(12),
        nonce: Nonce(4),
        definition: None,
    };
    chain.set_account(aggregator.address(), aggregator_record.clone());
    let batch = close(&mut aggregator, &chain);

    assert_eq!(*batch.output.aggregator(), aggregator.address());
    assert_eq!(*batch.output.anchor(), ANCHOR);
    let bodies: Vec<&TxBody> = submitted
        .iter()
        .map(|fake| &fake.transaction.body)
        .collect();
    assert_eq!(batch.output.txs().iter().collect::<Vec<_>>(), bodies);
    let authorizations: Vec<_> = submitted
        .iter()
        .map(|fake| fake.transaction.authorization.clone())
        .collect();
    assert_eq!(batch.authorizations, authorizations);
    let records: Vec<_> = submitted
        .iter()
        .map(|fake| fake.sender_record.clone())
        .collect();
    assert_eq!(batch.sender_records, records);
    assert_eq!(batch.aggregator_record, aggregator_record);
    assert_eq!(
        batch
            .aggregator_authorization
            .verify_batch(&aggregator.address(), &batch.output.batch_hash()),
        Ok(())
    );
    assert_eq!(check_batch_statement(&batch), Ok(()));
}

#[test]
fn test_a_batch_mixes_schemes_and_an_slh_dsa_aggregator_signs_it() {
    let signing_key = SigningKey::slh_dsa_sha2_128s(&[0x0a; 48]);
    let address = signing_key.address();
    let mut aggregator = Aggregator::new(config(4), BindingMock, signing_key);
    let mut chain = StateSnapshot::new(ANCHOR, MIN_FAKE_PRICE);
    let mut submitted = Vec::new();
    for scheme in SignatureScheme::ALL {
        let mut generator = FakeTxGenerator::with_scheme(9, address, scheme);
        submitted.extend(submit_fresh(&mut aggregator, &mut chain, &mut generator, 1));
    }
    let batch = close(&mut aggregator, &chain);
    let schemes: Vec<SignatureScheme> = batch
        .authorizations
        .iter()
        .map(|authorization| authorization.scheme())
        .collect();
    assert_eq!(schemes, SignatureScheme::ALL);
    assert_eq!(
        batch.aggregator_authorization.scheme(),
        SignatureScheme::SlhDsaSha2_128s
    );
    assert_eq!(batch.output.tx_hashes(), hashes(&submitted));
    assert_eq!(check_batch_statement(&batch), Ok(()));
}

#[test]
fn test_batched_senders_are_in_flight_until_the_anchor_shows_them_executed() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 2);
    let batch = close(&mut aggregator, &chain);
    let [first, second] = [&submitted[0], &submitted[1]].map(|fake| fake.transaction.body.sender);
    assert_eq!(aggregator.in_flight_batch(&first), Some(batch.batch_seq));
    assert_eq!(aggregator.in_flight_batch(&second), Some(batch.batch_seq));

    // The anchor moves past the first transaction only; closing releases it.
    let mut executed = submitted[0].sender_record.clone();
    executed.nonce = Nonce(*executed.nonce + 1);
    chain.set_account(first, executed);
    chain.set_anchor(StateRoot(Digest([0x98; 32])));
    assert_eq!(aggregator.close_batch(&chain), Ok(None));
    assert_eq!(aggregator.in_flight_batch(&first), None);
    assert_eq!(aggregator.in_flight_batch(&second), Some(batch.batch_seq));
}

#[test]
fn test_drop_batch_releases_only_that_batches_senders() {
    let (mut aggregator, mut chain, mut generator) = setup(config(1));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 2);
    let first = close(&mut aggregator, &chain);
    let second = close(&mut aggregator, &chain);
    assert_eq!(aggregator.drop_batch(first.batch_seq), 1);
    assert_eq!(aggregator.drop_batch(first.batch_seq), 0);
    assert_eq!(
        aggregator.in_flight_batch(&submitted[0].transaction.body.sender),
        None
    );
    assert_eq!(
        aggregator.in_flight_batch(&submitted[1].transaction.body.sender),
        Some(second.batch_seq)
    );
}

#[test]
fn test_a_transaction_whose_nonce_the_anchor_shows_used_is_evicted() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 3);
    let stale = &submitted[1];
    let mut record = stale.sender_record.clone();
    record.nonce = Nonce(*record.nonce + 1);
    chain.set_account(stale.transaction.body.sender, record);

    let batch = close(&mut aggregator, &chain);
    assert_eq!(
        batch.output.tx_hashes(),
        hashes(&[submitted[0].clone(), submitted[2].clone()])
    );
    assert!(aggregator.pool().is_empty());
    assert_eq!(aggregator.close_batch(&chain), Ok(None));
}

#[test]
fn test_stale_transactions_past_the_batch_cap_are_evicted_too() {
    // One per batch: the first is batched, the second held for the next batch, the third stale.
    let (mut aggregator, mut chain, mut generator) = setup(config(1));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 3);
    let stale = &submitted[2];
    let mut record = stale.sender_record.clone();
    record.nonce = Nonce(*record.nonce + 1);
    chain.set_account(stale.transaction.body.sender, record);

    let batch = close(&mut aggregator, &chain);
    assert_eq!(batch.output.tx_hashes(), hashes(&submitted[..1]));
    let pooled: Vec<TxHash> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.tx_hash)
        .collect();
    assert_eq!(pooled, hashes(&submitted[1..2]));
}

#[test]
fn test_stale_transactions_are_evicted_even_when_closing_fails() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 2);
    let stale = &submitted[0];
    let mut record = stale.sender_record.clone();
    record.nonce = Nonce(*record.nonce + 1);
    chain.set_account(stale.transaction.body.sender, record);
    chain.set_account(
        aggregator.address(),
        AccountRecord {
            definition: Some(Definition::new(vec![1]).expect("one byte")),
            ..AccountRecord::default()
        },
    );
    assert_eq!(
        aggregator.close_batch(&chain),
        Err(CloseError::UnsupportedAggregatorDefinition)
    );
    let pooled: Vec<TxHash> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.tx_hash)
        .collect();
    assert_eq!(pooled, hashes(&submitted[1..]));
}

#[test]
fn test_a_sender_that_rotated_its_definition_is_evicted() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, 1);
    let mut record = submitted[0].sender_record.clone();
    record.definition = Some(Definition::new(vec![1]).expect("one byte"));
    chain.set_account(submitted[0].transaction.body.sender, record);
    assert_eq!(aggregator.close_batch(&chain), Ok(None));
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_transactions_not_valid_at_the_anchor_yet_are_held_and_batched_later() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    let mut submit = |chain: &mut StateSnapshot, change: fn(&mut TxBody)| {
        let fake = funded_with(chain, &mut generator, change);
        aggregator
            .submit(fake.transaction.clone(), &*chain)
            .expect("valid");
        fake
    };
    let cheap = submit(&mut chain, |body| body.price = Amount(1));
    let short = submit(&mut chain, |body| body.price = Amount(5));
    let ahead = submit(&mut chain, |body| {
        body.price = Amount(5);
        body.nonce = Nonce(1);
    });
    let ready = submit(&mut chain, |body| body.price = Amount(5));

    // The base price rises above the cheap transaction's price, the short sender's balance drops
    // by one, and the anchor moves back before the ahead sender's previous transaction.
    chain.set_expected_base_price(Amount(2));
    chain.set_account(
        short.transaction.body.sender,
        AccountRecord {
            balance: Amount(*short.sender_record.balance - 1),
            ..short.sender_record.clone()
        },
    );
    chain.set_account(
        ahead.transaction.body.sender,
        AccountRecord {
            nonce: Nonce(0),
            ..ahead.sender_record.clone()
        },
    );
    let batch = close(&mut aggregator, &chain);
    assert_eq!(batch.output.tx_hashes(), hashes(&[ready]));
    assert_eq!(aggregator.pool().len(), 3);

    // Restored, the held transactions are batched in arrival order.
    chain.set_expected_base_price(MIN_FAKE_PRICE);
    for fake in [&short, &ahead] {
        chain.set_account(fake.transaction.body.sender, fake.sender_record.clone());
    }
    let restored = close(&mut aggregator, &chain);
    assert_eq!(restored.output.tx_hashes(), hashes(&[cheap, short, ahead]));
}

#[test]
fn test_batches_close_before_their_output_exceeds_the_byte_limit() {
    let (mut aggregator, mut chain, mut generator) = setup(AggregatorConfig {
        max_batch_output_bytes: MIN_BATCH_OUTPUT_BYTES,
        ..config(4)
    });
    let submitted: Vec<FakeTx> = (0..3)
        .map(|_| {
            let fake = with_definition(&mut chain, &mut generator, MAX_DEFINITION_BYTES / 2);
            aggregator
                .submit(fake.transaction.clone(), &chain)
                .expect("valid");
            fake
        })
        .collect();
    // Each body takes just over half the room after the header, so two fit and three do not.
    let entry_bytes = submitted[0].transaction.body.encoded_len_in_batch();
    assert_eq!(
        (MIN_BATCH_OUTPUT_BYTES - BATCH_OUTPUT_HEADER_BYTES) / entry_bytes,
        2
    );
    let batches = close_all(&mut aggregator, &chain);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|batch| batch.output.txs().len())
        .collect();
    assert_eq!(sizes, vec![2, 1]);
    for batch in &batches {
        assert!(batch.output.encoded_len() <= MIN_BATCH_OUTPUT_BYTES);
    }
}

#[test]
fn test_batches_close_before_their_gas_exceeds_the_gas_limit() {
    let (mut aggregator, mut chain, mut generator) = setup(AggregatorConfig {
        max_batch_gas: GAS_MAX,
        ..config(MAX_BATCH_TXS)
    });
    let submitted: Vec<FakeTx> = (0..5)
        .map(|_| {
            let fake = with_definition(&mut chain, &mut generator, MAX_DEFINITION_BYTES / 2);
            aggregator
                .submit(fake.transaction.clone(), &chain)
                .expect("valid");
            fake
        })
        .collect();
    // Every transaction has the same gas: two fit GAS_MAX and three do not.
    let gas = tx_gas(&submitted[0].transaction.body);
    assert!(2 * gas <= GAS_MAX && 3 * gas > GAS_MAX, "gas {gas}");
    let batches = close_all(&mut aggregator, &chain);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|batch| batch.output.txs().len())
        .collect();
    assert_eq!(sizes, vec![2, 2, 1]);
}

#[test]
fn test_largest_transaction_fills_a_minimum_size_batch_alone() {
    let (mut aggregator, mut chain, mut generator) = setup(AggregatorConfig {
        max_batch_output_bytes: MIN_BATCH_OUTPUT_BYTES,
        max_batch_gas: GAS_MAX,
        ..config(4)
    });
    let largest = funded_with(&mut chain, &mut generator, |body| {
        body.transfers = Transfers::new(
            (0..MAX_RECIPIENTS)
                .map(|index| Transfer {
                    recipient: Address(Digest([u8::try_from(index).expect("< 16"); 32])),
                    amount: Amount(1),
                })
                .collect(),
        )
        .expect("at the cap");
        body.definition =
            Some(Definition::new(vec![0xde; MAX_DEFINITION_BYTES]).expect("at the cap"));
    });
    let small = funded(&mut chain, &mut generator);
    for fake in [&largest, &small] {
        aggregator
            .submit(fake.transaction.clone(), &chain)
            .expect("valid");
    }
    assert_eq!(tx_gas(&largest.transaction.body), GAS_MAX);
    let batches = close_all(&mut aggregator, &chain);
    let sizes: Vec<usize> = batches
        .iter()
        .map(|batch| batch.output.txs().len())
        .collect();
    assert_eq!(sizes, vec![1, 1]);
    assert_eq!(batches[0].output.encoded_len(), MIN_BATCH_OUTPUT_BYTES);
}

#[test]
fn test_minimum_byte_limit_is_the_header_plus_the_longest_body() {
    assert_eq!(
        MIN_BATCH_OUTPUT_BYTES,
        BATCH_OUTPUT_HEADER_BYTES + ledger_core::output::MAX_BATCH_ENTRY_BYTES
    );
}

#[test]
fn test_an_aggregator_with_a_written_definition_cannot_close() {
    let (mut aggregator, mut chain, mut generator) = setup(config(4));
    submit_fresh(&mut aggregator, &mut chain, &mut generator, 2);
    chain.set_account(
        aggregator.address(),
        AccountRecord {
            definition: Some(Definition::new(vec![1]).expect("one byte")),
            ..AccountRecord::default()
        },
    );
    assert_eq!(
        aggregator.close_batch(&chain),
        Err(CloseError::UnsupportedAggregatorDefinition)
    );
    assert_eq!(aggregator.pool().len(), 2);
    assert_eq!(
        CloseError::UnsupportedAggregatorDefinition.to_string(),
        "the aggregator's account has a written definition, so it cannot sign the batch"
    );
}

#[test]
fn test_largest_limits_are_accepted() {
    let _ = setup(AggregatorConfig {
        max_batch_txs: MAX_BATCH_TXS,
        max_batch_output_bytes: usize::MAX,
        max_batch_gas: BLOCK_GAS_LIMIT,
        ..config(4)
    });
    let _ = setup(AggregatorConfig {
        max_batch_gas: GAS_MAX,
        ..config(1)
    });
}

#[test]
#[should_panic(expected = "max_pool_txs must be at least 1")]
fn test_zero_pool_capacity_is_rejected() {
    let _ = setup(AggregatorConfig {
        max_pool_txs: 0,
        ..config(4)
    });
}

#[test]
#[should_panic(expected = "max_batch_txs must be between 1 and MAX_BATCH_TXS")]
fn test_zero_batch_size_is_rejected() {
    let _ = setup(config(0));
}

#[test]
#[should_panic(expected = "max_batch_txs must be between 1 and MAX_BATCH_TXS")]
fn test_batch_size_over_the_cap_is_rejected() {
    let _ = setup(config(MAX_BATCH_TXS + 1));
}

#[test]
#[should_panic(expected = "max_batch_output_bytes must be at least MIN_BATCH_OUTPUT_BYTES")]
fn test_byte_limit_below_the_minimum_is_rejected() {
    let _ = setup(AggregatorConfig {
        max_batch_output_bytes: MIN_BATCH_OUTPUT_BYTES - 1,
        ..config(4)
    });
}

#[test]
#[should_panic(expected = "max_batch_gas must be between GAS_MAX and BLOCK_GAS_LIMIT")]
fn test_gas_limit_below_gas_max_is_rejected() {
    let _ = setup(AggregatorConfig {
        max_batch_gas: GAS_MAX - 1,
        ..config(4)
    });
}

#[test]
#[should_panic(expected = "max_batch_gas must be between GAS_MAX and BLOCK_GAS_LIMIT")]
fn test_gas_limit_above_the_block_limit_is_rejected() {
    let _ = setup(AggregatorConfig {
        max_batch_gas: BLOCK_GAS_LIMIT + 1,
        ..config(4)
    });
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn test_batches_partition_submissions_in_order(
        num_txs in 0usize..12,
        max_batch_txs in 1usize..6,
        seed in any::<u64>(),
    ) {
        let (mut aggregator, mut chain, _) = setup(config(max_batch_txs));
        let mut generator = FakeTxGenerator::new(seed, aggregator.address());
        let submitted = submit_fresh(&mut aggregator, &mut chain, &mut generator, num_txs);
        let batches = close_all(&mut aggregator, &chain);
        for (index, batch) in batches.iter().enumerate() {
            prop_assert_eq!(batch.batch_seq, BatchSeq(index as u64));
            prop_assert!(batch.output.txs().len() <= max_batch_txs);
            prop_assert_eq!(check_batch_statement(batch), Ok(()));
        }
        prop_assert_eq!(batches.len(), num_txs.div_ceil(max_batch_txs));
        let batched: Vec<TxHash> = batches
            .iter()
            .flat_map(|batch| batch.output.tx_hashes())
            .collect();
        prop_assert_eq!(batched, hashes(&submitted));
    }
}

fn config(max_batch_txs: usize) -> AggregatorConfig {
    AggregatorConfig {
        accepted_schemes: SignatureScheme::ALL.to_vec(),
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: mock_allowed_programs(),
        max_pool_txs: 1_000,
        max_batch_txs,
        max_batch_output_bytes: usize::MAX,
        max_batch_gas: BLOCK_GAS_LIMIT,
    }
}

fn setup(config: AggregatorConfig) -> (TestAggregator, StateSnapshot, FakeTxGenerator) {
    let signing_key = SigningKey::ml_dsa_44(&[0x0a; 32]);
    let generator = FakeTxGenerator::new(2026, signing_key.address());
    let aggregator = Aggregator::new(config, BindingMock, signing_key);
    (
        aggregator,
        StateSnapshot::new(ANCHOR, MIN_FAKE_PRICE),
        generator,
    )
}

/// A fresh transaction whose sender `chain` funds exactly.
fn funded(chain: &mut StateSnapshot, generator: &mut FakeTxGenerator) -> FakeTx {
    let fake = generator.transaction().expect("signs");
    chain.set_account(fake.transaction.body.sender, fake.sender_record.clone());
    fake
}

/// A fresh account's random body, changed by `change`, signed, and funded exactly in `chain`.
fn funded_with(
    chain: &mut StateSnapshot,
    generator: &mut FakeTxGenerator,
    change: impl FnOnce(&mut TxBody),
) -> FakeTx {
    let account = generator.account();
    let mut body = generator.body(account.address());
    change(&mut body);
    let sender_record = funded_record(&body).expect("small amounts");
    chain.set_account(body.sender, sender_record.clone());
    FakeTx {
        transaction: account.sign(body).expect("signs"),
        sender_record,
    }
}

/// A fresh account's transaction with no transfers and a definition of `num_definition_bytes`,
/// funded exactly in `chain`.
fn with_definition(
    chain: &mut StateSnapshot,
    generator: &mut FakeTxGenerator,
    num_definition_bytes: usize,
) -> FakeTx {
    funded_with(chain, generator, |body| {
        body.transfers = Transfers::new(Vec::new()).expect("empty");
        body.definition =
            Some(Definition::new(vec![0xde; num_definition_bytes]).expect("in range"));
    })
}

/// Submits `num_txs` fresh funded transactions, each from a new account, and returns them.
fn submit_fresh(
    aggregator: &mut TestAggregator,
    chain: &mut StateSnapshot,
    generator: &mut FakeTxGenerator,
    num_txs: usize,
) -> Vec<FakeTx> {
    (0..num_txs)
        .map(|_| {
            let fake = funded(chain, generator);
            aggregator
                .submit(fake.transaction.clone(), &*chain)
                .expect("valid");
            fake
        })
        .collect()
}

fn hashes(fakes: &[FakeTx]) -> Vec<TxHash> {
    fakes
        .iter()
        .map(|fake| fake.transaction.body.tx_hash())
        .collect()
}

fn close(aggregator: &mut TestAggregator, chain: &impl ChainView) -> ClosedBatch {
    aggregator
        .close_batch(chain)
        .expect("closes")
        .expect("a ready transaction")
}

fn close_all(aggregator: &mut TestAggregator, chain: &impl ChainView) -> Vec<ClosedBatch> {
    let mut batches = Vec::new();
    while let Some(batch) = aggregator.close_batch(chain).expect("closes") {
        batches.push(batch);
    }
    batches
}
