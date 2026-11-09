//! What only the aggregator's private state can reach: running out of batch sequence numbers.
//! Everything else is driven through the public API in `tests/`.

use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::gas::{BLOCK_GAS_LIMIT, GAS_MAX};
use ledger_core::{
    AllowedPrograms, Amount, BatchOutput, Digest, ProofEnvelope, ProofError, ProofSystem,
    SignatureScheme, SigningKey, StateRoot,
};

use crate::aggregator::{
    Aggregator, AggregatorConfig, BatchSeq, CloseError, MIN_BATCH_OUTPUT_BYTES,
};
use crate::chain_view::StateSnapshot;

/// A proof system that verifies nothing; closing batches never asks it.
struct NoProofs;

impl ProofSystem for NoProofs {
    fn verify_batch(
        &self,
        _proof: &ProofEnvelope,
        _batch: &BatchOutput,
        _allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        Err(ProofError::Malformed)
    }
}

#[test]
fn test_the_last_sequence_number_is_used_and_then_closing_fails_without_touching_the_pool() {
    let signing_key = SigningKey::ml_dsa_44(&[0x0a; 32]);
    let address = signing_key.address();
    let mut aggregator = Aggregator::new(
        AggregatorConfig {
            accepted_schemes: vec![SignatureScheme::MlDsa44],
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: AllowedPrograms::default(),
            max_pool_txs: 10,
            max_batch_txs: 1,
            max_batch_output_bytes: MIN_BATCH_OUTPUT_BYTES,
            max_batch_gas: BLOCK_GAS_LIMIT.min(GAS_MAX * 4),
        },
        NoProofs,
        signing_key,
    );
    aggregator.next_batch_seq = Some(u64::MAX);
    let mut chain = StateSnapshot::new(StateRoot(Digest([0x99; 32])), Amount(0));
    let mut generator = FakeTxGenerator::new(3, address);
    for _ in 0..2 {
        let fake = generator.transaction().expect("signs");
        chain.set_account(fake.transaction.body.sender, fake.sender_record);
        aggregator
            .submit(fake.transaction, &chain)
            .expect("admitted");
    }

    let last = aggregator
        .close_batch(&chain)
        .expect("one number left")
        .expect("a ready transaction");
    assert_eq!(last.batch_seq, BatchSeq(u64::MAX));
    assert_eq!(aggregator.next_batch_seq, None);

    assert_eq!(
        aggregator.close_batch(&chain),
        Err(CloseError::SequenceExhausted)
    );
    assert_eq!(aggregator.pool().len(), 1);
    assert_eq!(
        CloseError::SequenceExhausted.to_string(),
        "batch sequence numbers exhausted"
    );
}
