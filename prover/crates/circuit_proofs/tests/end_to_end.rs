//! Real batch proofs end to end: two transactions signed with SLH-BLAKE2s-128s are admitted,
//! batched against an anchored state, signed by the aggregator, proven with the batch circuit,
//! which verifies every signature inside it, published and verified; a proof verifies for its own
//! batch only.

use aggregator::{
    Aggregator, AggregatorConfig, BatchNetwork, BatchProver, BatchSeq, NetworkError, ProveError,
    PublishedBatch, StateSnapshot, StatementDefect,
};
use circuit_proofs::{
    CircuitBatchProver, CircuitProofSystem, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program,
    circuit_allowed_programs, verify_batch_proof,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE};
use ledger_core::{
    AuthorizationError, BLOCK_GAS_LIMIT, Batch, BatchOutput, Digest, ProofError, ProofSystem,
    ProofSystemId, SignatureScheme, SigningKey, StateRoot,
};

const ANCHOR: StateRoot = StateRoot(Digest([0x99; 32]));

/// The first byte after the 16-byte channel salt, where the serializer writes the trace
/// commitment today. The tamper test does not depend on that layout: a flipped bit anywhere in
/// the proof must be rejected.
const TRACE_ROOT_OFFSET: usize = 16;

#[test]
fn test_signed_transactions_are_batched_proven_published_and_verified() {
    let signing_key = SigningKey::slh_blake2s_128s(&[0x0a; 48]);
    let aggregator_address = signing_key.address();
    let mut aggregator = Aggregator::new(
        AggregatorConfig {
            accepted_schemes: vec![SignatureScheme::SlhBlake2s128s],
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: circuit_allowed_programs(),
            max_pool_txs: 100,
            max_batch_txs: 2,
            max_batch_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
            max_batch_gas: BLOCK_GAS_LIMIT,
        },
        CircuitProofSystem,
        signing_key,
    );
    let mut chain = StateSnapshot::new(ANCHOR, MIN_FAKE_PRICE);
    let mut generator =
        FakeTxGenerator::with_scheme(7, aggregator_address, SignatureScheme::SlhBlake2s128s);
    for _ in 0..2 {
        let fake = generator.transaction().expect("signs");
        chain.set_account(fake.transaction.body.sender, fake.sender_record);
        aggregator
            .submit(fake.transaction, &chain)
            .expect("a signed, funded transaction is admitted");
    }
    let batch = aggregator
        .close_batch(&chain)
        .expect("closes")
        .expect("two ready transactions");

    // Each transaction carrying the other's authorization is a false statement.
    let mut swapped = batch.clone();
    swapped.authorizations.swap(0, 1);
    assert_eq!(
        CircuitBatchProver.prove(&swapped),
        Err(ProveError::FalseStatement(StatementDefect::Unauthorized {
            tx_index: 0,
            error: AuthorizationError::KeyMismatch {
                key_address: batch.output.txs()[1].sender
            }
        }))
    );

    let batch_hash = batch.output.batch_hash();
    let mut network = CollectingNetwork::default();
    let published = aggregator
        .prove_and_publish(batch, &CircuitBatchProver, &mut network)
        .expect("proven, self-checked and published");
    assert_eq!(
        published,
        PublishedBatch {
            batch_seq: BatchSeq(0),
            batch_hash,
            num_txs: 2,
        }
    );
    let [sent] = network.batches.as_slice() else {
        panic!("one batch published, got {}", network.batches.len());
    };
    assert_eq!(sent.proof.system, ProofSystemId::StwoCircuit);
    assert_eq!(sent.proof.program, batch_circuit_program());
    assert_eq!(*sent.output.anchor(), ANCHOR);
    let allowed = circuit_allowed_programs();
    assert_eq!(
        CircuitProofSystem.verify_batch(&sent.proof, &sent.output, &allowed),
        Ok(())
    );

    // The same transactions at another anchor (the same length, so the same circuit), and a batch
    // of another length.
    let other_anchor = BatchOutput::new(
        aggregator_address,
        StateRoot(Digest([0x98; 32])),
        sent.output.txs().to_vec(),
    )
    .expect("same transactions");
    let other_length =
        BatchOutput::new(aggregator_address, ANCHOR, sent.output.txs()[..1].to_vec())
            .expect("one transaction");
    for other in [&other_anchor, &other_length] {
        assert_eq!(
            CircuitProofSystem.verify_batch(&sent.proof, other, &allowed),
            Err(ProofError::StatementMismatch)
        );
    }

    // One flipped bit anywhere in the proof is rejected: just past the salt, where the trace
    // commitment sits in today's layout, then a spread of offsets through the rest.
    let bytes = sent.proof.bytes.as_slice();
    let num_bytes = bytes.len();
    let tamper_offsets = [TRACE_ROOT_OFFSET]
        .into_iter()
        .chain((1..8).map(|eighth| num_bytes * eighth / 8));
    for offset in tamper_offsets {
        let mut tampered = bytes.to_vec();
        tampered[offset] ^= 1;
        assert_eq!(
            verify_batch_proof(&tampered, &sent.output),
            Err(ProofError::StatementMismatch),
            "bit flipped at byte {offset} of {num_bytes}"
        );
    }
    assert_eq!(
        verify_batch_proof(&bytes[..num_bytes - 1], &sent.output),
        Err(ProofError::Malformed)
    );
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert_eq!(
        verify_batch_proof(&extended, &sent.output),
        Err(ProofError::Malformed)
    );
}

/// A batch network that keeps every batch it is sent.
#[derive(Default)]
struct CollectingNetwork {
    batches: Vec<Batch>,
}

impl BatchNetwork for CollectingNetwork {
    fn publish(&mut self, batch: &Batch) -> Result<(), NetworkError> {
        self.batches.push(batch.clone());
        Ok(())
    }
}
