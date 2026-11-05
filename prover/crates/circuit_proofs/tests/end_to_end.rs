//! Real batch proofs end to end: two transactions are proven with the transaction circuit,
//! admitted, batched, proven with the batch circuit, published and verified. It takes about a
//! minute.

use aggregator::{
    Aggregator, AggregatorConfig, BatchNetwork, BatchProver, BatchProvingJob, BatchSeq,
    ClosedBatch, FeeNoteNamer, NetworkError, ProveError, PublishedBatch, SeededNamer,
};
use circuit_proofs::{
    CircuitBatchProver, CircuitProofSystem, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program,
    circuit_allowed_programs, prove_tx, verify_batch_proof,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::{
    Address, Batch, BatchOutput, CellId, Digest, ProofEnvelope, ProofError, ProofSystem,
    ProofSystemId, Transaction,
};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const NAMER_SEED: [u8; 32] = [0x31; 32];

/// The first byte after the 16-byte channel salt, where the serializer writes the trace
/// commitment today. The tamper test does not depend on that layout: a flipped bit anywhere in
/// the proof must be rejected.
const TRACE_ROOT_OFFSET: usize = 16;

type CircuitAggregator = Aggregator<CircuitProofSystem, SeededNamer>;

#[test]
fn test_proven_transactions_are_batched_proven_published_and_verified() {
    let mut aggregator = aggregator(2);
    let mut generator = FakeTxGenerator::new(7, AGGREGATOR);
    for _ in 0..2 {
        let output = generator.output();
        let tx = Transaction {
            proof: prove_tx(&output.tx_hash()).expect("a transaction proof fits the proof cap"),
            output,
        };
        aggregator
            .submit(tx)
            .expect("a proven transaction is admitted");
    }
    let batch = aggregator
        .close_batch()
        .expect("namer has room")
        .expect("pool is not empty");

    // The second transaction carrying the first one's proof is a false statement.
    let mut swapped = batch.clone();
    swapped.tx_proofs[1] = swapped.tx_proofs[0].clone();
    assert_eq!(
        prove(&aggregator, &swapped),
        Err(ProveError::FalseStatement { tx_index: Some(1) })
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
    let allowed = circuit_allowed_programs();
    assert_eq!(
        CircuitProofSystem.verify_batch(&sent.proof, &sent.output, &allowed),
        Ok(())
    );

    // Another batch of the same length (so the same circuit), and one of another length.
    let same_length = with_note_cell(&sent.output, CellId(Digest([0xcc; 32])));
    let other_length = BatchOutput::new(
        AGGREGATOR,
        *sent.output.note_fee(),
        sent.output.txs()[..1].to_vec(),
    )
    .expect("one transaction");
    for other in [&same_length, &other_length] {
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

fn aggregator(max_batch_txs: usize) -> CircuitAggregator {
    let config = AggregatorConfig {
        address: AGGREGATOR,
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: circuit_allowed_programs(),
        max_pool_txs: 100,
        max_batch_txs,
        max_batch_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
    };
    Aggregator::new(
        config,
        CircuitProofSystem,
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    )
}

fn prove(aggregator: &CircuitAggregator, batch: &ClosedBatch) -> Result<ProofEnvelope, ProveError> {
    let witness = aggregator.namer().witness(batch.batch_seq);
    CircuitBatchProver.prove(&BatchProvingJob {
        batch,
        fee_note_witness: &witness,
    })
}

/// `output` with its fee note's cell replaced by `cell`: the same length, another batch hash.
fn with_note_cell(output: &BatchOutput, cell: CellId) -> BatchOutput {
    let mut note = *output.note_fee();
    note.cell = cell;
    BatchOutput::new(*output.aggregator(), note, output.txs().to_vec()).expect("same transactions")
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
