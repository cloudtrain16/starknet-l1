use aggregator::{AdmissionError, Aggregator, AggregatorConfig, SeededNamer};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::{
    ActionList, Address, BatchOutput, CellId, CellValue, Digest, Encode, OpenNoteName, ProgramId,
    ProofBytes, ProofEnvelope, ProofError, ProofSystem, ProofSystemId, ServerAction, TxBody,
    TxHash,
};
use mocks::{MockTransactions, mock_tx_program};

use crate::batch_circuit::{MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program};
use crate::proof_system::{CircuitProofSystem, circuit_allowed_programs, verify_batch_proof};
use crate::tx_circuit::tx_circuit_program;

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const NAMER_SEED: [u8; 32] = [0x31; 32];

#[test]
fn test_transaction_envelope_from_another_system_or_program_is_rejected() {
    let tx_hash = TxHash(Digest([1; 32]));
    let allowed = circuit_allowed_programs();
    let mut envelope = ProofEnvelope {
        system: ProofSystemId::Mock,
        program: tx_circuit_program(),
        bytes: ProofBytes::new(Vec::new()).expect("within the cap"),
    };
    assert_eq!(
        CircuitProofSystem.verify_tx(&envelope, &tx_hash, &allowed),
        Err(ProofError::UnsupportedSystem {
            system: ProofSystemId::Mock
        })
    );
    envelope.system = ProofSystemId::StwoCircuit;
    let rogue_program = ProgramId(Digest([9; 32]));
    envelope.program = rogue_program;
    assert_eq!(
        CircuitProofSystem.verify_tx(&envelope, &tx_hash, &allowed),
        Err(ProofError::UnknownProgram {
            program: rogue_program
        })
    );
    envelope.program = tx_circuit_program();
    assert_eq!(
        CircuitProofSystem.verify_tx(&envelope, &tx_hash, &allowed),
        Err(ProofError::Malformed)
    );
}

#[test]
fn test_transaction_envelope_must_name_the_transaction_circuit_even_if_another_is_allowed() {
    // A second allowed program: an envelope naming it would be checked against the transaction
    // circuit, which is not its program's, so it is refused before its bytes are read.
    let other_program = ProgramId(Digest([8; 32]));
    let mut allowed = circuit_allowed_programs();
    allowed.tx.push(other_program);
    let envelope = ProofEnvelope {
        system: ProofSystemId::StwoCircuit,
        program: other_program,
        bytes: ProofBytes::new(vec![0; 64]).expect("within the cap"),
    };
    assert_eq!(
        CircuitProofSystem.verify_tx(&envelope, &TxHash(Digest([1; 32])), &allowed),
        Err(ProofError::UnknownProgram {
            program: other_program
        })
    );
}

#[test]
fn test_short_proof_bytes_are_malformed() {
    let batch = small_batch();
    for bytes in [Vec::new(), vec![0; 4], vec![0; 200]] {
        assert_eq!(
            verify_batch_proof(&bytes, &batch),
            Err(ProofError::Malformed),
            "{} bytes",
            bytes.len()
        );
    }
}

#[test]
fn test_batch_over_the_size_cap_has_no_proof() {
    // Six transactions with three 16,000-byte values each: within the circuit's transaction count,
    // over its size cap.
    let mut generator = FakeTxGenerator::new(7, AGGREGATOR);
    let bodies: Vec<TxBody> = (0..6u8)
        .map(|tx_index| {
            let mut body = generator.output().body;
            body.actions_main = ActionList::new(
                (0..3u8)
                    .map(|value_index| ServerAction::WriteOnce {
                        cell: CellId(Digest([tx_index * 3 + value_index; 32])),
                        value: CellValue::new(vec![tx_index; 16_000]).expect("within the cap"),
                    })
                    .collect(),
            )
            .expect("three actions");
            body
        })
        .collect();
    assert!(bodies.len() <= MAX_CIRCUIT_TXS);
    let big = BatchOutput::new(AGGREGATOR, note(), bodies).expect("under the transaction cap");
    assert!(big.encode().len() > MAX_PROVABLE_OUTPUT_BYTES);
    assert_eq!(
        verify_batch_proof(&[0; 64], &big),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_batch_with_more_transactions_than_the_circuit_verifies_has_no_proof() {
    let mut generator = FakeTxGenerator::new(8, AGGREGATOR);
    let bodies = (0..=MAX_CIRCUIT_TXS)
        .map(|_| generator.output().body)
        .collect();
    let crowded = BatchOutput::new(AGGREGATOR, note(), bodies).expect("under the transaction cap");
    assert!(crowded.encode().len() <= MAX_PROVABLE_OUTPUT_BYTES);
    assert_eq!(
        verify_batch_proof(&[0; 64], &crowded),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_batch_envelope_from_another_system_or_program_is_rejected() {
    let batch = small_batch();
    let allowed = circuit_allowed_programs();
    let mut envelope = ProofEnvelope {
        system: ProofSystemId::Mock,
        program: batch_circuit_program(),
        bytes: ProofBytes::new(vec![0; 64]).expect("within the cap"),
    };
    assert_eq!(
        CircuitProofSystem.verify_batch(&envelope, &batch, &allowed),
        Err(ProofError::UnsupportedSystem {
            system: ProofSystemId::Mock
        })
    );
    envelope.system = ProofSystemId::StwoCircuit;
    let rogue_program = ProgramId(Digest([9; 32]));
    envelope.program = rogue_program;
    assert_eq!(
        CircuitProofSystem.verify_batch(&envelope, &batch, &allowed),
        Err(ProofError::UnknownProgram {
            program: rogue_program
        })
    );
    // Allowing a second batch program does not make an envelope naming it verifiable here.
    let mut widened = circuit_allowed_programs();
    widened.batch.push(rogue_program);
    assert_eq!(
        CircuitProofSystem.verify_batch(&envelope, &batch, &widened),
        Err(ProofError::UnknownProgram {
            program: rogue_program
        })
    );
}

#[test]
fn test_admission_rejects_mock_proofs_and_malformed_circuit_proofs() {
    let mut aggregator = Aggregator::new(
        config(4),
        CircuitProofSystem,
        SeededNamer::new(NAMER_SEED, AGGREGATOR),
    );
    let mut generator = FakeTxGenerator::new(1, AGGREGATOR);
    // A mock proof names the mock program, which the allowed set leaves out.
    assert_eq!(
        aggregator.submit(generator.transaction()),
        Err(AdmissionError::UnsupportedProof {
            program: mock_tx_program()
        })
    );
    let mut garbled = generator.transaction();
    garbled.proof = ProofEnvelope {
        system: ProofSystemId::StwoCircuit,
        program: tx_circuit_program(),
        bytes: ProofBytes::new(vec![0; 64]).expect("within the cap"),
    };
    assert_eq!(
        aggregator.submit(garbled),
        Err(AdmissionError::InvalidProof(ProofError::Malformed))
    );
    // An allowed program under another system passes the program check and reaches the verifier,
    // which refuses the system.
    let mut other_system = generator.transaction();
    other_system.proof = ProofEnvelope {
        system: ProofSystemId::Mock,
        program: tx_circuit_program(),
        bytes: ProofBytes::new(vec![0; 32]).expect("within the cap"),
    };
    assert_eq!(
        aggregator.submit(other_system),
        Err(AdmissionError::InvalidProof(
            ProofError::UnsupportedSystem {
                system: ProofSystemId::Mock
            }
        ))
    );
}

/// A two-transaction batch output, for checks that fail before any proof work.
fn small_batch() -> BatchOutput {
    let mut generator = FakeTxGenerator::new(7, AGGREGATOR);
    let bodies = (0..2).map(|_| generator.output().body).collect();
    BatchOutput::new(AGGREGATOR, note(), bodies).expect("two transactions")
}

fn note() -> OpenNoteName {
    OpenNoteName {
        cell: CellId(Digest([1; 32])),
        owner_commitment: Digest([2; 32]),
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
