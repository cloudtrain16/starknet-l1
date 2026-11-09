use fakes::FakeTxGenerator;
use ledger_core::output::{MAX_DEFINITION_BYTES, MAX_RECIPIENTS};
use ledger_core::{
    Address, Amount, BatchOutput, Definition, Digest, ProgramId, ProofBytes, ProofEnvelope,
    ProofError, ProofSystem, ProofSystemId, StateRoot, Transfer, Transfers, TxBody,
};

use crate::batch_circuit::{MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program};
use crate::proof_system::{CircuitProofSystem, circuit_allowed_programs, verify_batch_proof};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));

#[test]
fn test_allowed_programs_are_the_batch_circuit() {
    assert_eq!(
        circuit_allowed_programs().batch,
        vec![batch_circuit_program()]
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
    // Nor does leaving the batch circuit out of the allowed set let its envelope through.
    envelope.program = batch_circuit_program();
    assert_eq!(
        CircuitProofSystem.verify_batch(&envelope, &batch, &Default::default()),
        Err(ProofError::UnknownProgram {
            program: batch_circuit_program()
        })
    );
}

#[test]
fn test_short_proof_bytes_are_malformed() {
    let batch = small_batch();
    for len in [0, 1, 64] {
        assert_eq!(
            verify_batch_proof(&vec![0; len], &batch),
            Err(ProofError::Malformed),
            "{len}-byte proof"
        );
    }
}

#[test]
fn test_batch_over_the_size_cap_has_no_proof() {
    // Sixteen transactions at every cap: over the circuit's 256 KiB.
    let bodies: Vec<TxBody> = (0..16u8).map(maximal_body).collect();
    let big = BatchOutput::new(AGGREGATOR, StateRoot(Digest([1; 32])), bodies)
        .expect("under the transaction cap");
    assert!(big.encoded_len() > MAX_PROVABLE_OUTPUT_BYTES);
    assert_eq!(
        verify_batch_proof(&[0; 64], &big),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_batch_with_more_transactions_than_the_circuit_proves_has_no_proof() {
    let bodies: Vec<TxBody> = (0..=MAX_CIRCUIT_TXS)
        .map(|index| TxBody {
            transfers: Transfers::new(Vec::new()).expect("empty"),
            definition: None,
            ..maximal_body(u8::try_from(index).expect("small"))
        })
        .collect();
    let crowded = BatchOutput::new(AGGREGATOR, StateRoot(Digest([1; 32])), bodies)
        .expect("under the transaction cap");
    assert!(crowded.encoded_len() <= MAX_PROVABLE_OUTPUT_BYTES);
    assert_eq!(
        verify_batch_proof(&[0; 64], &crowded),
        Err(ProofError::StatementMismatch)
    );
}

/// A two-transaction batch output, for checks that fail before any proof work.
fn small_batch() -> BatchOutput {
    let mut generator = FakeTxGenerator::new(7, AGGREGATOR);
    let bodies = (0..2)
        .map(|_| {
            let account = generator.account();
            generator.body(account.address())
        })
        .collect();
    BatchOutput::new(AGGREGATOR, StateRoot(Digest([1; 32])), bodies).expect("two transactions")
}

/// A body from sender `index` with every capped field at its cap.
fn maximal_body(index: u8) -> TxBody {
    TxBody {
        sender: Address(Digest([index; 32])),
        nonce: ledger_core::Nonce(0),
        aggregator: AGGREGATOR,
        fee_agg: Amount(1),
        price: Amount(1),
        transfers: Transfers::new(
            (0..MAX_RECIPIENTS)
                .map(|_| Transfer {
                    recipient: Address(Digest([index; 32])),
                    amount: Amount(1),
                })
                .collect(),
        )
        .expect("at the cap"),
        definition: Some(Definition::new(vec![index; MAX_DEFINITION_BYTES]).expect("at the cap")),
    }
}
