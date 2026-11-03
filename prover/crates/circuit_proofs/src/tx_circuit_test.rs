use circuits::ivalue::IValue;
use ledger_core::{Digest, MAX_PROOF_BYTES, ProofError, ProofSystem, ProofSystemId, TxHash};
use stwo::core::fields::qm31::QM31;

use crate::proof_system::{CircuitProofSystem, circuit_allowed_programs};
use crate::tx_circuit::{
    TX_FRI_CONFIG, TxProofSizeError, prove_tx, tx_circuit_program, tx_circuit_shape,
    tx_circuit_with_witness, tx_proof_envelope, verify_tx_proof,
};

/// Address of the first reserved wire; the circuit's eight output words sit there in order.
const FIRST_OUTPUT_WIRE: usize = 3;

/// Offset of the first byte of the trace commitment in a proof, after the channel salt (one QM31,
/// 16 bytes).
const TRACE_ROOT_OFFSET: usize = 16;

#[test]
fn test_shape_is_the_same_for_every_transaction() {
    let shape = tx_circuit_shape();
    for byte in [0x00, 0x5a, 0xff] {
        let with_witness = tx_circuit_with_witness(&TxHash(Digest([byte; 32])));
        assert_eq!(with_witness.preprocessed, shape.preprocessed, "{byte:#x}");
        assert_eq!(with_witness.pcs_config, shape.pcs_config, "{byte:#x}");
    }
}

#[test]
fn test_witness_circuit_holds_and_outputs_the_transaction_hash_words() {
    let mut tx_hash_bytes = [0; 32];
    for (index, byte) in tx_hash_bytes.iter_mut().enumerate() {
        *byte = u8::try_from(index * 7 + 1).expect("below 256");
    }
    let circuit = tx_circuit_with_witness(&TxHash(Digest(tx_hash_bytes)));
    assert!(circuit.context.is_circuit_valid());
    let values = circuit.context.values();
    for (index, word) in tx_hash_bytes.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(word.try_into().expect("4-byte chunk"));
        assert_eq!(
            values[FIRST_OUTPUT_WIRE + index],
            *QM31::pack_u32(word).raw()
        );
    }
}

#[test]
fn test_transaction_fri_config_gives_96_bits_of_security() {
    let query_bits =
        TX_FRI_CONFIG.log_blowup_factor * u32::try_from(TX_FRI_CONFIG.n_queries).expect("small");
    assert_eq!(TX_FRI_CONFIG.pow_bits + query_bits, 96);
}

#[test]
fn test_transaction_proof_over_the_proof_cap_is_an_error() {
    let too_large = TxProofSizeError {
        proof_bytes: MAX_PROOF_BYTES + 1,
    };
    assert_eq!(
        tx_proof_envelope(vec![0; MAX_PROOF_BYTES + 1]),
        Err(too_large)
    );
    assert_eq!(
        too_large.to_string(),
        format!(
            "transaction proof is {} bytes, over the {MAX_PROOF_BYTES}-byte proof cap",
            MAX_PROOF_BYTES + 1
        )
    );
    let envelope = tx_proof_envelope(vec![7; MAX_PROOF_BYTES]).expect("at the cap");
    assert_eq!(envelope.system, ProofSystemId::StwoCircuit);
    assert_eq!(envelope.program, tx_circuit_program());
    assert_eq!(
        envelope.bytes.as_slice(),
        vec![7; MAX_PROOF_BYTES].as_slice()
    );
}

/// Proves one transaction for real, which takes seconds.
#[test]
fn test_transaction_proof_verifies_only_for_its_transaction_and_exact_bytes() {
    let tx_hash = TxHash(Digest([0x5a; 32]));
    let proof = prove_tx(&tx_hash).expect("a transaction proof fits the proof cap");
    assert_eq!(proof.system, ProofSystemId::StwoCircuit);
    assert_eq!(proof.program, tx_circuit_program());

    let allowed = circuit_allowed_programs();
    assert_eq!(
        CircuitProofSystem.verify_tx(&proof, &tx_hash, &allowed),
        Ok(())
    );
    assert_eq!(
        CircuitProofSystem.verify_tx(&proof, &TxHash(Digest([0x5b; 32])), &allowed),
        Err(ProofError::StatementMismatch)
    );

    let bytes = proof.bytes.as_slice();
    let num_bytes = bytes.len();
    for offset in [
        TRACE_ROOT_OFFSET,
        num_bytes / 3,
        num_bytes * 2 / 3,
        num_bytes - 5,
    ] {
        let mut tampered = bytes.to_vec();
        tampered[offset] ^= 1;
        assert_eq!(
            verify_tx_proof(&tampered, &tx_hash),
            Err(ProofError::StatementMismatch),
            "bit flipped at byte {offset} of {num_bytes}"
        );
    }
    assert_eq!(
        verify_tx_proof(&bytes[..num_bytes - 1], &tx_hash),
        Err(ProofError::Malformed)
    );
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert_eq!(
        verify_tx_proof(&extended, &tx_hash),
        Err(ProofError::Malformed)
    );
}
