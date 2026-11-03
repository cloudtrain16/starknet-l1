use proptest::prelude::*;

use crate::encoding::{DecodeError, Encode, decode_exact};
use crate::envelope::{
    Batch, MAX_PROOF_BYTES, MAX_TRANSACTION_BYTES, ProofBytes, ProofEnvelope, ProofSystemId,
    Transaction,
};
use crate::hash::{DIGEST_LEN, Digest};
use crate::output::{
    ActionList, Address, Amount, BatchOutput, CellId, CellValue, MAX_TX_OUTPUT_BYTES, OpenNoteName,
    ProgramId, ServerAction, StateRoot, TxBody, TxOutput,
};

#[test]
fn test_envelope_layout_and_round_trip() {
    let mut expected = vec![0]; // Mock tag.
    expected.extend([0x77; DIGEST_LEN]);
    expected.extend(2u32.to_le_bytes());
    expected.extend([0xde, 0xad]);
    assert_eq!(envelope().encode(), expected);
    assert_eq!(decode_exact::<ProofEnvelope>(&expected), Ok(envelope()));
}

#[test]
fn test_empty_proof_is_legal_on_the_wire() {
    let empty = ProofEnvelope {
        bytes: ProofBytes::new(Vec::new()).expect("empty is within the cap"),
        ..envelope()
    };
    let mut expected = vec![0]; // Mock tag.
    expected.extend([0x77; DIGEST_LEN]);
    expected.extend(0u32.to_le_bytes());
    assert_eq!(empty.encode(), expected);
    assert_eq!(decode_exact::<ProofEnvelope>(&expected), Ok(empty));
}

#[test]
fn test_unknown_proof_system_is_rejected() {
    let mut bytes = envelope().encode();
    bytes[0] = 3;
    assert_eq!(
        decode_exact::<ProofEnvelope>(&bytes),
        Err(DecodeError::UnknownTag {
            type_name: "ProofSystemId",
            tag: 3
        })
    );
}

#[test]
fn test_stwo_circuit_system_encodes_as_tag_two() {
    assert_eq!(ProofSystemId::StwoCircuit.encode(), vec![2]);
    assert_eq!(
        decode_exact::<ProofSystemId>(&[2]),
        Ok(ProofSystemId::StwoCircuit)
    );
}

#[test]
fn test_tag_one_is_not_a_proof_system() {
    assert_eq!(
        decode_exact::<ProofSystemId>(&[1]),
        Err(DecodeError::UnknownTag {
            type_name: "ProofSystemId",
            tag: 1
        })
    );
}

#[test]
fn test_oversized_proof_is_rejected_before_reading_it() {
    let mut bytes = vec![0];
    bytes.extend([0x77; DIGEST_LEN]);
    bytes.extend(
        u32::try_from(MAX_PROOF_BYTES + 1)
            .expect("small")
            .to_le_bytes(),
    );
    assert_eq!(
        decode_exact::<ProofEnvelope>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "ProofEnvelope.bytes",
            len: 1_048_577,
            cap: MAX_PROOF_BYTES
        })
    );
}

#[test]
fn test_transaction_layout_is_output_then_envelope_and_round_trips() {
    let transaction = Transaction {
        output: output(),
        proof: envelope(),
    };
    let mut expected = output().encode();
    expected.extend(envelope().encode());
    assert_eq!(transaction.encode(), expected);
    assert_eq!(decode_exact::<Transaction>(&expected), Ok(transaction));
}

#[test]
fn test_batch_layout_is_output_then_envelope_and_round_trips() {
    let output = batch_output();
    let batch = Batch {
        output: output.clone(),
        proof: envelope(),
    };
    let mut expected = output.encode();
    expected.extend(envelope().encode());
    assert_eq!(batch.encode(), expected);
    assert_eq!(decode_exact::<Batch>(&expected), Ok(batch));
}

#[test]
fn test_every_truncated_encoding_fails_with_unexpected_end() {
    let transaction = Transaction {
        output: output(),
        proof: envelope(),
    };
    let batch = Batch {
        output: batch_output(),
        proof: envelope(),
    };
    let envelope_bytes = envelope().encode();
    let transaction_bytes = transaction.encode();
    let batch_bytes = batch.encode();
    for len in 0..envelope_bytes.len() {
        let result = decode_exact::<ProofEnvelope>(&envelope_bytes[..len]);
        assert!(
            matches!(result, Err(DecodeError::UnexpectedEnd { .. })),
            "envelope cut to {len} bytes: {result:?}"
        );
    }
    for len in 0..transaction_bytes.len() {
        let result = decode_exact::<Transaction>(&transaction_bytes[..len]);
        assert!(
            matches!(result, Err(DecodeError::UnexpectedEnd { .. })),
            "transaction cut to {len} bytes: {result:?}"
        );
    }
    for len in 0..batch_bytes.len() {
        let result = decode_exact::<Batch>(&batch_bytes[..len]);
        assert!(
            matches!(result, Err(DecodeError::UnexpectedEnd { .. })),
            "batch cut to {len} bytes: {result:?}"
        );
    }
    // Cut right after the program digest, the length prefix is missing; one byte short, the proof
    // bytes are.
    assert_eq!(
        decode_exact::<ProofEnvelope>(&envelope_bytes[..1 + DIGEST_LEN]),
        Err(DecodeError::UnexpectedEnd {
            needed: 4,
            remaining: 0
        })
    );
    assert_eq!(
        decode_exact::<ProofEnvelope>(&envelope_bytes[..envelope_bytes.len() - 1]),
        Err(DecodeError::UnexpectedEnd {
            needed: 2,
            remaining: 1
        })
    );
    // Cut between the output and the proof, the envelope's system tag is missing.
    let output_len = output().encode().len();
    assert_eq!(
        decode_exact::<Transaction>(&transaction_bytes[..output_len]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
    let batch_output_len = batch_output().encode().len();
    assert_eq!(
        decode_exact::<Batch>(&batch_bytes[..batch_output_len]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
}

proptest! {
    #[test]
    fn test_envelope_round_trips(
        program in any::<[u8; DIGEST_LEN]>(),
        proof_bytes in proptest::collection::vec(any::<u8>(), 0..=64),
    ) {
        let envelope = ProofEnvelope {
            system: ProofSystemId::Mock,
            program: ProgramId(Digest(program)),
            bytes: ProofBytes::new(proof_bytes.clone()).expect("within the cap"),
        };
        let encoded = envelope.encode();
        prop_assert_eq!(encoded.len(), 1 + DIGEST_LEN + 4 + proof_bytes.len());
        prop_assert_eq!(decode_exact::<ProofEnvelope>(&encoded), Ok(envelope));
    }
}

#[test]
fn test_transaction_at_both_caps_is_exactly_the_maximum_length() {
    // An output of exactly MAX_TX_OUTPUT_BYTES: 104 fixed bytes, 4 actions of 37 bytes plus
    // 65,284 value bytes.
    let mut transaction = Transaction {
        output: output(),
        proof: ProofEnvelope {
            bytes: ProofBytes::new(vec![0; MAX_PROOF_BYTES]).expect("at the cap"),
            ..envelope()
        },
    };
    transaction.output.body.actions_fee = ActionList::new(Vec::new()).expect("empty");
    transaction.output.body.actions_main = ActionList::new(
        [16_384, 16_384, 16_384, 16_132]
            .into_iter()
            .enumerate()
            .map(|(index, len)| ServerAction::WriteOnce {
                cell: CellId(Digest([u8::try_from(index).expect("< 4"); DIGEST_LEN])),
                value: CellValue::new(vec![1; len]).expect("within the value cap"),
            })
            .collect(),
    )
    .expect("4 actions");
    assert_eq!(transaction.output.encode().len(), MAX_TX_OUTPUT_BYTES);
    let bytes = transaction.encode();
    assert_eq!(bytes.len(), MAX_TRANSACTION_BYTES);
    assert_eq!(decode_exact::<Transaction>(&bytes), Ok(transaction));
}

fn output() -> TxOutput {
    TxOutput {
        aggregator: Address(Digest([0x11; DIGEST_LEN])),
        body: TxBody {
            anchor: StateRoot(Digest([0x22; DIGEST_LEN])),
            fee_agg: Amount(5),
            fee_cong: Amount(7),
            actions_fee: ActionList::new(vec![ServerAction::WriteOnce {
                cell: CellId(Digest([0x33; DIGEST_LEN])),
                value: CellValue::new(vec![0xaa]).expect("one byte"),
            }])
            .expect("one action"),
            actions_main: ActionList::new(Vec::new()).expect("empty"),
        },
    }
}

fn envelope() -> ProofEnvelope {
    ProofEnvelope {
        system: ProofSystemId::Mock,
        program: ProgramId(Digest([0x77; DIGEST_LEN])),
        bytes: ProofBytes::new(vec![0xde, 0xad]).expect("within cap"),
    }
}

fn batch_output() -> BatchOutput {
    let note_fee = OpenNoteName {
        cell: CellId(Digest([0x55; DIGEST_LEN])),
        owner_commitment: Digest([0x66; DIGEST_LEN]),
    };
    BatchOutput::new(output().aggregator, note_fee, vec![output().body]).expect("one transaction")
}
