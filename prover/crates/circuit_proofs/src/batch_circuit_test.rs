use blake2::{Blake2s256, Digest as _};
use circuit_common::N_RESERVED;
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::IValue;
use fakes::FakeTxGenerator;
use ledger_core::hash::domain_prefix;
use ledger_core::output::BATCH_HASH_TAG;
use ledger_core::{Address, BatchOutput, Digest, Encode, StateRoot};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;

use crate::MAX_PROVABLE_OUTPUT_BYTES;
use crate::batch_circuit::{
    Byte, circuit_shape, circuit_with_witness, constant_bytes, guess_bytes, hash_bytes, words,
};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
/// Address of the first reserved wire; the circuit's eight output words sit there in order.
const FIRST_OUTPUT_WIRE: usize = 3;

#[test]
fn test_batch_tag_framing_is_the_tag_length_then_the_tag() {
    let mut expected = 13u32.to_le_bytes().to_vec();
    expected.extend_from_slice(b"SNPQ/BATCH/v0");
    assert_eq!(domain_prefix(BATCH_HASH_TAG), expected);
}

#[test]
fn test_framing_then_encoding_hashes_to_the_batch_hash() {
    // The preimage the circuit hashes: the batch tag's framing, then the output's encoding.
    let output = batch_output(3, 0x99);
    let preimage = [domain_prefix(BATCH_HASH_TAG), output.encode()].concat();
    let digest: [u8; 32] = Blake2s256::digest(preimage).into();
    assert_eq!(digest, output.batch_hash().0.0);
}

#[test]
fn test_every_byte_value_passes_the_range_check() {
    let mut context = Context::<QM31>::new(0);
    let all_bytes: Vec<u8> = (0..=255).collect();
    guess_bytes(&mut context, &all_bytes);
    assert!(context.finalize(false).is_circuit_valid());
}

#[test]
fn test_a_byte_of_256_fails_the_range_check() {
    let mut context = Context::<QM31>::new(0);
    let [Byte::Wire(byte)] = guess_bytes(&mut context, &[7])[..] else {
        panic!("one guessed byte");
    };
    let context = context.finalize(false);
    assert!(context.is_circuit_valid());
    // 256 with a complement of -1 keeps their sum at 255; the complement is no 16-bit value.
    let complement_index = byte.idx + 1;
    // Guard the wire layout this relies on: the complement of 7 sits right after the byte.
    assert_eq!(
        context.values()[complement_index],
        QM31::from(M31::from(248))
    );
    let mut values = context.values().clone();
    values[byte.idx] = QM31::from(M31::from(256));
    values[complement_index] = -QM31::from(M31::from(1));
    assert!(context.circuit().check(&values).is_err());
}

#[test]
fn test_words_pack_constant_and_wire_bytes_little_endian() {
    let mut context = Context::<QM31>::new(0);
    let wires = guess_bytes(&mut context, &[0xab, 0xcd, 0x7f]);
    let bytes = [
        Byte::Constant(0x01),
        wires[0],
        Byte::Constant(0x02),
        wires[1],
        wires[2],
    ];
    let packed = words(&mut context, &bytes);
    assert_eq!(packed.len(), 2);
    assert_eq!(
        context.get(*packed[0].raw()),
        *QM31::pack_u32(u32::from_le_bytes([0x01, 0xab, 0x02, 0xcd])).raw()
    );
    assert_eq!(context.get(*packed[1].raw()), *QM31::pack_u32(0x7f).raw());
}

#[test]
fn test_hash_gadget_matches_blake2s_at_the_size_cap() {
    // The longest preimage a batch hash covers: the batch tag's framing, then an output at the cap.
    // Thousands of BLAKE2s blocks, so the block counter runs far past the short cases.
    let prefix = domain_prefix(BATCH_HASH_TAG);
    let data: Vec<u8> = (0..MAX_PROVABLE_OUTPUT_BYTES)
        .map(|index| u8::try_from((index * 31 + 7) % 256).expect("below 256"))
        .collect();
    let mut context = Context::<QM31>::new(N_RESERVED);
    let preimage = [constant_bytes(&prefix), guess_bytes(&mut context, &data)].concat();
    let digest = hash_bytes(&mut context, &preimage);
    let expected: [u8; 32] = Blake2s256::digest([prefix.as_slice(), &data].concat()).into();
    for (index, word) in expected.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(word.try_into().expect("4-byte chunk"));
        assert_eq!(
            context.get(*digest.0[index].raw()),
            *QM31::pack_u32(word).raw(),
            "word {index}"
        );
    }
    let outputs: Vec<Var> = digest.0.iter().map(|word| *word.raw()).collect();
    context.set_outputs(&outputs);
    assert!(context.finalize(false).is_circuit_valid());
}

#[test]
fn test_hash_gadget_matches_blake2s_for_misaligned_preimages() {
    // A 3-byte constant prefix puts the guessed bytes one byte off every word boundary.
    let prefix = [0x10, 0x20, 0x30];
    for num_bytes in [0, 1, 13, 61, 62, 64, 65, 130] {
        let data: Vec<u8> = (0..num_bytes)
            .map(|index| u8::try_from(index * 37 % 256).expect("below 256"))
            .collect();
        let mut context = Context::<QM31>::new(N_RESERVED);
        let preimage = [constant_bytes(&prefix), guess_bytes(&mut context, &data)].concat();
        let digest = hash_bytes(&mut context, &preimage);
        let expected: [u8; 32] = Blake2s256::digest([prefix.as_slice(), &data].concat()).into();
        for (index, word) in expected.chunks_exact(4).enumerate() {
            let word = u32::from_le_bytes(word.try_into().expect("4-byte chunk"));
            assert_eq!(
                context.get(*digest.0[index].raw()),
                *QM31::pack_u32(word).raw(),
                "{num_bytes} bytes"
            );
        }
        let outputs: Vec<Var> = digest.0.iter().map(|word| *word.raw()).collect();
        context.set_outputs(&outputs);
        assert!(
            context.finalize(false).is_circuit_valid(),
            "{num_bytes} bytes"
        );
    }
}

#[test]
fn test_circuit_holds_for_its_bytes_and_outputs_their_batch_hash() {
    let output = batch_output(2, 0x99);
    let circuit = circuit_with_witness(&output.encode());
    assert!(circuit.context.is_circuit_valid());
    assert_outputs_are_the_batch_hash(&circuit.context, &output);
}

#[test]
fn test_outputs_set_to_another_batch_hash_fail_the_circuit() {
    let output = batch_output(2, 0x99);
    let other = batch_output(2, 0x98);
    assert_eq!(output.encoded_len(), other.encoded_len());
    let circuit = circuit_with_witness(&output.encode());
    let mut values = circuit.context.values().clone();
    for (index, word) in other.batch_hash().0.0.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(word.try_into().expect("4-byte chunk"));
        values[FIRST_OUTPUT_WIRE + index] = *QM31::pack_u32(word).raw();
    }
    assert!(circuit.context.circuit().check(&values).is_err());
}

#[test]
fn test_shape_depends_only_on_the_encoded_length() {
    let output = batch_output(2, 0x99);
    let num_bytes = output.encoded_len();
    let shape = circuit_shape(num_bytes);
    // Another batch of the same length has the same circuit.
    let same_length = circuit_with_witness(&batch_output(2, 0x98).encode());
    assert_eq!(shape.preprocessed, same_length.preprocessed);
    assert_eq!(shape.pcs_config, same_length.pcs_config);
    // A batch of another length does not.
    let other = circuit_shape(batch_output(1, 0x99).encoded_len());
    assert_ne!(other.preprocessed, shape.preprocessed);
}

/// Asserts that `context`'s eight output wires hold `output`'s batch hash, word by word.
fn assert_outputs_are_the_batch_hash(context: &FinalizedContext<QM31>, output: &BatchOutput) {
    let values = context.values();
    for (index, word) in output.batch_hash().0.0.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(word.try_into().expect("4-byte chunk"));
        assert_eq!(
            values[FIRST_OUTPUT_WIRE + index],
            *QM31::pack_u32(word).raw(),
            "word {index}"
        );
    }
}

/// A batch of `num_txs` fake bodies anchored at a root filled with `anchor_byte`. The bodies'
/// lengths do not depend on the anchor, so batches that differ only in it have the same length.
fn batch_output(num_txs: usize, anchor_byte: u8) -> BatchOutput {
    let mut generator = FakeTxGenerator::new(5, AGGREGATOR);
    let bodies = (0..num_txs)
        .map(|_| {
            let account = generator.account();
            generator.body(account.address())
        })
        .collect();
    BatchOutput::new(AGGREGATOR, StateRoot(Digest([anchor_byte; 32])), bodies)
        .expect("one to three transactions")
}
