use aggregator::FEE_NOTE_OWNER_TAG;
use blake2::{Blake2s256, Digest as _};
use circuit_common::N_RESERVED;
use circuit_serialize::deserialize::deserialize_proof_with_config;
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::IValue;
use circuits_stark_verifier::proof::Proof;
use fakes::FakeTxGenerator;
use ledger_core::hash::domain_prefix;
use ledger_core::output::{BATCH_HASH_TAG, TX_HASH_TAG};
use ledger_core::{
    Address, BatchOutput, CellId, Digest, Encode, LedgerHash, LedgerHasher, OpenNoteName,
};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;

use crate::batch_circuit::{
    AGGREGATOR_BYTES, BatchLayout, Byte, OWNER_COMMITMENT_BYTES, circuit_shape,
    circuit_with_witness, constant_bytes, guess_bytes, hash_bytes, open_fee_note, words,
};
use crate::tx_circuit::{parse_tx_proof, tx_circuit_key};
use crate::{MAX_PROVABLE_OUTPUT_BYTES, prove_tx};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const SALT: [u8; 32] = [0x5c; 32];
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
    let output = batch_output(3);
    let preimage = [domain_prefix(BATCH_HASH_TAG), output.encode()].concat();
    let digest: [u8; 32] = Blake2s256::digest(preimage).into();
    assert_eq!(digest, output.batch_hash().0.0);
}

#[test]
fn test_layout_locates_the_aggregator_the_owner_commitment_and_every_transaction() {
    let output = batch_output(3);
    let layout = BatchLayout::of(&output);
    let encoded = &layout.encoded_output;
    assert_eq!(&encoded[AGGREGATOR_BYTES], output.aggregator().as_bytes());
    assert_eq!(
        &encoded[OWNER_COMMITMENT_BYTES],
        output.note_fee().owner_commitment.as_bytes()
    );
    assert_eq!(layout.tx_ranges.len(), 3);
    for ((range, body), tx_hash) in layout
        .tx_ranges
        .iter()
        .zip(output.txs())
        .zip(output.tx_hashes())
    {
        assert_eq!(encoded[range.clone()], body.encode());
        // The transaction hash preimage the circuit builds from these bytes.
        let preimage = [
            domain_prefix(TX_HASH_TAG).as_slice(),
            &encoded[AGGREGATOR_BYTES],
            &encoded[range.clone()],
        ]
        .concat();
        let digest: [u8; 32] = Blake2s256::digest(preimage).into();
        assert_eq!(digest, tx_hash.0.0);
    }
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
fn test_fee_note_opens_only_with_its_salt() {
    let output = batch_output(1);
    let encoded = output.encode();
    for (salt, opens) in [(SALT, true), ([0x5d; 32], false)] {
        let mut context = Context::<QM31>::new(0);
        let output_bytes = guess_bytes(&mut context, &encoded);
        let salt_bytes = guess_bytes(&mut context, &salt);
        open_fee_note(&mut context, &output_bytes, &salt_bytes);
        assert_eq!(context.finalize(false).is_circuit_valid(), opens);
    }
}

#[test]
fn test_shape_matches_the_witness_circuit_and_fits_2_pow_20_rows() {
    let output = batch_output(2);
    let layout = BatchLayout::of(&output);
    let shape = circuit_shape(&layout);
    // Values do not shape the circuit, so stand-in proofs give the same gates and wiring.
    let stand_in_proofs = vec![stand_in_proof(), stand_in_proof()];
    let with_witness = circuit_with_witness(
        BatchLayout::of(&output),
        SALT,
        stand_in_proofs,
        &output.tx_hashes(),
    );
    assert_eq!(shape.preprocessed, with_witness.preprocessed);
    assert_eq!(shape.pcs_config, with_witness.pcs_config);
    // The output wires depend only on the bytes, so stand-in proofs still output the batch hash.
    assert_outputs_are_the_batch_hash(&with_witness.context, &output);
    assert_eq!(shape.preprocessed.trace_log_size(), 20);
    // Another layout gives another circuit.
    let other = circuit_shape(&BatchLayout::of(&batch_output(1)));
    assert_ne!(other.preprocessed, shape.preprocessed);
}

/// Proves two transactions, about a minute.
#[test]
fn test_circuit_holds_only_with_each_transactions_own_proof() {
    let output = batch_output(2);
    let tx_hashes = output.tx_hashes();
    let proofs: Vec<Proof<QM31>> = tx_hashes
        .iter()
        .map(|tx_hash| {
            let proof = prove_tx(tx_hash).expect("a transaction proof fits the proof cap");
            parse_tx_proof(&proof).expect("a transaction circuit proof")
        })
        .collect();
    let circuit = |proofs: Vec<Proof<QM31>>| {
        circuit_with_witness(BatchLayout::of(&output), SALT, proofs, &tx_hashes).context
    };
    let holding = circuit(proofs.clone());
    assert!(holding.is_circuit_valid());
    assert_outputs_are_the_batch_hash(&holding, &output);
    let swapped = vec![proofs[1].clone(), proofs[0].clone()];
    assert!(!circuit(swapped).is_circuit_valid());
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

/// A batch of `num_txs` fake transactions whose fee note's owner commitment opens with [`SALT`].
fn batch_output(num_txs: usize) -> BatchOutput {
    let mut generator = FakeTxGenerator::new(5, AGGREGATOR);
    let mut commitment_preimage = AGGREGATOR.as_bytes().to_vec();
    commitment_preimage.extend(SALT);
    let note = OpenNoteName {
        cell: CellId(Digest([1; 32])),
        owner_commitment: LedgerHasher::hash(FEE_NOTE_OWNER_TAG, &commitment_preimage),
    };
    BatchOutput::new(
        AGGREGATOR,
        note,
        (0..num_txs).map(|_| generator.output().body).collect(),
    )
    .expect("one to three transactions")
}

/// A transaction-proof-shaped value with arbitrary contents: every field element is below the
/// modulus, so it deserializes, but it proves nothing.
fn stand_in_proof() -> Proof<QM31> {
    let mut state = 0x9e37_79b9_u32;
    let bytes: Vec<u8> = (0..(1 << 20))
        .flat_map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state % 0x7fff_fffe).to_le_bytes()
        })
        .collect();
    let mut remaining = bytes.as_slice();
    deserialize_proof_with_config(&mut remaining, &tx_circuit_key().shared_config.proof_config)
        .expect("enough bytes, each word below the modulus")
}
