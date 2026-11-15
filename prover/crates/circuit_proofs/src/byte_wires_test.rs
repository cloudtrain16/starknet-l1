//! The byte, word and bit gadgets: range checks, packing, decompositions, the mixed message
//! builder and the distinct-words check, each against native values.

use blake2::{Blake2s256, Digest as _};
use circuit_common::N_RESERVED;
use circuits::context::{Context, Var};
use circuits::ivalue::{IValue, qm31_from_u32s};
use circuits::ops::guess;
use ledger_core::hash::domain_prefix;
use ledger_core::transaction::TX_HASH_TAG;
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;

use crate::byte_wires::{
    Byte, MAX_FIELD_BITS, Message, assert_distinct_words, bits, constant_bytes, digest_bytes,
    from_bits, guess_bytes, guess_words, hash_bytes, word_bits, word_limbs, words,
};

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

/// The data of the longest preimage the hash gadget is tested with.
const LONG_PREIMAGE_BYTES: usize = 256 * 1024;

#[test]
fn test_hash_gadget_matches_blake2s_on_a_long_preimage() {
    // A long preimage: a ledger tag's framing, then 256 KiB of data.
    // Thousands of BLAKE2s blocks, so the block counter runs far past the short cases.
    let prefix = domain_prefix(TX_HASH_TAG);
    let data: Vec<u8> = (0..LONG_PREIMAGE_BYTES)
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
fn test_limbs_and_bits_of_a_word() {
    let mut context = Context::<QM31>::new(0);
    let [word] = guess_words(&mut context, &[0xa1b2_c3d4])[..] else {
        panic!("one word");
    };
    let [low, high] = word_limbs(&mut context, word);
    assert_eq!(context.get(low), qm31_from_u32s(0xc3d4, 0, 0, 0));
    assert_eq!(context.get(high), qm31_from_u32s(0xa1b2, 0, 0, 0));
    let bit_vars = word_bits(&mut context, word);
    let bit_values: Vec<u32> = bit_vars
        .iter()
        .map(|bit| QM31::unpack_u32(&context.get(*bit)))
        .collect();
    let expected: Vec<u32> = (0..32)
        .map(|position| (0xa1b2_c3d4u32 >> position) & 1)
        .collect();
    assert_eq!(bit_values, expected);
    assert!(context.finalize(false).is_circuit_valid());
}

#[test]
fn test_a_value_past_its_bits_fails_the_circuit() {
    let mut context = Context::<QM31>::new(0);
    let value = guess(&mut context, qm31_from_u32s(16, 0, 0, 0));
    let _ = bits(&mut context, value, 4);
    assert!(!context.finalize(false).is_circuit_valid());
}

#[test]
fn test_digest_bytes_are_the_digest_little_endian_word_by_word() {
    let mut context = Context::<QM31>::new(0);
    let data = guess_bytes(&mut context, b"some bytes to hash");
    let digest = hash_bytes(&mut context, &data);
    let bytes = digest_bytes(&mut context, &digest);
    let values: Vec<u8> = bytes
        .iter()
        .map(|byte| match byte {
            Byte::Wire(var) => u8::try_from(QM31::unpack_u32(&context.get(*var))).expect("a byte"),
            Byte::Constant(value) => *value,
        })
        .collect();
    let expected: [u8; 32] = Blake2s256::digest(b"some bytes to hash").into();
    assert_eq!(values, expected);
    assert!(context.finalize(false).is_circuit_valid());
}

#[test]
fn test_a_message_of_bytes_and_words_hashes_like_its_bytes() {
    let mut context = Context::<QM31>::new(0);
    let words_part = guess_words(&mut context, &[0x0403_0201, 0x0807_0605]);
    let mut message = Message::new();
    message.push_bytes(&mut context, &constant_bytes(&[0xaa, 0xbb, 0xcc, 0xdd]));
    message.push_words(&words_part);
    message.push_bytes(&mut context, &constant_bytes(&[0xee, 0xff, 0x11]));
    let digest = message.hash(&mut context);
    let expected: [u8; 32] = Blake2s256::digest([
        0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 0xee, 0xff, 0x11,
    ])
    .into();
    for (index, word) in expected.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(word.try_into().expect("four bytes"));
        assert_eq!(
            context.get(*digest.0[index].raw()),
            *QM31::pack_u32(word).raw(),
            "word {index}"
        );
    }
}

#[test]
#[should_panic(expected = "words start on a word boundary")]
fn test_words_after_a_partial_word_are_refused() {
    let mut context = Context::<QM31>::new(0);
    let words_part = guess_words(&mut context, &[1]);
    let mut message = Message::new();
    message.push_bytes(&mut context, &constant_bytes(&[1, 2]));
    message.push_words(&words_part);
}

#[test]
fn test_distinct_words_pass_and_equal_words_fail() {
    for (right, distinct) in [([1u32, 2, 4], true), ([1, 2, 3], false), ([9, 2, 3], true)] {
        let mut context = Context::<QM31>::new(0);
        let left = guess_words(&mut context, &[1, 2, 3]);
        let right_words = guess_words(&mut context, &right);
        assert_distinct_words(&mut context, &left, &right_words);
        assert_eq!(
            context.finalize(false).is_circuit_valid(),
            distinct,
            "{right:?}"
        );
    }
}

#[test]
fn test_packed_words_hash_under_a_ledger_tag_framing() {
    let mut context = Context::<QM31>::new(0);
    let preimage = [
        constant_bytes(&domain_prefix(TX_HASH_TAG)),
        constant_bytes(b"x"),
    ]
    .concat();
    let packed = words(&mut context, &preimage);
    // The tag's 4-byte length, the tag, and one byte of data.
    assert_eq!(
        packed.len(),
        (4 + TX_HASH_TAG.as_str().len() + 1).div_ceil(4)
    );
    let digest = hash_bytes(&mut context, &preimage);
    let expected: [u8; 32] =
        Blake2s256::digest([domain_prefix(TX_HASH_TAG), b"x".to_vec()].concat()).into();
    let first = u32::from_le_bytes(expected[..4].try_into().expect("four bytes"));
    assert_eq!(
        context.get(*digest.0[0].raw()),
        *QM31::pack_u32(first).raw()
    );
}

#[test]
fn test_thirty_bits_sum_below_the_modulus() {
    // 30 ones sum to 2^30 − 1, a canonical field element.
    assert_eq!(MAX_FIELD_BITS, 30);
    let mut context = Context::<QM31>::new(0);
    let one = context.one();
    let sum = from_bits(&mut context, &vec![one; MAX_FIELD_BITS]);
    assert_eq!(context.get(sum), qm31_from_u32s((1 << 30) - 1, 0, 0, 0));
}

#[test]
#[should_panic(expected = "a field element holds at most MAX_FIELD_BITS bits here")]
fn test_thirty_one_bits_are_refused() {
    // 31 ones would sum to 2^31 − 1, the M31 modulus, which is zero.
    let mut context = Context::<QM31>::new(0);
    let one = context.one();
    let _ = from_bits(&mut context, &vec![one; MAX_FIELD_BITS + 1]);
}
