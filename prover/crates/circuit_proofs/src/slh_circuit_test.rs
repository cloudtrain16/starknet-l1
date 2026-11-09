//! The in-circuit verifier against the native one: it holds for every signature the native signer
//! makes, and fails when the signature, the message or the key changes.

use circuits::context::Context;
use circuits::ivalue::{IValue, qm31_from_u32s};
use circuits::ops::guess;
use ledger_core::slh_blake2s::Blake2sSlh;
use ledger_core::slh_dsa::{self, N, Node, SecretKey, keygen_internal, sign_internal};
use stwo::core::fields::qm31::QM31;

use crate::byte_wires::{constant_bytes, guess_bytes, guess_words};
use crate::slh_circuit::{SIGNATURE_WORDS, key_words, verify_signature, wots_digits};

const MESSAGE: &[u8] = b"\x00\x03ctxa message the circuit hashes";

#[test]
fn test_a_native_signature_holds_in_the_circuit() {
    let (public_key, signature) = signed(MESSAGE);
    assert!(holds(&public_key, &signature, MESSAGE));
}

#[test]
fn test_a_changed_signature_fails_the_circuit() {
    let (public_key, signature) = signed(MESSAGE);
    // The randomizer, a FORS secret, a FORS path node, a WOTS+ value of the top layer, and the
    // last authentication path node.
    for word_index in [0, 4, 100, 1_000, SIGNATURE_WORDS - 1] {
        let mut changed = signature.clone();
        changed[word_index] ^= 1;
        assert!(
            !holds(&public_key, &changed, MESSAGE),
            "word {word_index} changed"
        );
    }
}

#[test]
fn test_another_message_or_key_fails_the_circuit() {
    let (public_key, signature) = signed(MESSAGE);
    let mut other_message = MESSAGE.to_vec();
    other_message[5] ^= 1;
    assert!(!holds(&public_key, &signature, &other_message));
    let mut other_root = public_key;
    other_root[N] ^= 1;
    assert!(!holds(&other_root, &signature, MESSAGE));
    let mut other_seed = public_key;
    other_seed[0] ^= 1;
    assert!(!holds(&other_seed, &signature, MESSAGE));
}

#[test]
fn test_circuit_digits_are_the_native_digits() {
    for node in [[0u8; N], [0xff; N], *b"0123456789abcdef"] {
        let mut context = Context::<QM31>::new(0);
        let words = guess_words(&mut context, &node_words(&node));
        let digits = wots_digits(&mut context, &words.try_into().expect("four words"));
        let values: Vec<u32> = digits
            .iter()
            .map(|digit| QM31::unpack_u32(&context.get(*digit)))
            .collect();
        assert_eq!(values, slh_dsa::wots_digits(&node).to_vec(), "{node:?}");
        assert!(context.finalize(false).is_circuit_valid());
    }
}

#[test]
fn test_a_digit_out_of_its_range_fails_the_circuit() {
    // A checksum is at most 480; one forced past 4,095 has no 12-bit decomposition.
    let mut context = Context::<QM31>::new(0);
    let value = guess(&mut context, qm31_from_u32s(4_096, 0, 0, 0));
    let _ = crate::byte_wires::bits(&mut context, value, 12);
    assert!(!context.finalize(false).is_circuit_valid());
}

#[test]
fn test_one_signature_costs_about_four_thousand_compressions() {
    let (public_key, signature) = signed(MESSAGE);
    let mut context = Context::<QM31>::new(0);
    build(&mut context, &public_key, &signature, MESSAGE);
    // 3,689 F, 231 two-block H, 7 ten-block and 1 five-block T, and a two-block H_msg.
    assert_eq!(
        context.stats.blake_updates,
        3_689 + 2 * 231 + 7 * 10 + 5 + 2
    );
}

/// An SLH-BLAKE2s-128s signature of `message`, by a fixed key: the 32-byte public key and the
/// signature as words.
fn signed(message: &[u8]) -> ([u8; 32], Vec<u32>) {
    let (sk_seed, sk_prf, pk_seed): (Node, Node, Node) = ([1; N], [2; N], [3; N]);
    let key = SecretKey {
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root: keygen_internal::<Blake2sSlh>(&sk_seed, &pk_seed),
    };
    let signature = sign_internal::<Blake2sSlh>(message, &key, &key.pk_seed);
    assert!(slh_dsa::verify_internal::<Blake2sSlh>(
        message,
        &signature,
        &key.pk_seed,
        &key.pk_root
    ));
    let public_key = [key.pk_seed, key.pk_root]
        .concat()
        .try_into()
        .expect("32 bytes");
    (public_key, node_words(&signature))
}

fn node_words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes(chunk.try_into().expect("four bytes")))
        .collect()
}

fn build<Value: IValue>(
    context: &mut Context<Value>,
    public_key: &[u8; 32],
    signature: &[u32],
    message: &[u8],
) {
    let key_bytes = guess_bytes(context, public_key);
    let key = key_words(context, &key_bytes);
    let signature = guess_words(context, signature);
    verify_signature(context, &key, &signature, &constant_bytes(message));
}

fn holds(public_key: &[u8; 32], signature: &[u32], message: &[u8]) -> bool {
    let mut context = Context::<QM31>::new(0);
    build(&mut context, public_key, signature, message);
    context.finalize(false).is_circuit_valid()
}
