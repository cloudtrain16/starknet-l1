//! The leaf circuit of an authorization proof.
//!
//! For an ordered list of `(tx_hash, sender)` pairs, its witness is, per pair, the 32-byte hash,
//! the 32-byte sender, and an SLH-BLAKE2s-128s public key and signature. It proves that for every
//! pair:
//!
//! 1. the sender is the key's address under the default definition (original design §2.1):
//!    H(`ADDRESS_TAG`, scheme tag || key), with the SLH-BLAKE2s-128s tag a constant of the
//!    preimage, so a key of another scheme never matches;
//! 2. the signature verifies on the transaction hash under the transaction context: on
//!    `0x00 || |context| || context || tx_hash`, pure SLH-DSA with a context (FIPS 205 §10.2).
//!
//! Its single public output is [`authorization_list_hash`] of the pairs, computed in the circuit
//! from the same range-checked bytes the checks read, so the pairs that are checked are exactly
//! those the verifier hashes.
//!
//! The circuit does not hash transaction bodies: a signature signs the body's hash, which the
//! verifier computes from the body it holds. The circuit's shape therefore depends only on the
//! number of pairs.
//!
//! This proves authorization only while the default definition is the only one: then a
//! transaction is authorized exactly when its sender is the hash of a key that signed it.
//!
//! [`authorization_list_hash`]: crate::authorization_list_hash

use circuit_common::N_RESERVED;
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::{IValue, NoValue};
use ledger_core::authorization::{ADDRESS_TAG, TX_AUTHORIZATION_CONTEXT};
use ledger_core::hash::domain_prefix;
use ledger_core::{DIGEST_LEN, Encode, SignatureScheme, Transaction};
use stwo::core::fields::qm31::QM31;

use crate::authorization_list::AUTHORIZATION_LIST_TAG;
use crate::byte_wires::{
    Byte, assert_equal_words, constant_bytes, guess_bytes, guess_words, hash_bytes, words,
};
use crate::slh_circuit::{SIGNATURE_WORDS, key_words, verify_signature};

/// Bytes of an SLH-BLAKE2s-128s public key: PK.seed || PK.root.
const PUBLIC_KEY_BYTES: usize = 32;

/// One pair's witness: the pair itself, and the key and signature that authorize it.
#[derive(Clone)]
pub(crate) struct AuthorizationWitness {
    pub tx_hash: [u8; DIGEST_LEN],
    pub sender: [u8; DIGEST_LEN],
    pub public_key: [u8; PUBLIC_KEY_BYTES],
    pub signature_words: Vec<u32>,
}

impl AuthorizationWitness {
    /// The witness of `transaction`, whose authorization must be SLH-BLAKE2s-128s.
    pub(crate) fn of(transaction: &Transaction) -> Self {
        let authorization = &transaction.authorization;
        assert_eq!(
            authorization.scheme(),
            SignatureScheme::SlhBlake2s128s,
            "the circuit verifies SLH-BLAKE2s-128s only"
        );
        Self {
            tx_hash: transaction.body.tx_hash().0.0,
            sender: transaction.body.sender.0.0,
            public_key: authorization
                .public_key()
                .as_bytes()
                .try_into()
                .expect("an SLH-BLAKE2s-128s key is 32 bytes"),
            signature_words: authorization
                .signature()
                .as_bytes()
                .chunks_exact(4)
                .map(|chunk| u32::from_le_bytes(chunk.try_into().expect("four bytes")))
                .collect(),
        }
    }

    /// An all-zero witness: only the shape matters to a verifier.
    fn zero() -> Self {
        Self {
            tx_hash: [0; DIGEST_LEN],
            sender: [0; DIGEST_LEN],
            public_key: [0; PUBLIC_KEY_BYTES],
            signature_words: vec![0; SIGNATURE_WORDS],
        }
    }
}

/// The leaf circuit for `witnesses`, in list order, with every wire's value: what the prover
/// proves. Not yet padded.
pub(crate) fn leaf_with_witness(witnesses: &[AuthorizationWitness]) -> FinalizedContext<QM31> {
    build::<QM31>(witnesses)
}

/// The leaf circuit for `num_signatures` pairs, without values. Its gates and wiring are those of
/// [`leaf_with_witness`] for every list of that length. Not yet padded.
pub(crate) fn leaf_shape(num_signatures: usize) -> FinalizedContext<NoValue> {
    build::<NoValue>(&vec![AuthorizationWitness::zero(); num_signatures])
}

fn build<Value: IValue>(witnesses: &[AuthorizationWitness]) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let mut list_preimage = constant_bytes(&domain_prefix(AUTHORIZATION_LIST_TAG));
    for witness in witnesses {
        let tx_hash = guess_bytes(&mut context, &witness.tx_hash);
        let sender = guess_bytes(&mut context, &witness.sender);
        verify_authorization(&mut context, witness, &tx_hash, &sender);
        list_preimage.extend_from_slice(&tx_hash);
        list_preimage.extend_from_slice(&sender);
    }
    let list_hash = hash_bytes(&mut context, &list_preimage);
    let output_words: Vec<Var> = list_hash.0.iter().map(|word| *word.raw()).collect();
    context.set_outputs(&output_words);
    context.finalize(false)
}

/// Constrains `witness`'s key and signature to authorize the transaction with hash `tx_hash` for
/// `sender`: the key's address is `sender`, and the signature verifies on `tx_hash` under
/// [`TX_AUTHORIZATION_CONTEXT`].
fn verify_authorization<Value: IValue>(
    context: &mut Context<Value>,
    witness: &AuthorizationWitness,
    tx_hash: &[Byte],
    sender: &[Byte],
) {
    let public_key = guess_bytes(context, &witness.public_key);
    let address_preimage = [
        constant_bytes(&domain_prefix(ADDRESS_TAG)),
        constant_bytes(&SignatureScheme::SlhBlake2s128s.encode()),
        public_key.clone(),
    ]
    .concat();
    let address = hash_bytes(context, &address_preimage);
    let sender_words = words(context, sender);
    assert_equal_words(context, &address.0, &sender_words);

    let key = key_words(context, &public_key);
    let signature = guess_words(context, &witness.signature_words);
    let context_len = u8::try_from(TX_AUTHORIZATION_CONTEXT.len())
        .expect("the transaction context is under 256 bytes");
    let message: Vec<Byte> = [
        constant_bytes(&[0, context_len]),
        constant_bytes(TX_AUTHORIZATION_CONTEXT),
        tx_hash.to_vec(),
    ]
    .concat();
    verify_signature(context, &key, &signature, &message);
}

#[cfg(test)]
#[path = "authorization_circuit_test.rs"]
mod authorization_circuit_test;
