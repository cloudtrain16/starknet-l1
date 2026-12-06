//! The leaf circuit of an authorization proof.
//!
//! For an ordered list of `(tx_id, key_hash)` entries (design §8.1), its witness is, per entry,
//! the 32-byte transaction ID, the 32-byte key hash, and an SLH-BLAKE2s-128s public key and
//! signature. It proves that for every entry:
//!
//! 1. the key hash is the key's: H(`ADDRESS_TAG`, scheme tag || key), what an account's
//!    definition holds of a key (`PublicKey::key_hash`), with the SLH-BLAKE2s-128s tag a constant
//!    of the preimage, so a key of another scheme never matches;
//! 2. the signature verifies on the transaction ID under the transaction context: on
//!    `0x00 || |context| || context || tx_id`, pure SLH-DSA with a context (FIPS 205 §10.2).
//!
//! Its single public output is [`authorization_list_hash`] of the entries, computed in the
//! circuit from the same range-checked bytes the checks read, so the entries that are checked
//! are exactly those the verifier hashes.
//!
//! The circuit does not hash transaction bodies: a signature signs the body's hash, which is
//! the transaction ID. The circuit's shape therefore depends only on the number of entries.
//!
//! It does not say whose key signed: a transaction is authorized when the keys of its entries
//! are keys of its account's definition, enough of them, which a node checks against its state
//! (design §8.3).
//!
//! [`authorization_list_hash`]: starknet_pq_p2p::authorization_proof::authorization_list_hash

use circuit_common::N_RESERVED;
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::{IValue, NoValue};
use ledger_core::authorization::{ADDRESS_TAG, TX_AUTHORIZATION_CONTEXT};
use ledger_core::hash::domain_prefix;
use ledger_core::{DIGEST_LEN, Encode, SignatureScheme};
use starknet_pq_p2p::authorization_proof::AUTHORIZATION_LIST_TAG;
use stwo::core::fields::qm31::QM31;

use crate::byte_wires::{
    Byte, assert_equal_words, constant_bytes, guess_bytes, guess_words, hash_bytes, words,
};
use crate::slh_circuit::{SIGNATURE_WORDS, key_words, verify_signature};
use crate::tx_signature::TxSignature;

/// Bytes of an SLH-BLAKE2s-128s public key: PK.seed || PK.root.
const PUBLIC_KEY_BYTES: usize = 32;

/// One entry's witness: the entry itself, and the key and signature that make it true.
#[derive(Clone)]
pub(crate) struct AuthorizationWitness {
    pub tx_id: [u8; DIGEST_LEN],
    pub key_hash: [u8; DIGEST_LEN],
    pub public_key: [u8; PUBLIC_KEY_BYTES],
    pub signature_words: Vec<u32>,
}

impl AuthorizationWitness {
    /// The witness of `signature`, which must be SLH-BLAKE2s-128s.
    pub(crate) fn of(signature: &TxSignature) -> Self {
        let authorization = &signature.authorization;
        assert_eq!(
            authorization.scheme(),
            SignatureScheme::SlhBlake2s128s,
            "the circuit verifies SLH-BLAKE2s-128s only"
        );
        Self {
            tx_id: signature.tx_id.0.0,
            key_hash: authorization.public_key().key_hash().0.0,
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
            tx_id: [0; DIGEST_LEN],
            key_hash: [0; DIGEST_LEN],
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

/// The leaf circuit for `num_signatures` entries, without values. Its gates and wiring are those of
/// [`leaf_with_witness`] for every list of that length. Not yet padded.
pub(crate) fn leaf_shape(num_signatures: usize) -> FinalizedContext<NoValue> {
    build::<NoValue>(&vec![AuthorizationWitness::zero(); num_signatures])
}

fn build<Value: IValue>(witnesses: &[AuthorizationWitness]) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let mut list_preimage = constant_bytes(&domain_prefix(AUTHORIZATION_LIST_TAG));
    for witness in witnesses {
        let tx_id = guess_bytes(&mut context, &witness.tx_id);
        let key_hash = guess_bytes(&mut context, &witness.key_hash);
        verify_signature_of_key(&mut context, witness, &tx_id, &key_hash);
        list_preimage.extend_from_slice(&tx_id);
        list_preimage.extend_from_slice(&key_hash);
    }
    let list_hash = hash_bytes(&mut context, &list_preimage);
    let output_words: Vec<Var> = list_hash.0.iter().map(|word| *word.raw()).collect();
    context.set_outputs(&output_words);
    context.finalize(false)
}

/// Constrains `witness`'s key to have the hash `key_hash`, and its signature to verify on
/// `tx_id` under [`TX_AUTHORIZATION_CONTEXT`].
fn verify_signature_of_key<Value: IValue>(
    context: &mut Context<Value>,
    witness: &AuthorizationWitness,
    tx_id: &[Byte],
    key_hash: &[Byte],
) {
    let public_key = guess_bytes(context, &witness.public_key);
    let key_hash_preimage = [
        constant_bytes(&domain_prefix(ADDRESS_TAG)),
        constant_bytes(&SignatureScheme::SlhBlake2s128s.encode()),
        public_key.clone(),
    ]
    .concat();
    let hash_of_key = hash_bytes(context, &key_hash_preimage);
    let key_hash_words = words(context, key_hash);
    assert_equal_words(context, &hash_of_key.0, &key_hash_words);

    let key = key_words(context, &public_key);
    let signature = guess_words(context, &witness.signature_words);
    let context_len = u8::try_from(TX_AUTHORIZATION_CONTEXT.len())
        .expect("the transaction context is under 256 bytes");
    let message: Vec<Byte> = [
        constant_bytes(&[0, context_len]),
        constant_bytes(TX_AUTHORIZATION_CONTEXT),
        tx_id.to_vec(),
    ]
    .concat();
    verify_signature(context, &key, &signature, &message);
}

#[cfg(test)]
#[path = "authorization_circuit_test.rs"]
mod authorization_circuit_test;
