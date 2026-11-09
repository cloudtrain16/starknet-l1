//! The batch circuit.
//!
//! Its witness is the batch output's canonical encoding, byte by byte, and for each transaction
//! and for the aggregator, a public key and a signature. It proves, of the batch statement
//! (Section 3.3):
//!
//! 1. its public output is the batch hash of those bytes;
//! 2. every transaction is authorized by its sender under the default definition: the sender's
//!    address is H(`ADDRESS_TAG`, tag || key) for an SLH-BLAKE2s-128s key, and the signature
//!    verifies on the transaction hash, computed from the batch's own bytes, under the
//!    transaction context;
//! 3. no two transactions have the same sender;
//! 4. the batch is authorized by its aggregator the same way, on the batch hash, under the batch
//!    context.
//!
//! Every value is computed in the circuit from the same range-checked bytes, so the transactions
//! whose signatures are verified are exactly those of the batch output. The circuit verifies
//! SLH-BLAKE2s-128s signatures only: the scheme's tag is a constant of the address preimage, so a
//! key of another scheme cannot match its account's address.
//!
//! Not yet proven: that each sender's nonce and balance at the anchor cover its transaction, and
//! that no account has a written definition. Both need inclusion proofs against the anchor, which
//! wait for the state tree; the batch prover checks them natively before proving.
//!
//! The circuit's shape depends on the batch layout: the encoded length and where each
//! transaction starts and ends. A verifier reads the layout from the batch output it holds.

use std::ops::Range;

use aggregator::MIN_BATCH_OUTPUT_BYTES;
use circuit_common::N_RESERVED;
use circuits::blake::HashValue;
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::{IValue, NoValue};
use ledger_core::authorization::{
    ADDRESS_TAG, BATCH_AUTHORIZATION_CONTEXT, TX_AUTHORIZATION_CONTEXT,
};
use ledger_core::hash::domain_prefix;
use ledger_core::output::{BATCH_HASH_TAG, BATCH_OUTPUT_HEADER_BYTES, TX_HASH_TAG};
use ledger_core::{
    BatchOutput, DIGEST_LEN, DomainTag, Encode, LedgerHash, LedgerHasher, ProgramId,
    SignatureScheme,
};
use stwo::core::fields::qm31::QM31;
use stwo::core::fri::FriConfig;

use crate::byte_wires::{
    Byte, Word, assert_distinct_words, assert_equal_words, constant_bytes, digest_bytes,
    guess_bytes, guess_words, hash_bytes, words,
};
use crate::slh_circuit::{SIGNATURE_WORDS, key_words, verify_signature};
use crate::stwo_backend::{PreparedCircuit, prepare};

/// Domain tag of the batch circuit's program identity.
pub const BATCH_CIRCUIT_PROGRAM_TAG: DomainTag = DomainTag::new("SNPQ/BATCH-CIRCUIT-PROGRAM/v1");

/// Longest batch output the batch circuit proves, in encoded bytes. It bounds the work of both
/// the prover and a verifier, which rebuilds the circuit for the batch it checks. An aggregator
/// proving with this crate sets `max_batch_output_bytes` to at most this, which is allowed
/// because it is at least [`MIN_BATCH_OUTPUT_BYTES`].
pub const MAX_PROVABLE_OUTPUT_BYTES: usize = 256 * 1024;
const _: () = assert!(MAX_PROVABLE_OUTPUT_BYTES >= MIN_BATCH_OUTPUT_BYTES);

/// Most transactions the batch circuit proves at once. Each verifies an SLH-BLAKE2s-128s
/// signature in the circuit, 4,228 BLAKE2s compressions, and so does the aggregator's: up to two
/// transactions fit a 2^20-row trace and prove in about 2 seconds with 4 GB of memory, 16 need
/// 2^23 rows, about 15 seconds and 22 GB. It also bounds a verifier's work.
pub const MAX_CIRCUIT_TXS: usize = 16;

/// FRI config of batch proofs: 96 bits of security, from 26 bits of grinding plus 70 queries at a
/// blowup factor of 2.
pub const BATCH_FRI_CONFIG: FriConfig = FriConfig {
    pow_bits: 26,
    log_blowup_factor: 1,
    log_last_layer_degree_bound: 0,
    n_queries: 70,
    fold_step: 4,
};

/// The program identity of batch circuit proofs: H([`BATCH_CIRCUIT_PROGRAM_TAG`], `"batch"`), a
/// hash of fixed bytes. It does not hash the circuit or [`BATCH_FRI_CONFIG`], so nothing changes
/// it when they change. The circuit is unreleased, so the version in
/// [`BATCH_CIRCUIT_PROGRAM_TAG`] stays at v1 until a release; from then on, any change to either
/// must bump it by hand. The verifier accepts only envelopes that name it, but does not trust it
/// beyond that: it rebuilds the circuit and its config itself.
pub fn batch_circuit_program() -> ProgramId {
    ProgramId(LedgerHasher::hash(BATCH_CIRCUIT_PROGRAM_TAG, b"batch"))
}

/// Bytes of a body before its aggregator would sit: the sender and the nonce.
const BODY_BYTES_BEFORE_AGGREGATOR: usize = DIGEST_LEN + 8;

/// A batch output's canonical encoding, and where each transaction body sits in it.
pub(crate) struct BatchLayout {
    pub encoded_output: Vec<u8>,
    pub tx_ranges: Vec<Range<usize>>,
}

impl BatchLayout {
    /// The layout of `output`.
    pub(crate) fn of(output: &BatchOutput) -> Self {
        let encoded_output = output.encode();
        let mut tx_ranges = Vec::with_capacity(output.txs().len());
        let mut start = BATCH_OUTPUT_HEADER_BYTES;
        for body in output.txs() {
            let end = start + body.encoded_len_in_batch();
            tx_ranges.push(start..end);
            start = end;
        }
        assert_eq!(
            start,
            encoded_output.len(),
            "the transaction bodies end a batch output's encoding"
        );
        Self {
            encoded_output,
            tx_ranges,
        }
    }
}

/// A signer's witness: its 32-byte SLH-BLAKE2s-128s public key and its signature as words.
pub(crate) struct SignerWitness {
    pub public_key: [u8; 32],
    pub signature_words: Vec<u32>,
}

impl SignerWitness {
    /// The witness of an all-zero key and signature: only the shape matters to a verifier.
    fn zero() -> Self {
        Self {
            public_key: [0; 32],
            signature_words: vec![0; SIGNATURE_WORDS],
        }
    }
}

/// The batch circuit for `layout`, with every wire's value: what the prover proves.
/// `tx_signers` are in batch order.
pub(crate) fn circuit_with_witness(
    layout: BatchLayout,
    tx_signers: Vec<SignerWitness>,
    aggregator_signer: SignerWitness,
) -> PreparedCircuit<QM31> {
    prepare(
        build::<QM31>(&layout, &tx_signers, &aggregator_signer),
        BATCH_FRI_CONFIG,
    )
}

/// The batch circuit for `layout`, without values: what a verifier rebuilds. Its gates and wiring
/// are those of [`circuit_with_witness`] for every batch with this layout.
pub(crate) fn circuit_shape(layout: &BatchLayout) -> PreparedCircuit<NoValue> {
    let zero_layout = BatchLayout {
        encoded_output: vec![0; layout.encoded_output.len()],
        tx_ranges: layout.tx_ranges.clone(),
    };
    let tx_signers: Vec<SignerWitness> = layout
        .tx_ranges
        .iter()
        .map(|_| SignerWitness::zero())
        .collect();
    prepare(
        build::<NoValue>(&zero_layout, &tx_signers, &SignerWitness::zero()),
        BATCH_FRI_CONFIG,
    )
}

fn build<Value: IValue>(
    layout: &BatchLayout,
    tx_signers: &[SignerWitness],
    aggregator_signer: &SignerWitness,
) -> FinalizedContext<Value> {
    assert_eq!(
        layout.tx_ranges.len(),
        tx_signers.len(),
        "one signer per transaction"
    );
    let mut context = Context::<Value>::new(N_RESERVED);
    let output_bytes = guess_bytes(&mut context, &layout.encoded_output);

    let batch_preimage = [
        constant_bytes(&domain_prefix(BATCH_HASH_TAG)),
        output_bytes.clone(),
    ]
    .concat();
    let batch_hash = hash_bytes(&mut context, &batch_preimage);

    let aggregator_bytes = &output_bytes[..DIGEST_LEN];
    let tx_prefix = constant_bytes(&domain_prefix(TX_HASH_TAG));
    let mut senders = Vec::with_capacity(tx_signers.len());
    for (tx_range, signer) in layout.tx_ranges.iter().zip(tx_signers) {
        let body = &output_bytes[tx_range.clone()];
        // The full body puts the aggregator back after the sender and the nonce.
        let tx_preimage = [
            tx_prefix.as_slice(),
            &body[..BODY_BYTES_BEFORE_AGGREGATOR],
            aggregator_bytes,
            &body[BODY_BYTES_BEFORE_AGGREGATOR..],
        ]
        .concat();
        let tx_hash = hash_bytes(&mut context, &tx_preimage);
        let sender = words(&mut context, &body[..DIGEST_LEN]);
        verify_signer(
            &mut context,
            signer,
            &sender,
            TX_AUTHORIZATION_CONTEXT,
            &tx_hash,
        );
        senders.push(sender);
    }
    for (index, sender) in senders.iter().enumerate() {
        for other in &senders[index + 1..] {
            assert_distinct_words(&mut context, sender, other);
        }
    }
    let aggregator = words(&mut context, aggregator_bytes);
    verify_signer(
        &mut context,
        aggregator_signer,
        &aggregator,
        BATCH_AUTHORIZATION_CONTEXT,
        &batch_hash,
    );

    let digest_words: Vec<Var> = batch_hash.0.iter().map(|word| *word.raw()).collect();
    context.set_outputs(&digest_words);
    context.finalize(false)
}

/// Constrains `signer` to authorize `signed_hash` for the account whose address words are
/// `account`: the address is the hash of the SLH-BLAKE2s-128s tag and the key, and the signature
/// verifies on `0x00 || |context| || context || signed_hash` (pure SLH-DSA with a context).
fn verify_signer<Value: IValue>(
    context: &mut Context<Value>,
    signer: &SignerWitness,
    account: &[Word],
    authorization_context: &[u8],
    signed_hash: &HashValue<Var>,
) {
    let public_key = guess_bytes(context, &signer.public_key);
    let scheme_tag = SignatureScheme::SlhBlake2s128s.encode();
    let address_preimage = [
        constant_bytes(&domain_prefix(ADDRESS_TAG)),
        constant_bytes(&scheme_tag),
        public_key.clone(),
    ]
    .concat();
    let address = hash_bytes(context, &address_preimage);
    assert_equal_words(context, &address.0, account);
    let key = key_words(context, &public_key);
    let signature = guess_words(context, &signer.signature_words);
    let context_len =
        u8::try_from(authorization_context.len()).expect("both contexts are under 256 bytes");
    let message: Vec<Byte> = [
        constant_bytes(&[0, context_len]),
        constant_bytes(authorization_context),
        digest_bytes(context, signed_hash),
    ]
    .concat();
    verify_signature(context, &key, &signature, &message);
}

#[cfg(test)]
#[path = "batch_circuit_test.rs"]
mod batch_circuit_test;
