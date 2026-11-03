//! The batch circuit.
//!
//! Its witness is the batch output's canonical encoding, byte by byte, the salt that opens the fee
//! note, and one transaction proof per transaction. It proves:
//!
//! 1. its public output is the batch hash of those bytes;
//! 2. every transaction proof is a valid proof of the transaction circuit whose output is the
//!    transaction hash of the batch's aggregator and that transaction's bytes;
//! 3. the fee note's owner commitment, read from those bytes, opens to the batch's aggregator.
//!
//! Every hash is computed in the circuit from the same range-checked bytes, so the transactions
//! whose proofs are verified are exactly the transactions of the batch output, and the aggregator
//! the fee note opens to is the batch's own. The circuit's shape depends on the batch layout: the
//! encoded length and where each transaction starts and ends. A verifier reads the layout from the
//! batch output it holds.
//!
//! The proof is not zero-knowledge, so it can reveal the fee-note salt. The seeded namer's notes are
//! placeholders that nothing here spends.

use std::ops::Range;

use aggregator::{FEE_NOTE_OWNER_TAG, MIN_BATCH_OUTPUT_BYTES};
use circuit_common::N_RESERVED;
use circuit_multiverifier::verify::{CircuitVerifierInput, verify_child};
use circuits::blake::{HashValue, blake2s_u32s};
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::{IValue, NoValue, qm31_from_u32s};
use circuits::ops::{Constant, Guess, add, eq, mul};
use circuits::wrappers::{U16Wrapper, U32Wrapper};
use circuits_stark_verifier::proof::{Proof, empty_proof};
use ledger_core::hash::domain_prefix;
use ledger_core::output::{BATCH_HASH_TAG, BATCH_OUTPUT_HEADER_BYTES, TX_HASH_TAG};
use ledger_core::{BatchOutput, DomainTag, Encode, LedgerHash, LedgerHasher, ProgramId, TxHash};
use stwo::core::fields::qm31::QM31;
use stwo::core::fri::FriConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;

use crate::stwo_backend::{PreparedCircuit, prepare};
use crate::tx_circuit::tx_circuit_key;

/// Domain tag of the batch circuit's program identity.
pub const BATCH_CIRCUIT_PROGRAM_TAG: DomainTag = DomainTag::new("SNPQ/BATCH-CIRCUIT-PROGRAM/v1");

/// Longest batch output the batch circuit proves, in encoded bytes. It bounds the work of both
/// the prover and a verifier, which rebuilds the circuit for the batch it checks. An aggregator
/// proving with this crate sets `max_batch_output_bytes` to at most this, which is allowed
/// because it is at least [`MIN_BATCH_OUTPUT_BYTES`].
pub const MAX_PROVABLE_OUTPUT_BYTES: usize = 256 * 1024;
const _: () = assert!(MAX_PROVABLE_OUTPUT_BYTES >= MIN_BATCH_OUTPUT_BYTES);

/// Most transactions the batch circuit proves at once. Each verifies a transaction proof inside
/// the circuit, about 400,000 rows of BLAKE2s gates: 2 transactions fit a 2^20-row trace, 16 need
/// 2^23 rows and roughly 30 GB of memory to prove. It also bounds a verifier's work.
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

/// Bytes per message word of the in-circuit BLAKE2s.
const WORD_BYTES: usize = 4;

/// Where the aggregator address sits in a batch output's encoding.
pub(crate) const AGGREGATOR_BYTES: Range<usize> = 0..32;

/// Where the fee note's owner commitment sits: after the aggregator and the note's cell.
pub(crate) const OWNER_COMMITMENT_BYTES: Range<usize> = 64..96;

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
            let end = start + body.encode().len();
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

/// The batch circuit for `layout`, with every wire's value: what the prover proves. `tx_proofs`
/// and `tx_hashes` are in batch order.
pub(crate) fn circuit_with_witness(
    layout: BatchLayout,
    salt: [u8; 32],
    tx_proofs: Vec<Proof<QM31>>,
    tx_hashes: &[TxHash],
) -> PreparedCircuit<QM31> {
    assert_eq!(
        tx_proofs.len(),
        tx_hashes.len(),
        "one proof per transaction"
    );
    let key = tx_circuit_key();
    let tx_proofs = tx_proofs
        .into_iter()
        .zip(tx_hashes)
        .map(|(proof, tx_hash)| CircuitVerifierInput {
            proof,
            preprocessed_root: HashValue::from(key.preprocessed_root),
            output_digest: HashValue::from(Blake2sHash(*tx_hash.as_bytes())),
        })
        .collect();
    let inputs = BatchCircuitInputs {
        encoded_output: layout.encoded_output,
        tx_ranges: layout.tx_ranges,
        salt,
        tx_proofs,
    };
    prepare(build(inputs), BATCH_FRI_CONFIG)
}

/// The batch circuit for `layout`, without values: what a verifier rebuilds. Its gates and wiring
/// are those of [`circuit_with_witness`] for every batch with this layout.
pub(crate) fn circuit_shape(layout: &BatchLayout) -> PreparedCircuit<NoValue> {
    let key = tx_circuit_key();
    let tx_proofs = layout
        .tx_ranges
        .iter()
        .map(|_| CircuitVerifierInput {
            proof: empty_proof(&key.shared_config.proof_config),
            preprocessed_root: HashValue::no_value(),
            output_digest: HashValue::no_value(),
        })
        .collect();
    let inputs = BatchCircuitInputs {
        encoded_output: vec![0; layout.encoded_output.len()],
        tx_ranges: layout.tx_ranges.clone(),
        salt: [0; 32],
        tx_proofs,
    };
    prepare(build(inputs), BATCH_FRI_CONFIG)
}

/// What the batch circuit is built from. A verifier passes zero bytes and empty proofs: only their
/// lengths shape the circuit.
struct BatchCircuitInputs<Value: IValue> {
    encoded_output: Vec<u8>,
    tx_ranges: Vec<Range<usize>>,
    salt: [u8; 32],
    tx_proofs: Vec<CircuitVerifierInput<Value>>,
}

fn build<Value: IValue>(inputs: BatchCircuitInputs<Value>) -> FinalizedContext<Value> {
    let key = tx_circuit_key();
    let mut context = Context::<Value>::new(N_RESERVED);
    let output_bytes = guess_bytes(&mut context, &inputs.encoded_output);

    let batch_preimage = [
        constant_bytes(&domain_prefix(BATCH_HASH_TAG)),
        output_bytes.clone(),
    ]
    .concat();
    let batch_hash = hash_bytes(&mut context, &batch_preimage);

    let tx_prefix = constant_bytes(&domain_prefix(TX_HASH_TAG));
    let tx_circuit_hash = HashValue::<QM31>::from(key.circuit_hash).constant(&mut context);
    assert_eq!(
        inputs.tx_ranges.len(),
        inputs.tx_proofs.len(),
        "one proof per transaction"
    );
    for (tx_range, tx_proof) in inputs.tx_ranges.into_iter().zip(inputs.tx_proofs) {
        let tx_preimage = [
            tx_prefix.as_slice(),
            &output_bytes[AGGREGATOR_BYTES],
            &output_bytes[tx_range],
        ]
        .concat();
        let tx_hash = hash_bytes(&mut context, &tx_preimage);
        let (circuit_hash, output_digest) =
            verify_child(&mut context, tx_proof, &key.shared_config);
        assert_equal_words(&mut context, &output_digest.0, &tx_hash.0);
        assert_equal_words(&mut context, &circuit_hash.0, &tx_circuit_hash.0);
    }

    let salt = guess_bytes(&mut context, &inputs.salt);
    open_fee_note(&mut context, &output_bytes, &salt);

    let digest_words: Vec<Var> = batch_hash.0.iter().map(|word| *word.raw()).collect();
    context.set_outputs(&digest_words);
    context.finalize(false)
}

/// A byte of a hash preimage: a constant, or a wire whose value is range-checked to `0..256`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Byte {
    Constant(u8),
    Wire(Var),
}

/// `bytes` as constants.
pub(crate) fn constant_bytes(bytes: &[u8]) -> Vec<Byte> {
    bytes.iter().copied().map(Byte::Constant).collect()
}

/// Guesses each of `bytes` as a wire range-checked to `0..256`. The byte and 255 minus the byte
/// are each guessed as a 16-bit value, and their sum is constrained to 255: a byte of 256 or more
/// would need a complement past `2^16`, which the 16-bit check rejects.
pub(crate) fn guess_bytes<Value: IValue>(context: &mut Context<Value>, bytes: &[u8]) -> Vec<Byte> {
    let max_byte = context.constant(qm31_from_u32s(255, 0, 0, 0));
    bytes
        .iter()
        .map(|byte| {
            let value = guess_u16(context, u32::from(*byte));
            let complement = guess_u16(context, 255 - u32::from(*byte));
            let sum = add(context, value, complement);
            eq(context, sum, max_byte);
            Byte::Wire(value)
        })
        .collect()
}

fn guess_u16<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    let value = U16Wrapper::new_unsafe(Value::from_qm31(qm31_from_u32s(value, 0, 0, 0)));
    *value.guess(context).raw()
}

/// Packs `bytes` into little-endian 32-bit words, the last zero-padded, each in the in-circuit
/// BLAKE2s word form `(low_u16, high_u16, 0, 0)`.
pub(crate) fn words<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[Byte],
) -> Vec<U32Wrapper<Var>> {
    bytes
        .chunks(WORD_BYTES)
        .map(|chunk| {
            let mut word = [Byte::Constant(0); WORD_BYTES];
            word[..chunk.len()].copy_from_slice(chunk);
            word_from_bytes(context, word)
        })
        .collect()
}

fn word_from_bytes<Value: IValue>(
    context: &mut Context<Value>,
    [byte_0, byte_1, byte_2, byte_3]: [Byte; WORD_BYTES],
) -> U32Wrapper<Var> {
    if let [
        Byte::Constant(value_0),
        Byte::Constant(value_1),
        Byte::Constant(value_2),
        Byte::Constant(value_3),
    ] = [byte_0, byte_1, byte_2, byte_3]
    {
        let word = u32::from_le_bytes([value_0, value_1, value_2, value_3]);
        return U32Wrapper::new_unsafe(context.constant(*QM31::pack_u32(word).raw()));
    }
    let low = limb(context, byte_0, byte_1);
    let high = limb(context, byte_2, byte_3);
    let i = context.constant(qm31_from_u32s(0, 1, 0, 0));
    let high_part = mul(context, high, i);
    U32Wrapper::new_unsafe(add(context, low, high_part))
}

/// The 16-bit limb `low + 256 * high`.
fn limb<Value: IValue>(context: &mut Context<Value>, low: Byte, high: Byte) -> Var {
    if let (Byte::Constant(low), Byte::Constant(high)) = (low, high) {
        let value = u32::from(low) + 256 * u32::from(high);
        return context.constant(qm31_from_u32s(value, 0, 0, 0));
    }
    let low = wire(context, low);
    let high = wire(context, high);
    let base = context.constant(qm31_from_u32s(256, 0, 0, 0));
    let high_part = mul(context, high, base);
    add(context, low, high_part)
}

fn wire<Value: IValue>(context: &mut Context<Value>, byte: Byte) -> Var {
    match byte {
        Byte::Wire(var) => var,
        Byte::Constant(value) => context.constant(qm31_from_u32s(u32::from(value), 0, 0, 0)),
    }
}

/// The in-circuit BLAKE2s of `bytes`.
pub(crate) fn hash_bytes<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[Byte],
) -> HashValue<Var> {
    let message_words = words(context, bytes);
    blake2s_u32s(context, message_words, bytes.len())
}

/// Constrains the owner commitment in `output_bytes` to be the seeded namer's commitment of the
/// aggregator in `output_bytes` with `salt`: the ledger hash under `FEE_NOTE_OWNER_TAG` of
/// the aggregator followed by the salt.
pub(crate) fn open_fee_note<Value: IValue>(
    context: &mut Context<Value>,
    output_bytes: &[Byte],
    salt: &[Byte],
) {
    let preimage = [
        constant_bytes(&domain_prefix(FEE_NOTE_OWNER_TAG)).as_slice(),
        &output_bytes[AGGREGATOR_BYTES],
        salt,
    ]
    .concat();
    let commitment = hash_bytes(context, &preimage);
    let committed = words(context, &output_bytes[OWNER_COMMITMENT_BYTES]);
    assert_equal_words(context, &commitment.0, &committed);
}

fn assert_equal_words<Value: IValue>(
    context: &mut Context<Value>,
    left: &[U32Wrapper<Var>],
    right: &[U32Wrapper<Var>],
) {
    assert_eq!(left.len(), right.len(), "words compared pairwise");
    for (left_word, right_word) in left.iter().zip(right) {
        eq(context, *left_word.raw(), *right_word.raw());
    }
}

#[cfg(test)]
#[path = "batch_circuit_test.rs"]
mod batch_circuit_test;
