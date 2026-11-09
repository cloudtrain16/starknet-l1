//! The batch circuit: a placeholder.
//!
//! Its witness is the batch output's canonical encoding, byte by byte, and its only public output
//! is the batch hash of those bytes. It proves nothing of the batch statement (Section 3.3): not
//! the transactions' authorizations, not the senders' nonces and balances at the anchor, not that
//! the senders are distinct, and not the aggregator's authorization. It stands in for the real
//! batch program so that batches carry real stwo proofs that producers verify with the circuit
//! verifier. [`CircuitBatchProver`](crate::CircuitBatchProver) checks the statement natively
//! before proving, so an honest aggregator never proves a false one, but a proof tells its
//! verifier nothing beyond the batch hash. Verifying ML-DSA signatures and inclusion proofs in the
//! circuit is the work this placeholder leaves.
//!
//! The circuit's shape depends only on the encoded length, which a verifier reads from the batch
//! output it holds.

use aggregator::MIN_BATCH_OUTPUT_BYTES;
use circuit_common::N_RESERVED;
use circuits::blake::{HashValue, blake2s_u32s};
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::{IValue, NoValue, qm31_from_u32s};
use circuits::ops::{Guess, add, eq, mul};
use circuits::wrappers::{U16Wrapper, U32Wrapper};
use ledger_core::hash::domain_prefix;
use ledger_core::output::BATCH_HASH_TAG;
use ledger_core::{DomainTag, LedgerHash, LedgerHasher, ProgramId};
use stwo::core::fields::qm31::QM31;
use stwo::core::fri::FriConfig;

use crate::stwo_backend::{PreparedCircuit, prepare};

/// Domain tag of the batch circuit's program identity.
pub const BATCH_CIRCUIT_PROGRAM_TAG: DomainTag = DomainTag::new("SNPQ/BATCH-CIRCUIT-PROGRAM/v1");

/// Longest batch output the batch circuit proves, in encoded bytes. It bounds the work of both
/// the prover and a verifier, which rebuilds the circuit for the batch it checks. An aggregator
/// proving with this crate sets `max_batch_output_bytes` to at most this, which is allowed
/// because it is at least [`MIN_BATCH_OUTPUT_BYTES`].
pub const MAX_PROVABLE_OUTPUT_BYTES: usize = 256 * 1024;
const _: () = assert!(MAX_PROVABLE_OUTPUT_BYTES >= MIN_BATCH_OUTPUT_BYTES);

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

/// The batch circuit over `encoded_output`, a batch output's canonical encoding, with every
/// wire's value: what the prover proves.
pub(crate) fn circuit_with_witness(encoded_output: &[u8]) -> PreparedCircuit<QM31> {
    prepare(build::<QM31>(encoded_output), BATCH_FRI_CONFIG)
}

/// The batch circuit for an encoding of `num_output_bytes` bytes, without values: what a verifier
/// rebuilds. Its gates and wiring are those of [`circuit_with_witness`] for every encoding of that
/// length.
pub(crate) fn circuit_shape(num_output_bytes: usize) -> PreparedCircuit<NoValue> {
    prepare(
        build::<NoValue>(&vec![0; num_output_bytes]),
        BATCH_FRI_CONFIG,
    )
}

/// Guesses `encoded_output` byte by byte, hashes the batch tag's framing and those bytes, and
/// outputs the digest. With `NoValue`, only the length of `encoded_output` matters.
fn build<Value: IValue>(encoded_output: &[u8]) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let output_bytes = guess_bytes(&mut context, encoded_output);
    let batch_preimage = [constant_bytes(&domain_prefix(BATCH_HASH_TAG)), output_bytes].concat();
    let batch_hash = hash_bytes(&mut context, &batch_preimage);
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

#[cfg(test)]
#[path = "batch_circuit_test.rs"]
mod batch_circuit_test;
