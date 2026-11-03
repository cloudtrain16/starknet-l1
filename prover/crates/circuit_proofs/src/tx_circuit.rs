//! The placeholder transaction circuit.
//!
//! Its only public output is a transaction hash, and it checks nothing about the transaction: no
//! authorization, no balances, no notes. It stands in for the real transaction program so that
//! transactions carry real circuit proofs of a fixed program, which the batch circuit can verify
//! recursively. Its shape does not depend on the transaction, so its circuit hash is a constant
//! and serves as its program identity.

use core::fmt;
use std::sync::OnceLock;

use circuit_common::N_RESERVED;
use circuit_multiverifier::verify::{SharedConfig, shared_config};
use circuit_prover::circuit_hash::circuit_hash_and_preprocessed_root;
use circuit_serialize::deserialize::deserialize_proof_with_config;
use circuits::blake::HashValue;
use circuits::context::{Context, FinalizedContext, Var};
use circuits::ivalue::{IValue, NoValue};
use circuits::ops::Guess;
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use circuits_stark_verifier::proof::Proof;
use ledger_core::ProofError;
use ledger_core::{
    Digest, MAX_PROOF_BYTES, ProgramId, ProofBytes, ProofEnvelope, ProofSystemId, TxHash,
};
use stwo::core::fields::qm31::QM31;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::stwo_backend::{PreparedCircuit, prepare, prove_and_serialize, verify_serialized};

/// FRI config of transaction proofs: 96 bits of security, from 27 bits of grinding plus 23
/// queries at a blowup factor of 8. The high blowup makes proving slower and verifying cheaper,
/// which is the right trade for a proof that is verified again inside the batch circuit.
pub const TX_FRI_CONFIG: FriConfig = FriConfig {
    pow_bits: 27,
    log_blowup_factor: 3,
    log_last_layer_degree_bound: 0,
    n_queries: 23,
    fold_step: 4,
};

/// What it takes to verify transaction proofs, natively or inside the batch circuit, computed
/// once: the transaction circuit's layout, its commitment-scheme config, its preprocessed root,
/// its circuit hash, and the config the in-circuit verifier takes.
pub(crate) struct TxCircuitKey {
    pub preprocessed_column_log_sizes: OrderedHashMap<PreProcessedColumnId, u32>,
    pub pcs_config: PcsConfig,
    pub preprocessed_root: Blake2sHash,
    pub circuit_hash: Blake2sHash,
    pub shared_config: SharedConfig,
}

/// The transaction circuit's key. The first call builds the circuit and commits to its
/// preprocessed trace, which takes about a second.
pub(crate) fn tx_circuit_key() -> &'static TxCircuitKey {
    static KEY: OnceLock<TxCircuitKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let shape = tx_circuit_shape();
        let (circuit_hash, preprocessed_root) = circuit_hash_and_preprocessed_root(
            &shape.preprocessed,
            TX_FRI_CONFIG.log_blowup_factor,
        );
        let preprocessed_column_log_sizes = shape.preprocessed.preprocessed_trace.log_sizes();
        TxCircuitKey {
            shared_config: shared_config(preprocessed_column_log_sizes.clone(), shape.pcs_config),
            preprocessed_column_log_sizes,
            pcs_config: shape.pcs_config,
            preprocessed_root,
            circuit_hash,
        }
    })
}

/// The program identity of transaction proofs: the transaction circuit's circuit hash.
pub fn tx_circuit_program() -> ProgramId {
    ProgramId(Digest(tx_circuit_key().circuit_hash.0))
}

/// A proof of the transaction circuit with public output `tx_hash`. It takes seconds.
///
/// # Errors
///
/// [`TxProofSizeError`] if the proof is over [`MAX_PROOF_BYTES`]. Transaction proofs are about
/// 173 KB, but their size depends on the proving stack's revision, so it is checked rather than
/// assumed.
pub fn prove_tx(tx_hash: &TxHash) -> Result<ProofEnvelope, TxProofSizeError> {
    let proof_bytes = prove_and_serialize(&tx_circuit_with_witness(tx_hash))
        .expect("the transaction circuit has one fixed size and holds for its own witness");
    tx_proof_envelope(proof_bytes)
}

/// A transaction proof too long for a [`ProofEnvelope`]: over [`MAX_PROOF_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxProofSizeError {
    /// The proof's length, in bytes.
    pub proof_bytes: usize,
}

impl fmt::Display for TxProofSizeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "transaction proof is {} bytes, over the {MAX_PROOF_BYTES}-byte proof cap",
            self.proof_bytes
        )
    }
}

impl std::error::Error for TxProofSizeError {}

/// The envelope of a transaction circuit proof, or [`TxProofSizeError`] if `proof_bytes` is over
/// the proof cap.
pub(crate) fn tx_proof_envelope(proof_bytes: Vec<u8>) -> Result<ProofEnvelope, TxProofSizeError> {
    let num_proof_bytes = proof_bytes.len();
    Ok(ProofEnvelope {
        system: ProofSystemId::StwoCircuit,
        program: tx_circuit_program(),
        bytes: ProofBytes::new(proof_bytes).map_err(|_| TxProofSizeError {
            proof_bytes: num_proof_bytes,
        })?,
    })
}

/// Verifies the bytes of a transaction circuit proof against `tx_hash`.
///
/// # Errors
///
/// [`ProofError::Malformed`] if `proof_bytes` is not exactly one transaction circuit proof, and
/// [`ProofError::StatementMismatch`] if the circuit verifier rejects it, which includes a proof
/// of another transaction.
pub fn verify_tx_proof(proof_bytes: &[u8], tx_hash: &TxHash) -> Result<(), ProofError> {
    let key = tx_circuit_key();
    verify_serialized(
        proof_bytes,
        &key.preprocessed_column_log_sizes,
        key.pcs_config,
        || key.preprocessed_root,
        &tx_hash.0,
    )
}

/// The circuit proof in `proof`, if it is exactly one transaction circuit proof from the
/// transaction program. It is not verified here: the batch circuit verifies it.
pub(crate) fn parse_tx_proof(proof: &ProofEnvelope) -> Option<Proof<QM31>> {
    if proof.system != ProofSystemId::StwoCircuit || proof.program != tx_circuit_program() {
        return None;
    }
    let mut remaining = proof.bytes.as_slice();
    let parsed =
        deserialize_proof_with_config(&mut remaining, &tx_circuit_key().shared_config.proof_config)
            .ok()?;
    remaining.is_empty().then_some(parsed)
}

/// The transaction circuit with `tx_hash` as its witness.
pub(crate) fn tx_circuit_with_witness(tx_hash: &TxHash) -> PreparedCircuit<QM31> {
    prepare(
        build(HashValue::from(Blake2sHash(*tx_hash.as_bytes()))),
        TX_FRI_CONFIG,
    )
}

/// The transaction circuit without values. Its gates and wiring are those of
/// [`tx_circuit_with_witness`] for every transaction.
pub(crate) fn tx_circuit_shape() -> PreparedCircuit<NoValue> {
    prepare(build(HashValue::no_value()), TX_FRI_CONFIG)
}

/// Guesses the eight words of the transaction hash, each range-checked as a `u32`, and outputs
/// them.
fn build<Value: IValue>(tx_hash: HashValue<Value>) -> FinalizedContext<Value> {
    let mut context = Context::<Value>::new(N_RESERVED);
    let words = tx_hash.guess(&mut context);
    let outputs: Vec<Var> = words.iter().map(|word| *word.raw()).collect();
    context.set_outputs(&outputs);
    context.finalize(false)
}

#[cfg(test)]
#[path = "tx_circuit_test.rs"]
mod tx_circuit_test;
