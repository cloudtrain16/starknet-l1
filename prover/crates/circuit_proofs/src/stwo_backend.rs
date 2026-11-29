//! The steps every circuit in this crate shares: padding a finalized circuit to its tree's target
//! sizes, proving it, folding two proofs in the multiverifier, and verifying a serialized proof.
//! The only module that calls the proving repo's prover, verifier and multiverifier.

use circuit_common::finalize::{ComponentSizes, pad_to_targets};
use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_multiverifier::verify::{
    CircuitVerifierInput, SharedConfig, build_multiverifier_circuit,
    build_multiverifier_context_from_shared_config,
};
use circuit_prover::circuit_hash::circuit_hash_and_preprocessed_root;
use circuit_prover::prover::{
    BaseColumnPool, SimdBackend, prepare_circuit_proof_for_circuit_verifier,
    prove_circuit_assignment,
};
use circuit_serialize::deserialize::deserialize_proof_with_config;
use circuit_serialize::serialize::CircuitSerialize;
use circuit_verifier::statement::circuit_verifier_proof_config;
use circuit_verifier::verify::{CircuitConfig, CircuitPublicData, verify_circuit};
use circuits::blake::HashValue;
use circuits::context::FinalizedContext;
use circuits::ivalue::{IValue, NoValue};
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use circuits_stark_verifier::proof::Proof;
use ledger_core::Digest;
use stwo::core::fields::qm31::QM31;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::prover::ProvingError;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

/// A proof of one node of a tree, in the form a fold verifies it: the proof, its circuit's
/// preprocessed root, and its public output.
#[derive(Clone)]
pub(crate) struct ProvenNode {
    pub proof: Proof<QM31>,
    pub preprocessed_root: Blake2sHash,
    pub output_digest: HashValue<QM31>,
}

/// Pads `context` to `target_sizes` and builds its preprocessed trace.
pub(crate) fn pad_and_preprocess<Value: IValue>(
    mut context: FinalizedContext<Value>,
    target_sizes: &ComponentSizes,
) -> PreprocessedCircuit {
    pad_to_targets(&mut context, target_sizes);
    PreprocessedCircuit::preprocess_circuit(&mut context)
}

/// The circuit hash and the preprocessed root of `preprocessed`, proven at `log_blowup_factor`.
pub(crate) fn circuit_hash_and_root(
    preprocessed: &PreprocessedCircuit,
    log_blowup_factor: u32,
) -> (Blake2sHash, Blake2sHash) {
    circuit_hash_and_preprocessed_root(preprocessed, log_blowup_factor)
}

/// Pads `context`, whose wires all hold values, to `target_sizes` and proves it against
/// `preprocessed`, its circuit's preprocessed trace at those sizes, whose root is
/// `preprocessed_root`.
pub(crate) fn prove_padded(
    mut context: FinalizedContext<QM31>,
    target_sizes: &ComponentSizes,
    preprocessed: &PreprocessedCircuit,
    preprocessed_root: Blake2sHash,
    base_column_pool: &BaseColumnPool<SimdBackend>,
    pcs_config: PcsConfig,
) -> Result<ProvenNode, ProvingError> {
    pad_to_targets(&mut context, target_sizes);
    let circuit_proof =
        prove_circuit_assignment(context.values(), preprocessed, base_column_pool, pcs_config)?;
    let (proof, public_data) = prepare_circuit_proof_for_circuit_verifier(circuit_proof);
    Ok(ProvenNode {
        proof,
        preprocessed_root,
        output_digest: public_data.output_digest,
    })
}

/// The fold circuit without values: a multiverifier that verifies two proofs of circuits with
/// `shared_config`'s layout.
pub(crate) fn fold_shape(shared_config: &SharedConfig) -> FinalizedContext<NoValue> {
    build_multiverifier_context_from_shared_config(shared_config)
}

/// The fold circuit that verifies `left` and then `right`, with every wire's value.
pub(crate) fn fold_with_witness(
    left: &ProvenNode,
    right: &ProvenNode,
    shared_config: &SharedConfig,
) -> FinalizedContext<QM31> {
    let input = |node: &ProvenNode| CircuitVerifierInput {
        proof: node.proof.clone(),
        preprocessed_root: HashValue::from(node.preprocessed_root),
        output_digest: node.output_digest.clone(),
    };
    build_multiverifier_circuit(vec![input(left), input(right)], shared_config)
}

/// `proof`'s bytes in the circuit verifier's format.
pub(crate) fn serialize_proof(proof: &Proof<QM31>) -> Vec<u8> {
    let mut proof_bytes = Vec::new();
    proof.serialize(&mut proof_bytes);
    proof_bytes
}

/// Why the circuit verifier did not accept serialized proof bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackendError {
    /// The bytes are not exactly one proof in the circuit's layout.
    Malformed,
    /// The bytes are a proof in the circuit's layout that the circuit verifier rejects.
    Rejected,
}

/// `proof_bytes` as exactly one proof of the circuit with `preprocessed_column_log_sizes`,
/// proven under `pcs_config`. Nothing is verified.
pub(crate) fn deserialize_proof(
    proof_bytes: &[u8],
    preprocessed_column_log_sizes: &OrderedHashMap<PreProcessedColumnId, u32>,
    pcs_config: PcsConfig,
) -> Result<Proof<QM31>, BackendError> {
    let proof_config = circuit_verifier_proof_config(preprocessed_column_log_sizes, &pcs_config);
    let mut remaining = proof_bytes;
    let proof = deserialize_proof_with_config(&mut remaining, &proof_config)
        .map_err(|_| BackendError::Malformed)?;
    if !remaining.is_empty() {
        return Err(BackendError::Malformed);
    }
    Ok(proof)
}

/// A node's public output as the fold reads it.
pub(crate) fn output_value(output_digest: &Digest) -> HashValue<QM31> {
    HashValue::from(Blake2sHash(*output_digest.as_bytes()))
}

/// Verifies `proof_bytes` as one proof of the circuit with `preprocessed_column_log_sizes`,
/// proven under `pcs_config`, whose preprocessed trace commits to `preprocessed_root` and whose
/// public output is `output_digest`.
pub(crate) fn verify_serialized(
    proof_bytes: &[u8],
    preprocessed_column_log_sizes: &OrderedHashMap<PreProcessedColumnId, u32>,
    pcs_config: PcsConfig,
    preprocessed_root: Blake2sHash,
    output_digest: &Digest,
) -> Result<(), BackendError> {
    let proof = deserialize_proof(proof_bytes, preprocessed_column_log_sizes, pcs_config)?;
    verify_circuit(
        CircuitConfig {
            config: pcs_config,
            preprocessed_column_log_sizes: preprocessed_column_log_sizes.clone(),
        },
        HashValue::from(preprocessed_root),
        proof,
        CircuitPublicData {
            output_digest: HashValue::from(Blake2sHash(*output_digest.as_bytes())),
        },
    )
    .map(|_verified_circuit| ())
    .map_err(|_| BackendError::Rejected)
}
