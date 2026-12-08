//! The steps every circuit in this crate shares: padding a finalized circuit to its tree's target
//! sizes, committing to it once (every proof of it borrows the commitment), proving it, folding
//! two proofs in the multiverifier, and reading a serialized proof. The only module that calls
//! the proving repo's prover and multiverifier.

use circuit_common::finalize::{ComponentSizes, pad_to_targets};
use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_multiverifier::verify::{
    CircuitVerifierInput, SharedConfig, build_multiverifier_circuit,
    build_multiverifier_context_from_shared_config,
};
use circuit_prover::circuit_hash::compute_circuit_hash;
use circuit_prover::prover::{
    BaseColumnPool, SimdBackend, prepare_circuit_proof_for_circuit_verifier,
    prove_circuit_with_precompute,
};
use circuit_serialize::deserialize::deserialize_proof_with_config;
use circuit_serialize::serialize::CircuitSerialize;
use circuit_verifier::statement::{
    all_circuit_components, circuit_component_log_sizes, circuit_verifier_proof_config,
};
use circuits::blake::HashValue;
use circuits::context::FinalizedContext;
use circuits::ivalue::{IValue, NoValue};
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use circuits_stark_verifier::proof::Proof;
use ledger_core::Digest;
use stwo::core::fields::qm31::QM31;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::MaybeOwned;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sM31MerkleChannel, Blake2sMerkleHasher};
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::{CommitmentTreeProver, ProvingError};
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

/// Log degree bound of the composition polynomial's pieces over the trace's, as the circuit
/// prover fixes it: the prover evaluates on a domain at least this much larger than the trace.
const COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND: u32 = 1;

/// The FFT twiddles for proving circuits of `trace_log_size` rows under `pcs_config`: those of
/// the largest domain the prover evaluates on. Every circuit of a tree has one trace size, so
/// one set serves every proof of the tree.
pub(crate) fn precompute_twiddles(
    trace_log_size: u32,
    pcs_config: &PcsConfig,
) -> TwiddleTree<SimdBackend> {
    let log_extension = pcs_config
        .fri_config
        .log_blowup_factor
        .max(COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND);
    let log_domain_size = trace_log_size
        .checked_add(log_extension)
        .expect("a trace's log size and a blowup's are far below u32::MAX");
    SimdBackend::precompute_twiddles(
        CanonicCoset::new(log_domain_size)
            .circle_domain()
            .half_coset,
    )
}

/// A padded circuit with the commitment to its preprocessed trace: what every proof of the
/// circuit opens first, and the same for all of them, so it is made once and each proof borrows
/// it. It holds the trace's low-degree extension and its Merkle tree.
pub(crate) struct CommittedCircuit {
    pub preprocessed: PreprocessedCircuit,
    preprocessed_tree: CommitmentTreeProver<SimdBackend, Blake2sM31MerkleChannel>,
    /// The Merkle root of `preprocessed_tree`.
    pub preprocessed_root: Blake2sHash,
    /// The hash that names the circuit to a fold: of its component sizes, the blowup and
    /// `preprocessed_root`.
    pub circuit_hash: Blake2sHash,
}

/// Commits to `preprocessed`'s trace as the circuit prover does at the start of a proof under
/// `pcs_config`, with `twiddles` from [`precompute_twiddles`] for the circuit's trace size.
pub(crate) fn commit_circuit(
    preprocessed: PreprocessedCircuit,
    twiddles: &TwiddleTree<SimdBackend>,
    base_column_pool: &BaseColumnPool<SimdBackend>,
    pcs_config: &PcsConfig,
) -> CommittedCircuit {
    let trace = preprocessed.preprocessed_trace.get_trace::<SimdBackend>();
    let polynomials = SimdBackend::interpolate_columns(trace, twiddles);
    // The prover opens coefficients, so the tree keeps them beside the evaluations.
    let store_polynomials_coefficients = true;
    let preprocessed_tree = CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(
        polynomials,
        pcs_config.fri_config.log_blowup_factor,
        twiddles,
        store_polynomials_coefficients,
        pcs_config.preprocessed_lifting_log_size,
        base_column_pool,
    );
    let preprocessed_root = preprocessed_tree.commitment.root();
    let component_log_sizes = circuit_component_log_sizes(
        &all_circuit_components::<QM31>(),
        &preprocessed.preprocessed_trace.log_sizes(),
    );
    let circuit_hash = compute_circuit_hash::<Blake2sMerkleHasher>(
        &component_log_sizes,
        pcs_config.fri_config.log_blowup_factor,
        preprocessed_root,
    );
    CommittedCircuit {
        preprocessed,
        preprocessed_tree,
        preprocessed_root,
        circuit_hash,
    }
}

/// Pads `context`, whose wires all hold values, to `target_sizes` and proves it against
/// `circuit`, its circuit committed at those sizes, with the `twiddles` the commitment was made
/// with.
pub(crate) fn prove_padded(
    mut context: FinalizedContext<QM31>,
    target_sizes: &ComponentSizes,
    circuit: &CommittedCircuit,
    twiddles: &TwiddleTree<SimdBackend>,
    base_column_pool: &BaseColumnPool<SimdBackend>,
    pcs_config: PcsConfig,
) -> Result<ProvenNode, ProvingError> {
    pad_to_targets(&mut context, target_sizes);
    let circuit_proof = prove_circuit_with_precompute::<Blake2sM31MerkleChannel>(
        base_column_pool,
        twiddles,
        &circuit.preprocessed,
        MaybeOwned::Borrowed(&circuit.preprocessed_tree),
        context.values(),
        pcs_config,
    )?;
    let (proof, public_data) = prepare_circuit_proof_for_circuit_verifier(circuit_proof);
    Ok(ProvenNode {
        proof,
        preprocessed_root: circuit.preprocessed_root,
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

/// The bytes are not exactly one proof in the circuit's layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MalformedProof;

/// `proof_bytes` as exactly one proof of the circuit with `preprocessed_column_log_sizes`,
/// proven under `pcs_config`. Nothing is verified.
pub(crate) fn deserialize_proof(
    proof_bytes: &[u8],
    preprocessed_column_log_sizes: &OrderedHashMap<PreProcessedColumnId, u32>,
    pcs_config: PcsConfig,
) -> Result<Proof<QM31>, MalformedProof> {
    let proof_config = circuit_verifier_proof_config(preprocessed_column_log_sizes, &pcs_config);
    let mut remaining = proof_bytes;
    let proof =
        deserialize_proof_with_config(&mut remaining, &proof_config).map_err(|_| MalformedProof)?;
    if !remaining.is_empty() {
        return Err(MalformedProof);
    }
    Ok(proof)
}

/// A node's public output as the fold reads it.
pub(crate) fn output_value(output_digest: &Digest) -> HashValue<QM31> {
    HashValue::from(Blake2sHash(*output_digest.as_bytes()))
}
