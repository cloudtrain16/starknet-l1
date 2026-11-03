//! The steps every circuit in this crate shares: preparing a finalized circuit, proving it, and
//! verifying a serialized proof of it.

use circuit_common::preprocessed::PreprocessedCircuit;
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
use circuits::ivalue::IValue;
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use ledger_core::Digest;
use ledger_core::ProofError;
use stwo::core::fields::qm31::QM31;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::prover::ProvingError;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

/// A circuit ready to prove or verify.
pub(crate) struct PreparedCircuit<Value: IValue> {
    /// The finalized and padded circuit, with every wire's value when `Value` is `QM31`.
    pub context: FinalizedContext<Value>,
    /// The circuit's fixed preprocessed trace.
    pub preprocessed: PreprocessedCircuit,
    /// The commitment-scheme config the circuit is proven and verified under.
    pub pcs_config: PcsConfig,
}

/// Pads `context`, builds its preprocessed trace, and sizes the commitment scheme for proving it
/// under `fri_config`.
pub(crate) fn prepare<Value: IValue>(
    mut context: FinalizedContext<Value>,
    fri_config: FriConfig,
) -> PreparedCircuit<Value> {
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut context);
    let pcs_config = PcsConfig::from_fri_and_trace_size(fri_config, preprocessed.trace_log_size());
    PreparedCircuit {
        context,
        preprocessed,
        pcs_config,
    }
}

/// Proves `circuit` and serializes the proof in the circuit verifier's format, or returns the
/// proving backend's error.
pub(crate) fn prove_and_serialize(
    circuit: &PreparedCircuit<QM31>,
) -> Result<Vec<u8>, ProvingError> {
    let circuit_proof = prove_circuit_assignment(
        circuit.context.values(),
        &circuit.preprocessed,
        &BaseColumnPool::<SimdBackend>::new(),
        circuit.pcs_config,
    )?;
    let (proof, _public_data) = prepare_circuit_proof_for_circuit_verifier(circuit_proof);
    let mut proof_bytes = Vec::new();
    proof.serialize(&mut proof_bytes);
    Ok(proof_bytes)
}

/// Verifies `proof_bytes` as one proof of the circuit with `preprocessed_column_log_sizes`,
/// proven under `pcs_config`, whose preprocessed trace commits to `preprocessed_root` and whose
/// public output is `output_digest`. `preprocessed_root` is called only after the cheap checks,
/// since computing it can be the expensive part.
///
/// # Errors
///
/// [`ProofError::Malformed`] if `proof_bytes` is not exactly one proof in that circuit's layout,
/// and [`ProofError::StatementMismatch`] if the circuit verifier rejects it.
pub(crate) fn verify_serialized(
    proof_bytes: &[u8],
    preprocessed_column_log_sizes: &OrderedHashMap<PreProcessedColumnId, u32>,
    pcs_config: PcsConfig,
    preprocessed_root: impl FnOnce() -> Blake2sHash,
    output_digest: &Digest,
) -> Result<(), ProofError> {
    let proof_config = circuit_verifier_proof_config(preprocessed_column_log_sizes, &pcs_config);
    let mut remaining = proof_bytes;
    let proof = deserialize_proof_with_config(&mut remaining, &proof_config)
        .map_err(|_| ProofError::Malformed)?;
    if !remaining.is_empty() {
        return Err(ProofError::Malformed);
    }
    verify_circuit(
        CircuitConfig {
            config: pcs_config,
            preprocessed_column_log_sizes: preprocessed_column_log_sizes.clone(),
        },
        HashValue::from(preprocessed_root()),
        proof,
        CircuitPublicData {
            output_digest: HashValue::from(Blake2sHash(*output_digest.as_bytes())),
        },
    )
    .map(|_verified_circuit| ())
    .map_err(|_| ProofError::StatementMismatch)
}
