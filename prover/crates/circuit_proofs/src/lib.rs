//! The circuit proof system: batch proofs from the stwo circuit prover.
//!
//! A batch proof attests, in the batch circuit, that every transaction of the batch output is
//! authorized by its sender with an SLH-BLAKE2s-128s signature, verified inside the circuit, that
//! no two transactions share a sender, and that the aggregator authorized the batch; its only
//! public output is the batch hash. The senders' nonces and balances at the anchor are checked
//! natively by the batch prover but not yet proven. See the `batch_circuit` module.
//!
//! - `byte_wires`: byte, word and bit gadgets.
//! - `slh_circuit`: SLH-BLAKE2s-128s verification in the circuit.
//! - `batch_circuit`: the batch circuit and its parameters.
//! - `batch_prover`: [`CircuitBatchProver`], the aggregator's batch prover.
//! - `proof_system`: [`CircuitProofSystem`], which verifies batch proofs.
//! - `stwo_backend`: the only module that calls the proving repo's prover and verifier.

mod batch_circuit;
mod batch_prover;
mod byte_wires;
mod proof_system;
mod slh_circuit;
mod stwo_backend;

pub use batch_circuit::{
    BATCH_CIRCUIT_PROGRAM_TAG, BATCH_FRI_CONFIG, MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES,
    batch_circuit_program,
};
pub use batch_prover::CircuitBatchProver;
pub use proof_system::{CircuitProofSystem, circuit_allowed_programs, verify_batch_proof};
