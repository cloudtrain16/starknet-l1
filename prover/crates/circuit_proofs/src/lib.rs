//! The circuit proof system: batch proofs from the stwo circuit prover.
//!
//! The batch circuit is a placeholder: its only public output is the batch hash of the batch
//! output's bytes, and it checks nothing of the batch statement (Section 3.3). The batch prover
//! checks that statement natively before proving, so an honest aggregator never proves a false
//! one; the proof itself is only as meaningful as the batch program it stands in for. See the
//! `batch_circuit` module.
//!
//! - `batch_circuit`: the batch circuit and its parameters.
//! - `batch_prover`: [`CircuitBatchProver`], the aggregator's batch prover.
//! - `proof_system`: [`CircuitProofSystem`], which verifies batch proofs.
//! - `stwo_backend`: the only module that calls the proving repo's prover and verifier.

mod batch_circuit;
mod batch_prover;
mod proof_system;
mod stwo_backend;

pub use batch_circuit::{
    BATCH_CIRCUIT_PROGRAM_TAG, BATCH_FRI_CONFIG, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program,
};
pub use batch_prover::CircuitBatchProver;
pub use proof_system::{CircuitProofSystem, circuit_allowed_programs, verify_batch_proof};
