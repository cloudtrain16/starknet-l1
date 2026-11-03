//! The real proof system: transaction and batch proofs from the stwo circuit prover.
//!
//! A batch proof attests that every transaction proof in the batch is a valid proof of the
//! transaction circuit for that transaction, verified recursively inside the batch circuit, and
//! that the batch's fee note opens to the batch's aggregator. Its only public output is the batch
//! hash. See the `batch_circuit` module for how the circuit ties the hashes to the batch's bytes.
//!
//! The transaction circuit (see [`prove_tx`]) is a placeholder: its only output is the
//! transaction hash and it checks nothing else, so the batch proof is only as meaningful as the
//! transaction program it stands in for.
//!
//! - `tx_circuit`: the placeholder transaction circuit, its prover and its verifier.
//! - `batch_circuit`: the batch circuit and its parameters.
//! - `batch_prover`: [`CircuitBatchProver`], the aggregator's batch prover.
//! - `proof_system`: [`CircuitProofSystem`], which verifies both kinds of proof.
//! - `stwo_backend`: the only module that calls the proving repo's prover and verifier.

mod batch_circuit;
mod batch_prover;
mod proof_system;
mod stwo_backend;
mod tx_circuit;

pub use batch_circuit::{
    BATCH_CIRCUIT_PROGRAM_TAG, BATCH_FRI_CONFIG, MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES,
    batch_circuit_program,
};
pub use batch_prover::CircuitBatchProver;
pub use proof_system::{CircuitProofSystem, circuit_allowed_programs, verify_batch_proof};
pub use tx_circuit::{
    TX_FRI_CONFIG, TxProofSizeError, prove_tx, tx_circuit_program, verify_tx_proof,
};
