//! Test doubles for StarknetPQ. None of them is sound: a mock proof is a hash anyone can compute.
//! Only tests depend on this crate, and CI checks that the `pq-aggregator` binary does not link
//! it.
//!
//! - [`BindingMock`] and the mock batch program: a proof system whose proofs bind to exactly one
//!   batch, so every rejection path is testable.
//! - [`MockBatchProver`] and [`MockProducer`]: the aggregator's prover and network, backed by the
//!   binding mock.
//! - The `with_*` helpers: transactions whose authorization is broken in exactly one way.

mod batch_prover;
mod binding_mock;
mod corrupt;
mod producer;

pub use batch_prover::MockBatchProver;
pub use binding_mock::{
    BindingMock, MOCK_BATCH_PROOF_TAG, MOCK_PROGRAM_TAG, mock_allowed_programs, mock_batch_program,
    mock_batch_proof,
};
pub use corrupt::{with_authorization_of, with_malformed_signature, with_tampered_signature};
pub use producer::MockProducer;
