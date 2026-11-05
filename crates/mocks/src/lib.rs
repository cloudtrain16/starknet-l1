//! Test doubles for StarknetPQ. None of them is sound: a mock proof is a hash anyone can compute.
//! Only tests depend on this crate, and CI checks that the `pq-aggregator` binary does not link
//! it.
//!
//! - [`BindingMock`], [`MockTxProver`] and the mock programs: a proof system whose proofs bind
//!   to exactly one statement, so every rejection path is testable.
//! - [`MockBatchProver`] and [`MockProducer`]: the aggregator's prover and network, backed by the
//!   binding mock.
//! - [`MockTransactions`]: whole fake transactions, with mock proofs, from a
//!   `fakes::FakeTxGenerator`.
//! - The `with_*` helpers: transactions broken in exactly one way.
//! - [`CountingProofSystem`]: the binding mock, counting transaction-proof verifications.

mod batch_prover;
mod binding_mock;
mod corrupt;
mod counting_proof_system;
mod producer;
mod transactions;

pub use batch_prover::MockBatchProver;
pub use binding_mock::{
    BindingMock, MOCK_BATCH_PROOF_TAG, MOCK_PROGRAM_TAG, MOCK_TX_PROOF_TAG, MockTxProver,
    mock_allowed_programs, mock_batch_program, mock_batch_proof, mock_tx_program,
};
pub use corrupt::{
    with_empty_fee_part, with_fee_agg, with_proof_of, with_repeated_fee_cell, with_tampered_proof,
    with_unknown_program,
};
pub use counting_proof_system::CountingProofSystem;
pub use producer::MockProducer;
pub use transactions::MockTransactions;
