//! The StarknetPQ aggregator (Section 3).
//!
//! Users sign transactions and send them to an aggregator; the aggregator verifies their
//! authorizations, batches them, and proves each batch with one STARK proof, so signatures never
//! reach the chain. This MVP is synchronous and in-memory:
//!
//! - admission checks each transaction against the state a [`ChainView`] anchors to: its binding,
//!   its fees, its sender's definition, nonce and balance, and finally its signature;
//! - the [`Pool`] holds at most one transaction per sender, in arrival order;
//! - [`Aggregator::close_batch`] takes the oldest transactions still valid at the anchor, within
//!   the batch limits, and signs the batch with the aggregator's own key;
//! - [`Aggregator::prove_and_publish`] proves the batch with a [`BatchProver`], checks the proof
//!   itself, and publishes it on a [`BatchNetwork`].
//!
//! [`check_batch_statement`] is the batch statement of Section 3.3, checked natively. Inclusion
//! proofs against the anchor, expiry of batches, and re-proving expired ones come later. Nothing
//! is persisted: a restarted aggregator forgets its pool and the batches it has in flight.

mod admission;
mod aggregator;
mod batch_network;
mod batch_prover;
mod batch_statement;
mod chain_view;
mod pool;

pub use admission::{Admission, AdmissionError, MalformedReason};
pub use aggregator::{
    Aggregator, AggregatorConfig, BatchSeq, CloseError, ClosedBatch, FailedBatch,
    MIN_BATCH_OUTPUT_BYTES, PipelineError, PublishedBatch,
};
pub use batch_network::{BatchNetwork, NetworkError};
pub use batch_prover::{BatchProver, ProveError};
pub use batch_statement::{StatementDefect, check_batch_statement};
pub use chain_view::{ChainView, StateSnapshot};
pub use pool::{Pool, PooledTx};
