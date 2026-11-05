//! The StarknetPQ aggregator.
//!
//! This MVP is synchronous and in-memory. It admits transactions with the checks that need no
//! view of the chain, keeps them in an arrival-ordered pool, closes batches from the pool with
//! fee-note names from a [`FeeNoteNamer`], proves each batch with a [`BatchProver`], checks the
//! proof itself, and publishes the batch on a [`BatchNetwork`]. Checks that need the chain
//! (anchors, gas, the congestion fee, cell claims) come after the MVP.
//!
//! Nothing is persisted. A restarted aggregator forgets its pool and which transactions it has
//! batched; its namer must resume from its persisted state, including
//! [`FeeNoteNamer::next_seq`].

mod admission;
mod aggregator;
mod batch_network;
mod batch_prover;
mod fee_note;
mod pool;

pub use admission::{Admission, AdmissionError, FeePartDefect, MalformedReason};
pub use aggregator::{
    Aggregator, AggregatorConfig, ClosedBatch, FailedBatch, MIN_BATCH_OUTPUT_BYTES, PipelineError,
    PublishedBatch,
};
pub use batch_network::{BatchNetwork, NetworkError};
pub use batch_prover::{BatchProver, BatchProvingJob, ProveError};
pub use fee_note::{
    BatchSeq, FEE_NOTE_CELL_TAG, FEE_NOTE_OWNER_TAG, FEE_NOTE_SALT_TAG, FeeNoteNamer,
    FeeNoteWitness, NamedFeeNote, NamerError, SeededNamer,
};
pub use pool::{Pool, PooledTx};
