//! StarknetPQ ledger core: what the aggregator, block producers and nodes share. That is the
//! transaction and batch outputs, their canonical encoding, the ledger hash, proof envelopes, and
//! the [`ProofSystem`] interface that verifies proofs.

pub mod encoding;
pub mod envelope;
pub mod hash;
pub mod output;
pub mod proof_system;

pub use encoding::{
    BoundedBytes, BoundedVec, Decode, DecodeError, Encode, OverCapError, Reader, decode_exact,
};
pub use envelope::{
    Batch, MAX_PROOF_BYTES, MAX_TRANSACTION_BYTES, ProofBytes, ProofEnvelope, ProofSystemId,
    Transaction,
};
pub use hash::{
    Blake2s256, DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher, MAX_DOMAIN_TAG_LEN,
};
pub use output::{
    ActionList, Address, Amount, BatchHash, BatchOutput, BatchOutputError, CellId, CellValue,
    CellValueError, ChannelEntry, OpenNoteName, ProgramId, ServerAction, StateRoot, TxBody, TxHash,
    TxOutput,
};
pub use proof_system::{AllowedPrograms, ProofError, ProofSystem};
