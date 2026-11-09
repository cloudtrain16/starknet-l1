//! StarknetPQ ledger core: what wallets, aggregators, block producers and nodes share. That is
//! transaction bodies and batch outputs, their canonical encoding and hashes, account records,
//! authorization under the default definition with a configurable signature scheme, gas, proof envelopes, and the [`ProofSystem`]
//! interface that verifies batch proofs.
//!
//! Section numbers in the docs refer to the StarknetPQ design (November 2026 draft).

pub mod account;
pub mod authorization;
pub mod encoding;
pub mod envelope;
pub mod gas;
pub mod hash;
pub mod output;
pub mod proof_system;
pub mod slh_blake2s;
pub mod slh_dsa;
pub mod transaction;

pub use account::AccountRecord;
pub use authorization::{
    Authorization, AuthorizationError, MAX_AUTHORIZATION_BYTES, PublicKey, SchemeLengthError,
    SchemeMismatch, Signature, SignatureScheme, SigningError, SigningKey,
};
pub use encoding::{
    BoundedBytes, BoundedVec, Decode, DecodeError, Encode, OverCapError, Reader, decode_exact,
};
pub use envelope::{Batch, MAX_PROOF_BYTES, ProofBytes, ProofEnvelope, ProofSystemId};
pub use gas::{BLOCK_GAS_LIMIT, GAS_MAX, required_balance, tx_gas};
pub use hash::{
    Blake2s256, DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher, MAX_DOMAIN_TAG_LEN,
};
pub use output::{
    Address, Amount, BatchHash, BatchOutput, BatchOutputError, Definition, DefinitionError, Nonce,
    ProgramId, StateRoot, Transfer, Transfers, TxBody, TxHash,
};
pub use proof_system::{AllowedPrograms, ProofError, ProofSystem};
pub use transaction::{MAX_TRANSACTION_BYTES, Transaction};
