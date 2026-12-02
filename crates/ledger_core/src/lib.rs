//! StarknetPQ ledger core: what wallets, block producers and nodes share. That is transactions
//! (a body and the sender's authorization of it), their canonical encoding and hashes, account
//! records, the actions that wait out a delay, authorization under the default definition with
//! a configurable signature scheme, and gas.
//!
//! Section numbers in the docs refer to the StarknetPQ design (November 2026 draft).

pub mod account;
pub mod account_definition;
pub mod authorization;
pub mod delayed_action;
pub mod delayed_slots;
pub mod encoding;
pub mod gas;
pub mod hash;
pub mod slh_blake2s;
pub mod slh_dsa;
pub mod transaction;
pub mod transaction_kinds;

pub use account::AccountRecord;
pub use account_definition::{
    AccountDeclaration, AccountDefinition, AccountDefinitionError, DefinitionChange,
    MAX_ACCOUNT_DECLARATION_BYTES, MAX_ACCOUNT_DEFINITION_BYTES, MAX_DEFINITION_CHANGE_BYTES,
    MAX_DELAY_SECONDS, MAX_GUARDIANS, MAX_KEYS, MIN_DELAY_SECONDS, Salt,
};
pub use authorization::{
    Authorization, AuthorizationError, MAX_AUTHORIZATION_BYTES, PublicKey, SchemeLengthError,
    SchemeMismatch, Signature, SignatureScheme, SigningError, SigningKey,
};
pub use delayed_action::{ActionTag, DelayedAction, DelayedActionError};
pub use delayed_slots::{
    DELAYED_SLOT_BYTES, DelayedSlot, DelayedSlots, DelayedSlotsError, MAX_DELAYED_TRANSFER_SLOTS,
    MAX_PENDING_CHANGES, SlotOfRequest, TakeSlotError,
};
pub use encoding::{
    BoundedBytes, BoundedVec, Decode, DecodeError, Encode, OverCapError, Reader, decode_exact,
    decode_list, encode_len, encode_list,
};
pub use gas::{
    BLOCK_GAS_LIMIT, GAS_MAX, num_created_records, tx_debit, tx_gas, tx_max_cost, tx_max_gas,
    tx_min_gas,
};
pub use hash::{
    Blake2s256, DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher, MAX_DOMAIN_TAG_LEN,
};
pub use transaction::{
    Address, Amount, Definition, DefinitionError, KeyHash, MAX_TRANSACTION_BYTES,
    MAX_TX_BODY_BYTES, Nonce, Transaction, Transfer, Transfers, TxBody, TxHash,
};
pub use transaction_kinds::{
    Action, ActionAuthorization, ActionBody, AlertLevel, CancelBody, ExecuteBody, MAX_ALERT_LEVEL,
    NetworkId, TransactionVersion, VerifyError,
};
