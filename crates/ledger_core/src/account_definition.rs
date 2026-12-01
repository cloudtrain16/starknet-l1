//! Account definitions: the keys that sign for an account and the rules they sign under
//! (`docs/ACCOUNT_DESIGN.md` sections 2.1 and 3; requirements AS-N-01 and AS-N-04 to AS-N-09).
//!
//! An [`AccountDefinition`] is what the state holds for a declared account. An
//! [`AccountDeclaration`] is a definition with a salt: what the account's first transaction
//! carries, and whose hash is the account's address. A [`DefinitionChange`] is what a later
//! transaction carries to change some of the definition's fields.
//!
//! A definition keeps the rules of the field table: a value of the type is a valid definition.
//! Its list of keys and its list of AI guardians are sorted with no repeats, so every definition
//! has one encoding.
//!
//! The bounds `MAX_KEYS`, `MAX_GUARDIANS`, `MIN_DELAY_SECONDS` and `MAX_DELAY_SECONDS` are the
//! requirements' parameters; their values here are placeholders.

use crate::authorization::PublicKey;
use crate::hash::DomainTag;
use crate::transaction::Address;

/// Most keys in a definition (AS-N-01). Placeholder.
pub const MAX_KEYS: usize = 8;
/// Most AI guardians in a definition (AS-N-08). Placeholder.
pub const MAX_GUARDIANS: usize = 8;
/// Shortest delay an account may set, in seconds of block time, other than none (AS-N-07).
/// Placeholder.
pub const MIN_DELAY_SECONDS: u64 = 60;
/// Longest delay an account may set, in seconds of block time (AS-N-07). Placeholder.
pub const MAX_DELAY_SECONDS: u64 = 30 * 24 * 60 * 60;
/// Bytes of a [`Salt`].
pub const SALT_BYTES: usize = 32;
/// Domain tag of an account's address: H(`DEFINITION_ADDRESS_TAG`, encoding of its
/// declaration). Distinct from the default definition's `ADDRESS_TAG` over a key.
pub const DEFINITION_ADDRESS_TAG: DomainTag = DomainTag::new("SNPQ/ACCOUNT/v0");

/// A value the owner picks so that one set of keys and rules can have several accounts
/// (section 3). It has no other meaning. It is part of the declaration, not of the definition
/// the state holds, so no change can touch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Salt(pub [u8; SALT_BYTES]);

/// Why fields are not an account definition (AS-N-04, AS-N-05).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountDefinitionError {
    /// A definition has 1 to [`MAX_KEYS`] keys.
    NumKeysOutOfRange { num_keys: usize },
    /// Keys are sorted by their encoding, with no key twice.
    KeysNotSorted,
    /// The threshold is 1 to the number of keys.
    ThresholdOutOfRange { threshold: u8, num_keys: usize },
    /// The delay is 0, or [`MIN_DELAY_SECONDS`] to [`MAX_DELAY_SECONDS`].
    DelayOutOfRange { delay_seconds: u64 },
    /// At most [`MAX_GUARDIANS`] AI guardians.
    TooManyAiGuardians { num_guardians: usize },
    /// AI guardians are sorted, with no address twice.
    AiGuardiansNotSorted,
}

/// An account definition: the fields of the requirements' field table, within their allowed
/// values, with at most one custody guardian. What the state holds for a declared account.
///
/// Encoded as its fields in declaration order: a `u32` count then the keys, the threshold as
/// one byte, the delay as a `u64`, a `u32` count then the AI guardians, and the custody
/// guardian as one byte (0 absent, 1 present) then the address when present.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountDefinition {
    /// The keys that may sign for the account, 1 to [`MAX_KEYS`], sorted by their encoding
    /// with no key twice (AS-N-01).
    pub keys: Vec<PublicKey>,
    /// Keys needed to authorize any action of the account, or a cancel: 1 to the number of
    /// keys (AS-N-01).
    pub threshold: u8,
    /// The delay a transaction waits before it executes, in seconds of block time: 0 for none,
    /// or [`MIN_DELAY_SECONDS`] to [`MAX_DELAY_SECONDS`] (AS-N-07).
    pub delay_seconds: u64,
    /// Accounts whose alerts lengthen this account's delay, at most [`MAX_GUARDIANS`], sorted
    /// with no address twice (AS-N-08, AS-N-11).
    pub ai_guardians: Vec<Address>,
    /// The account that may co-sign a delayed transaction so that it executes without the
    /// delay (AS-N-09); `None` for no custody guardian.
    pub custody_guardian: Option<Address>,
}

/// What the account's first transaction carries (section 4): its definition and a salt. The
/// account's address is the ledger hash of this under [`DEFINITION_ADDRESS_TAG`], so the
/// address is fixed before any transaction exists, and the declaration is checked by hashing
/// it. The nonce is the transaction body's, not part of this.
///
/// Encoded as the definition, then the salt.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountDeclaration {
    pub definition: AccountDefinition,
    pub salt: Salt,
}

/// A change to some fields of an account's definition (section 6): a field that does not change
/// is absent, and a list that changes is given whole, so the signers see exactly what they
/// approve. Applied to the current definition, the result must be a definition (AS-N-05); the
/// node also applies AS-N-07 and AS-N-15 to a shorter delay and to the removal of a guardian.
///
/// Encoded as its fields in declaration order, each as one byte (0 absent, 1 present) then the
/// value when present; the custody guardian's byte is 0 absent, 1 cleared, 2 set, then the
/// address when set.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct DefinitionChange {
    pub keys: Option<Vec<PublicKey>>,
    pub threshold: Option<u8>,
    pub delay_seconds: Option<u64>,
    pub ai_guardians: Option<Vec<Address>>,
    /// `Some(None)` clears the custody guardian; `Some(Some(address))` sets it.
    pub custody_guardian: Option<Option<Address>>,
}
