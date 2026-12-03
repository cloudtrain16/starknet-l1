//! Account definitions: the keys that sign for an account and the rules they sign under
//! (`docs/ACCOUNT_DESIGN.md` sections 2.1 and 3; requirements AS-N-01 and AS-N-04 to AS-N-09).
//!
//! An [`AccountDefinition`] is what the state holds for a declared account. An
//! [`AccountDeclaration`] is a definition with a salt: what the account's first transaction
//! carries, and whose hash is the account's address ([`AccountDeclaration::address`]). A
//! [`DefinitionChange`] is what a later transaction carries to change some of the definition's
//! fields ([`AccountDefinition::with_change`]).
//!
//! A definition holds each of its keys as the key's hash
//! ([`PublicKey::key_hash`](crate::PublicKey::key_hash)), and so does a declaration and a
//! change: a public key is up to 1,312 bytes, its hash is 32. The keys themselves are carried
//! by the authorizations they sign, and are checked against the hashes here.
//!
//! A definition keeps the rules of the field table by construction: [`AccountDefinition::new`]
//! and decoding refuse anything else, so a value of the type is a valid definition. Its list of
//! key hashes and its list of AI guardians are sorted with no repeats, so every definition has one
//! encoding. One rule of the table is not the type's: the shortest delay an account may set is
//! a parameter of the network, so a definition is to be held to it where it enters a
//! network's state ([`DelayParams::allows`](crate::DelayParams::allows)). The executor's rules
//! for the transaction kinds do; the node does not call them yet.
//!
//! The bounds `MAX_KEYS`, `MAX_GUARDIANS` and `MAX_DELAY_SECONDS` are the requirements'
//! parameters; their values here are placeholders.

use core::fmt;

use crate::LedgerHasher;
use crate::encoding::{BoundedVec, Decode, DecodeError, Encode, Reader, decode_list, encode_list};
use crate::hash::{DIGEST_LEN, DomainTag, LedgerHash};
use crate::transaction::{Address, KeyHash};

/// Most keys in a definition (AS-N-01). Placeholder.
pub const MAX_KEYS: usize = 8;
/// Most AI guardians in a definition (AS-N-08). Placeholder.
pub const MAX_GUARDIANS: usize = 8;
/// Longest delay an account may set, in seconds of block time (AS-N-07). Placeholder.
pub const MAX_DELAY_SECONDS: u64 = 30 * 24 * 60 * 60;
/// Bytes of a [`Salt`].
pub const SALT_BYTES: usize = 32;
/// Domain tag of an account's address: H(`DEFINITION_ADDRESS_TAG`, encoding of its
/// declaration). Distinct from the default definition's `ADDRESS_TAG` over a key.
pub const DEFINITION_ADDRESS_TAG: DomainTag = DomainTag::new("SNPQ/ACCOUNT/v0");

/// Longest encoded [`AccountDefinition`], in bytes: every list full and a custody guardian. Every field is capped, so no definition encodes longer.
pub const MAX_ACCOUNT_DEFINITION_BYTES: usize =
    4 + MAX_KEYS * DIGEST_LEN + 1 + 8 + 4 + MAX_GUARDIANS * DIGEST_LEN + 1 + DIGEST_LEN;
/// Longest encoded [`AccountDeclaration`], in bytes: the longest definition and the salt.
pub const MAX_ACCOUNT_DECLARATION_BYTES: usize = MAX_ACCOUNT_DEFINITION_BYTES + SALT_BYTES;
/// Longest encoded [`DefinitionChange`], in bytes: every field present, every list full, and a
/// custody guardian set.
pub const MAX_DEFINITION_CHANGE_BYTES: usize = 1
    + 4
    + MAX_KEYS * DIGEST_LEN
    + 1
    + 1
    + 1
    + 8
    + 1
    + 4
    + MAX_GUARDIANS * DIGEST_LEN
    + 1
    + DIGEST_LEN;

const FIELD_ABSENT: u8 = 0;
const FIELD_PRESENT: u8 = 1;
const CHANGE_CUSTODY_CLEARED: u8 = 1;
const CHANGE_CUSTODY_SET: u8 = 2;

const CUSTODY_ABSENT: u8 = 0;
const CUSTODY_PRESENT: u8 = 1;

/// A value the owner picks so that one set of keys and rules can have several accounts
/// (section 3). It has no other meaning, and a definition change cannot touch it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Salt(pub [u8; SALT_BYTES]);

impl fmt::Debug for Salt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Salt({})", hex(&self.0))
    }
}

impl Encode for Salt {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Salt {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.take_array().map(Self)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Why fields are not an account definition (AS-N-04, AS-N-05).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountDefinitionError {
    /// A definition has 1 to [`MAX_KEYS`] keys.
    NumKeysOutOfRange { num_keys: usize },
    /// Key hashes are in increasing order, with none twice.
    KeysNotSorted,
    /// The threshold is 1 to the number of keys.
    ThresholdOutOfRange { threshold: u8, num_keys: usize },
    /// The delay is at most [`MAX_DELAY_SECONDS`].
    DelayTooLong { delay_seconds: u64 },
    /// At most [`MAX_GUARDIANS`] AI guardians.
    TooManyAiGuardians { num_guardians: usize },
    /// AI guardians are sorted, with no address twice.
    AiGuardiansNotSorted,
}

impl AccountDefinitionError {
    /// The rule the fields broke, for [`DecodeError::Invalid`].
    const fn reason(self) -> &'static str {
        match self {
            Self::NumKeysOutOfRange { .. } => "the number of keys is out of range",
            Self::KeysNotSorted => "the keys are not sorted without repeats",
            Self::ThresholdOutOfRange { .. } => "the threshold is out of range",
            Self::DelayTooLong { .. } => "the delay is too long",
            Self::TooManyAiGuardians { .. } => "too many AI guardians",
            Self::AiGuardiansNotSorted => "the AI guardians are not sorted without repeats",
        }
    }
}

impl fmt::Display for AccountDefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NumKeysOutOfRange { num_keys } => {
                write!(
                    formatter,
                    "{num_keys} keys: a definition has 1 to {MAX_KEYS}"
                )
            }
            Self::ThresholdOutOfRange {
                threshold,
                num_keys,
            } => write!(
                formatter,
                "threshold {threshold} is not 1 to the {num_keys} keys"
            ),
            Self::DelayTooLong { delay_seconds } => write!(
                formatter,
                "delay {delay_seconds} s is above {MAX_DELAY_SECONDS}"
            ),
            Self::TooManyAiGuardians { num_guardians } => write!(
                formatter,
                "{num_guardians} AI guardians: a definition has at most {MAX_GUARDIANS}"
            ),
            Self::KeysNotSorted | Self::AiGuardiansNotSorted => formatter.write_str(self.reason()),
        }
    }
}

impl std::error::Error for AccountDefinitionError {}

/// An account definition: the fields of the requirements' field table, within their allowed
/// values, with at most one custody guardian. What the state holds for a declared account.
/// Built only through [`Self::new`] or decoding, which check the fields.
///
/// Each key that may sign is held as its hash, so the encoding is 18 bytes and 32 for each key
/// hash, AI guardian and custody guardian.
///
/// Encoded as its fields in declaration order: a `u32` count then the key hashes, the threshold as
/// one byte, the delay as a `u64`, a `u32` count then the AI guardians, and the custody
/// guardian as one byte (0 absent, 1 present) then the address when present.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountDefinition {
    key_hashes: Vec<KeyHash>,
    threshold: u8,
    delay_seconds: u64,
    ai_guardians: Vec<Address>,
    custody_guardian: Option<Address>,
}

impl AccountDefinition {
    /// A definition from its fields, if they keep the rules of the field table: 1 to
    /// [`MAX_KEYS`] key hashes in increasing order, a threshold of 1 to their number, a delay
    /// of at most [`MAX_DELAY_SECONDS`], and at most [`MAX_GUARDIANS`] AI guardians in
    /// increasing order. The shortest delay a network allows is not checked here
    /// ([`DelayParams::allows`](crate::DelayParams::allows)).
    ///
    /// # Errors
    ///
    /// The first rule broken, in the fields' order.
    pub fn new(
        key_hashes: Vec<KeyHash>,
        threshold: u8,
        delay_seconds: u64,
        ai_guardians: Vec<Address>,
        custody_guardian: Option<Address>,
    ) -> Result<Self, AccountDefinitionError> {
        let num_keys = key_hashes.len();
        if num_keys == 0 || num_keys > MAX_KEYS {
            return Err(AccountDefinitionError::NumKeysOutOfRange { num_keys });
        }
        if !is_strictly_sorted(&key_hashes) {
            return Err(AccountDefinitionError::KeysNotSorted);
        }
        if threshold == 0 || usize::from(threshold) > num_keys {
            return Err(AccountDefinitionError::ThresholdOutOfRange {
                threshold,
                num_keys,
            });
        }
        if delay_seconds > MAX_DELAY_SECONDS {
            return Err(AccountDefinitionError::DelayTooLong { delay_seconds });
        }
        if ai_guardians.len() > MAX_GUARDIANS {
            return Err(AccountDefinitionError::TooManyAiGuardians {
                num_guardians: ai_guardians.len(),
            });
        }
        if !is_strictly_sorted(&ai_guardians) {
            return Err(AccountDefinitionError::AiGuardiansNotSorted);
        }
        Ok(Self {
            key_hashes,
            threshold,
            delay_seconds,
            ai_guardians,
            custody_guardian,
        })
    }

    /// The definition of a single-key account: the key whose hash is `key_hash` signs alone
    /// (threshold 1), with no delay, no AI guardians and no custody guardian. It is the
    /// definition [`Self::new`] gives for those fields, and encodes in 50 bytes. A delay of 0
    /// is allowed by every network ([`DelayParams::allows`](crate::DelayParams::allows)).
    pub fn single_key(key_hash: KeyHash) -> Self {
        // Keeps every rule of `new`: one key is 1 to `MAX_KEYS` keys and sorted, a threshold
        // of 1 is within them, no delay is within `MAX_DELAY_SECONDS`, and no AI guardians are
        // within `MAX_GUARDIANS` and sorted.
        Self {
            key_hashes: vec![key_hash],
            threshold: 1,
            delay_seconds: 0,
            ai_guardians: Vec::new(),
            custody_guardian: None,
        }
    }

    /// The hashes of the keys that may sign for the account, in increasing order (AS-N-01).
    pub fn key_hashes(&self) -> &[KeyHash] {
        &self.key_hashes
    }

    /// Keys needed to authorize any action of the account, or a cancel: 1 to the number of
    /// keys (AS-N-01).
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The definition after `change`, if the result keeps the rules of the field table
    /// (AS-N-05).
    ///
    /// # Errors
    ///
    /// The first rule the changed fields break, in the fields' order.
    pub fn with_change(&self, change: &DefinitionChange) -> Result<Self, AccountDefinitionError> {
        Self::new(
            change.key_hashes.as_ref().map_or_else(
                || self.key_hashes.clone(),
                |key_hashes| key_hashes.as_slice().to_vec(),
            ),
            change.threshold.unwrap_or(self.threshold),
            change.delay_seconds.unwrap_or(self.delay_seconds),
            change.ai_guardians.as_ref().map_or_else(
                || self.ai_guardians.clone(),
                |guardians| guardians.as_slice().to_vec(),
            ),
            change.custody_guardian.unwrap_or(self.custody_guardian),
        )
    }

    /// The delay a transaction waits before it executes, in seconds of block time; 0 for none
    /// (AS-N-07).
    pub fn delay_seconds(&self) -> u64 {
        self.delay_seconds
    }

    /// Accounts whose alerts lengthen this account's delay, sorted (AS-N-08, AS-N-11).
    pub fn ai_guardians(&self) -> &[Address] {
        &self.ai_guardians
    }

    /// The account that may co-sign a delayed transaction so that it executes without the
    /// delay (AS-N-09); `None` for no custody guardian.
    pub fn custody_guardian(&self) -> Option<Address> {
        self.custody_guardian
    }

    /// The length of the encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        4 + self.key_hashes.len() * DIGEST_LEN
            + 1
            + 8
            + 4
            + self.ai_guardians.len() * DIGEST_LEN
            + 1
            + self.custody_guardian.map_or(0, |_| DIGEST_LEN)
    }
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

impl AccountDeclaration {
    /// The address of the account this declares: the ledger hash under
    /// [`DEFINITION_ADDRESS_TAG`] of the encoding (section 3). A later change of the definition
    /// leaves the address as it is.
    pub fn address(&self) -> Address {
        Address(LedgerHasher::hash(DEFINITION_ADDRESS_TAG, &self.encode()))
    }

    /// The length of the encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        self.definition.encoded_len() + SALT_BYTES
    }
}

impl Encode for AccountDeclaration {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.definition.encode_to(out);
        self.salt.encode_to(out);
    }
}

impl Decode for AccountDeclaration {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            definition: AccountDefinition::decode_from(reader)?,
            salt: Salt::decode_from(reader)?,
        })
    }
}

/// Whether `items` are in strictly increasing order, which also says no item repeats.
fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

impl Encode for AccountDefinition {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.key_hashes, out);
        out.push(self.threshold);
        self.delay_seconds.encode_to(out);
        encode_list(&self.ai_guardians, out);
        match &self.custody_guardian {
            None => out.push(CUSTODY_ABSENT),
            Some(guardian) => {
                out.push(CUSTODY_PRESENT);
                guardian.encode_to(out);
            }
        }
    }
}

impl Decode for AccountDefinition {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let key_hashes = decode_list(reader, "AccountDefinition.key_hashes", MAX_KEYS)?;
        let threshold = reader.read_u8()?;
        let delay_seconds = reader.read_u64()?;
        let ai_guardians = decode_list(reader, "AccountDefinition.ai_guardians", MAX_GUARDIANS)?;
        let custody_guardian = match reader.read_u8()? {
            CUSTODY_ABSENT => None,
            CUSTODY_PRESENT => Some(Address::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "AccountDefinition.custody_guardian",
                    tag,
                });
            }
        };
        Self::new(
            key_hashes,
            threshold,
            delay_seconds,
            ai_guardians,
            custody_guardian,
        )
        .map_err(|error| DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason: error.reason(),
        })
    }
}

/// A change to some fields of an account's definition (section 6): a field that does not change
/// is absent, and a list that changes is given whole, so the signers see exactly what they
/// approve. Applied to the current definition
/// ([`AccountDefinition::with_change`]), the result must be a definition (AS-N-05).
///
/// The node applies a change to the account's definition when the block that includes the
/// request executes, whether the change then takes effect or waits, and refuses one whose
/// result is no definition or is not one the network allows
/// ([`DelayParams::allows`](crate::DelayParams::allows)). So a change that waits is one that
/// applies: the definition cannot change under it, since a change that takes effect drops
/// every other delayed action of the account (`docs/P2P_DESIGN.md`, item 30).
///
/// Encoded as its fields in declaration order, each as one byte (0 absent, 1 present) then the
/// value when present; the custody guardian's byte is 0 absent, 1 cleared, 2 set, then the
/// address when set. A list is capped by its type, so no change encodes longer than
/// [`MAX_DEFINITION_CHANGE_BYTES`]; its order, and every other rule, is checked when the change
/// is applied to a definition.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct DefinitionChange {
    /// The hashes of the keys that sign from the change on.
    pub key_hashes: Option<BoundedVec<KeyHash, MAX_KEYS>>,
    pub threshold: Option<u8>,
    pub delay_seconds: Option<u64>,
    pub ai_guardians: Option<BoundedVec<Address, MAX_GUARDIANS>>,
    /// `Some(None)` clears the custody guardian; `Some(Some(address))` sets it.
    pub custody_guardian: Option<Option<Address>>,
}

impl DefinitionChange {
    /// The length of the encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        1 + self
            .key_hashes
            .as_ref()
            .map_or(0, |key_hashes| 4 + key_hashes.len() * DIGEST_LEN)
            + 1
            + self.threshold.map_or(0, |_| 1)
            + 1
            + self.delay_seconds.map_or(0, |_| 8)
            + 1
            + self
                .ai_guardians
                .as_ref()
                .map_or(0, |guardians| 4 + guardians.len() * DIGEST_LEN)
            + 1
            + self
                .custody_guardian
                .map_or(0, |guardian| guardian.map_or(0, |_| DIGEST_LEN))
    }
}

/// Writes one byte for presence, then `encode_value` on the value when present.
fn encode_field<T>(
    field: Option<&T>,
    out: &mut Vec<u8>,
    encode_value: impl FnOnce(&T, &mut Vec<u8>),
) {
    match field {
        None => out.push(FIELD_ABSENT),
        Some(value) => {
            out.push(FIELD_PRESENT);
            encode_value(value, out);
        }
    }
}

/// Reads the presence byte of `field_name`, then `decode_value` when present.
fn decode_field<T>(
    reader: &mut Reader<'_>,
    field_name: &'static str,
    decode_value: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    match reader.read_u8()? {
        FIELD_ABSENT => Ok(None),
        FIELD_PRESENT => decode_value(reader).map(Some),
        tag => Err(DecodeError::UnknownTag {
            type_name: field_name,
            tag,
        }),
    }
}

impl Encode for DefinitionChange {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_field(self.key_hashes.as_ref(), out, |key_hashes, out| {
            encode_list(key_hashes.as_slice(), out)
        });
        encode_field(self.threshold.as_ref(), out, |threshold, out| {
            out.push(*threshold)
        });
        encode_field(self.delay_seconds.as_ref(), out, |delay, out| {
            delay.encode_to(out)
        });
        encode_field(self.ai_guardians.as_ref(), out, |guardians, out| {
            encode_list(guardians.as_slice(), out)
        });
        match self.custody_guardian {
            None => out.push(FIELD_ABSENT),
            Some(None) => out.push(CHANGE_CUSTODY_CLEARED),
            Some(Some(guardian)) => {
                out.push(CHANGE_CUSTODY_SET);
                guardian.encode_to(out);
            }
        }
    }
}

impl Decode for DefinitionChange {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let key_hashes = decode_field(reader, "DefinitionChange.key_hashes", |reader| {
            decode_list(reader, "DefinitionChange.key_hashes", MAX_KEYS).map(|key_hashes| {
                BoundedVec::new(key_hashes).expect("decode_list read at most MAX_KEYS key hashes")
            })
        })?;
        let threshold = decode_field(reader, "DefinitionChange.threshold", |reader| {
            reader.read_u8()
        })?;
        let delay_seconds = decode_field(reader, "DefinitionChange.delay_seconds", |reader| {
            reader.read_u64()
        })?;
        let ai_guardians = decode_field(reader, "DefinitionChange.ai_guardians", |reader| {
            decode_list(reader, "DefinitionChange.ai_guardians", MAX_GUARDIANS).map(|guardians| {
                BoundedVec::new(guardians)
                    .expect("decode_list read at most MAX_GUARDIANS guardians")
            })
        })?;
        let custody_guardian = match reader.read_u8()? {
            FIELD_ABSENT => None,
            CHANGE_CUSTODY_CLEARED => Some(None),
            CHANGE_CUSTODY_SET => Some(Some(Address::decode_from(reader)?)),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "DefinitionChange.custody_guardian",
                    tag,
                });
            }
        };
        Ok(Self {
            key_hashes,
            threshold,
            delay_seconds,
            ai_guardians,
            custody_guardian,
        })
    }
}

#[cfg(test)]
#[path = "account_definition_test.rs"]
mod account_definition_test;
