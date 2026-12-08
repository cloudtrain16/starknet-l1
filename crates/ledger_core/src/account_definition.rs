//! Account definitions: the keys that sign for an account and the rules they sign under
//! (`docs/agents/WORKING_DESIGN.md`, items 28 and 31; requirements AS-N-01 and AS-N-04 to
//! AS-N-09).
//!
//! An [`AccountDefinition`] is what the state holds for a declared account. An
//! [`AccountDeclaration`] is a definition with a salt: what the account's first transaction
//! carries, and whose hash is the account's address ([`AccountDeclaration::address`]). A
//! [`DefinitionChange`] is what a later transaction carries to change some of the definition's
//! fields ([`AccountDefinition::with_change`]).
//!
//! A definition holds each of its keys as the key's hash
//! ([`PublicKey::key_hash`](crate::PublicKey::key_hash)), and so does a declaration and a
//! change: a key's hash is 32 bytes whatever the scheme's key size. The keys themselves are carried
//! by the authorizations they sign, and are checked against the hashes here.
//!
//! A definition keeps the rules of the field table by construction: [`AccountDefinition::new`]
//! and decoding refuse anything else, so a value of the type is a valid definition. Its list of
//! key hashes and its list of watchtowers are sorted with no repeats, so every definition has one
//! encoding. Its three delays are in the order `docs/agents/ACCOUNT_TX_DESIGN.md` (3.1) gives
//! them ([`AccountDelays`]). One rule of the table is not the type's: the bounds on the delays
//! an account may set are parameters of the network, so a definition is to be held to them
//! where it enters a network's state
//! ([`DelayBounds::check_definition`](crate::DelayBounds::check_definition)).
//! The executor's rules for the transaction kinds do; the node does not call them yet.
//!
//! The bounds `MAX_KEYS` and `MAX_WATCHTOWERS` are the requirements' parameters; their values
//! here are placeholders.

use core::fmt;

use crate::LedgerHasher;
use crate::account_delays::{
    AccountDelays, AccountDelaysError, MAX_ACCOUNT_DELAYS_BYTES, MAX_RECOVERY_DELAY_BYTES,
    RecoveryDelay,
};
use crate::encoding::{BoundedVec, Decode, DecodeError, Encode, Reader, decode_list, encode_list};
use crate::hash::{DIGEST_LEN, DomainTag, LedgerHash};
use crate::transaction::{Address, KeyHash};

/// Most keys in a definition (AS-N-01). Placeholder.
pub const MAX_KEYS: usize = 8;
/// Most watchtowers in a definition (AS-N-08). Placeholder.
pub const MAX_WATCHTOWERS: usize = 8;
/// Bytes of a [`Salt`].
pub const SALT_BYTES: usize = 32;
/// Domain tag of an account's address: H(`DEFINITION_ADDRESS_TAG`, encoding of its
/// declaration). Distinct from the default definition's `ADDRESS_TAG` over a key.
pub const DEFINITION_ADDRESS_TAG: DomainTag = DomainTag::new("SNPQ/ACCOUNT/v0");

/// Longest encoded [`AccountDefinition`], in bytes: every list full, a recovery delay and a
/// guardian. Every field is capped, so no definition encodes longer.
pub const MAX_ACCOUNT_DEFINITION_BYTES: usize = 4
    + MAX_KEYS * DIGEST_LEN
    + 1
    + MAX_ACCOUNT_DELAYS_BYTES
    + 4
    + MAX_WATCHTOWERS * DIGEST_LEN
    + 1
    + DIGEST_LEN;
/// Longest encoded [`AccountDeclaration`], in bytes: the longest definition and the salt.
pub const MAX_ACCOUNT_DECLARATION_BYTES: usize = MAX_ACCOUNT_DEFINITION_BYTES + SALT_BYTES;
/// Longest encoded [`DefinitionChange`], in bytes: every field present, every list full, a
/// recovery delay and a guardian set.
pub const MAX_DEFINITION_CHANGE_BYTES: usize = 1
    + 4
    + MAX_KEYS * DIGEST_LEN
    + 1
    + 1
    + 1
    + 8
    + 1
    + 8
    + 1
    + MAX_RECOVERY_DELAY_BYTES
    + 1
    + 4
    + MAX_WATCHTOWERS * DIGEST_LEN
    + 1
    + DIGEST_LEN;

const FIELD_ABSENT: u8 = 0;
const FIELD_PRESENT: u8 = 1;
const CHANGE_CUSTODY_CLEARED: u8 = 1;
const CHANGE_CUSTODY_SET: u8 = 2;

const CUSTODY_ABSENT: u8 = 0;
const CUSTODY_PRESENT: u8 = 1;

/// A value the owner picks so that one set of keys and rules can have several accounts. It
/// has no other meaning, and a definition change cannot touch it.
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
    /// The three delays are not in order ([`AccountDelays::new`]). A definition change gets
    /// it; a definition's own delays are in order by their type.
    Delays(AccountDelaysError),
    /// At most [`MAX_WATCHTOWERS`] watchtowers.
    TooManyWatchtowers { num_watchtowers: usize },
    /// Watchtowers are sorted, with no address twice.
    WatchtowersNotSorted,
    /// A definition with no guardian has no recovery delay: nobody would recover it.
    RecoveryDelayWithoutGuardian { recovery_delay_seconds: u64 },
}

impl AccountDefinitionError {
    /// The rule the fields broke, for [`DecodeError::Invalid`].
    const fn reason(self) -> &'static str {
        match self {
            Self::NumKeysOutOfRange { .. } => "the number of keys is out of range",
            Self::KeysNotSorted => "the keys are not sorted without repeats",
            Self::ThresholdOutOfRange { .. } => "the threshold is out of range",
            Self::Delays(error) => error.reason(),
            Self::TooManyWatchtowers { .. } => "too many watchtowers",
            Self::WatchtowersNotSorted => "the watchtowers are not sorted without repeats",
            Self::RecoveryDelayWithoutGuardian { .. } => "a recovery delay with no guardian",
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
            Self::Delays(error) => write!(formatter, "{error}"),
            Self::RecoveryDelayWithoutGuardian {
                recovery_delay_seconds,
            } => write!(
                formatter,
                "recovery delay {recovery_delay_seconds} s with no guardian"
            ),
            Self::TooManyWatchtowers { num_watchtowers } => write!(
                formatter,
                "{num_watchtowers} watchtowers: a definition has at most {MAX_WATCHTOWERS}"
            ),
            Self::KeysNotSorted | Self::WatchtowersNotSorted => formatter.write_str(self.reason()),
        }
    }
}

impl std::error::Error for AccountDefinitionError {}

/// An account definition: the fields of the requirements' field table, within their allowed
/// values, with at most one guardian. What the state holds for a declared account.
/// Built only through [`Self::new`] or decoding, which check the fields.
///
/// Each key that may sign is held as its hash, so the encoding is 27 bytes, 8 more with a
/// recovery delay, and 32 for each key hash, watchtower and guardian.
///
/// Encoded as its fields in declaration order: a `u32` count then the key hashes, the threshold as
/// one byte, the delays ([`AccountDelays`]: the transfer delay and the owner delay as a `u64`
/// each, then the recovery delay as one byte, 0 never or 1 followed by a `u64`), a `u32`
/// count then the watchtowers, and the guardian as one byte (0 absent, 1 present) then the
/// address when present.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountDefinition {
    key_hashes: Vec<KeyHash>,
    threshold: u8,
    delays: AccountDelays,
    watchtowers: Vec<Address>,
    guardian: Option<Address>,
}

impl AccountDefinition {
    /// A definition from its fields, if they keep the rules of the field table: 1 to
    /// [`MAX_KEYS`] key hashes in increasing order, a threshold of 1 to their number, at most
    /// [`MAX_WATCHTOWERS`] watchtowers in increasing order, and a recovery delay only with a
    /// guardian. `delays` are in order by their type. The bounds a network sets on them are
    /// not checked here
    /// ([`DelayBounds::check_definition`](crate::DelayBounds::check_definition)).
    ///
    /// # Errors
    ///
    /// The first rule broken, in the fields' order.
    pub fn new(
        key_hashes: Vec<KeyHash>,
        threshold: u8,
        delays: AccountDelays,
        watchtowers: Vec<Address>,
        guardian: Option<Address>,
    ) -> Result<Self, AccountDefinitionError> {
        check_keys(&key_hashes, threshold)?;
        if watchtowers.len() > MAX_WATCHTOWERS {
            return Err(AccountDefinitionError::TooManyWatchtowers {
                num_watchtowers: watchtowers.len(),
            });
        }
        if !is_strictly_sorted(&watchtowers) {
            return Err(AccountDefinitionError::WatchtowersNotSorted);
        }
        if let (None, RecoveryDelay::After(recovery_delay_seconds)) =
            (guardian, delays.recovery_delay())
        {
            return Err(AccountDefinitionError::RecoveryDelayWithoutGuardian {
                recovery_delay_seconds,
            });
        }
        Ok(Self {
            key_hashes,
            threshold,
            delays,
            watchtowers,
            guardian,
        })
    }

    /// The definition of a single-key account: the key whose hash is `key_hash` signs alone
    /// (threshold 1), with no delay, no watchtowers and no guardian. It is the definition
    /// [`Self::new`] gives for those fields, and encodes in 59 bytes. No delay and no
    /// guardian is allowed by every network
    /// ([`DelayBounds::check_definition`](crate::DelayBounds::check_definition)).
    pub fn single_key(key_hash: KeyHash) -> Self {
        // Keeps every rule of `new`: one key is 1 to `MAX_KEYS` keys and sorted, a threshold
        // of 1 is within them, no watchtowers are within `MAX_WATCHTOWERS` and sorted, and
        // there is no recovery delay.
        Self {
            key_hashes: vec![key_hash],
            threshold: 1,
            delays: AccountDelays::NONE,
            watchtowers: Vec::new(),
            guardian: None,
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
        let key_hashes = change.key_hashes.as_ref().map_or_else(
            || self.key_hashes.clone(),
            |key_hashes| key_hashes.as_slice().to_vec(),
        );
        let threshold = change.threshold.unwrap_or(self.threshold);
        // The keys come before the delays in the fields' order, so their rules are checked
        // before the delays are built.
        check_keys(&key_hashes, threshold)?;
        let delays = AccountDelays::new(
            change
                .transfer_delay_seconds
                .unwrap_or(self.delays.transfer_delay_seconds()),
            change
                .owner_delay_seconds
                .unwrap_or(self.delays.owner_delay_seconds()),
            change
                .recovery_delay
                .unwrap_or(self.delays.recovery_delay()),
        )
        .map_err(AccountDefinitionError::Delays)?;
        Self::new(
            key_hashes,
            threshold,
            delays,
            change.watchtowers.as_ref().map_or_else(
                || self.watchtowers.clone(),
                |watchtowers| watchtowers.as_slice().to_vec(),
            ),
            change.guardian.unwrap_or(self.guardian),
        )
    }

    /// The account's three delays.
    pub fn delays(&self) -> AccountDelays {
        self.delays
    }

    /// The delay a transfer or a definition change the owner signs alone waits before it
    /// takes effect, in seconds of block time; 0 for none (AS-N-07). It is the one delay
    /// today's rules of how long an action waits read.
    pub fn transfer_delay_seconds(&self) -> u64 {
        self.delays.transfer_delay_seconds()
    }

    /// The owner delay, in seconds of block time: at least the transfer delay. Checked,
    /// held to the network's bounds and stored; no rule of how long an action waits reads it
    /// yet.
    pub fn owner_delay_seconds(&self) -> u64 {
        self.delays.owner_delay_seconds()
    }

    /// The recovery delay: never, or at least the owner delay, and never without a guardian.
    /// Checked, held to the network's bounds and stored; no rule of how long an action waits
    /// reads it yet.
    pub fn recovery_delay(&self) -> RecoveryDelay {
        self.delays.recovery_delay()
    }

    /// Accounts whose alerts lengthen this account's delay, sorted (AS-N-08, AS-N-11).
    pub fn watchtowers(&self) -> &[Address] {
        &self.watchtowers
    }

    /// The account that may co-sign a delayed transaction so that it executes without the
    /// delay (AS-N-09); `None` for no guardian.
    pub fn guardian(&self) -> Option<Address> {
        self.guardian
    }

    /// The length of the encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        4 + self.key_hashes.len() * DIGEST_LEN
            + 1
            + self.delays.encoded_len()
            + 4
            + self.watchtowers.len() * DIGEST_LEN
            + 1
            + self.guardian.map_or(0, |_| DIGEST_LEN)
    }
}

/// What the account's first transaction carries: its definition and a salt. The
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
    /// [`DEFINITION_ADDRESS_TAG`] of the encoding. A later change of the definition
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

/// The rules of a definition's keys: 1 to [`MAX_KEYS`] key hashes in increasing order, and a
/// threshold of 1 to their number.
fn check_keys(key_hashes: &[KeyHash], threshold: u8) -> Result<(), AccountDefinitionError> {
    let num_keys = key_hashes.len();
    if num_keys == 0 || num_keys > MAX_KEYS {
        return Err(AccountDefinitionError::NumKeysOutOfRange { num_keys });
    }
    if !is_strictly_sorted(key_hashes) {
        return Err(AccountDefinitionError::KeysNotSorted);
    }
    if threshold == 0 || usize::from(threshold) > num_keys {
        return Err(AccountDefinitionError::ThresholdOutOfRange {
            threshold,
            num_keys,
        });
    }
    Ok(())
}

/// Whether `items` are in strictly increasing order, which also says no item repeats.
fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

impl Encode for AccountDefinition {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.key_hashes, out);
        out.push(self.threshold);
        self.delays.encode_to(out);
        encode_list(&self.watchtowers, out);
        match &self.guardian {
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
        let delays = AccountDelays::decode_from(reader)?;
        let watchtowers = decode_list(reader, "AccountDefinition.watchtowers", MAX_WATCHTOWERS)?;
        let guardian = match reader.read_u8()? {
            CUSTODY_ABSENT => None,
            CUSTODY_PRESENT => Some(Address::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "AccountDefinition.guardian",
                    tag,
                });
            }
        };
        Self::new(key_hashes, threshold, delays, watchtowers, guardian).map_err(|error| {
            DecodeError::Invalid {
                type_name: "AccountDefinition",
                reason: error.reason(),
            }
        })
    }
}

/// A change to some fields of an account's definition: a field that does not change
/// is absent, and a list that changes is given whole, so the signers see exactly what they
/// approve. Applied to the current definition
/// ([`AccountDefinition::with_change`]), the result must be a definition (AS-N-05).
///
/// The node applies a change to the account's definition when the block that includes the
/// request executes, whether the change then takes effect or waits, and refuses one whose
/// result is no definition or is not one the network allows
/// ([`DelayBounds::check_definition`](crate::DelayBounds::check_definition)).
/// So a change that waits is one that applies: the definition cannot change under it, since a
/// change that takes effect drops every other delayed action of the account
/// (`docs/agents/WORKING_DESIGN.md`, item 30).
///
/// Encoded as its fields in declaration order, each as one byte (0 absent, 1 present) then the
/// value when present; the guardian's byte is 0 absent, 1 cleared, 2 set, then the
/// address when set. A list is capped by its type, so no change encodes longer than
/// [`MAX_DEFINITION_CHANGE_BYTES`]; its order, and every other rule, is checked when the change
/// is applied to a definition.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct DefinitionChange {
    /// The hashes of the keys that sign from the change on.
    pub key_hashes: Option<BoundedVec<KeyHash, MAX_KEYS>>,
    pub threshold: Option<u8>,
    /// The transfer delay from the change on, in seconds.
    pub transfer_delay_seconds: Option<u64>,
    /// The owner delay from the change on, in seconds.
    pub owner_delay_seconds: Option<u64>,
    /// The recovery delay from the change on.
    pub recovery_delay: Option<RecoveryDelay>,
    pub watchtowers: Option<BoundedVec<Address, MAX_WATCHTOWERS>>,
    /// `Some(None)` clears the guardian; `Some(Some(address))` sets it.
    pub guardian: Option<Option<Address>>,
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
            + self.transfer_delay_seconds.map_or(0, |_| 8)
            + 1
            + self.owner_delay_seconds.map_or(0, |_| 8)
            + 1
            + self.recovery_delay.map_or(0, RecoveryDelay::encoded_len)
            + 1
            + self
                .watchtowers
                .as_ref()
                .map_or(0, |watchtowers| 4 + watchtowers.len() * DIGEST_LEN)
            + 1
            + self
                .guardian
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
        encode_field(self.transfer_delay_seconds.as_ref(), out, |delay, out| {
            delay.encode_to(out)
        });
        encode_field(self.owner_delay_seconds.as_ref(), out, |delay, out| {
            delay.encode_to(out)
        });
        encode_field(self.recovery_delay.as_ref(), out, |delay, out| {
            delay.encode_to(out)
        });
        encode_field(self.watchtowers.as_ref(), out, |watchtowers, out| {
            encode_list(watchtowers.as_slice(), out)
        });
        match self.guardian {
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
        let transfer_delay_seconds = decode_field(
            reader,
            "DefinitionChange.transfer_delay_seconds",
            |reader| reader.read_u64(),
        )?;
        let owner_delay_seconds =
            decode_field(reader, "DefinitionChange.owner_delay_seconds", |reader| {
                reader.read_u64()
            })?;
        let recovery_delay = decode_field(
            reader,
            "DefinitionChange.recovery_delay",
            RecoveryDelay::decode_from,
        )?;
        let watchtowers = decode_field(reader, "DefinitionChange.watchtowers", |reader| {
            decode_list(reader, "DefinitionChange.watchtowers", MAX_WATCHTOWERS).map(
                |watchtowers| {
                    BoundedVec::new(watchtowers)
                        .expect("decode_list read at most MAX_WATCHTOWERS watchtowers")
                },
            )
        })?;
        let guardian = match reader.read_u8()? {
            FIELD_ABSENT => None,
            CHANGE_CUSTODY_CLEARED => Some(None),
            CHANGE_CUSTODY_SET => Some(Some(Address::decode_from(reader)?)),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "DefinitionChange.guardian",
                    tag,
                });
            }
        };
        Ok(Self {
            key_hashes,
            threshold,
            transfer_delay_seconds,
            owner_delay_seconds,
            recovery_delay,
            watchtowers,
            guardian,
        })
    }
}

#[cfg(test)]
#[path = "account_definition_test.rs"]
mod account_definition_test;
