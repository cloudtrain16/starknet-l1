//! The transaction of the account design (`docs/agents/WORKING_DESIGN.md`, item 28; requirement
//! AS-N-09 for the custody route, AS-N-11 to AS-N-13 for alerts), in three kinds: an action an
//! account sends, a cancel and an execute. Every kind is stored, pooled and listed by a block
//! under its hash, the ledger hash of its body under the kind's tag, so one table and one pool
//! hold all three. What waits, for how long and who cancels it is item 30 there.
//!
//! [`Transaction`] here is what the storage trait of the account design stores. It replaces
//! [`crate::transaction::Transaction`] once the block producer moves to the account design;
//! until then both exist and the node uses only the old one.

use core::fmt;

use crate::LedgerHasher;
use crate::account_definition::{
    AccountDeclaration, AccountDefinition, DefinitionChange, MAX_ACCOUNT_DECLARATION_BYTES,
    MAX_DEFINITION_CHANGE_BYTES,
};
use crate::authorization::{Authorization, AuthorizationError, MAX_AUTHORIZATION_BYTES};
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::hash::{DIGEST_LEN, DomainTag, LedgerHash};
use crate::signer_set::SignerSet;
use crate::transaction::{
    AMOUNT_BYTES, Address, Amount, KeyHash, MAX_RECIPIENTS, NONCE_BYTES, Nonce, TRANSFER_BYTES,
    Transfers, TxHash, have_positive_amounts,
};

/// Domain tag of an action's hash.
pub const ACTION_HASH_TAG: DomainTag = DomainTag::new("SNPQ/ACTION/v0");
/// Domain tag of a cancel's hash.
pub const CANCEL_HASH_TAG: DomainTag = DomainTag::new("SNPQ/CANCEL/v0");
/// Domain tag of an execute's hash.
pub const EXECUTE_HASH_TAG: DomainTag = DomainTag::new("SNPQ/EXECUTE/v0");

/// The version of a transaction's format: what its body's fields are and how they encode. Every
/// body carries it as its first field, so it is the first byte of the encoding and part of the
/// hash that is signed: a signature on a body of one version never authorizes a body of
/// another. A node rejects a version it does not know. A later format adds a variant here; the
/// hash tags keep their `v0`.
///
/// Version 0 was the format whose action body said whether it was signed with the custodian
/// in a flag. No node reads it any more: a body of version 0 is one of a version this code
/// does not know.
///
/// Encoded as one byte, the version's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum TransactionVersion {
    /// The format this module defines: an action's body names its signer set
    /// (`docs/agents/ACCOUNT_TX_DESIGN.md`, part 1).
    #[default]
    V1 = 1,
}

impl TransactionVersion {
    /// The version's number, its encoding.
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// The version with that number; `None` for a version this code does not know.
    pub const fn from_number(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::V1),
            _ => None,
        }
    }
}

/// Which StarknetPQ network a transaction is for: its chain id. It is the peer protocol's
/// network id, the same type: the peer crate re-exports this one, for a node's handshake and
/// its discovery record. Every body carries it next to
/// the version, so it is part of the hash that is signed: a transaction signed for one network
/// is not valid on another, even where the account has the same address and nonce. A node
/// rejects a transaction whose network is not its own.
///
/// Encoded as a `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetworkId(pub u64);

impl fmt::Display for TransactionVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.number().fmt(formatter)
    }
}

impl Encode for TransactionVersion {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.number());
    }
}

impl Decode for TransactionVersion {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let tag = reader.read_u8()?;
        Self::from_number(tag).ok_or(DecodeError::UnknownTag {
            type_name: "TransactionVersion",
            tag,
        })
    }
}

impl Encode for NetworkId {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for NetworkId {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u64().map(Self)
    }
}

/// Bytes of an encoded [`TransactionVersion`].
const VERSION_BYTES: usize = 1;
/// Bytes of an encoded [`NetworkId`].
const NETWORK_BYTES: usize = 8;
/// Bytes of the fixed part of an encoded [`ActionBody`]: the version, the network, the sender,
/// the nonce, the two prices, the signer set, the declaration's tag
/// and the action's tag.
const ACTION_BODY_FIXED_BYTES: usize =
    VERSION_BYTES + NETWORK_BYTES + DIGEST_LEN + NONCE_BYTES + 2 * AMOUNT_BYTES + 1 + 1 + 1;
/// Bytes of an encoded [`Transfers`] with [`MAX_RECIPIENTS`] transfers, with its `u32` count.
const MAX_TRANSFERS_BYTES: usize = 4 + MAX_RECIPIENTS * TRANSFER_BYTES;
/// Longest payload of an [`Action`]: the longer of a full transfer list and a definition change.
const MAX_ACTION_PAYLOAD_BYTES: usize = if MAX_TRANSFERS_BYTES > MAX_DEFINITION_CHANGE_BYTES {
    MAX_TRANSFERS_BYTES
} else {
    MAX_DEFINITION_CHANGE_BYTES
};
/// Longest encoded [`ActionBody`], in bytes: a declaration and the longest action. Every field
/// is capped, so no body encodes longer.
pub const MAX_ACTION_BODY_BYTES: usize =
    ACTION_BODY_FIXED_BYTES + MAX_ACCOUNT_DECLARATION_BYTES + MAX_ACTION_PAYLOAD_BYTES;
/// Longest encoded [`AccountAuthorization`], in bytes: the owner's authorization, the custody
/// authorization's tag and the custody authorization.
pub const MAX_ACCOUNT_AUTHORIZATION_BYTES: usize = 2 * MAX_AUTHORIZATION_BYTES + 1;
/// Bytes of an encoded [`CancelBody`]: the version, the network, the pending transaction's
/// hash, the two prices, whether it is signed with the custodian.
pub const CANCEL_BODY_BYTES: usize =
    VERSION_BYTES + NETWORK_BYTES + DIGEST_LEN + 2 * AMOUNT_BYTES + 1;
/// Bytes of an encoded [`ExecuteBody`]: the version, the network, the pending transaction's
/// hash.
pub const EXECUTE_BODY_BYTES: usize = VERSION_BYTES + NETWORK_BYTES + DIGEST_LEN;

/// Highest alert level (requirements parameter `MAX_ALERT_LEVEL`): the number of levels above
/// [`AlertLevel::None`].
pub const MAX_ALERT_LEVEL: u8 = 3;

/// An account's alert level (AS-N-11, AS-N-12): what an [`Action::Alert`] sets, and what every
/// account that lists the sender as an AI guardian waits on. Level `n` means the network's
/// `ALERT_DELAY[n]`; the sender picks a level, never a duration. The names and their number
/// are placeholders.
///
/// Encoded as one byte, the level's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum AlertLevel {
    /// No alert; the default, and what clears an alert.
    #[default]
    None = 0,
    Low = 1,
    Medium = 2,
    High = 3,
}

impl AlertLevel {
    /// Every level, lowest first.
    pub const ALL: [Self; 4] = [Self::None, Self::Low, Self::Medium, Self::High];

    /// The level's number: 0 for none, up to [`MAX_ALERT_LEVEL`]; the index into the network's
    /// `ALERT_DELAY` table.
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// The level with that number; `None` above [`MAX_ALERT_LEVEL`].
    pub const fn from_number(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::None),
            1 => Some(Self::Low),
            2 => Some(Self::Medium),
            3 => Some(Self::High),
            _ => None,
        }
    }
}

impl fmt::Display for AlertLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.number().fmt(formatter)
    }
}

impl Encode for AlertLevel {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.number());
    }
}

impl Decode for AlertLevel {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let tag = reader.read_u8()?;
        Self::from_number(tag).ok_or(DecodeError::UnknownTag {
            type_name: "AlertLevel",
            tag,
        })
    }
}

const ACTION_TRANSFERS: u8 = 0;
const ACTION_CHANGE_DEFINITION: u8 = 1;
const ACTION_ALERT: u8 = 2;
const DECLARATION_ABSENT: u8 = 0;
const DECLARATION_PRESENT: u8 = 1;

/// What an account's transaction does when it executes: one of the three, never more.
///
/// Encoded as one tag byte (0 transfers, 1 definition change, 2 alert), then the payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Moves STRK to the recipients, in order.
    Transfers(Transfers),
    /// Changes some fields of the sender's definition; see [`DefinitionChange`].
    ChangeDefinition(DefinitionChange),
    /// Sets the sender's alert level (AS-N-12). Any account may send one; the accounts that
    /// list the sender as an AI guardian wait while its alert lasts (AS-N-14). An alert that
    /// raises the level takes effect in the block that includes it. One that lowers it waits
    /// the delay of the sender's current level, whatever the sender's own delay, and one at
    /// the current level is invalid. [`AlertLevel::None`] clears the alert. The custody
    /// guardian has no part in an alert ([`ActionBodyError::AlertSignedWithCustodian`]).
    Alert(AlertLevel),
}

impl Action {
    const fn tag(&self) -> u8 {
        match self {
            Self::Transfers(_) => ACTION_TRANSFERS,
            Self::ChangeDefinition(_) => ACTION_CHANGE_DEFINITION,
            Self::Alert(_) => ACTION_ALERT,
        }
    }

    /// The payload's encoded length, after the tag.
    fn payload_encoded_len(&self) -> usize {
        match self {
            Self::Transfers(transfers) => 4 + transfers.len() * TRANSFER_BYTES,
            Self::ChangeDefinition(change) => change.encoded_len(),
            Self::Alert(_) => 1,
        }
    }
}

impl Encode for Action {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.tag());
        match self {
            Self::Transfers(transfers) => transfers.encode_to(out),
            Self::ChangeDefinition(change) => change.encode_to(out),
            Self::Alert(level) => level.encode_to(out),
        }
    }
}

impl Decode for Action {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match reader.read_u8()? {
            ACTION_TRANSFERS => {
                Self::Transfers(Transfers::decode_named(reader, "ActionBody.transfers")?)
            }
            ACTION_CHANGE_DEFINITION => {
                Self::ChangeDefinition(DefinitionChange::decode_from(reader)?)
            }
            ACTION_ALERT => Self::Alert(AlertLevel::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "Action",
                    tag,
                });
            }
        })
    }
}

/// What an account signs to send an action. A transfer or a definition change
/// executes at once when it has nothing to wait for, and otherwise waits as a delayed action
/// of the account until an execute or a cancel names it. An [`Action::Alert`] has its own
/// rule: a raise executes at once and a lowering waits.
///
/// [`Self::check`] holds the rules a body is held to on its own, before any state is read or
/// any signature verified.
///
/// Encoded as its fields in declaration order: the version, the network, the sender, the
/// nonce, the two prices, the signer set as one byte (0 owner, 1 both, 2 guardian), the
/// declaration as one byte (0 absent, 1 present) then the declaration when present, and
/// the action.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ActionBody {
    /// The format of this body.
    pub version: TransactionVersion,
    /// The network this transaction is for.
    pub network: NetworkId,
    /// The account that pays, and whose nonce the transaction uses.
    pub sender: Address,
    /// The sender's nonce this transaction expects.
    pub nonce: Nonce,
    /// The most the transaction pays per unit of gas; a block includes it only if its base
    /// price is at most this. The block's base price times the gas is burned.
    pub price: Amount,
    /// The most of `price`, per unit of gas, that goes to the block's producer.
    pub priority: Amount,
    /// Who signs this action (`docs/agents/ACCOUNT_TX_DESIGN.md`, part 1): the sender's own
    /// keys ([`SignerSet::Owner`]), or those and the custody guardian of the sender's
    /// definition beside them ([`SignerSet::Both`], AS-N-09). It is part of the hash every
    /// signer signs, so nobody can strip the custody authorization from a transaction, or add
    /// one, and keep it valid: an action carries a custody authorization exactly when this is
    /// `both`, which a decoder, [`Transaction::verify`] and [`Transaction::check_signer_keys`]
    /// check. An [`Action::Alert`] is signed by the owner alone. [`SignerSet::Guardian`] has
    /// its byte in the encoding and no rule yet: [`Self::check`] refuses it.
    pub signer_set: SignerSet,
    /// The sender's definition with its salt, present exactly when `nonce` is 0: the account's
    /// first transaction declares the account, and may act in the same transaction.
    /// A decoder rejects a body with a declaration at another nonce, or none at nonce 0. The
    /// declaration must hash to `sender`, which [`Self::check`] checks on the body alone; the
    /// node writes the definition to the state, and from then on reads the key hashes, the
    /// delay and the guardians there. The nonce is the body's, not part of the declaration.
    pub declaration: Option<AccountDeclaration>,
    pub action: Action,
}

/// Why an action's body is invalid on its own, in every state and whoever signs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionBodyError {
    /// The body is an account's first, at nonce 0, and carries no declaration.
    NoDeclarationAtNonceZero,
    /// The body carries a declaration at `nonce`, which is not 0.
    DeclarationAfterNonceZero { nonce: Nonce },
    /// The declaration hashes to `declared`, not to the body's sender.
    DeclarationNotSenders { declared: Address },
    /// The body's signer set is the guardian alone, which no rule allows yet: it is for the
    /// recovery of `docs/agents/ACCOUNT_TX_DESIGN.md`, 5.2.
    GuardianSignerSet,
    /// An alert whose body says it is signed with the custodian. The custody guardian has no
    /// part in an alert: the account's keys alone send one.
    AlertSignedWithCustodian,
    /// A transfer of the body moves nothing (the Amount rule).
    NonPositiveAmount,
}

impl fmt::Display for ActionBodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDeclarationAtNonceZero => {
                formatter.write_str("an action at nonce 0 carries no declaration")
            }
            Self::DeclarationAfterNonceZero { nonce } => {
                write!(
                    formatter,
                    "an action at nonce {nonce} carries a declaration"
                )
            }
            Self::DeclarationNotSenders { declared } => write!(
                formatter,
                "the declaration is the one of {declared}, not of the sender"
            ),
            Self::GuardianSignerSet => {
                formatter.write_str("an action that the guardian alone signs")
            }
            Self::AlertSignedWithCustodian => {
                formatter.write_str("an alert that is signed with the custodian")
            }
            Self::NonPositiveAmount => formatter.write_str("a transfer of no amount"),
        }
    }
}

impl std::error::Error for ActionBodyError {}

impl ActionBody {
    /// The action's hash: the ledger hash under [`ACTION_HASH_TAG`] of the body's encoding. The
    /// authorization is not part of it.
    pub fn action_hash(&self) -> TxHash {
        TxHash(LedgerHasher::hash(ACTION_HASH_TAG, &self.encode()))
    }

    /// Whether the body keeps the rules it is held to on its own, in every state and whoever
    /// signs it:
    ///
    /// - a declaration is present exactly at nonce 0, which a decoder also checks;
    /// - the declaration hashes to `sender`. Without this anyone could declare their own keys
    ///   for an address that holds coins, since a declaration is the first definition the
    ///   state holds for its account;
    /// - the signer set is not the guardian alone;
    /// - an alert is not signed with the custodian;
    /// - every transfer moves a positive amount (the Amount rule).
    ///
    /// The version and the limits of every list are the type's. That the network is the
    /// node's own is the node's to check, and so is everything that reads the state.
    ///
    /// # Errors
    ///
    /// The first rule broken, in the order above.
    pub fn check(&self) -> Result<(), ActionBodyError> {
        match (&self.declaration, self.nonce.0) {
            (None, 0) => return Err(ActionBodyError::NoDeclarationAtNonceZero),
            (Some(_), nonce) if nonce != 0 => {
                return Err(ActionBodyError::DeclarationAfterNonceZero { nonce: self.nonce });
            }
            (Some(declaration), _) => {
                let declared = declaration.address();
                if declared != self.sender {
                    return Err(ActionBodyError::DeclarationNotSenders { declared });
                }
            }
            (None, _) => {}
        }
        if self.signer_set == SignerSet::Guardian {
            return Err(ActionBodyError::GuardianSignerSet);
        }
        match &self.action {
            Action::Alert(_) if self.signed_with_custodian() => {
                Err(ActionBodyError::AlertSignedWithCustodian)
            }
            Action::Transfers(transfers) if !have_positive_amounts(transfers.as_slice()) => {
                Err(ActionBodyError::NonPositiveAmount)
            }
            Action::Transfers(_) | Action::ChangeDefinition(_) | Action::Alert(_) => Ok(()),
        }
    }

    /// Whether the custody guardian signs this action beside the sender: the signer set is
    /// [`SignerSet::Both`]. The rules of today read it where the body had a flag.
    pub fn signed_with_custodian(&self) -> bool {
        self.signer_set == SignerSet::Both
    }

    /// The length of the body's canonical encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        ACTION_BODY_FIXED_BYTES
            + self
                .declaration
                .as_ref()
                .map_or(0, AccountDeclaration::encoded_len)
            + self.action.payload_encoded_len()
    }
}

impl Encode for ActionBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.version.encode_to(out);
        self.network.encode_to(out);
        self.sender.encode_to(out);
        self.nonce.encode_to(out);
        self.price.encode_to(out);
        self.priority.encode_to(out);
        self.signer_set.encode_to(out);
        match &self.declaration {
            None => out.push(DECLARATION_ABSENT),
            Some(declaration) => {
                out.push(DECLARATION_PRESENT);
                declaration.encode_to(out);
            }
        }
        self.action.encode_to(out);
    }
}

impl Decode for ActionBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = TransactionVersion::decode_from(reader)?;
        let network = NetworkId::decode_from(reader)?;
        let sender = Address::decode_from(reader)?;
        let nonce = Nonce::decode_from(reader)?;
        let price = Amount::decode_from(reader)?;
        let priority = Amount::decode_from(reader)?;
        let signer_set = SignerSet::decode_from(reader)?;
        let declaration = match reader.read_u8()? {
            DECLARATION_ABSENT => None,
            DECLARATION_PRESENT => Some(AccountDeclaration::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "ActionBody.declaration",
                    tag,
                });
            }
        };
        if (nonce.0 == 0) != declaration.is_some() {
            return Err(DecodeError::Invalid {
                type_name: "ActionBody",
                reason: "a declaration is present exactly at nonce 0",
            });
        }
        Ok(Self {
            version,
            network,
            sender,
            nonce,
            price,
            priority,
            signer_set,
            declaration,
            action: Action::decode_from(reader)?,
        })
    }
}

const CUSTODY_ABSENT: u8 = 0;
const CUSTODY_PRESENT: u8 = 1;

/// Who authorizes an action or a cancel: the account's keys, and the custody guardian of the
/// account's definition when it co-signs (AS-N-09). Every signature is on the
/// body's hash. The custody guardian is not named here: the account's definition names it.
///
/// Encoded as the owner's authorization, then the custody authorization as one byte (0 absent,
/// 1 present) and the authorization when present.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountAuthorization {
    /// The account's own authorization.
    pub owner: Authorization,
    /// The custody guardian's authorization, present exactly when an action's body names the
    /// signer set `both`, or a cancel's `signed_with_custodian` is set. A transfer or a
    /// definition change that carries it has no delay of its own, and only a cancel that
    /// carries it cancels such an action.
    pub custody: Option<Authorization>,
}

impl AccountAuthorization {
    /// The length of the encoding, in bytes, computed without encoding it: the owner's
    /// authorization, the custody tag and the custody authorization when present. At most
    /// [`MAX_ACCOUNT_AUTHORIZATION_BYTES`].
    pub fn encoded_len(&self) -> usize {
        self.owner.encoded_len() + 1 + self.custody.as_ref().map_or(0, Authorization::encoded_len)
    }
}

impl Encode for AccountAuthorization {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.owner.encode_to(out);
        match &self.custody {
            None => out.push(CUSTODY_ABSENT),
            Some(custody) => {
                out.push(CUSTODY_PRESENT);
                custody.encode_to(out);
            }
        }
    }
}

impl Decode for AccountAuthorization {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let owner = Authorization::decode_from(reader)?;
        let custody = match reader.read_u8()? {
            CUSTODY_ABSENT => None,
            CUSTODY_PRESENT => Some(Authorization::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "AccountAuthorization.custody",
                    tag,
                });
            }
        };
        Ok(Self { owner, custody })
    }
}

/// What the account signs to cancel one of its pending transactions. Valid while
/// that transaction is pending. It names the transaction by its hash, since an account may have
/// several pending; the account it belongs to is the pending transaction's sender, read from
/// the state.
///
/// Encoded as its fields in declaration order, `signed_with_custodian` as one byte (0 no,
/// 1 yes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CancelBody {
    /// The format of this body.
    pub version: TransactionVersion,
    /// The network this transaction is for.
    pub network: NetworkId,
    /// The hash of the pending action it cancels.
    pub pending: TxHash,
    /// The most the cancel pays per unit of gas, as an action's `price`.
    pub price: Amount,
    /// The most of `price`, per unit of gas, that goes to the block's producer.
    pub priority: Amount,
    /// Whether the custody guardian of the account's definition signs this cancel beside the
    /// account's keys. As for an action, it is part of the hash both sign, and a cancel
    /// carries a custody authorization exactly when it is set, which a decoder,
    /// [`Transaction::verify`] and [`Transaction::check_signer_keys`] check. A cancel is valid
    /// only in the form of the action it names: set exactly when that action was signed with
    /// the custodian, which the node reads from the state. So the account's keys alone cancel
    /// what they alone requested, and the custody guardian alone cancels nothing.
    pub signed_with_custodian: bool,
}

impl CancelBody {
    /// The cancel's hash: the ledger hash under [`CANCEL_HASH_TAG`] of the body's encoding.
    pub fn cancel_hash(&self) -> TxHash {
        TxHash(LedgerHasher::hash(CANCEL_HASH_TAG, &self.encode()))
    }
}

impl Encode for CancelBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.version.encode_to(out);
        self.network.encode_to(out);
        self.pending.encode_to(out);
        self.price.encode_to(out);
        self.priority.encode_to(out);
        out.push(u8::from(self.signed_with_custodian));
    }
}

impl Decode for CancelBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            version: TransactionVersion::decode_from(reader)?,
            network: NetworkId::decode_from(reader)?,
            pending: TxHash::decode_from(reader)?,
            price: Amount::decode_from(reader)?,
            priority: Amount::decode_from(reader)?,
            signed_with_custodian: reader.read_bool("CancelBody.signed_with_custodian")?,
        })
    }
}

/// What executes a pending transaction once its delay passed. Nobody signs it:
/// the pending transaction was authorized when it was announced, and the entry is valid at
/// most once. Its hash depends on the version, the network and the pending transaction's hash
/// alone, so every party that builds it builds the same transaction.
///
/// Encoded as its fields in declaration order: the version, the network, then the pending
/// transaction's hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExecuteBody {
    /// The format of this body.
    pub version: TransactionVersion,
    /// The network this transaction is for.
    pub network: NetworkId,
    /// The hash of the pending action it executes.
    pub pending: TxHash,
}

impl ExecuteBody {
    /// The execute's hash: the ledger hash under [`EXECUTE_HASH_TAG`] of the body's encoding.
    pub fn execute_hash(&self) -> TxHash {
        TxHash(LedgerHasher::hash(EXECUTE_HASH_TAG, &self.encode()))
    }
}

impl Encode for ExecuteBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.version.encode_to(out);
        self.network.encode_to(out);
        self.pending.encode_to(out);
    }
}

impl Decode for ExecuteBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            version: TransactionVersion::decode_from(reader)?,
            network: NetworkId::decode_from(reader)?,
            pending: TxHash::decode_from(reader)?,
        })
    }
}

/// Why a transaction's authorizations do not authorize it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// An authorization fails for the account it must come from.
    Authorization(AuthorizationError),
    /// An action carries a custody authorization, but the sender's definition names no
    /// custody guardian.
    NoCustodyGuardian,
    /// The hash of the owner's key, the key of `key_address`, is not one of the definition's
    /// key hashes.
    NotAnAccountKey { key_address: Address },
    /// The definition asks for `threshold` of its keys, and an authorization carries one
    /// signature.
    ThresholdNotMet { threshold: u8 },
    /// An action's body is invalid on its own ([`ActionBody::check`]), so nothing authorizes
    /// it: a declaration that does not hash to the sender is the case that matters here.
    Body(ActionBodyError),
    /// An action carries a declaration, and the definition it is verified under is another.
    DefinitionNotDeclared,
    /// A cancel's body says whether it is signed with the custodian, and the authorization
    /// says otherwise.
    CustodyMismatch {
        signed_with_custodian: bool,
        authorization_present: bool,
    },
    /// An action's body names `signer_set`, and the authorization does not carry the
    /// signatures of that set: a custody authorization is there exactly when
    /// `custody_authorization_present`, and belongs with `both` alone.
    SignerSetMismatch {
        signer_set: SignerSet,
        custody_authorization_present: bool,
    },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorization(error) => error.fmt(formatter),
            Self::NoCustodyGuardian => formatter
                .write_str("a custody authorization for an account with no custody guardian"),
            Self::NotAnAccountKey { key_address } => write!(
                formatter,
                "the key of {key_address} is not a key of the account's definition"
            ),
            Self::ThresholdNotMet { threshold } => write!(
                formatter,
                "the definition asks for {threshold} signatures and an authorization carries one"
            ),
            Self::Body(error) => error.fmt(formatter),
            Self::DefinitionNotDeclared => {
                formatter.write_str("the definition is not the one the action declares")
            }
            Self::CustodyMismatch {
                signed_with_custodian,
                authorization_present,
            } => write!(
                formatter,
                "the body says signed with the custodian: {signed_with_custodian}, and a custody authorization is present: {authorization_present}"
            ),
            Self::SignerSetMismatch {
                signer_set,
                custody_authorization_present,
            } => write!(
                formatter,
                "the body names the signer set {signer_set}, and a custody authorization is \
                 present: {custody_authorization_present}"
            ),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<AuthorizationError> for VerifyError {
    fn from(error: AuthorizationError) -> Self {
        Self::Authorization(error)
    }
}

impl From<ActionBodyError> for VerifyError {
    fn from(error: ActionBodyError) -> Self {
        Self::Body(error)
    }
}

const KIND_ACTION: u8 = 0;
const KIND_CANCEL: u8 = 1;
const KIND_EXECUTE: u8 = 2;

/// The body of a transaction of any kind, without its authorization: what the transaction's
/// hash covers, what a block commits to and what executing the transaction reads. A node holds
/// a transaction as its body alone where a proof stands for its authorization.
///
/// Encoded as the kind byte of a [`Transaction`] (0 action, 1 cancel, 2 execute), then the
/// body: the transaction's encoding up to its authorization.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransactionBody {
    /// The body of an action. Boxed: with a declaration it is far larger than the other kinds.
    Action(Box<ActionBody>),
    Cancel(CancelBody),
    Execute(ExecuteBody),
}

impl TransactionBody {
    /// Longest encoding of a body of any kind, in bytes: the kind byte and the longest action
    /// body.
    pub const MAX_ENCODED_BYTES: usize = 1 + MAX_ACTION_BODY_BYTES;

    /// The hash of the transaction with this body: the body's hash under its kind's tag.
    pub fn tx_hash(&self) -> TxHash {
        match self {
            Self::Action(body) => body.action_hash(),
            Self::Cancel(body) => body.cancel_hash(),
            Self::Execute(body) => body.execute_hash(),
        }
    }

    /// The network the transaction is for, which a body of every kind names.
    pub const fn network(&self) -> NetworkId {
        match self {
            Self::Action(body) => body.network,
            Self::Cancel(body) => body.network,
            Self::Execute(body) => body.network,
        }
    }

    /// The length of the encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        1 + match self {
            Self::Action(body) => body.encoded_len(),
            Self::Cancel(_) => CANCEL_BODY_BYTES,
            Self::Execute(_) => EXECUTE_BODY_BYTES,
        }
    }

    /// The body of an action; `None` for a cancel and an execute.
    pub fn action_body(&self) -> Option<&ActionBody> {
        match self {
            Self::Action(body) => Some(body),
            Self::Cancel(_) | Self::Execute(_) => None,
        }
    }

    const fn kind_byte(&self) -> u8 {
        match self {
            Self::Action(_) => KIND_ACTION,
            Self::Cancel(_) => KIND_CANCEL,
            Self::Execute(_) => KIND_EXECUTE,
        }
    }
}

impl Encode for TransactionBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.kind_byte());
        match self {
            Self::Action(body) => body.encode_to(out),
            Self::Cancel(body) => body.encode_to(out),
            Self::Execute(body) => body.encode_to(out),
        }
    }
}

impl Decode for TransactionBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match reader.read_u8()? {
            KIND_ACTION => Self::Action(Box::new(ActionBody::decode_from(reader)?)),
            KIND_CANCEL => Self::Cancel(CancelBody::decode_from(reader)?),
            KIND_EXECUTE => Self::Execute(ExecuteBody::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "TransactionBody",
                    tag,
                });
            }
        })
    }
}

/// A transaction of the account design: one of three kinds.
///
/// Identified by [`Self::tx_hash`], the hash of its body under its kind's tag, never by the
/// authorization. As for [`crate::transaction::Transaction`], the derived equality compares the
/// whole value: key maps and deduplication on the hash.
///
/// Encoded as one kind byte (0 action, 1 cancel, 2 execute), then the body, then the
/// authorization for the kinds that carry one, with no framing between them. An action or a
/// cancel whose body and authorization disagree on the custodian's signature does not decode.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Transaction {
    /// An account's action: executed at once, or announced in the block that includes it and
    /// executed after the sender's delay. The body is boxed: with a definition it
    /// is far larger than the other kinds.
    Action {
        body: Box<ActionBody>,
        authorization: AccountAuthorization,
    },
    /// Removes one of the sender's pending transactions.
    Cancel {
        body: CancelBody,
        authorization: AccountAuthorization,
    },
    /// Executes a pending transaction.
    Execute { body: ExecuteBody },
}

/// The hashes of the keys whose signatures a transaction carries
/// ([`PublicKey::key_hash`](crate::PublicKey::key_hash)): the owner's, then the custody
/// guardian's. What execution compares with the definitions in the state, where it checks that
/// each is a key of the definition it signs under and that they meet its threshold. The default
/// value, with neither, is an execute's, which nobody signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SignerKeyHashes {
    /// The hash of the owner authorization's key; `None` only for an execute.
    pub owner: Option<KeyHash>,
    /// The hash of the custody authorization's key; `None` for a transaction that carries no
    /// custody authorization.
    pub custodian: Option<KeyHash>,
}

impl Transaction {
    /// Longest encoding of any kind, in bytes: the kind byte, the longest action body and the
    /// longest authorization. A cancel is shorter, since its body is fixed-size and small.
    pub const MAX_ENCODED_BYTES: usize =
        1 + MAX_ACTION_BODY_BYTES + MAX_ACCOUNT_AUTHORIZATION_BYTES;

    /// The hash the transaction is identified by: its body's hash under its kind's tag.
    pub fn tx_hash(&self) -> TxHash {
        match self {
            Self::Action { body, .. } => body.action_hash(),
            Self::Cancel { body, .. } => body.cancel_hash(),
            Self::Execute { body } => body.execute_hash(),
        }
    }

    /// The transaction's body, without its authorization. Its hash is [`Self::tx_hash`].
    pub fn body(&self) -> TransactionBody {
        match self {
            Self::Action { body, .. } => TransactionBody::Action(body.clone()),
            Self::Cancel { body, .. } => TransactionBody::Cancel(*body),
            Self::Execute { body } => TransactionBody::Execute(*body),
        }
    }

    /// The transaction's body, with its authorization dropped.
    pub fn into_body(self) -> TransactionBody {
        match self {
            Self::Action { body, .. } => TransactionBody::Action(body),
            Self::Cancel { body, .. } => TransactionBody::Cancel(body),
            Self::Execute { body } => TransactionBody::Execute(body),
        }
    }

    /// The account the body names as the one whose definition authorizes the transaction: the
    /// sender of an action. `None` for a cancel and an execute, which name only the pending
    /// transaction; its sender is read from the state.
    pub fn sender(&self) -> Option<Address> {
        match self {
            Self::Action { body, .. } => Some(body.sender),
            Self::Cancel { .. } | Self::Execute { .. } => None,
        }
    }

    /// The sender's nonce an action expects. `None` for a cancel and an execute, which carry
    /// no nonce: the pending transaction they name is valid once.
    pub fn nonce(&self) -> Option<Nonce> {
        self.action_body().map(|body| body.nonce)
    }

    /// The network the transaction is for, which a body of every kind names.
    pub const fn network(&self) -> NetworkId {
        match self {
            Self::Action { body, .. } => body.network,
            Self::Cancel { body, .. } => body.network,
            Self::Execute { body } => body.network,
        }
    }

    /// The body of an action; `None` for a cancel and an execute.
    pub fn action_body(&self) -> Option<&ActionBody> {
        match self {
            Self::Action { body, .. } => Some(body),
            Self::Cancel { .. } | Self::Execute { .. } => None,
        }
    }

    /// The length of the encoding, in bytes, computed without encoding it: the kind byte, the
    /// body, and the authorization of a kind that carries one. At most
    /// [`Self::MAX_ENCODED_BYTES`].
    pub fn encoded_len(&self) -> usize {
        1 + match self {
            Self::Action {
                body,
                authorization,
            } => body.encoded_len() + authorization.encoded_len(),
            Self::Cancel { authorization, .. } => CANCEL_BODY_BYTES + authorization.encoded_len(),
            Self::Execute { .. } => EXECUTE_BODY_BYTES,
        }
    }

    /// The authorization of an action or a cancel: the owner's, and the custody guardian's
    /// when it co-signs. `None` for an execute, which nobody signs.
    pub fn account_authorization(&self) -> Option<&AccountAuthorization> {
        match self {
            Self::Action { authorization, .. } | Self::Cancel { authorization, .. } => {
                Some(authorization)
            }
            Self::Execute { .. } => None,
        }
    }

    /// How many signatures the transaction carries: 0 for an execute, 1 for an action or a
    /// cancel the owner signs alone, 2 for one the custody guardian co-signs. Not how many the
    /// state asks for, which is what gas charges
    /// ([`num_required_signatures`](crate::num_required_signatures)).
    pub fn num_signatures(&self) -> usize {
        self.account_authorization().map_or(0, |authorization| {
            1 + usize::from(authorization.custody.is_some())
        })
    }

    /// The owner's authorization, when it is the only signature the transaction carries: an
    /// action or a cancel with no custody authorization. `None` for one the custody guardian
    /// co-signs, and for an execute, which carries none. This is the one definition of a
    /// transaction that carries exactly one signature.
    pub fn sole_signature(&self) -> Option<&Authorization> {
        self.account_authorization()
            .and_then(|authorization| match authorization.custody {
                None => Some(&authorization.owner),
                Some(_) => None,
            })
    }

    /// The hashes of the keys of the signatures the transaction carries, which this does not
    /// verify: for a transaction whose signatures were verified before it was kept. It is
    /// what [`Self::verify_signatures`] returns when they verify.
    pub fn signer_key_hashes(&self) -> SignerKeyHashes {
        self.account_authorization()
            .map_or_else(SignerKeyHashes::default, |authorization| SignerKeyHashes {
                owner: Some(authorization.owner.public_key().key_hash()),
                custodian: authorization
                    .custody
                    .as_ref()
                    .map(|custody| custody.public_key().key_hash()),
            })
    }

    /// Whether the signers' keys can authorize the transaction in some state, on the
    /// transaction alone: no state is read and no signature is verified.
    ///
    /// - An action carries the signatures of the signer set its body names: a custody
    ///   authorization exactly when the set is `both`. The guardian alone signs nothing yet.
    ///   A cancel carries a custody authorization exactly when its body says it is signed
    ///   with the custodian.
    /// - An account's first action carries its declaration, which is the definition its
    ///   signers are checked against when it executes, since the state holds none for the
    ///   account yet. The owner's key is one of the declaration's keys.
    ///
    /// The owner's key of any later action, and of a cancel, is checked against the
    /// definition the state holds when the transaction executes, and so is the custody
    /// guardian's key against the guardian's own definition. A first action that declares a
    /// threshold above one is not refused here: that is the state's rule too.
    ///
    /// # Errors
    ///
    /// For the first rule [`VerifyError::SignerSetMismatch`] for an action, or
    /// [`VerifyError::Body`] with [`ActionBodyError::GuardianSignerSet`], and
    /// [`VerifyError::CustodyMismatch`] for a cancel; then [`VerifyError::NotAnAccountKey`]
    /// for the second.
    pub fn check_signer_keys(&self) -> Result<(), VerifyError> {
        match self {
            Self::Action {
                body,
                authorization,
            } => {
                check_signer_set_presence(authorization, body.signer_set)?;
                match &body.declaration {
                    Some(declaration) => {
                        check_owner_key(&authorization.owner, &declaration.definition)
                    }
                    None => Ok(()),
                }
            }
            Self::Cancel {
                body,
                authorization,
            } => check_custody_presence(authorization, body.signed_with_custodian),
            Self::Execute { .. } => Ok(()),
        }
    }

    /// Whether the transaction's signatures are good, as far as they can be judged without
    /// the state: [`Self::check_signer_keys`], then each signature it carries, the owner's and
    /// the custody guardian's, verifies on [`Self::tx_hash`] under its own key. The keys it
    /// returns are then what the signatures attest, and execution checks them against the
    /// definitions at the transaction's point in its block: whether each is one of the keys
    /// it signs for, and whether they meet the threshold. An execute carries no signature and
    /// always verifies, with no key.
    ///
    /// This, not [`Self::verify`], is how a node checks a transaction before it executes it:
    /// `verify` needs the definition of the account that authorizes the transaction, which
    /// for a later action or a cancel only the state at its point holds.
    ///
    /// # Errors
    ///
    /// The first rule broken, in the order above: [`Self::check_signer_keys`]'s errors, then
    /// [`VerifyError::Authorization`] for a signature that does not verify, the owner's first.
    pub fn verify_signatures(&self) -> Result<SignerKeyHashes, VerifyError> {
        self.check_signer_keys()?;
        if let Some(authorization) = self.account_authorization() {
            let tx_hash = self.tx_hash();
            authorization.owner.verify_tx_signature(&tx_hash)?;
            if let Some(custody) = &authorization.custody {
                custody.verify_tx_signature(&tx_hash)?;
            }
        }
        Ok(self.signer_key_hashes())
    }

    /// Whether the authorizations authorize the transaction under `definition`, the definition
    /// of the account that must authorize it: the one the state holds for [`Self::sender`], or
    /// for the pending transaction's sender for a cancel. An account's first action carries its
    /// declaration, and the state holds nothing yet: `definition` is then the declaration's, and
    /// this checks that it is. For any other action the caller answers for `definition` being
    /// the sender's, since a definition does not name its account. An action whose body is
    /// invalid on its own ([`ActionBody::check`]) is not authorized, which covers a
    /// declaration that does not hash to the sender.
    ///
    /// The owner's authorization is a signature on [`Self::tx_hash`] by a key whose hash is
    /// one of the definition's key hashes: the definition holds no key, and the authorization
    /// carries the one that signs. The custody authorization of an action is present exactly
    /// when its body names the signer set `both`, and a cancel's exactly when its body says
    /// so; it is checked against the definition's custody
    /// guardian, whose address is its key's. Whether a cancel is in the form of the action it
    /// names is not checked here: that reads the state. An execute always verifies.
    ///
    /// TODO: a definition whose threshold is above 1 is refused, since an [`Authorization`]
    /// carries one signature; it must carry at least `threshold` of them (AS-N-01, AS-N-12).
    /// The custody guardian is to be checked under its own definition (AS-N-09).
    pub fn verify(&self, definition: &AccountDefinition) -> Result<(), VerifyError> {
        let tx_hash = self.tx_hash();
        match self {
            Self::Action {
                body,
                authorization,
            } => {
                body.check()?;
                if let Some(declaration) = &body.declaration
                    && declaration.definition != *definition
                {
                    return Err(VerifyError::DefinitionNotDeclared);
                }
                check_signer_set_presence(authorization, body.signer_set)?;
                verify_account(
                    authorization,
                    body.signed_with_custodian(),
                    definition,
                    &tx_hash,
                )
            }
            Self::Cancel {
                body,
                authorization,
            } => verify_account(
                authorization,
                body.signed_with_custodian,
                definition,
                &tx_hash,
            ),
            Self::Execute { .. } => Ok(()),
        }
    }

    const fn kind_byte(&self) -> u8 {
        match self {
            Self::Action { .. } => KIND_ACTION,
            Self::Cancel { .. } => KIND_CANCEL,
            Self::Execute { .. } => KIND_EXECUTE,
        }
    }
}

/// Whether `authorization` authorizes `tx_hash` for the account with `definition`, where the
/// body says it is signed with the custodian exactly when `signed_with_custodian`: the owner's
/// authorization is the account's own ([`verify_owner`]), and the custody authorization is
/// present exactly when the body says so and is the one of the definition's custody guardian.
fn verify_account(
    authorization: &AccountAuthorization,
    signed_with_custodian: bool,
    definition: &AccountDefinition,
    tx_hash: &TxHash,
) -> Result<(), VerifyError> {
    check_custody_presence(authorization, signed_with_custodian)?;
    verify_owner(&authorization.owner, definition, tx_hash)?;
    match (&authorization.custody, definition.custody_guardian()) {
        (None, _) => Ok(()),
        (Some(custody), Some(guardian)) => Ok(custody.verify_tx(&guardian, tx_hash)?),
        (Some(_), None) => Err(VerifyError::NoCustodyGuardian),
    }
}

/// Whether `authorization` carries the signatures of `signer_set`, the set an action's body
/// names: the owner's alone for [`SignerSet::Owner`], and the custody guardian's beside it for
/// [`SignerSet::Both`]. No authorization is the guardian's alone yet.
fn check_signer_set_presence(
    authorization: &AccountAuthorization,
    signer_set: SignerSet,
) -> Result<(), VerifyError> {
    let custody_authorization_present = authorization.custody.is_some();
    let custody_authorization_expected = match signer_set {
        SignerSet::Owner => false,
        SignerSet::Both => true,
        SignerSet::Guardian => {
            return Err(VerifyError::Body(ActionBodyError::GuardianSignerSet));
        }
    };
    if custody_authorization_expected != custody_authorization_present {
        return Err(VerifyError::SignerSetMismatch {
            signer_set,
            custody_authorization_present,
        });
    }
    Ok(())
}

/// Whether `authorization` carries a custody authorization exactly when the body says it is
/// signed with the custodian, which it does exactly when `signed_with_custodian`.
fn check_custody_presence(
    authorization: &AccountAuthorization,
    signed_with_custodian: bool,
) -> Result<(), VerifyError> {
    let authorization_present = authorization.custody.is_some();
    if signed_with_custodian != authorization_present {
        return Err(VerifyError::CustodyMismatch {
            signed_with_custodian,
            authorization_present,
        });
    }
    Ok(())
}

/// Whether the key of `authorization` is one of the keys of `definition`: its hash is one of
/// the definition's key hashes.
fn check_owner_key(
    authorization: &Authorization,
    definition: &AccountDefinition,
) -> Result<(), VerifyError> {
    let public_key = authorization.public_key();
    if !definition.key_hashes().contains(&public_key.key_hash()) {
        return Err(VerifyError::NotAnAccountKey {
            key_address: public_key.address(),
        });
    }
    Ok(())
}

/// Whether `authorization` is the account's own on `tx_hash` under `definition`: a signature by
/// a key whose hash is one of the definition's key hashes, where one signature meets its
/// threshold.
fn verify_owner(
    authorization: &Authorization,
    definition: &AccountDefinition,
    tx_hash: &TxHash,
) -> Result<(), VerifyError> {
    let threshold = definition.threshold();
    if threshold > 1 {
        return Err(VerifyError::ThresholdNotMet { threshold });
    }
    check_owner_key(authorization, definition)?;
    Ok(authorization.verify_tx_signature(tx_hash)?)
}

impl Encode for Transaction {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.kind_byte());
        match self {
            Self::Action {
                body,
                authorization,
            } => {
                body.encode_to(out);
                authorization.encode_to(out);
            }
            Self::Cancel {
                body,
                authorization,
            } => {
                body.encode_to(out);
                authorization.encode_to(out);
            }
            Self::Execute { body } => body.encode_to(out),
        }
    }
}

impl Decode for Transaction {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match reader.read_u8()? {
            KIND_ACTION => {
                let body = Box::new(ActionBody::decode_from(reader)?);
                let authorization = AccountAuthorization::decode_from(reader)?;
                match body.signer_set {
                    SignerSet::Owner | SignerSet::Both
                        if body.signed_with_custodian() == authorization.custody.is_some() => {}
                    SignerSet::Owner | SignerSet::Both => {
                        return Err(DecodeError::Invalid {
                            type_name: "Transaction",
                            reason: "an action carries a custody authorization exactly when its \
                                     signer set is both",
                        });
                    }
                    SignerSet::Guardian => {
                        return Err(DecodeError::Invalid {
                            type_name: "Transaction",
                            reason: "no action is signed by the guardian alone",
                        });
                    }
                }
                Self::Action {
                    body,
                    authorization,
                }
            }
            KIND_CANCEL => {
                let body = CancelBody::decode_from(reader)?;
                let authorization = AccountAuthorization::decode_from(reader)?;
                if body.signed_with_custodian != authorization.custody.is_some() {
                    return Err(DecodeError::Invalid {
                        type_name: "Transaction",
                        reason: "a cancel carries a custody authorization exactly when its body says so",
                    });
                }
                Self::Cancel {
                    body,
                    authorization,
                }
            }
            KIND_EXECUTE => Self::Execute {
                body: ExecuteBody::decode_from(reader)?,
            },
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "Transaction",
                    tag,
                });
            }
        })
    }
}

#[cfg(test)]
#[path = "transaction_kinds_test.rs"]
mod transaction_kinds_test;
