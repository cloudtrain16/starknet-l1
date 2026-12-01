//! The transaction of the account design (`docs/ACCOUNT_DESIGN.md`, section 5.1; requirement
//! AS-N-09 for the custody route, AS-N-11 to AS-N-13 for alerts), in three kinds: an action an
//! account sends, a cancel and an execute. Every kind is stored, pooled and listed by a block
//! under its hash, the ledger hash of its body under the kind's tag, so one table and one pool
//! hold all three.
//!
//! [`Transaction`] here is what the storage trait of the account design stores. It replaces
//! [`crate::transaction::Transaction`] once the block producer moves to the account design;
//! until then both exist and the node uses only the old one.

use crate::account_definition::{AccountDeclaration, DefinitionChange};
use crate::authorization::{Authorization, AuthorizationError};
use crate::hash::DomainTag;
use crate::transaction::{Address, Amount, Nonce, Transfers, TxHash};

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
/// Encoded as one byte, the version's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum TransactionVersion {
    /// The first format, the one this module defines.
    #[default]
    V0 = 0,
}

impl TransactionVersion {
    /// The version's number, its encoding.
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// The version with that number; `None` for a version this code does not know.
    pub const fn from_number(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::V0),
            _ => None,
        }
    }
}

/// Which StarknetPQ network a transaction is for: its chain id. The value is the one a node of
/// that network announces as its network id in the peer protocol. Every body carries it next to
/// the version, so it is part of the hash that is signed: a transaction signed for one network
/// is not valid on another, even where the account has the same address and nonce. A node
/// rejects a transaction whose network is not its own.
///
/// Encoded as a `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetworkId(pub u64);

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

/// What an account's transaction does when it executes: one of the three, never more.
///
/// Encoded as one tag byte (0 transfers, 1 definition change, 2 alert), then the payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Moves STRK to the recipients, in order (section 5.3).
    Transfers(Transfers),
    /// Changes some fields of the sender's definition (section 6); see [`DefinitionChange`].
    ChangeDefinition(DefinitionChange),
    /// Sets the sender's alert level (AS-N-12). Any account may send one; the accounts that
    /// list the sender as an AI guardian wait while its alert lasts (AS-N-14). It executes
    /// first in its block and never waits a delay (AS-N-13). [`AlertLevel::None`] clears the
    /// alert.
    Alert(AlertLevel),
}

/// What an account signs to send an action (section 5.2). The action executes at once when the
/// account has no delay, and otherwise waits in the account's pending transactions until an
/// execute or a cancel names it.
///
/// Encoded as its fields in declaration order: the version, the network, the sender, the
/// nonce, the two prices, the declaration as one byte (0 absent, 1 present) then the
/// declaration when present, and the action.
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
    /// The sender's definition with its salt, present exactly when `nonce` is 0: the account's
    /// first transaction declares the account (section 4), and may act in the same transaction.
    /// The declaration must hash to `sender`; the node writes the definition to the account's
    /// record, and from then on reads the keys, the delay and the guardians there. The nonce is
    /// the body's, not part of the declaration.
    pub declaration: Option<AccountDeclaration>,
    pub action: Action,
}

/// Who authorizes an action: the sender's keys, and the custody guardian of the sender's
/// definition when it co-signs (section 5.2; AS-N-09). Every signature is on the body's hash.
/// The custody guardian is not named here: the sender's definition names it.
///
/// Encoded as the owner's authorization, then the custody authorization as one byte (0 absent,
/// 1 present) and the authorization when present.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ActionAuthorization {
    /// The sender's authorization.
    pub owner: Authorization,
    /// The custody guardian's authorization. With it, a transfer executes without the delay
    /// (AS-N-09); the node applies AS-N-08 to a definition change.
    pub custody: Option<Authorization>,
}

/// What the account signs to cancel one of its pending transactions (section 5.5). Valid while
/// that transaction is pending. It names the transaction by its hash, since an account may have
/// several pending; the account it belongs to is the pending transaction's sender, read from
/// the state.
///
/// Encoded as its fields in declaration order.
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
}

/// What executes a pending transaction once its delay passed (section 5.3). Nobody signs it:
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

/// Why a transaction's authorizations do not authorize it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// An authorization fails for the account it must come from.
    Authorization(AuthorizationError),
    /// An action carries a custody authorization, but the sender's definition names no
    /// custody guardian.
    NoCustodyGuardian,
}

/// A transaction of the account design: one of three kinds (section 5.1).
///
/// Identified by the hash of its body under its kind's tag, never by the authorization. As for
/// [`crate::transaction::Transaction`], the derived equality compares the whole value: key maps
/// and deduplication on the hash.
///
/// Encoded as one kind byte (0 action, 1 cancel, 2 execute), then the body, then the
/// authorization for the kinds that carry one, with no framing between them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Transaction {
    /// An account's action: executed at once, or announced in the block that includes it and
    /// executed after the sender's delay (section 5.2). The body is boxed: with a definition it
    /// is far larger than the other kinds.
    Action {
        body: Box<ActionBody>,
        authorization: ActionAuthorization,
    },
    /// Removes one of the sender's pending transactions (section 5.5).
    Cancel {
        body: CancelBody,
        authorization: Authorization,
    },
    /// Executes a pending transaction (section 5.3).
    Execute { body: ExecuteBody },
}
