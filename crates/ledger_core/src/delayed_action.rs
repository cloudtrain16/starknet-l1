//! What the state holds for an action that waits out a delay: a transfer, a definition change or
//! an alert lowering that an account requested and that has not yet taken effect.
//!
//! [`DelayedAction`] is one row of the state table `delayed_actions`, kept under the hash of the
//! request that asked for it. The time of the request is not here: it is in the account's slot
//! for the action ([`crate::delayed_slots::DelayedSlots`]), which outlives an action that is
//! canceled.
//!
//! No time at which the action may take effect is stored: it is decided when the action is
//! released, by the rules of `docs/agents/WORKING_DESIGN.md`, item 30. The executor's rules
//! for the transaction kinds read and write the row; the node does not call them yet. The row is
//! checked for its encoding and for the one rule its type can hold, that no
//! alert is signed with the custodian. That a definition change applies to its account's
//! definition is for the rule that includes the request to check.

use core::fmt;

use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::transaction::{Address, Amount};
use crate::transaction_kinds::Action;

/// Which of the three a delayed action is: the variant of its [`Action`]. An account's slots
/// are one list per tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ActionTag {
    Transfers,
    ChangeDefinition,
    Alert,
}

impl ActionTag {
    /// Every tag, in the order an account's slots are encoded in.
    pub const ALL: [Self; 3] = [Self::Transfers, Self::ChangeDefinition, Self::Alert];

    /// The tag's place in [`Self::ALL`].
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Transfers => 0,
            Self::ChangeDefinition => 1,
            Self::Alert => 2,
        }
    }

    /// The tag of `action`.
    pub const fn of(action: &Action) -> Self {
        match action {
            Action::Transfers(_) => Self::Transfers,
            Action::ChangeDefinition(_) => Self::ChangeDefinition,
            Action::Alert(_) => Self::Alert,
        }
    }
}

/// Why fields are not a delayed action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayedActionError {
    /// An alert that is said to be signed with the custodian. The custody guardian has no part
    /// in an alert: the account's keys alone request one.
    AlertSignedWithCustodian,
}

impl DelayedActionError {
    /// The rule the fields broke, for [`DecodeError::Invalid`].
    const fn reason(self) -> &'static str {
        match self {
            Self::AlertSignedWithCustodian => "an alert that is signed with the custodian",
        }
    }
}

impl fmt::Display for DelayedActionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl std::error::Error for DelayedActionError {}

/// An action that waits out a delay: what a request left in the state, and everything its
/// release or its cancel needs but the time of the request, which is in the account's slot.
/// Built only through [`Self::new`] or decoding, which refuse an alert that is signed with the
/// custodian.
///
/// Encoded as its fields in declaration order: the account, whether the request was signed with
/// the custodian as one byte (0 no, 1 yes), the two prices, and the action in the encoding the
/// transaction carries it in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DelayedAction {
    account: Address,
    signed_with_custodian: bool,
    price: Amount,
    priority: Amount,
    action: Action,
}

impl DelayedAction {
    /// A delayed action from its fields.
    ///
    /// # Errors
    ///
    /// [`DelayedActionError::AlertSignedWithCustodian`] when `signed_with_custodian` is set and
    /// `action` is an alert.
    pub fn new(
        account: Address,
        signed_with_custodian: bool,
        price: Amount,
        priority: Amount,
        action: Action,
    ) -> Result<Self, DelayedActionError> {
        if signed_with_custodian && matches!(action, Action::Alert(_)) {
            return Err(DelayedActionError::AlertSignedWithCustodian);
        }
        Ok(Self {
            account,
            signed_with_custodian,
            price,
            priority,
            action,
        })
    }

    /// The account the action belongs to: the sender of the request, which pays for the
    /// release.
    pub const fn account(&self) -> Address {
        self.account
    }

    /// Whether the account's custody guardian signed the request beside the account's keys:
    /// the request body names the signer set `both`. A transfer or a definition change can
    /// have it; an alert never does.
    pub const fn signed_with_custodian(&self) -> bool {
        self.signed_with_custodian
    }

    /// The most the release pays per unit of gas: the request's `price`. A release is unsigned
    /// and names no price of its own.
    pub const fn price(&self) -> Amount {
        self.price
    }

    /// The most of [`Self::price`], per unit of gas, that goes to the block's producer: the
    /// request's `priority`.
    pub const fn priority(&self) -> Amount {
        self.priority
    }

    /// What takes effect at the release: the request's action, as the transaction carried it.
    /// An [`Action::Alert`] here is a lowering to that level.
    pub const fn action(&self) -> &Action {
        &self.action
    }

    /// Which of the three the action is.
    pub const fn tag(&self) -> ActionTag {
        ActionTag::of(&self.action)
    }
}

impl Encode for DelayedAction {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.account.encode_to(out);
        out.push(u8::from(self.signed_with_custodian));
        self.price.encode_to(out);
        self.priority.encode_to(out);
        self.action.encode_to(out);
    }
}

impl Decode for DelayedAction {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let account = Address::decode_from(reader)?;
        let signed_with_custodian = reader.read_bool("DelayedAction.signed_with_custodian")?;
        let price = Amount::decode_from(reader)?;
        let priority = Amount::decode_from(reader)?;
        let action = Action::decode_from(reader)?;
        Self::new(account, signed_with_custodian, price, priority, action).map_err(|error| {
            DecodeError::Invalid {
                type_name: "DelayedAction",
                reason: error.reason(),
            }
        })
    }
}

#[cfg(test)]
#[path = "delayed_action_test.rs"]
mod delayed_action_test;
