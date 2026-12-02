//! Account records: what the state holds for an address (Section 2.1).

use crate::transaction::{Amount, Nonce};
use crate::transaction_kinds::AlertLevel;

/// An account's record: its balance, its nonce, and its alert level. The account's definition
/// is not part of the record: the default one is implicit in the address, and a definition an
/// account wrote is state of its own.
///
/// [`Default`] is the record of an address that has none: no balance, nonce zero, and no alert.
/// A transfer to such an address creates exactly that record before crediting it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct AccountRecord {
    /// The STRK the account holds and can spend, in base units.
    pub balance: Amount,
    /// The nonce the account's next transaction must carry.
    pub nonce: Nonce,
    /// The account's alert level (AS-N-11): what the accounts that list this one as an AI
    /// guardian wait on. Only the account's own alert changes it.
    pub alert_level: AlertLevel,
}

#[cfg(test)]
#[path = "account_test.rs"]
mod account_test;
