//! Account records: what the state holds for an address.

use crate::transaction::{Amount, Nonce};
use crate::transaction_kinds::AlertLevel;

/// An account's record: its balance, its nonce, its alert level and the time that alert was
/// raised. The account's definition is not part of the record: the default one is implicit in
/// the address, and a definition an account wrote is state of its own.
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
    /// The timestamp, in seconds, of the block that first raised the account's active alert,
    /// from which the alert's expiry is counted (`docs/agents/ACCOUNT_TX_DESIGN.md`, 6.3). An
    /// alert that rises to a higher level while it is active keeps this time: only its level,
    /// and with it its expiry, moves. No rule writes or reads it yet: every record has 0 here
    /// until the design's stage 3.
    pub alert_raised_at: u64,
}

#[cfg(test)]
#[path = "account_test.rs"]
mod account_test;
