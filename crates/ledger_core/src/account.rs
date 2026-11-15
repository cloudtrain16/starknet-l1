//! Account records: what the state holds for an address (Section 2.1).

use crate::transaction::{Amount, Definition, Nonce};

/// An account's record: its balance, its nonce, and its definition.
///
/// [`Default`] is the record of an address that has none: no balance, nonce zero, and the default
/// definition. A transfer to such an address creates exactly that record before crediting it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct AccountRecord {
    /// The STRK the account holds, in base units.
    pub balance: Amount,
    /// The nonce the account's next transaction must carry.
    pub nonce: Nonce,
    /// The definition a transaction of the account wrote, or `None` for the default definition,
    /// which is implicit in the address and never written.
    pub definition: Option<Definition>,
}

#[cfg(test)]
#[path = "account_test.rs"]
mod account_test;
