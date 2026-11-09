//! What the aggregator reads from the chain it follows (Section 3.4): the state it anchors its
//! next batch to, and the base price it expects when that batch is included.

use std::collections::HashMap;

use ledger_core::{AccountRecord, Address, Amount, StateRoot};

/// The aggregator's view of the chain. The aggregator executes the chain like a node; this is
/// what it needs from that execution.
///
/// Every call within one admission or one batch closing must describe the same state, so an
/// implementation that follows the chain changes its anchor only between calls to the aggregator.
pub trait ChainView {
    /// The root of the state the next batch anchors to: one the aggregator expects to stay in the
    /// anchor window until the batch is included (Section 3.2).
    fn anchor(&self) -> StateRoot;

    /// `address`'s record in the state with root [`Self::anchor`], or the default record if the
    /// address has none.
    fn account(&self, address: &Address) -> AccountRecord;

    /// The base price per unit of gas the aggregator expects at the inclusion of its next batch
    /// (Section 4.5).
    fn expected_base_price(&self) -> Amount;
}

/// A chain view held in memory: one anchored state given record by record, and an expected base
/// price. It computes no state root; the anchor is whatever it is given. For the demo and tests,
/// until the aggregator follows a real chain.
#[derive(Clone, Debug)]
pub struct StateSnapshot {
    anchor: StateRoot,
    accounts: HashMap<Address, AccountRecord>,
    expected_base_price: Amount,
}

impl StateSnapshot {
    /// A state with root `anchor` in which no address has a record, expecting a base price of
    /// `expected_base_price`.
    pub fn new(anchor: StateRoot, expected_base_price: Amount) -> Self {
        Self {
            anchor,
            accounts: HashMap::new(),
            expected_base_price,
        }
    }

    /// Sets `address`'s record.
    pub fn set_account(&mut self, address: Address, record: AccountRecord) {
        self.accounts.insert(address, record);
    }

    /// Moves to the state with root `anchor`. The records are kept: set those that changed.
    pub fn set_anchor(&mut self, anchor: StateRoot) {
        self.anchor = anchor;
    }

    /// Sets the expected base price.
    pub fn set_expected_base_price(&mut self, expected_base_price: Amount) {
        self.expected_base_price = expected_base_price;
    }
}

impl ChainView for StateSnapshot {
    fn anchor(&self) -> StateRoot {
        self.anchor
    }

    fn account(&self, address: &Address) -> AccountRecord {
        self.accounts.get(address).cloned().unwrap_or_default()
    }

    fn expected_base_price(&self) -> Amount {
        self.expected_base_price
    }
}

#[cfg(test)]
#[path = "chain_view_test.rs"]
mod chain_view_test;
