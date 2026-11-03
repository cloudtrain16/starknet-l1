//! Whole fake transactions: fake outputs with valid binding-mock proofs.

use fakes::FakeTxGenerator;
use ledger_core::{Address, Transaction};

use crate::binding_mock::MockTxProver;

/// Whole fake transactions from a [`FakeTxGenerator`], each with a valid binding-mock proof of its
/// own output.
pub trait MockTransactions {
    /// A fake transaction bound to the generator's aggregator, with a valid mock proof.
    fn transaction(&mut self) -> Transaction;

    /// A fake transaction bound to `aggregator`, with a valid mock proof.
    fn transaction_for(&mut self, aggregator: Address) -> Transaction;
}

impl MockTransactions for FakeTxGenerator {
    fn transaction(&mut self) -> Transaction {
        let aggregator = self.aggregator();
        self.transaction_for(aggregator)
    }

    fn transaction_for(&mut self, aggregator: Address) -> Transaction {
        let output = self.output_for(aggregator);
        let proof = MockTxProver::new().prove(&output.tx_hash());
        Transaction { output, proof }
    }
}

#[cfg(test)]
#[path = "transactions_test.rs"]
mod transactions_test;
