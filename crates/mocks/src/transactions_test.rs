use fakes::FakeTxGenerator;
use ledger_core::{Address, Digest, Encode, ProofError, ProofSystem, Transaction, decode_exact};

use crate::binding_mock::{BindingMock, mock_allowed_programs};
use crate::transactions::MockTransactions;

#[test]
fn test_generated_transactions_verify_and_name_the_aggregator() {
    let mut generator = FakeTxGenerator::new(7, aggregator());
    for _ in 0..50 {
        let tx = generator.transaction();
        assert_eq!(tx.output.aggregator, aggregator());
        assert_eq!(
            BindingMock.verify_tx(&tx.proof, &tx.output.tx_hash(), &mock_allowed_programs()),
            Ok(())
        );
    }
}

#[test]
fn test_transaction_for_another_aggregator_is_bound_to_it() {
    let other = Address(Digest([0x5e; 32]));
    let mut generator = FakeTxGenerator::new(7, aggregator());
    let tx = generator.transaction_for(other);
    assert_eq!(tx.output.aggregator, other);
    assert_eq!(generator.aggregator(), aggregator());
    assert_eq!(
        BindingMock.verify_tx(&tx.proof, &tx.output.tx_hash(), &mock_allowed_programs()),
        Ok(())
    );
    // The proof is of the body under `other`, not under the default aggregator.
    let under_default = tx.output.body.tx_hash_under(&aggregator());
    assert_eq!(
        BindingMock.verify_tx(&tx.proof, &under_default, &mock_allowed_programs()),
        Err(ProofError::StatementMismatch)
    );
}

#[test]
fn test_same_seed_gives_the_same_transactions() {
    let mut first = FakeTxGenerator::new(42, aggregator());
    let mut second = FakeTxGenerator::new(42, aggregator());
    for _ in 0..20 {
        assert_eq!(first.transaction(), second.transaction());
    }
}

#[test]
fn test_generated_transactions_round_trip_through_the_encoding() {
    let mut generator = FakeTxGenerator::new(10, aggregator());
    for _ in 0..20 {
        let tx = generator.transaction();
        assert_eq!(decode_exact::<Transaction>(&tx.encode()), Ok(tx));
    }
}

fn aggregator() -> Address {
    Address(Digest([0xa9; 32]))
}
