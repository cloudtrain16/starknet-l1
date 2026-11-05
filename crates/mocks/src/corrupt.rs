//! Transactions broken in exactly one way, for negative tests of admission and verification.
//!
//! Helpers that change the output re-prove it with a valid mock proof, so the only defect is the
//! one named; helpers that break the proof leave the output alone.

use crate::binding_mock::{MockTxProver, mock_tx_program};
use ledger_core::output::MAX_ACTIONS_PER_PART;
use ledger_core::{ActionList, Amount, ProgramId, ProofBytes, ServerAction, Transaction, TxHash};

/// Flips one bit of the proof. The output is unchanged, so only proof verification fails.
///
/// # Panics
///
/// If the proof has no bytes: there is no bit to flip, and a zero-length proof fails for a
/// different reason than a tampered one.
pub fn with_tampered_proof(mut tx: Transaction) -> Transaction {
    let mut bytes = tx.proof.bytes.as_slice().to_vec();
    assert!(!bytes.is_empty(), "the proof has a byte to tamper with");
    bytes[0] ^= 1;
    tx.proof.bytes = ProofBytes::new(bytes).expect("same length as before");
    tx
}

/// Replaces the proof with a valid mock proof of a different statement, `other`.
///
/// # Panics
///
/// If `other` is the transaction's own hash: the result would verify, so it would not be broken.
pub fn with_proof_of(mut tx: Transaction, other: &TxHash) -> Transaction {
    assert_ne!(
        *other,
        tx.output.tx_hash(),
        "other must be a different statement"
    );
    tx.proof = MockTxProver::new().prove(other);
    tx
}

/// Re-proves the transaction under `program`, which must be a program verifiers do not allow.
///
/// # Panics
///
/// If `program` is the mock transaction program, which the mock verifiers allow: the result would
/// verify, so it would not be broken.
pub fn with_unknown_program(mut tx: Transaction, program: ProgramId) -> Transaction {
    assert_ne!(
        program,
        mock_tx_program(),
        "program must be one verifiers do not allow"
    );
    tx.proof = MockTxProver::for_program(program).prove(&tx.output.tx_hash());
    tx
}

/// Empties the fee part and re-proves, so the proof is valid but the fee part spends nothing.
pub fn with_empty_fee_part(mut tx: Transaction) -> Transaction {
    tx.output.body.actions_fee =
        ActionList::new(Vec::new()).expect("an empty list is within the cap");
    tx.proof = MockTxProver::new().prove(&tx.output.tx_hash());
    tx
}

/// Duplicates the first fee-part WriteOnce and re-proves, so the fee part would fail on itself.
///
/// # Panics
///
/// If the fee part has no WriteOnce, or no room for one more action.
pub fn with_repeated_fee_cell(mut tx: Transaction) -> Transaction {
    let mut actions = tx.output.body.actions_fee.clone().into_vec();
    let Some(first_write) = actions
        .iter()
        .find(|action| matches!(action, ServerAction::WriteOnce { .. }))
        .cloned()
    else {
        panic!("the fee part has a WriteOnce");
    };
    assert!(
        actions.len() < MAX_ACTIONS_PER_PART,
        "room for one more fee action"
    );
    actions.push(first_write);
    tx.output.body.actions_fee = ActionList::new(actions).expect("length checked above");
    tx.proof = MockTxProver::new().prove(&tx.output.tx_hash());
    tx
}

/// Sets the aggregator fee to `fee_agg` and re-proves, so the proof stays valid and only the fee
/// changes. A fee below an aggregator's price is then the one defect.
pub fn with_fee_agg(mut tx: Transaction, fee_agg: Amount) -> Transaction {
    tx.output.body.fee_agg = fee_agg;
    tx.proof = MockTxProver::new().prove(&tx.output.tx_hash());
    tx
}

#[cfg(test)]
#[path = "corrupt_test.rs"]
mod corrupt_test;
