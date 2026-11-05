use crate::binding_mock::{BindingMock, mock_allowed_programs, mock_tx_program};
use ledger_core::output::MAX_ACTIONS_PER_PART;
use ledger_core::{
    ActionList, Address, Amount, CellId, CellValue, ChannelEntry, Digest, ProgramId, ProofBytes,
    ServerAction, Transaction,
};
use ledger_core::{ProofError, ProofSystem};

use fakes::FakeTxGenerator;

use crate::corrupt::{
    with_empty_fee_part, with_fee_agg, with_proof_of, with_repeated_fee_cell, with_tampered_proof,
    with_unknown_program,
};
use crate::transactions::MockTransactions;

#[test]
#[should_panic(expected = "other must be a different statement")]
fn test_proof_of_the_same_statement_panics() {
    let tx = valid_tx(11);
    let own_hash = tx.output.tx_hash();
    with_proof_of(tx, &own_hash);
}

#[test]
#[should_panic(expected = "program must be one verifiers do not allow")]
fn test_unknown_program_that_is_allowed_panics() {
    with_unknown_program(valid_tx(12), mock_tx_program());
}

#[test]
fn test_tampered_proof_fails_verification_with_the_output_unchanged() {
    let original = valid_tx(1);
    let tampered = with_tampered_proof(original.clone());
    assert_eq!(tampered.output, original.output);
    assert_eq!(verify(&tampered), Err(ProofError::StatementMismatch));
}

#[test]
#[should_panic(expected = "the proof has a byte to tamper with")]
fn test_tampering_with_an_empty_proof_panics() {
    let mut tx = valid_tx(7);
    tx.proof.bytes = ProofBytes::new(Vec::new()).expect("empty is within the cap");
    with_tampered_proof(tx);
}

#[test]
fn test_proof_of_another_statement_fails_verification() {
    let tx = with_proof_of(valid_tx(2), &valid_tx(3).output.tx_hash());
    assert_eq!(verify(&tx), Err(ProofError::StatementMismatch));
}

#[test]
fn test_unknown_program_fails_verification() {
    let rogue = ProgramId(Digest([0x0b; 32]));
    let tx = with_unknown_program(valid_tx(4), rogue);
    assert_eq!(
        verify(&tx),
        Err(ProofError::UnknownProgram { program: rogue })
    );
}

#[test]
fn test_fee_part_corruptions_keep_a_valid_proof() {
    let empty = with_empty_fee_part(valid_tx(5));
    assert_eq!(empty.output.body.actions_fee.len(), 0);
    assert_eq!(verify(&empty), Ok(()));

    let original = valid_tx(6);
    let repeated = with_repeated_fee_cell(original.clone());
    let fee_actions = repeated.output.body.actions_fee.as_slice();
    assert_eq!(
        fee_actions.len(),
        original.output.body.actions_fee.len() + 1
    );
    assert_eq!(fee_actions.last(), fee_actions.first());
    assert_eq!(verify(&repeated), Ok(()));
}

#[test]
fn test_fee_agg_change_keeps_a_valid_proof_and_the_rest_of_the_output() {
    let original = valid_tx(13);
    let changed = with_fee_agg(original.clone(), Amount(7));
    assert_eq!(changed.output.body.fee_agg, Amount(7));
    let mut restored = changed.output.clone();
    restored.body.fee_agg = original.output.body.fee_agg;
    assert_eq!(restored, original.output);
    assert_eq!(verify(&changed), Ok(()));
}

#[test]
fn test_repeated_fee_cell_skips_a_leading_append() {
    let tx = with_fee_part(8, vec![append_to_vec(), write_once(0x33)]);
    let repeated = with_repeated_fee_cell(tx);
    assert_eq!(
        repeated.output.body.actions_fee.as_slice(),
        &[append_to_vec(), write_once(0x33), write_once(0x33)]
    );
    assert_eq!(verify(&repeated), Ok(()));
}

#[test]
#[should_panic(expected = "the fee part has a WriteOnce")]
fn test_repeating_a_fee_cell_without_a_write_once_panics() {
    with_repeated_fee_cell(with_fee_part(9, vec![append_to_vec()]));
}

#[test]
#[should_panic(expected = "room for one more fee action")]
fn test_repeating_a_fee_cell_in_a_full_fee_part_panics() {
    let full_fee_part = (0..MAX_ACTIONS_PER_PART)
        .map(|index| write_once(index.try_into().expect("< 64")))
        .collect();
    with_repeated_fee_cell(with_fee_part(10, full_fee_part));
}

fn valid_tx(seed: u64) -> Transaction {
    FakeTxGenerator::new(seed, Address(Digest([0xa9; 32]))).transaction()
}

fn write_once(cell_byte: u8) -> ServerAction {
    ServerAction::WriteOnce {
        cell: CellId(Digest([cell_byte; 32])),
        value: CellValue::new(vec![1]).expect("one byte"),
    }
}

fn append_to_vec() -> ServerAction {
    ServerAction::AppendToVec {
        list: Address(Digest([0x44; 32])),
        entry: ChannelEntry::new(vec![2]).expect("one byte"),
    }
}

fn with_fee_part(seed: u64, fee_actions: Vec<ServerAction>) -> Transaction {
    let mut tx = valid_tx(seed);
    tx.output.body.actions_fee = ActionList::new(fee_actions).expect("within the cap");
    tx
}

fn verify(tx: &Transaction) -> Result<(), ProofError> {
    BindingMock.verify_tx(&tx.proof, &tx.output.tx_hash(), &mock_allowed_programs())
}
