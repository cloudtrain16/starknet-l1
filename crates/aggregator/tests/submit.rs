//! Admission: every rejection path with its exact error and code, and the ordering that runs every
//! cheap check before the proof verification, so invalid proofs cost no verification.

use aggregator::{
    Admission, AdmissionError, Aggregator, AggregatorConfig, FeePartDefect, MalformedReason,
    SeededNamer,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
use ledger_core::ProofError;
use ledger_core::envelope::{MAX_PROOF_BYTES, MAX_TRANSACTION_BYTES};
use ledger_core::output::{MAX_CELL_VALUE_BYTES, MAX_TX_BODY_BYTES, MAX_TX_OUTPUT_BYTES};
use ledger_core::{
    ActionList, Address, Amount, CellId, CellValue, DecodeError, Digest, Encode, ProgramId,
    ProofBytes, ProofEnvelope, ServerAction, Transaction, TxHash,
};
use mocks::MockTransactions;
use mocks::{
    CountingProofSystem, with_empty_fee_part, with_fee_agg, with_proof_of, with_repeated_fee_cell,
    with_tampered_proof, with_unknown_program,
};
use mocks::{MockTxProver, mock_allowed_programs};

const AGGREGATOR: Address = Address(Digest([0xa9; 32]));
const OTHER_AGGREGATOR: Address = Address(Digest([0x5e; 32]));

type TestAggregator = Aggregator<CountingProofSystem, SeededNamer>;

#[test]
fn test_valid_transactions_are_pooled_in_arrival_order() {
    let (mut aggregator, proof_system) = aggregator();
    let mut generator = generator();
    let transactions: Vec<Transaction> = (0..10).map(|_| generator.transaction()).collect();
    for tx in &transactions {
        assert_eq!(
            aggregator.submit(tx.clone()),
            Ok(Admission::Pooled {
                tx_hash: tx.output.tx_hash()
            })
        );
    }
    let pooled_hashes: Vec<TxHash> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.tx_hash)
        .collect();
    let submitted_hashes: Vec<TxHash> = transactions.iter().map(|tx| tx.output.tx_hash()).collect();
    assert_eq!(pooled_hashes, submitted_hashes);
    assert_eq!(proof_system.num_tx_verifications(), 10);
}

#[test]
fn test_encoded_transactions_are_admitted() {
    let (mut aggregator, _) = aggregator();
    let tx = generator().transaction();
    assert_eq!(
        aggregator.submit_bytes(&tx.encode()),
        Ok(Admission::Pooled {
            tx_hash: tx.output.tx_hash()
        })
    );
}

#[test]
fn test_resubmitting_a_pooled_transaction_returns_its_status_without_reverifying() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = generator().transaction();
    aggregator
        .submit(tx.clone())
        .expect("first submission is admitted");
    assert_eq!(
        aggregator.submit(tx.clone()),
        Ok(Admission::AlreadyPooled {
            tx_hash: tx.output.tx_hash()
        })
    );
    assert_eq!(aggregator.pool().len(), 1);
    assert_eq!(proof_system.num_tx_verifications(), 1);
}

#[test]
fn test_resubmitting_a_pooled_output_with_a_tampered_proof_keeps_the_verified_proof() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = generator().transaction();
    aggregator
        .submit(tx.clone())
        .expect("first submission is admitted");
    assert_eq!(
        aggregator.submit(with_tampered_proof(tx.clone())),
        Ok(Admission::AlreadyPooled {
            tx_hash: tx.output.tx_hash()
        })
    );
    assert_eq!(proof_system.num_tx_verifications(), 1);
    let pooled_proofs: Vec<&ProofEnvelope> = aggregator
        .pool()
        .iter()
        .map(|pooled| &pooled.transaction.proof)
        .collect();
    assert_eq!(pooled_proofs, vec![&tx.proof]);
}

#[test]
fn test_resubmitting_a_pooled_output_under_a_disallowed_program_is_rejected() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = generator().transaction();
    aggregator
        .submit(tx.clone())
        .expect("first submission is admitted");
    let rogue = ProgramId(Digest([0x0b; 32]));
    let resubmission = with_unknown_program(tx, rogue);
    let error = aggregator
        .submit(resubmission)
        .expect_err("the program check runs before the pool lookup");
    assert_eq!(error, AdmissionError::UnsupportedProof { program: rogue });
    assert_eq!(error.code(), 1003);
    assert_eq!(aggregator.pool().len(), 1);
    assert_eq!(proof_system.num_tx_verifications(), 1);
}

#[test]
fn test_oversized_request_is_rejected_before_decoding() {
    let (mut aggregator, proof_system) = aggregator();
    let error = aggregator
        .submit_bytes(&vec![0; MAX_TRANSACTION_BYTES + 1])
        .expect_err("too large");
    assert_eq!(
        error,
        AdmissionError::Malformed(MalformedReason::TooLarge {
            len: MAX_TRANSACTION_BYTES + 1
        })
    );
    assert_eq!(error.code(), 1001);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_undecodable_request_is_malformed() {
    let (mut aggregator, _) = aggregator();
    let mut bytes = generator().transaction().encode();
    bytes.push(0);
    assert_eq!(
        aggregator.submit_bytes(&bytes),
        Err(AdmissionError::Malformed(MalformedReason::Decode(
            DecodeError::TrailingBytes { num_bytes: 1 }
        )))
    );
    assert_eq!(
        aggregator.submit_bytes(&[1, 2, 3]),
        Err(AdmissionError::Malformed(MalformedReason::Decode(
            DecodeError::UnexpectedEnd {
                needed: 32,
                remaining: 3
            }
        )))
    );
}

#[test]
fn test_oversized_output_is_malformed() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = oversized_output_transaction(generator().transaction());
    let output_len = tx.output.encode().len();
    assert!(output_len > MAX_TX_OUTPUT_BYTES);
    assert_eq!(
        aggregator.submit(tx),
        Err(AdmissionError::Malformed(MalformedReason::OutputTooLarge {
            len: output_len
        }))
    );
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_oversized_output_is_reported_before_the_binding() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = oversized_output_transaction(generator().transaction_for(OTHER_AGGREGATOR));
    let output_len = tx.output.encode().len();
    let error = aggregator.submit(tx).expect_err("both defects");
    assert_eq!(
        error,
        AdmissionError::Malformed(MalformedReason::OutputTooLarge { len: output_len })
    );
    assert_eq!(error.code(), 1001);
    assert_eq!(
        error.to_string(),
        format!("output is {output_len} bytes, above the cap {MAX_TX_OUTPUT_BYTES}")
    );
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_admission_errors_expose_only_their_wrapped_cause_as_source() {
    use std::error::Error;

    let decode_error = DecodeError::TrailingBytes { num_bytes: 3 };
    let malformed = AdmissionError::Malformed(MalformedReason::Decode(decode_error.clone()));
    assert_eq!(
        malformed
            .source()
            .and_then(|source| source.downcast_ref::<DecodeError>()),
        Some(&decode_error)
    );
    let proof_error = ProofError::StatementMismatch;
    let invalid_proof = AdmissionError::InvalidProof(proof_error);
    assert_eq!(
        invalid_proof
            .source()
            .and_then(|source| source.downcast_ref::<ProofError>()),
        Some(&proof_error)
    );
    let without_cause = [
        AdmissionError::Malformed(MalformedReason::TooLarge { len: 1 }),
        AdmissionError::Malformed(MalformedReason::OutputTooLarge { len: 1 }),
        AdmissionError::WrongAggregator {
            named: OTHER_AGGREGATOR,
        },
        AdmissionError::UnsupportedProof {
            program: ProgramId(Digest([0x77; 32])),
        },
        AdmissionError::MalformedFeePart(FeePartDefect::NoWriteOnce),
        AdmissionError::FeeAggTooLow {
            offered: Amount(1),
            price: Amount(2),
        },
        AdmissionError::PoolFull { capacity: 1 },
    ];
    for error in without_cause {
        assert!(error.source().is_none(), "{error:?}");
    }
}

#[test]
fn test_binding_is_reported_before_the_program() {
    let (mut aggregator, proof_system) = aggregator();
    let rogue = ProgramId(Digest([0x77; 32]));
    let tx = with_unknown_program(generator().transaction_for(OTHER_AGGREGATOR), rogue);
    let error = aggregator.submit(tx).expect_err("both defects");
    assert_eq!(
        error,
        AdmissionError::WrongAggregator {
            named: OTHER_AGGREGATOR
        }
    );
    assert_eq!(error.code(), 1002);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_fee_part_is_reported_before_a_full_pool() {
    let (mut aggregator, proof_system) = aggregator_with_capacity(2);
    let mut generator = generator();
    aggregator.submit(generator.transaction()).expect("room");
    aggregator.submit(generator.transaction()).expect("room");
    let error = aggregator
        .submit(with_empty_fee_part(generator.transaction()))
        .expect_err("both defects");
    assert_eq!(
        error,
        AdmissionError::MalformedFeePart(FeePartDefect::NoWriteOnce)
    );
    assert_eq!(error.code(), 1005);
    assert_eq!(proof_system.num_tx_verifications(), 2);
}

#[test]
fn test_transaction_for_another_aggregator_is_rejected_without_verifying() {
    let (mut aggregator, proof_system) = aggregator();
    let error = aggregator
        .submit(generator().transaction_for(OTHER_AGGREGATOR))
        .expect_err("wrong aggregator");
    assert_eq!(
        error,
        AdmissionError::WrongAggregator {
            named: OTHER_AGGREGATOR
        }
    );
    assert_eq!(error.code(), 1002);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_binding_is_checked_before_the_proof() {
    // Both defects at once: the cheap binding check must be the one reported.
    let (mut aggregator, proof_system) = aggregator();
    let tx = with_tampered_proof(generator().transaction_for(OTHER_AGGREGATOR));
    assert_eq!(
        aggregator.submit(tx),
        Err(AdmissionError::WrongAggregator {
            named: OTHER_AGGREGATOR
        })
    );
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_unknown_program_is_unsupported() {
    let (mut aggregator, proof_system) = aggregator();
    let rogue = ProgramId(Digest([0x0b; 32]));
    let error = aggregator
        .submit(with_unknown_program(generator().transaction(), rogue))
        .expect_err("unknown program");
    assert_eq!(error, AdmissionError::UnsupportedProof { program: rogue });
    assert_eq!(error.code(), 1003);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_fee_part_without_write_once_is_rejected() {
    let (mut aggregator, proof_system) = aggregator();
    let error = aggregator
        .submit(with_empty_fee_part(generator().transaction()))
        .expect_err("empty fee part");
    assert_eq!(
        error,
        AdmissionError::MalformedFeePart(FeePartDefect::NoWriteOnce)
    );
    assert_eq!(error.code(), 1005);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_fee_part_writing_a_cell_twice_is_rejected() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = with_repeated_fee_cell(generator().transaction());
    let ServerAction::WriteOnce { cell, .. } = tx.output.body.actions_fee.as_slice()[0].clone()
    else {
        panic!("generated fee parts start with a WriteOnce");
    };
    let error = aggregator.submit(tx).expect_err("repeated fee cell");
    assert_eq!(
        error,
        AdmissionError::MalformedFeePart(FeePartDefect::RepeatedCell { cell })
    );
    assert_eq!(error.code(), 1005);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_aggregator_fee_below_the_price_is_rejected_without_verifying() {
    let (mut aggregator, proof_system) = aggregator();
    let underpaying = Amount(*MIN_FAKE_FEE_AGG - 1);
    let error = aggregator
        .submit(with_fee_agg(generator().transaction(), underpaying))
        .expect_err("one below the price");
    assert_eq!(
        error,
        AdmissionError::FeeAggTooLow {
            offered: Amount(99),
            price: Amount(100)
        }
    );
    assert_eq!(error.code(), 1006);
    assert_eq!(
        error.to_string(),
        "aggregator fee 99 is below the price 100"
    );
    assert_eq!(proof_system.num_tx_verifications(), 0);
    assert_eq!(aggregator.pool().len(), 0);
}

#[test]
fn test_aggregator_fee_at_the_price_is_admitted() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = with_fee_agg(generator().transaction(), MIN_FAKE_FEE_AGG);
    assert_eq!(
        aggregator.submit(tx.clone()),
        Ok(Admission::Pooled {
            tx_hash: tx.output.tx_hash()
        })
    );
    assert_eq!(proof_system.num_tx_verifications(), 1);
}

#[test]
fn test_fee_part_is_reported_before_the_aggregator_fee() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = with_fee_agg(
        with_empty_fee_part(generator().transaction()),
        Amount(*MIN_FAKE_FEE_AGG - 1),
    );
    let error = aggregator.submit(tx).expect_err("both defects");
    assert_eq!(
        error,
        AdmissionError::MalformedFeePart(FeePartDefect::NoWriteOnce)
    );
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_aggregator_fee_is_reported_before_a_full_pool() {
    let (mut aggregator, proof_system) = aggregator_with_capacity(2);
    let mut generator = generator();
    aggregator.submit(generator.transaction()).expect("room");
    aggregator.submit(generator.transaction()).expect("room");
    let error = aggregator
        .submit(with_fee_agg(generator.transaction(), Amount(0)))
        .expect_err("both defects");
    assert_eq!(
        error,
        AdmissionError::FeeAggTooLow {
            offered: Amount(0),
            price: MIN_FAKE_FEE_AGG
        }
    );
    assert_eq!(proof_system.num_tx_verifications(), 2);
}

#[test]
fn test_tampered_proof_is_invalid() {
    let (mut aggregator, proof_system) = aggregator();
    let error = aggregator
        .submit(with_tampered_proof(generator().transaction()))
        .expect_err("tampered proof");
    assert_eq!(
        error,
        AdmissionError::InvalidProof(ProofError::StatementMismatch)
    );
    assert_eq!(error.code(), 1013);
    assert_eq!(proof_system.num_tx_verifications(), 1);
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_proof_of_another_transaction_is_invalid() {
    let (mut aggregator, _) = aggregator();
    let mut generator = generator();
    let other_hash = generator.transaction().output.tx_hash();
    assert_eq!(
        aggregator.submit(with_proof_of(generator.transaction(), &other_hash)),
        Err(AdmissionError::InvalidProof(ProofError::StatementMismatch))
    );
}

#[test]
fn test_full_pool_rejects_before_verifying() {
    let (mut aggregator, proof_system) = aggregator_with_capacity(2);
    let mut generator = generator();
    aggregator.submit(generator.transaction()).expect("room");
    aggregator.submit(generator.transaction()).expect("room");
    let error = aggregator
        .submit(with_tampered_proof(generator.transaction()))
        .expect_err("pool full");
    assert_eq!(error, AdmissionError::PoolFull { capacity: 2 });
    assert_eq!(error.code(), 1014);
    // The two admitted transactions were verified; the third never reached verification.
    assert_eq!(proof_system.num_tx_verifications(), 2);
}

#[test]
fn test_resubmitting_into_a_full_pool_still_returns_already_pooled() {
    let (mut aggregator, proof_system) = aggregator_with_capacity(2);
    let mut generator = generator();
    let first = generator.transaction();
    aggregator.submit(first.clone()).expect("room");
    aggregator.submit(generator.transaction()).expect("room");
    assert_eq!(
        aggregator.submit(first.clone()),
        Ok(Admission::AlreadyPooled {
            tx_hash: first.output.tx_hash()
        })
    );
    assert_eq!(proof_system.num_tx_verifications(), 2);
}

#[test]
fn test_output_exactly_at_the_byte_cap_is_admitted() {
    let (mut aggregator, proof_system) = aggregator();
    let tx = at_cap_transaction();
    let tx_hash = tx.output.tx_hash();
    assert_eq!(tx.output.encode().len(), MAX_TX_OUTPUT_BYTES);
    assert_eq!(
        aggregator.submit_bytes(&tx.encode()),
        Ok(Admission::Pooled { tx_hash })
    );
    assert_eq!(proof_system.num_tx_verifications(), 1);
}

#[test]
fn test_encoded_output_one_byte_over_the_cap_fails_decoding() {
    // One more byte in the last value: the body is one byte over its cap, so the wire path
    // rejects it while decoding, never as OutputTooLarge.
    let (mut aggregator, proof_system) = aggregator();
    let mut tx = at_cap_transaction();
    let mut actions = tx.output.body.actions_main.as_slice().to_vec();
    actions[3] = ServerAction::WriteOnce {
        cell: CellId(Digest([0x74; 32])),
        value: CellValue::new(vec![1; 16_095]).expect("within the value cap"),
    };
    tx.output.body.actions_main = ActionList::new(actions).expect("4 actions");
    tx.proof = MockTxProver::new().prove(&tx.output.tx_hash());
    assert_eq!(tx.output.body.encode().len(), MAX_TX_BODY_BYTES + 1);
    let error = aggregator
        .submit_bytes(&tx.encode())
        .expect_err("one byte over the cap");
    assert_eq!(
        error,
        AdmissionError::Malformed(MalformedReason::Decode(DecodeError::TooLong {
            type_name: "TxBody",
            cap: MAX_TX_BODY_BYTES
        }))
    );
    assert_eq!(error.code(), 1001);
    assert_eq!(proof_system.num_tx_verifications(), 0);
}

#[test]
fn test_request_exactly_at_the_byte_cap_passes_the_size_gate() {
    // A maximal proof cannot be a valid mock proof, so the request passes every check before
    // verification and fails only there.
    let (mut aggregator, proof_system) = aggregator();
    let mut tx = at_cap_transaction();
    tx.proof.bytes = ProofBytes::new(vec![0; MAX_PROOF_BYTES]).expect("at the cap");
    let bytes = tx.encode();
    assert_eq!(bytes.len(), MAX_TRANSACTION_BYTES);
    let error = aggregator
        .submit_bytes(&bytes)
        .expect_err("not a mock proof");
    assert_eq!(error, AdmissionError::InvalidProof(ProofError::Malformed));
    assert_eq!(error.code(), 1013);
    assert_eq!(proof_system.num_tx_verifications(), 1);
}

fn aggregator_with_capacity(max_pool_txs: usize) -> (TestAggregator, CountingProofSystem) {
    let proof_system = CountingProofSystem::default();
    let config = AggregatorConfig {
        address: AGGREGATOR,
        price_per_tx: MIN_FAKE_FEE_AGG,
        allowed_programs: mock_allowed_programs(),
        max_pool_txs,
        max_batch_txs: 4,
        max_batch_output_bytes: usize::MAX,
    };
    let namer = SeededNamer::new([0x5a; 32], AGGREGATOR);
    (
        Aggregator::new(config, proof_system.clone(), namer),
        proof_system,
    )
}

fn aggregator() -> (TestAggregator, CountingProofSystem) {
    aggregator_with_capacity(1_000)
}

/// A valid transaction whose output encodes to exactly `MAX_TX_OUTPUT_BYTES`: 104 fixed bytes,
/// five WriteOnce actions of 37 bytes each, and 65,247 value bytes.
fn at_cap_transaction() -> Transaction {
    let write_once = |cell: u8, len: usize| ServerAction::WriteOnce {
        cell: CellId(Digest([cell; 32])),
        value: CellValue::new(vec![1; len]).expect("within the value cap"),
    };
    let mut tx = generator().transaction();
    tx.output.body.actions_fee = ActionList::new(vec![write_once(0x70, 1)]).expect("1 action");
    tx.output.body.actions_main = ActionList::new(vec![
        write_once(0x71, MAX_CELL_VALUE_BYTES),
        write_once(0x72, MAX_CELL_VALUE_BYTES),
        write_once(0x73, MAX_CELL_VALUE_BYTES),
        write_once(0x74, 16_094),
    ])
    .expect("4 actions");
    tx.proof = MockTxProver::new().prove(&tx.output.tx_hash());
    tx
}

/// `tx` with four maximal cell values in its main part, which push the encoded output past
/// `MAX_TX_OUTPUT_BYTES`, and a fresh mock proof.
fn oversized_output_transaction(mut tx: Transaction) -> Transaction {
    let big_writes: Vec<ServerAction> = (0u8..4)
        .map(|index| ServerAction::WriteOnce {
            cell: CellId(Digest([index; 32])),
            value: CellValue::new(vec![1; MAX_CELL_VALUE_BYTES]).expect("at the cap"),
        })
        .collect();
    tx.output.body.actions_main = ActionList::new(big_writes).expect("4 actions");
    tx.proof = MockTxProver::new().prove(&tx.output.tx_hash());
    tx
}

fn generator() -> FakeTxGenerator {
    FakeTxGenerator::new(1, AGGREGATOR)
}
