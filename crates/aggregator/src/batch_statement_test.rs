//! The batch statement checked natively: a true statement passes, and every way of breaking it is
//! reported as its own defect, in the documented order.

use fakes::{FakeAccount, FakeTxGenerator, funded_record};
use ledger_core::{
    AccountRecord, Amount, Authorization, AuthorizationError, BatchHash, BatchOutput, Definition,
    Digest, Nonce, Signature, SigningKey, StateRoot, TxBody,
};

use crate::aggregator::{BatchSeq, ClosedBatch};
use crate::batch_statement::{StatementDefect, check_batch_statement};

#[test]
fn test_a_true_statement_passes() {
    assert_eq!(check_batch_statement(&valid_batch()), Ok(()));
}

#[test]
fn test_a_missing_authorization_or_record_is_a_witness_count_defect() {
    let mut batch = valid_batch();
    batch.authorizations.pop();
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::WitnessCount {
            num_txs: 3,
            num_authorizations: 2,
            num_records: 3
        })
    );
    let mut batch = valid_batch();
    batch.sender_records.push(AccountRecord::default());
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::WitnessCount {
            num_txs: 3,
            num_authorizations: 3,
            num_records: 4
        })
    );
}

#[test]
fn test_two_transactions_of_one_sender_are_a_duplicate() {
    let aggregator_key = aggregator_key();
    let mut generator = FakeTxGenerator::new(5, aggregator_key.address());
    let account = generator.account();
    let first = generator.body(account.address());
    let second = TxBody {
        nonce: Nonce(*first.nonce + 1),
        ..first.clone()
    };
    let batch = signed_batch(&aggregator_key, &[(&account, first), (&account, second)]);
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::DuplicateSender { tx_index: 1 })
    );
}

#[test]
fn test_a_sender_with_a_written_definition_is_unsupported() {
    let mut batch = valid_batch();
    batch.sender_records[1].definition = Some(Definition::new(vec![1]).expect("one byte"));
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::UnsupportedDefinition { tx_index: 1 })
    );
}

#[test]
fn test_a_record_with_another_nonce_is_a_mismatch() {
    let mut batch = valid_batch();
    let nonce = batch.sender_records[2].nonce;
    batch.sender_records[2].nonce = Nonce(*nonce + 1);
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::NonceMismatch { tx_index: 2 })
    );
}

#[test]
fn test_a_balance_one_short_of_the_required_balance_is_insufficient() {
    let mut batch = valid_batch();
    let balance = batch.sender_records[0].balance;
    batch.sender_records[0].balance = Amount(*balance - 1);
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::InsufficientBalance { tx_index: 0 })
    );
}

#[test]
fn test_an_authorization_by_another_key_is_unauthorized() {
    let mut batch = valid_batch();
    batch.authorizations.swap(0, 1);
    let key_address = batch.output.txs()[1].sender;
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::Unauthorized {
            tx_index: 0,
            error: AuthorizationError::KeyMismatch { key_address }
        })
    );
}

#[test]
fn test_a_tampered_signature_is_unauthorized() {
    let mut batch = valid_batch();
    batch.authorizations[2] = with_signature_bytes(&batch.authorizations[2], |bytes| bytes[0] ^= 1);
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::Unauthorized {
            tx_index: 2,
            error: AuthorizationError::InvalidSignature
        })
    );
}

#[test]
fn test_an_aggregator_with_a_written_definition_is_unsupported() {
    let mut batch = valid_batch();
    batch.aggregator_record.definition = Some(Definition::new(vec![1]).expect("one byte"));
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::UnsupportedAggregatorDefinition)
    );
}

#[test]
fn test_an_aggregator_signature_on_another_batch_is_unauthorized() {
    let mut batch = valid_batch();
    batch.aggregator_authorization = aggregator_key()
        .authorize_batch(&BatchHash(Digest([0x77; 32])))
        .expect("signs");
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::AggregatorUnauthorized(
            AuthorizationError::InvalidSignature
        ))
    );
}

#[test]
fn test_a_batch_signed_by_another_key_is_unauthorized() {
    let mut batch = valid_batch();
    let other = SigningKey::ml_dsa_44(&[0x0b; 32]);
    batch.aggregator_authorization = other
        .authorize_batch(&batch.output.batch_hash())
        .expect("signs");
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::AggregatorUnauthorized(
            AuthorizationError::KeyMismatch {
                key_address: other.address()
            }
        ))
    );
}

#[test]
fn test_cheap_defects_are_reported_before_signatures() {
    let mut batch = valid_batch();
    batch.authorizations[0] =
        with_signature_bytes(&batch.authorizations[0], |bytes| bytes.fill(0xff));
    let nonce = batch.sender_records[1].nonce;
    batch.sender_records[1].nonce = Nonce(*nonce + 1);
    assert_eq!(
        check_batch_statement(&batch),
        Err(StatementDefect::NonceMismatch { tx_index: 1 })
    );
}

#[test]
fn test_defect_messages() {
    let cases = [
        (
            StatementDefect::WitnessCount {
                num_txs: 3,
                num_authorizations: 2,
                num_records: 3,
            },
            "2 authorizations and 3 sender records for 3 transactions",
        ),
        (
            StatementDefect::DuplicateSender { tx_index: 1 },
            "transaction 1 repeats an earlier sender",
        ),
        (
            StatementDefect::UnsupportedDefinition { tx_index: 0 },
            "the sender of transaction 0 has a written definition",
        ),
        (
            StatementDefect::NonceMismatch { tx_index: 2 },
            "the sender's nonce does not match transaction 2",
        ),
        (
            StatementDefect::InsufficientBalance { tx_index: 2 },
            "the sender's balance does not cover transaction 2",
        ),
        (
            StatementDefect::Unauthorized {
                tx_index: 1,
                error: AuthorizationError::InvalidSignature,
            },
            "transaction 1 is not authorized: invalid signature",
        ),
        (
            StatementDefect::UnsupportedAggregatorDefinition,
            "the aggregator has a written definition",
        ),
        (
            StatementDefect::AggregatorUnauthorized(AuthorizationError::MalformedSignature),
            "the batch is not authorized: malformed signature",
        ),
    ];
    for (defect, message) in cases {
        assert_eq!(defect.to_string(), message);
    }
}

fn aggregator_key() -> SigningKey {
    SigningKey::ml_dsa_44(&[0x0a; 32])
}

/// A batch of three transactions from fresh accounts, each funded exactly, signed by
/// [`aggregator_key`].
fn valid_batch() -> ClosedBatch {
    let aggregator_key = aggregator_key();
    let mut generator = FakeTxGenerator::new(5, aggregator_key.address());
    let accounts: Vec<FakeAccount> = (0..3).map(|_| generator.account()).collect();
    let signed: Vec<(&FakeAccount, TxBody)> = accounts
        .iter()
        .map(|account| (account, generator.body(account.address())))
        .collect();
    signed_batch(&aggregator_key, &signed)
}

/// A closed batch of `bodies`, each signed by its account and funded exactly, anchored at a fixed
/// root and signed by `aggregator_key`.
fn signed_batch(aggregator_key: &SigningKey, bodies: &[(&FakeAccount, TxBody)]) -> ClosedBatch {
    let output = BatchOutput::new(
        aggregator_key.address(),
        StateRoot(Digest([0x99; 32])),
        bodies.iter().map(|(_, body)| body.clone()).collect(),
    )
    .expect("bound to the aggregator");
    ClosedBatch {
        batch_seq: BatchSeq(0),
        authorizations: bodies
            .iter()
            .map(|(account, body)| account.sign(body.clone()).expect("signs").authorization)
            .collect(),
        sender_records: bodies
            .iter()
            .map(|(_, body)| funded_record(body).expect("small amounts"))
            .collect(),
        aggregator_authorization: aggregator_key
            .authorize_batch(&output.batch_hash())
            .expect("signs"),
        aggregator_record: AccountRecord {
            balance: Amount(0),
            nonce: Nonce(0),
            definition: None,
        },
        output,
    }
}

/// `authorization` with its signature bytes changed by `change`.
fn with_signature_bytes(
    authorization: &Authorization,
    change: impl FnOnce(&mut Vec<u8>),
) -> Authorization {
    let mut bytes = authorization.signature().as_bytes().to_vec();
    change(&mut bytes);
    let signature = Signature::new(authorization.scheme(), &bytes).expect("same length");
    Authorization::new(authorization.public_key().clone(), signature).expect("same scheme")
}
