//! The batch statement (Section 3.3), checked natively.
//!
//! A batch proof attests, in the state with root `anchor`:
//!
//! 1. for every transaction, the sender's record has the transaction's nonce and at least its
//!    required balance, and the transaction is authorized by the sender's current definition;
//! 2. no two transactions have the same sender;
//! 3. the batch output is authorized by the aggregator's account under its definition.
//!
//! [`check_batch_statement`] checks all three on a closed batch and its witness, so a prover
//! refuses a false statement before proving it. It takes the witness's account records as given:
//! binding them to the anchor is the inclusion proofs' job, which come with the state tree. Only
//! the default definition is checked, so a record with a written definition fails the statement.

use core::fmt;
use std::collections::HashSet;

use ledger_core::{AuthorizationError, required_balance};

use crate::aggregator::ClosedBatch;

/// Why a closed batch's statement is false.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementDefect {
    /// The witness has `num_authorizations` authorizations and `num_records` sender records for
    /// `num_txs` transactions; it needs one of each per transaction.
    WitnessCount {
        num_txs: usize,
        num_authorizations: usize,
        num_records: usize,
    },
    /// Transaction `tx_index` has the same sender as an earlier one (statement 2).
    DuplicateSender { tx_index: usize },
    /// The sender of transaction `tx_index` has a written definition, which is not verified yet.
    UnsupportedDefinition { tx_index: usize },
    /// The sender's record has another nonce than transaction `tx_index` (statement 1).
    NonceMismatch { tx_index: usize },
    /// The sender's record holds less than transaction `tx_index`'s required balance, or the
    /// required balance overflows (statement 1).
    InsufficientBalance { tx_index: usize },
    /// Transaction `tx_index`'s authorization fails with `error` (statement 1).
    Unauthorized {
        tx_index: usize,
        error: AuthorizationError,
    },
    /// The aggregator's record has a written definition, which is not verified yet.
    UnsupportedAggregatorDefinition,
    /// The aggregator's authorization of the batch fails with the given error (statement 3).
    AggregatorUnauthorized(AuthorizationError),
}

impl fmt::Display for StatementDefect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WitnessCount {
                num_txs,
                num_authorizations,
                num_records,
            } => write!(
                formatter,
                "{num_authorizations} authorizations and {num_records} sender records for \
                 {num_txs} transactions"
            ),
            Self::DuplicateSender { tx_index } => {
                write!(
                    formatter,
                    "transaction {tx_index} repeats an earlier sender"
                )
            }
            Self::UnsupportedDefinition { tx_index } => write!(
                formatter,
                "the sender of transaction {tx_index} has a written definition"
            ),
            Self::NonceMismatch { tx_index } => write!(
                formatter,
                "the sender's nonce does not match transaction {tx_index}"
            ),
            Self::InsufficientBalance { tx_index } => write!(
                formatter,
                "the sender's balance does not cover transaction {tx_index}"
            ),
            Self::Unauthorized { tx_index, error } => {
                write!(
                    formatter,
                    "transaction {tx_index} is not authorized: {error}"
                )
            }
            Self::UnsupportedAggregatorDefinition => {
                write!(formatter, "the aggregator has a written definition")
            }
            Self::AggregatorUnauthorized(error) => {
                write!(formatter, "the batch is not authorized: {error}")
            }
        }
    }
}

impl std::error::Error for StatementDefect {}

/// Checks the statement a proof of `batch` attests, on `batch`'s witness. The checks run cheapest
/// first, the signatures last; the defect reported is the first found in that order.
pub fn check_batch_statement(batch: &ClosedBatch) -> Result<(), StatementDefect> {
    let bodies = batch.output.txs();
    if batch.authorizations.len() != bodies.len() || batch.sender_records.len() != bodies.len() {
        return Err(StatementDefect::WitnessCount {
            num_txs: bodies.len(),
            num_authorizations: batch.authorizations.len(),
            num_records: batch.sender_records.len(),
        });
    }
    let mut senders = HashSet::with_capacity(bodies.len());
    for (tx_index, body) in bodies.iter().enumerate() {
        if !senders.insert(body.sender) {
            return Err(StatementDefect::DuplicateSender { tx_index });
        }
    }
    for (tx_index, (body, record)) in bodies.iter().zip(&batch.sender_records).enumerate() {
        if record.definition.is_some() {
            return Err(StatementDefect::UnsupportedDefinition { tx_index });
        }
        if record.nonce != body.nonce {
            return Err(StatementDefect::NonceMismatch { tx_index });
        }
        if !required_balance(body).is_some_and(|required| record.balance >= required) {
            return Err(StatementDefect::InsufficientBalance { tx_index });
        }
    }
    if batch.aggregator_record.definition.is_some() {
        return Err(StatementDefect::UnsupportedAggregatorDefinition);
    }
    for (tx_index, (body, authorization)) in bodies.iter().zip(&batch.authorizations).enumerate() {
        authorization
            .verify_tx(&body.sender, &body.tx_hash())
            .map_err(|error| StatementDefect::Unauthorized { tx_index, error })?;
    }
    batch
        .aggregator_authorization
        .verify_batch(batch.output.aggregator(), &batch.output.batch_hash())
        .map_err(StatementDefect::AggregatorUnauthorized)
}

#[cfg(test)]
#[path = "batch_statement_test.rs"]
mod batch_statement_test;
