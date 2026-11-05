//! Admission checks that need no view of the chain, and their wallet-facing error codes.

use core::fmt;
use std::collections::HashSet;

use ledger_core::envelope::MAX_TRANSACTION_BYTES;
use ledger_core::output::MAX_TX_OUTPUT_BYTES;
use ledger_core::{
    Address, Amount, CellId, DecodeError, ProgramId, ProofEnvelope, ServerAction, TxHash, TxOutput,
};
use ledger_core::{AllowedPrograms, ProofError};

use crate::fee_note::BatchSeq;

/// A transaction the aggregator accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Newly admitted to the pool.
    Pooled { tx_hash: TxHash },
    /// Already in the pool. Resubmitting is not an error once the size, binding and program
    /// checks pass; a resubmission whose proof names a disallowed program is still rejected. The
    /// resubmitted proof is never verified: the pool keeps the proof verified at first admission.
    AlreadyPooled { tx_hash: TxHash },
    /// Already in closed batch `batch_seq`. Like [`Admission::AlreadyPooled`], not an error once
    /// the size, binding and program checks pass, and the resubmitted proof is never verified.
    AlreadyBatched {
        tx_hash: TxHash,
        batch_seq: BatchSeq,
    },
}

impl Admission {
    /// The admitted transaction's hash.
    pub fn tx_hash(&self) -> TxHash {
        match self {
            Self::Pooled { tx_hash }
            | Self::AlreadyPooled { tx_hash }
            | Self::AlreadyBatched { tx_hash, .. } => *tx_hash,
        }
    }
}

/// Why bytes are not a well-formed transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MalformedReason {
    /// The request is `len` bytes, longer than any valid transaction (`MAX_TRANSACTION_BYTES`).
    TooLarge { len: usize },
    /// The encoded output is `len` bytes, longer than `MAX_TX_OUTPUT_BYTES`. Only an output built
    /// in memory can be this long: on the wire, decoding rejects it first.
    OutputTooLarge { len: usize },
    /// The bytes are not a canonical encoding.
    Decode(DecodeError),
}

/// Why a fee part cannot succeed regardless of state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeePartDefect {
    /// The fee part has no WriteOnce, so it spends no note.
    NoWriteOnce,
    /// The fee part writes `cell` twice, so its second write always fails.
    RepeatedCell { cell: CellId },
}

/// Why the aggregator rejected a transaction, with its wallet-facing code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// 1001: not a well-formed transaction.
    Malformed(MalformedReason),
    /// 1002: the output names another aggregator (`named`).
    WrongAggregator { named: Address },
    /// 1003: the proof claims a program outside the allowed transaction programs.
    UnsupportedProof { program: ProgramId },
    /// 1005: the fee part can never succeed.
    MalformedFeePart(FeePartDefect),
    /// 1006: the aggregator fee `offered` is below this aggregator's `price` per transaction.
    FeeAggTooLow { offered: Amount, price: Amount },
    /// 1013: the proof does not verify for this transaction's hash.
    InvalidProof(ProofError),
    /// 1014: the pool already holds `capacity` transactions.
    PoolFull { capacity: usize },
}

impl AdmissionError {
    /// The wallet-facing error code.
    pub fn code(&self) -> u16 {
        match self {
            Self::Malformed(_) => 1001,
            Self::WrongAggregator { .. } => 1002,
            Self::UnsupportedProof { .. } => 1003,
            Self::MalformedFeePart(_) => 1005,
            Self::FeeAggTooLow { .. } => 1006,
            Self::InvalidProof(_) => 1013,
            Self::PoolFull { .. } => 1014,
        }
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(MalformedReason::TooLarge { len }) => write!(
                formatter,
                "transaction is {len} bytes, above the cap {MAX_TRANSACTION_BYTES}"
            ),
            Self::Malformed(MalformedReason::OutputTooLarge { len }) => write!(
                formatter,
                "output is {len} bytes, above the cap {MAX_TX_OUTPUT_BYTES}"
            ),
            Self::Malformed(MalformedReason::Decode(error)) => {
                write!(formatter, "malformed transaction: {error}")
            }
            Self::WrongAggregator { named } => {
                write!(formatter, "transaction is bound to aggregator {named}")
            }
            Self::UnsupportedProof { program } => {
                write!(formatter, "program {program} is not accepted here")
            }
            Self::MalformedFeePart(FeePartDefect::NoWriteOnce) => {
                write!(formatter, "fee part has no WriteOnce")
            }
            Self::MalformedFeePart(FeePartDefect::RepeatedCell { cell }) => {
                write!(formatter, "fee part writes cell {cell} twice")
            }
            Self::FeeAggTooLow { offered, price } => {
                write!(
                    formatter,
                    "aggregator fee {offered} is below the price {price}"
                )
            }
            Self::InvalidProof(error) => write!(formatter, "invalid proof: {error}"),
            Self::PoolFull { capacity } => {
                write!(formatter, "pool is full ({capacity} transactions)")
            }
        }
    }
}

impl std::error::Error for AdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Malformed(MalformedReason::Decode(error)) => Some(error),
            Self::InvalidProof(error) => Some(error),
            Self::Malformed(
                MalformedReason::TooLarge { .. } | MalformedReason::OutputTooLarge { .. },
            )
            | Self::WrongAggregator { .. }
            | Self::UnsupportedProof { .. }
            | Self::MalformedFeePart(_)
            | Self::FeeAggTooLow { .. }
            | Self::PoolFull { .. } => None,
        }
    }
}

/// Rejects a request longer than any valid transaction, before decoding it.
pub(crate) fn check_size(transaction_bytes: &[u8]) -> Result<(), AdmissionError> {
    if transaction_bytes.len() > MAX_TRANSACTION_BYTES {
        return Err(AdmissionError::Malformed(MalformedReason::TooLarge {
            len: transaction_bytes.len(),
        }));
    }
    Ok(())
}

/// The encoded output, `encoded_output_len` bytes, must be within `MAX_TX_OUTPUT_BYTES`.
pub(crate) fn check_output_size(encoded_output_len: usize) -> Result<(), AdmissionError> {
    if encoded_output_len > MAX_TX_OUTPUT_BYTES {
        return Err(AdmissionError::Malformed(MalformedReason::OutputTooLarge {
            len: encoded_output_len,
        }));
    }
    Ok(())
}

/// The output must name this aggregator.
pub(crate) fn check_binding(output: &TxOutput, address: &Address) -> Result<(), AdmissionError> {
    if output.aggregator != *address {
        return Err(AdmissionError::WrongAggregator {
            named: output.aggregator,
        });
    }
    Ok(())
}

/// The proof must claim an allowed transaction program.
pub(crate) fn check_envelope(
    proof: &ProofEnvelope,
    allowed: &AllowedPrograms,
) -> Result<(), AdmissionError> {
    if !allowed.tx.contains(&proof.program) {
        return Err(AdmissionError::UnsupportedProof {
            program: proof.program,
        });
    }
    Ok(())
}

/// The fee part needs at least one WriteOnce and no cell written twice. The
/// transaction program enforces the full form; this is a cheap defense in depth.
pub(crate) fn check_fee_part(output: &TxOutput) -> Result<(), AdmissionError> {
    let mut written_cells = HashSet::new();
    for action in output.body.actions_fee.as_slice() {
        if let ServerAction::WriteOnce { cell, .. } = action {
            let already_written = !written_cells.insert(*cell);
            if already_written {
                return Err(AdmissionError::MalformedFeePart(
                    FeePartDefect::RepeatedCell { cell: *cell },
                ));
            }
        }
    }
    if written_cells.is_empty() {
        return Err(AdmissionError::MalformedFeePart(FeePartDefect::NoWriteOnce));
    }
    Ok(())
}

/// The aggregator fee must be at least `price`. A fee above it is accepted: the excess goes to the
/// batch's fee note with the rest.
pub(crate) fn check_fee_agg(output: &TxOutput, price: Amount) -> Result<(), AdmissionError> {
    let offered = output.body.fee_agg;
    if offered < price {
        return Err(AdmissionError::FeeAggTooLow { offered, price });
    }
    Ok(())
}

#[cfg(test)]
#[path = "admission_test.rs"]
mod admission_test;
