//! Admission checks and their wallet-facing error codes.

use core::fmt;

use ledger_core::{
    AccountRecord, Address, Amount, Authorization, AuthorizationError, DecodeError,
    MAX_TRANSACTION_BYTES, Nonce, SignatureScheme, TxBody, TxHash, required_balance,
};

use crate::aggregator::BatchSeq;

/// A transaction the aggregator accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Newly admitted to the pool.
    Pooled { tx_hash: TxHash },
    /// Admitted in place of `replaced`, the pooled transaction of the same sender, which was not
    /// yet in a batch (Section 3.4).
    Replaced { tx_hash: TxHash, replaced: TxHash },
    /// Already in the pool. Resubmitting is not an error once the binding check passes, and the
    /// resubmitted authorization is never verified: the pool keeps the one verified at admission.
    AlreadyPooled { tx_hash: TxHash },
    /// Already in closed batch `batch_seq`, which the anchor does not yet show executed. Like
    /// [`Admission::AlreadyPooled`], not an error once the binding check passes.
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
            | Self::Replaced { tx_hash, .. }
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
    /// The bytes are not a canonical encoding.
    Decode(DecodeError),
}

/// Why the aggregator rejected a transaction, with its wallet-facing code. Codes 1003 to 1005
/// belonged to transaction proofs and fee parts, which no longer exist, and are not reused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// 1001: not a well-formed transaction.
    Malformed(MalformedReason),
    /// 1002: the body names another aggregator (`named`).
    WrongAggregator { named: Address },
    /// 1006: the aggregator fee `offered` is below this aggregator's `price` per transaction.
    FeeAggTooLow { offered: Amount, price: Amount },
    /// 1007: the price per unit of gas `offered` is below the base price `expected` at inclusion,
    /// so no block could include the transaction (Section 4.5). Sign again with a higher price.
    PriceBelowBasePrice { offered: Amount, expected: Amount },
    /// 1008: the sender's account has a written definition at the anchor. Only the default
    /// definition is verified until the definition language is settled (Section 8).
    UnsupportedDefinition,
    /// 1009: the sender has a transaction in closed batch `batch_seq` that the anchor does not show
    /// executed. An aggregator accepts one transaction per account at a time (Section 3.4); retry
    /// once it has executed, or once the aggregator drops the batch.
    AccountInFlight { batch_seq: BatchSeq },
    /// 1010: the transaction's `nonce` is below the sender's nonce `expected` at the anchor: a
    /// transaction with this nonce has executed, so this one never can.
    NonceUsed { nonce: Nonce, expected: Nonce },
    /// 1011: the transaction's `nonce` is above the sender's nonce `expected` at the anchor: the
    /// previous transaction has not executed, or the anchor does not show it yet. Retry later.
    NonceAhead { nonce: Nonce, expected: Nonce },
    /// 1012: the sender's `balance` at the anchor is below the `required` balance (Section 2.5);
    /// `required` is `None` when it overflows, which no balance covers.
    InsufficientBalance {
        balance: Amount,
        required: Option<Amount>,
    },
    /// 1013: the authorization does not authorize the transaction for its sender.
    InvalidAuthorization(AuthorizationError),
    /// 1014: the pool already holds `capacity` transactions.
    PoolFull { capacity: usize },
    /// 1015: the authorization is of `scheme`, which this aggregator does not accept.
    UnsupportedScheme { scheme: SignatureScheme },
}

impl AdmissionError {
    /// The wallet-facing error code.
    pub fn code(&self) -> u16 {
        match self {
            Self::Malformed(_) => 1001,
            Self::WrongAggregator { .. } => 1002,
            Self::FeeAggTooLow { .. } => 1006,
            Self::PriceBelowBasePrice { .. } => 1007,
            Self::UnsupportedDefinition => 1008,
            Self::AccountInFlight { .. } => 1009,
            Self::NonceUsed { .. } => 1010,
            Self::NonceAhead { .. } => 1011,
            Self::InsufficientBalance { .. } => 1012,
            Self::InvalidAuthorization(_) => 1013,
            Self::PoolFull { .. } => 1014,
            Self::UnsupportedScheme { .. } => 1015,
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
            Self::Malformed(MalformedReason::Decode(error)) => {
                write!(formatter, "malformed transaction: {error}")
            }
            Self::WrongAggregator { named } => {
                write!(formatter, "transaction is bound to aggregator {named}")
            }
            Self::FeeAggTooLow { offered, price } => {
                write!(
                    formatter,
                    "aggregator fee {offered} is below the price {price}"
                )
            }
            Self::PriceBelowBasePrice { offered, expected } => write!(
                formatter,
                "price {offered} per unit of gas is below the expected base price {expected}"
            ),
            Self::UnsupportedDefinition => write!(
                formatter,
                "the sender's account has a written definition, which this aggregator does not \
                 verify"
            ),
            Self::AccountInFlight { batch_seq } => write!(
                formatter,
                "the sender has a transaction in batch {batch_seq}, not yet executed"
            ),
            Self::NonceUsed { nonce, expected } => write!(
                formatter,
                "nonce {nonce} is used: the sender's next nonce is {expected}"
            ),
            Self::NonceAhead { nonce, expected } => write!(
                formatter,
                "nonce {nonce} is ahead: the sender's next nonce is {expected}"
            ),
            Self::InsufficientBalance {
                balance,
                required: Some(required),
            } => write!(
                formatter,
                "balance {balance} is below the required balance {required}"
            ),
            Self::InsufficientBalance {
                balance,
                required: None,
            } => write!(
                formatter,
                "balance {balance} is below the required balance, which overflows"
            ),
            Self::InvalidAuthorization(error) => write!(formatter, "not authorized: {error}"),
            Self::PoolFull { capacity } => {
                write!(formatter, "pool is full ({capacity} transactions)")
            }
            Self::UnsupportedScheme { scheme } => {
                write!(formatter, "{scheme} signatures are not accepted here")
            }
        }
    }
}

impl std::error::Error for AdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Malformed(MalformedReason::Decode(error)) => Some(error),
            Self::InvalidAuthorization(error) => Some(error),
            Self::Malformed(MalformedReason::TooLarge { .. })
            | Self::WrongAggregator { .. }
            | Self::FeeAggTooLow { .. }
            | Self::PriceBelowBasePrice { .. }
            | Self::UnsupportedDefinition
            | Self::AccountInFlight { .. }
            | Self::NonceUsed { .. }
            | Self::NonceAhead { .. }
            | Self::InsufficientBalance { .. }
            | Self::PoolFull { .. }
            | Self::UnsupportedScheme { .. } => None,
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

/// The body must name this aggregator, `address`.
pub(crate) fn check_binding(body: &TxBody, address: &Address) -> Result<(), AdmissionError> {
    if body.aggregator != *address {
        return Err(AdmissionError::WrongAggregator {
            named: body.aggregator,
        });
    }
    Ok(())
}

/// The authorization's scheme must be one of `accepted`.
pub(crate) fn check_scheme(
    authorization: &Authorization,
    accepted: &[SignatureScheme],
) -> Result<(), AdmissionError> {
    let scheme = authorization.scheme();
    if !accepted.contains(&scheme) {
        return Err(AdmissionError::UnsupportedScheme { scheme });
    }
    Ok(())
}

/// The aggregator fee must be at least `price`. A fee above it is accepted: the excess is
/// credited to the aggregator with the rest.
pub(crate) fn check_fee_agg(body: &TxBody, price: Amount) -> Result<(), AdmissionError> {
    let offered = body.fee_agg;
    if offered < price {
        return Err(AdmissionError::FeeAggTooLow { offered, price });
    }
    Ok(())
}

/// The price per unit of gas must be at least the base price `expected` at inclusion.
pub(crate) fn check_price(body: &TxBody, expected: Amount) -> Result<(), AdmissionError> {
    let offered = body.price;
    if offered < expected {
        return Err(AdmissionError::PriceBelowBasePrice { offered, expected });
    }
    Ok(())
}

/// The sender's `record` must hold the default definition, the only one verified.
pub(crate) fn check_definition(record: &AccountRecord) -> Result<(), AdmissionError> {
    if record.definition.is_some() {
        return Err(AdmissionError::UnsupportedDefinition);
    }
    Ok(())
}

/// The body's nonce must equal the sender's nonce in `record`.
pub(crate) fn check_nonce(body: &TxBody, record: &AccountRecord) -> Result<(), AdmissionError> {
    let (nonce, expected) = (body.nonce, record.nonce);
    if nonce < expected {
        return Err(AdmissionError::NonceUsed { nonce, expected });
    }
    if nonce > expected {
        return Err(AdmissionError::NonceAhead { nonce, expected });
    }
    Ok(())
}

/// The sender's balance in `record` must cover the body's required balance.
pub(crate) fn check_balance(body: &TxBody, record: &AccountRecord) -> Result<(), AdmissionError> {
    let required = required_balance(body);
    match required {
        Some(required) if record.balance >= required => Ok(()),
        _ => Err(AdmissionError::InsufficientBalance {
            balance: record.balance,
            required,
        }),
    }
}

#[cfg(test)]
#[path = "admission_test.rs"]
mod admission_test;
