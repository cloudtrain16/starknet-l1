//! The API's errors. A transaction the node refuses is an error with a code of its own, so a
//! wallet acts on the code and never on the words.

use jsonrpsee::types::ErrorObjectOwned;
use jsonrpsee::types::error::INTERNAL_ERROR_CODE;
use serde_json::{Value, json};
use starknet_pq_p2p::hash::TxHash;

use crate::hex_param::to_hex;
use crate::method_results::TipRef;

/// Why a call failed, beyond JSON-RPC's own errors (a request that does not parse, an unknown
/// method, parameters of the wrong shape).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiError {
    /// The submitted bytes do not decode as a transaction, or not canonically.
    MalformedTransaction { reason: String },
    /// The authorization does not verify under the sender's definition.
    InvalidSignature,
    /// No block can ever include the transaction.
    NeverIncludable,
    /// The transaction's nonce is below the account's, which is `expected_nonce`.
    NonceExpired { expected_nonce: u64 },
    /// The transaction's nonce is above the account's, which is `expected_nonce`: an account
    /// has one live transaction, the one with its next nonce.
    NonceAhead { expected_nonce: u64 },
    /// The transaction's gas at the tip is above the most one transaction may use.
    GasAboveMax,
    /// The sender's balance does not cover the most the transaction can cost.
    BalanceNotCovered,
    /// The pool is full and the transaction pays no more than its lowest-paying one.
    PoolFull,
    /// The account has `pool_tx` in the pool, and this transaction does not raise both price
    /// and priority by the replacement margin. `pool_tx` is read in the turn that refused the
    /// transaction, where the pool holds it.
    MarginNotMet { pool_tx: Option<TxHash> },
    /// The node has no room to keep a transaction that is not the pool's.
    WaitingFull,
    /// A read pinned with `at`, and the tip is another block.
    TipMoved { tip: TipRef },
    /// The node's service stopped.
    NodeStopped,
}

impl ApiError {
    /// The JSON-RPC error code.
    pub const fn code(&self) -> i32 {
        match self {
            Self::MalformedTransaction { .. } => 1,
            Self::InvalidSignature => 2,
            Self::NeverIncludable => 3,
            Self::NonceExpired { .. } => 4,
            Self::NonceAhead { .. } => 5,
            Self::GasAboveMax => 6,
            Self::BalanceNotCovered => 7,
            Self::PoolFull => 8,
            Self::MarginNotMet { .. } => 9,
            Self::WaitingFull => 10,
            Self::TipMoved { .. } => 20,
            Self::NodeStopped => INTERNAL_ERROR_CODE,
        }
    }

    /// The error's name, which is its JSON-RPC message.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::MalformedTransaction { .. } => "MALFORMED_TRANSACTION",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::NeverIncludable => "NEVER_INCLUDABLE",
            Self::NonceExpired { .. } => "NONCE_EXPIRED",
            Self::NonceAhead { .. } => "NONCE_AHEAD",
            Self::GasAboveMax => "GAS_ABOVE_MAX",
            Self::BalanceNotCovered => "BALANCE_NOT_COVERED",
            Self::PoolFull => "POOL_FULL",
            Self::MarginNotMet { .. } => "MARGIN_NOT_MET",
            Self::WaitingFull => "WAITING_FULL",
            Self::TipMoved { .. } => "TIP_MOVED",
            Self::NodeStopped => "NODE_STOPPED",
        }
    }

    /// The error's `data`: the fields a client acts on, or `None` for an error without any.
    pub fn data(&self) -> Option<Value> {
        match self {
            Self::MalformedTransaction { reason } => Some(json!({ "reason": reason })),
            Self::NonceExpired { expected_nonce } | Self::NonceAhead { expected_nonce } => {
                Some(json!({ "expected_nonce": expected_nonce }))
            }
            Self::MarginNotMet { pool_tx } => Some(json!({
                "pool_tx": pool_tx.map(|tx_id| to_hex(tx_id.as_bytes())),
            })),
            Self::TipMoved { tip } => Some(json!({ "tip": tip })),
            Self::InvalidSignature
            | Self::NeverIncludable
            | Self::GasAboveMax
            | Self::BalanceNotCovered
            | Self::PoolFull
            | Self::WaitingFull
            | Self::NodeStopped => None,
        }
    }
}

impl From<ApiError> for ErrorObjectOwned {
    fn from(error: ApiError) -> Self {
        Self::owned(error.code(), error.name(), error.data())
    }
}

#[cfg(test)]
#[path = "api_error_test.rs"]
mod api_error_test;
