//! Gas (Section 4): the block space a transaction takes, a function of its body alone, and the
//! balance a sender must hold for the batch proof to accept the transaction.
//!
//! The design fixes what gas measures, not its values: every cost and limit here is a
//! placeholder (Section 8).

use crate::output::{Amount, MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TX_BODY_BYTES, TxBody};

/// Execution gas per balance change: the sender's debit, each recipient's credit, and the
/// aggregator's fee credit (Section 4.1).
pub const BALANCE_CHANGE_GAS: u64 = 500;
/// Transaction-data gas per byte of the encoded body (Section 4.1).
pub const BODY_BYTE_GAS: u64 = 16;
/// State-diff gas for the sender's record, which every executed transaction changes (Section 4.1).
pub const RECORD_UPDATE_GAS: u64 = 5_000;
/// State-diff gas per recipient. Whether a recipient's record exists is not known from the body,
/// so every recipient is counted as a new record (Section 4.1).
pub const RECORD_CREATE_GAS: u64 = 20_000;
/// State-diff gas per byte of a new definition (Section 4.1).
pub const DEFINITION_BYTE_GAS: u64 = 64;

/// The largest gas a transaction can have, `gas_max` (Section 4.2): the gas of a body with
/// [`MAX_RECIPIENTS`] transfers and a definition of [`MAX_DEFINITION_BYTES`]. Every body is
/// within it, since every field is capped.
pub const GAS_MAX: u64 = (2 + MAX_RECIPIENTS as u64) * BALANCE_CHANGE_GAS
    + MAX_TX_BODY_BYTES as u64 * BODY_BYTE_GAS
    + RECORD_UPDATE_GAS
    + MAX_RECIPIENTS as u64 * RECORD_CREATE_GAS
    + MAX_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS;

/// The most gas one block holds, `block_gas_limit` (Section 5.1). A batch is included whole, so
/// no batch has more.
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
const _: () = assert!(
    GAS_MAX <= BLOCK_GAS_LIMIT,
    "a maximal transaction fits a block"
);

/// The collateral multiple `k` (Section 4.4).
pub const COLLATERAL_MULTIPLE: u128 = 10;

/// The gas of the transaction with `body` (Section 4.1): one balance change for the sender, one
/// per transfer and one for the fee credit; the encoded body's bytes; the sender's record, one new
/// record per transfer, and the new definition's bytes. At most [`GAS_MAX`].
pub fn tx_gas(body: &TxBody) -> u64 {
    // Lengths are capped far below u64::MAX, so these casts and sums cannot overflow.
    let num_transfers = body.transfers.len() as u64;
    let num_definition_bytes = body
        .definition
        .as_ref()
        .map_or(0, |definition| definition.len());
    let execution = (2 + num_transfers) * BALANCE_CHANGE_GAS;
    let data = body.encoded_len() as u64 * BODY_BYTE_GAS;
    let state_diff = RECORD_UPDATE_GAS
        + num_transfers * RECORD_CREATE_GAS
        + num_definition_bytes as u64 * DEFINITION_BYTE_GAS;
    execution + data + state_diff
}

/// The balance the batch proof requires of the sender at the anchor, `required` (Section 2.5):
/// the transfers, the aggregator fee, and [`COLLATERAL_MULTIPLE`] times `price` times
/// [`GAS_MAX`]. `None` if that overflows a `u128`, which no balance covers.
pub fn required_balance(body: &TxBody) -> Option<Amount> {
    let collateral = COLLATERAL_MULTIPLE
        .checked_mul(*body.price)?
        .checked_mul(u128::from(GAS_MAX))?;
    body.total_transferred()?
        .checked_add(*body.fee_agg)?
        .checked_add(collateral)
        .map(Amount)
}

#[cfg(test)]
#[path = "gas_test.rs"]
mod gas_test;
