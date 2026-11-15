//! Gas (Section 4): the block space a transaction takes, a function of its body alone, and the
//! most a transaction can cost its sender.
//!
//! The design fixes what gas measures, not its values: every cost and limit here is a
//! placeholder (Section 8).

use crate::transaction::{Amount, MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TX_BODY_BYTES, TxBody};

/// Execution gas per balance change: the sender's debit, each recipient's credit, and the
/// producer's tip credit (Section 4.1).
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

/// The most gas one block holds, `block_gas_limit` (Section 5.1).
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
const _: () = assert!(
    GAS_MAX <= BLOCK_GAS_LIMIT,
    "a maximal transaction fits a block"
);

/// The gas of the transaction with `body` (Section 4.1): one balance change for the sender, one
/// per transfer and one for the producer's tip; the encoded body's bytes; the sender's record, one
/// new record per transfer, and the new definition's bytes. The authorization (the public key
/// and the signature) is not charged for: whether it should be is open. At most [`GAS_MAX`].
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

/// The most the transaction with `body` can cost its sender: the transfers, plus its gas
/// at the highest base price it accepts and its tip. A block includes it only if the sender's
/// balance covers this, whatever the block's base price. `None` if that overflows a `u128`,
/// which no balance covers.
pub fn tx_max_cost(body: &TxBody) -> Option<Amount> {
    let price_per_gas = body.max_base_price.checked_add(*body.tip)?;
    let fees = price_per_gas.checked_mul(u128::from(tx_gas(body)))?;
    body.total_transferred()?.checked_add(fees).map(Amount)
}

#[cfg(test)]
#[path = "gas_test.rs"]
mod gas_test;
