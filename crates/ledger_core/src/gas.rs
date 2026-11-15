//! Gas (original design §3): the block space a transaction takes, a function of its body and of the state
//! it executes against, and the most a transaction can cost its sender.
//!
//! What the state decides is how many account records the transaction creates: a transfer to an
//! address with no record creates one and pays for it (original design §3.2). The sender's definition is
//! the default one for every account, so the authorization always costs one signature
//! verification.
//!
//! The design fixes what gas measures, not its values: every cost and limit here is a
//! placeholder (original design §8).

use crate::transaction::{
    Address, Amount, MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TX_BODY_BYTES, TxBody,
};

/// Authorization gas per signature the sender's definition requires: one under the default
/// definition (original design §3.1). The size of the authorization is not charged for separately.
pub const SIGNATURE_VERIFICATION_GAS: u64 = 50_000;
/// Execution gas per balance change: the sender's debit and each recipient's credit (original design
/// §3.1).
pub const BALANCE_CHANGE_GAS: u64 = 500;
/// Transaction-data gas per byte of the encoded body (original design §3.1).
pub const BODY_BYTE_GAS: u64 = 16;
/// State-diff gas per account record the transaction creates (original design §3.1).
pub const RECORD_CREATE_GAS: u64 = 20_000;
/// State-diff gas per byte of a new definition (original design §3.1).
pub const DEFINITION_BYTE_GAS: u64 = 64;

/// The largest gas a transaction can have, `gas_max`: the gas of a body with
/// [`MAX_RECIPIENTS`] transfers, each creating a record, and a definition of
/// [`MAX_DEFINITION_BYTES`]. Every body is within it in every state, since every field is capped.
pub const GAS_MAX: u64 = SIGNATURE_VERIFICATION_GAS
    + (1 + MAX_RECIPIENTS as u64) * BALANCE_CHANGE_GAS
    + MAX_TX_BODY_BYTES as u64 * BODY_BYTE_GAS
    + MAX_RECIPIENTS as u64 * RECORD_CREATE_GAS
    + MAX_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS;

/// The most gas one block holds, `block_gas_limit` (original design §4.1).
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
const _: () = assert!(
    GAS_MAX <= BLOCK_GAS_LIMIT,
    "a maximal transaction fits a block"
);

/// How many account records the transaction with `body` creates in a state where
/// `record_exists` says which addresses have one: its distinct recipients that have none. Two
/// transfers to one new address create it once.
pub fn num_created_records(
    body: &TxBody,
    mut record_exists: impl FnMut(&Address) -> bool,
) -> usize {
    let recipients = body.transfers.as_slice();
    recipients
        .iter()
        .enumerate()
        .filter(|(index, transfer)| {
            let paid_earlier = recipients[..*index]
                .iter()
                .any(|earlier| earlier.recipient == transfer.recipient);
            !paid_earlier && !record_exists(&transfer.recipient)
        })
        .count()
}

/// The gas of the transaction with `body` in a state where it creates `num_created_records`
/// account records (original design §3.1): one signature verification; one balance change for the sender
/// and one per transfer; the encoded body's bytes; the records it creates and the new
/// definition's bytes. At most [`GAS_MAX`] when `num_created_records` is at most the number of
/// transfers.
pub fn tx_gas(body: &TxBody, num_created_records: usize) -> u64 {
    // Lengths are capped far below u64::MAX, so these casts and sums cannot overflow.
    let num_transfers = body.transfers.len() as u64;
    let num_definition_bytes = body
        .definition
        .as_ref()
        .map_or(0, |definition| definition.len());
    let execution = (1 + num_transfers) * BALANCE_CHANGE_GAS;
    let data = body.encoded_len() as u64 * BODY_BYTE_GAS;
    let state_diff = (num_created_records as u64).saturating_mul(RECORD_CREATE_GAS)
        + num_definition_bytes as u64 * DEFINITION_BYTE_GAS;
    SIGNATURE_VERIFICATION_GAS
        .saturating_add(execution)
        .saturating_add(data)
        .saturating_add(state_diff)
}

/// The least gas the transaction with `body` can have: its gas where every recipient has a
/// record.
pub fn tx_min_gas(body: &TxBody) -> u64 {
    tx_gas(body, 0)
}

/// The most gas the transaction with `body` can have: its gas where every distinct recipient
/// is a new record.
pub fn tx_max_gas(body: &TxBody) -> u64 {
    tx_gas(body, num_created_records(body, |_| false))
}

/// The most the transaction with `body` can cost its sender where its gas is `gas`: the
/// transfers, plus the gas at `price` (original design §2.4). A producer admits it only if the sender's
/// balance covers this. `None` if that overflows a `u128`, which no balance covers.
pub fn tx_max_cost(body: &TxBody, gas: u64) -> Option<Amount> {
    let fees = body.price.checked_mul(u128::from(gas))?;
    body.total_transferred()?.checked_add(fees).map(Amount)
}

/// What the transaction with `body` takes from its sender in a block at `base_price`, where
/// its gas is `gas`: the transfers, plus the gas at the base price and at its priority fee
/// (original design §5.2). `None` if `price` is below `base_price`, or on overflow.
pub fn tx_debit(body: &TxBody, gas: u64, base_price: u128) -> Option<Amount> {
    let price_per_gas = base_price.checked_add(*body.priority_fee(base_price)?)?;
    let fees = price_per_gas.checked_mul(u128::from(gas))?;
    body.total_transferred()?.checked_add(fees).map(Amount)
}

#[cfg(test)]
#[path = "gas_test.rs"]
mod gas_test;
