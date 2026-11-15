//! Gas and the required balance, with the expected values worked out by hand from the
//! documented costs.

use crate::gas::{
    BALANCE_CHANGE_GAS, BLOCK_GAS_LIMIT, BODY_BYTE_GAS, DEFINITION_BYTE_GAS, GAS_MAX,
    RECORD_CREATE_GAS, RECORD_UPDATE_GAS, tx_gas, tx_max_cost,
};
use crate::transaction::{MAX_DEFINITION_BYTES, MAX_RECIPIENTS};
use crate::{Address, Amount, Definition, Digest, Nonce, Transfer, Transfers, TxBody};

#[test]
fn test_costs_are_the_documented_placeholders() {
    assert_eq!(BALANCE_CHANGE_GAS, 500);
    assert_eq!(BODY_BYTE_GAS, 16);
    assert_eq!(RECORD_UPDATE_GAS, 5_000);
    assert_eq!(RECORD_CREATE_GAS, 20_000);
    assert_eq!(DEFINITION_BYTE_GAS, 64);
    assert_eq!(BLOCK_GAS_LIMIT, 30_000_000);
}

#[test]
fn test_gas_of_a_body_with_no_transfers_and_no_definition() {
    // Debit and tip credit, 80 bytes, and the sender's record.
    assert_eq!(tx_gas(&body(0, 0)), 2 * 500 + 80 * 16 + 5_000);
}

#[test]
fn test_gas_counts_every_transfer_as_a_new_record_and_every_definition_byte() {
    // Four balance changes, 80 + 2 * 48 + 3 bytes, the sender's record, two new records and
    // three definition bytes.
    assert_eq!(
        tx_gas(&body(2, 3)),
        4 * 500 + 179 * 16 + 5_000 + 2 * 20_000 + 3 * 64
    );
}

#[test]
fn test_gas_max_is_the_gas_of_a_body_at_every_cap() {
    // 18 balance changes, 17,232 bytes, the sender's record, 16 new records and 16,384
    // definition bytes.
    assert_eq!(
        GAS_MAX,
        18 * 500 + 17_232 * 16 + 5_000 + 16 * 20_000 + 16_384 * 64
    );
    assert_eq!(tx_gas(&body(MAX_RECIPIENTS, MAX_DEFINITION_BYTES)), GAS_MAX);
}

#[test]
fn test_max_cost_is_the_transfers_and_the_gas_at_both_prices() {
    let mut body = body(2, 0);
    body.max_base_price = Amount(5);
    body.tip = Amount(2);
    let gas = u128::from(tx_gas(&body));
    let transferred = *body.total_transferred().expect("no overflow");
    assert_eq!(tx_max_cost(&body), Some(Amount(transferred + gas * 7)));
}

#[test]
fn test_max_cost_at_price_zero_is_the_transfers() {
    let body = body(2, 0);
    assert_eq!(tx_max_cost(&body), body.total_transferred());
}

#[test]
fn test_max_cost_overflow_is_none() {
    let mut huge_price = body(0, 0);
    huge_price.max_base_price = Amount(u128::MAX);
    huge_price.tip = Amount(1);
    assert_eq!(tx_max_cost(&huge_price), None);

    let mut huge_fees = body(0, 0);
    huge_fees.max_base_price = Amount(u128::MAX / 2);
    assert_eq!(tx_max_cost(&huge_fees), None);

    let mut huge_transfers = body(0, 0);
    huge_transfers.transfers =
        Transfers::new(vec![transfer(1, u128::MAX), transfer(2, 1)]).expect("two transfers");
    assert_eq!(tx_max_cost(&huge_transfers), None);
}

fn transfer(index: u8, amount: u128) -> Transfer {
    Transfer {
        recipient: Address(Digest([index; 32])),
        amount: Amount(amount),
    }
}

/// A body with `num_transfers` transfers of 1, 2, … and a definition of `num_definition_bytes`
/// bytes (none for zero), with zero prices.
fn body(num_transfers: usize, num_definition_bytes: usize) -> TxBody {
    TxBody {
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(0),
        max_base_price: Amount(0),
        tip: Amount(0),
        transfers: Transfers::new(
            (1..=num_transfers)
                .map(|index| transfer(u8::try_from(index).expect("small"), index as u128))
                .collect(),
        )
        .expect("within the cap"),
        definition: (num_definition_bytes > 0)
            .then(|| Definition::new(vec![0xee; num_definition_bytes]).expect("within the cap")),
    }
}
