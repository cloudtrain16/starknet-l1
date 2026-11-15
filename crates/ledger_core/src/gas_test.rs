//! Gas and the required balance, with the expected values worked out by hand from the
//! documented costs.

use crate::gas::{
    BALANCE_CHANGE_GAS, BLOCK_GAS_LIMIT, BODY_BYTE_GAS, DEFINITION_BYTE_GAS, GAS_MAX,
    RECORD_CREATE_GAS, SIGNATURE_VERIFICATION_GAS, num_created_records, tx_debit, tx_gas,
    tx_max_cost, tx_max_gas, tx_min_gas,
};
use crate::transaction::{MAX_DEFINITION_BYTES, MAX_RECIPIENTS};
use crate::{Address, Amount, Definition, Digest, Nonce, Transfer, Transfers, TxBody};

#[test]
fn test_costs_are_the_documented_placeholders() {
    assert_eq!(SIGNATURE_VERIFICATION_GAS, 50_000);
    assert_eq!(BALANCE_CHANGE_GAS, 500);
    assert_eq!(BODY_BYTE_GAS, 16);
    assert_eq!(RECORD_CREATE_GAS, 20_000);
    assert_eq!(DEFINITION_BYTE_GAS, 64);
    assert_eq!(BLOCK_GAS_LIMIT, 30_000_000);
}

#[test]
fn test_gas_of_a_body_with_no_transfers_and_no_definition() {
    // One signature, the sender's debit, and 80 bytes.
    assert_eq!(tx_gas(&body(0, 0), 0), 50_000 + 500 + 80 * 16);
}

#[test]
fn test_gas_charges_for_each_created_record_and_every_definition_byte() {
    // One signature, three balance changes, 80 + 2 * 48 + 3 bytes and three definition bytes.
    let without_records = 50_000 + 3 * 500 + 179 * 16 + 3 * 64;
    let body = body(2, 3);
    assert_eq!(tx_gas(&body, 0), without_records);
    assert_eq!(tx_gas(&body, 1), without_records + 20_000);
    assert_eq!(tx_gas(&body, 2), without_records + 2 * 20_000);
    assert_eq!(tx_min_gas(&body), without_records);
    assert_eq!(tx_max_gas(&body), without_records + 2 * 20_000);
}

#[test]
fn test_created_records_are_the_distinct_recipients_with_no_record() {
    let mut body = body(3, 0);
    assert_eq!(num_created_records(&body, |_| false), 3);
    assert_eq!(num_created_records(&body, |_| true), 0);
    let existing = transfer(2, 0).recipient;
    assert_eq!(
        num_created_records(&body, |address| *address == existing),
        2
    );

    // Two transfers to one new address create it once.
    body.transfers =
        Transfers::new(vec![transfer(1, 5), transfer(1, 7), transfer(2, 1)]).expect("three");
    assert_eq!(num_created_records(&body, |_| false), 2);
    assert_eq!(tx_max_gas(&body), tx_gas(&body, 2));
}

#[test]
fn test_gas_max_is_the_gas_of_a_body_at_every_cap() {
    // One signature, 17 balance changes, 17,232 bytes, 16 new records and 16,384 definition
    // bytes.
    assert_eq!(
        GAS_MAX,
        50_000 + 17 * 500 + 17_232 * 16 + 16 * 20_000 + 16_384 * 64
    );
    assert_eq!(
        tx_max_gas(&body(MAX_RECIPIENTS, MAX_DEFINITION_BYTES)),
        GAS_MAX
    );
}

#[test]
fn test_max_cost_is_the_transfers_and_the_gas_at_the_price() {
    let mut body = body(2, 0);
    body.price = Amount(5);
    body.priority = Amount(2);
    let transferred = *body.total_transferred().expect("no overflow");
    assert_eq!(
        tx_max_cost(&body, 1_000),
        Some(Amount(transferred + 1_000 * 5))
    );
}

#[test]
fn test_max_cost_at_price_zero_is_the_transfers() {
    let body = body(2, 0);
    assert_eq!(tx_max_cost(&body, 1_000), body.total_transferred());
}

#[test]
fn test_debit_is_the_gas_at_the_base_price_and_the_priority_fee() {
    let mut body = body(2, 0);
    body.price = Amount(5);
    body.priority = Amount(2);
    let transferred = *body.total_transferred().expect("no overflow");
    // The whole priority fits under the price: 1 + 2 per unit of gas.
    assert_eq!(
        tx_debit(&body, 1_000, 1),
        Some(Amount(transferred + 1_000 * 3))
    );
    // The price caps the priority fee: 4 + 1.
    assert_eq!(
        tx_debit(&body, 1_000, 4),
        Some(Amount(transferred + 1_000 * 5))
    );
    // At the price itself the producer gets nothing: 5 + 0.
    assert_eq!(
        tx_debit(&body, 1_000, 5),
        Some(Amount(transferred + 1_000 * 5))
    );
    // A base price above the price: no block at it includes the transaction.
    assert_eq!(tx_debit(&body, 1_000, 6), None);
}

#[test]
fn test_max_cost_overflow_is_none() {
    let mut huge_fees = body(0, 0);
    huge_fees.price = Amount(u128::MAX / 2);
    assert_eq!(tx_max_cost(&huge_fees, 3), None);

    let mut huge_transfers = body(0, 0);
    huge_transfers.transfers =
        Transfers::new(vec![transfer(1, u128::MAX), transfer(2, 1)]).expect("two transfers");
    assert_eq!(tx_max_cost(&huge_transfers, 1), None);
    assert_eq!(tx_debit(&huge_transfers, 1, 0), None);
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
        price: Amount(0),
        priority: Amount(0),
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
