//! Gas and the required balance, with the expected values worked out by hand from the
//! documented costs.

use crate::gas::{
    BALANCE_CHANGE_GAS, BLOCK_GAS_LIMIT, BODY_BYTE_GAS, COLLATERAL_MULTIPLE, DEFINITION_BYTE_GAS,
    GAS_MAX, RECORD_CREATE_GAS, RECORD_UPDATE_GAS, required_balance, tx_gas,
};
use crate::output::{MAX_DEFINITION_BYTES, MAX_RECIPIENTS};
use crate::{Address, Amount, Definition, Digest, Nonce, Transfer, Transfers, TxBody};

#[test]
fn test_costs_are_the_documented_placeholders() {
    assert_eq!(BALANCE_CHANGE_GAS, 500);
    assert_eq!(BODY_BYTE_GAS, 16);
    assert_eq!(RECORD_UPDATE_GAS, 5_000);
    assert_eq!(RECORD_CREATE_GAS, 20_000);
    assert_eq!(DEFINITION_BYTE_GAS, 64);
    assert_eq!(COLLATERAL_MULTIPLE, 10);
    assert_eq!(BLOCK_GAS_LIMIT, 30_000_000);
}

#[test]
fn test_gas_of_a_body_with_no_transfers_and_no_definition() {
    // Debit and fee credit, 112 bytes, and the sender's record.
    assert_eq!(tx_gas(&body(0, 0)), 2 * 500 + 112 * 16 + 5_000);
}

#[test]
fn test_gas_counts_every_transfer_as_a_new_record_and_every_definition_byte() {
    // Four balance changes, 112 + 2 * 48 + 3 bytes, the sender's record, two new records and
    // three definition bytes.
    assert_eq!(
        tx_gas(&body(2, 3)),
        4 * 500 + 211 * 16 + 5_000 + 2 * 20_000 + 3 * 64
    );
}

#[test]
fn test_gas_max_is_the_gas_of_a_body_at_every_cap() {
    // 18 balance changes, 17,264 bytes, the sender's record, 16 new records and 16,384
    // definition bytes.
    assert_eq!(
        GAS_MAX,
        18 * 500 + 17_264 * 16 + 5_000 + 16 * 20_000 + 16_384 * 64
    );
    assert_eq!(tx_gas(&body(MAX_RECIPIENTS, MAX_DEFINITION_BYTES)), GAS_MAX);
}

#[test]
fn test_required_balance_is_transfers_fee_and_collateral_at_gas_max() {
    let mut body = body(2, 0);
    body.fee_agg = Amount(5);
    body.price = Amount(3);
    // Transfers of 1 and 2, the fee, and 10 * 3 * GAS_MAX.
    assert_eq!(
        required_balance(&body),
        Some(Amount(3 + 5 + 10 * 3 * u128::from(GAS_MAX)))
    );
}

#[test]
fn test_required_balance_at_price_zero_is_transfers_and_fee() {
    let mut body = body(2, 0);
    body.fee_agg = Amount(5);
    body.price = Amount(0);
    assert_eq!(required_balance(&body), Some(Amount(8)));
}

#[test]
fn test_required_balance_overflow_is_none() {
    let mut huge_price = body(0, 0);
    huge_price.price = Amount(u128::MAX / 10);
    assert_eq!(required_balance(&huge_price), None);

    let mut huge_fee = body(1, 0);
    huge_fee.fee_agg = Amount(u128::MAX);
    assert_eq!(required_balance(&huge_fee), None);

    let mut huge_transfers = body(2, 0);
    huge_transfers.transfers =
        Transfers::new(vec![transfer(1, u128::MAX), transfer(2, 1)]).expect("two transfers");
    assert_eq!(required_balance(&huge_transfers), None);

    let mut just_fits = body(0, 0);
    just_fits.price = Amount(1);
    just_fits.fee_agg = Amount(u128::MAX - 10 * u128::from(GAS_MAX));
    assert_eq!(required_balance(&just_fits), Some(Amount(u128::MAX)));
}

fn transfer(index: u8, amount: u128) -> Transfer {
    Transfer {
        recipient: Address(Digest([index; 32])),
        amount: Amount(amount),
    }
}

/// A body with `num_transfers` transfers of 1, 2, … and a definition of `num_definition_bytes`
/// bytes (none for zero), with zero fee and price.
fn body(num_transfers: usize, num_definition_bytes: usize) -> TxBody {
    TxBody {
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(0),
        aggregator: Address(Digest([0x22; 32])),
        fee_agg: Amount(0),
        price: Amount(0),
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
