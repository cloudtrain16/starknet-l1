use ledger_core::{Decode, DecodeError, Reader, decode_exact};

use super::test_support::*;
use super::*;

#[test]
fn a_transaction_round_trips_and_a_reader_stops_right_after_it() {
    let tx = transaction(1, 0, 5, 2, 100);
    let bytes = tx.encode();
    assert_eq!(bytes.len(), size_bytes(&tx));
    assert!(bytes.len() <= MAX_TRANSACTION_BYTES);
    assert_eq!(decode_exact::<Transaction>(&bytes), Ok(tx.clone()));
    // Inside a longer message, the reader stops right after the transaction.
    let mut framed = bytes.clone();
    framed.extend_from_slice(&7u64.to_le_bytes());
    let mut reader = Reader::new(&framed);
    assert_eq!(Transaction::decode_from(&mut reader), Ok(tx));
    assert_eq!(reader.read_u64(), Ok(7));
    assert_eq!(reader.remaining_len(), 0);
}

#[test]
fn a_truncated_transaction_is_an_unexpected_end() {
    let bytes = transaction(1, 0, 5, 2, 100).encode();
    assert!(matches!(
        decode_exact::<Transaction>(&bytes[..bytes.len() - 1]),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
}

#[test]
fn the_id_covers_the_body_and_the_digest_covers_the_authorization() {
    let tx = transaction(1, 0, 5, 2, 100);
    assert!(tx.verify().is_ok());
    // The same body signed by another key: the same ID, another authorization.
    let other = signed_by(7, tx.body.clone());
    assert_eq!(tx.tx_hash(), other.tx_hash());
    let digest_of = |transaction: &Transaction| {
        AuthorizationDigest(ledger_hash(
            AUTHORIZATION_DIGEST_TAG,
            &[&transaction.authorization.encode()],
        ))
    };
    assert_eq!(authorization_digest(&tx), digest_of(&tx));
    assert_eq!(authorization_digest(&other), digest_of(&other));
    assert_ne!(authorization_digest(&tx), authorization_digest(&other));
    assert!(other.verify().is_err());
    assert_ne!(tx.tx_hash(), transaction(1, 1, 5, 2, 100).tx_hash());
    assert_ne!(tx.tx_hash(), transaction(1, 0, 6, 2, 100).tx_hash());
}

#[test]
fn the_max_cost_is_the_amount_plus_the_gas_at_the_price() {
    let tx = transaction(1, 0, 5, 2, 100);
    assert_eq!(tx_gas(&tx.body, 0), one_transfer_gas());
    assert_eq!(tx_gas(&tx.body, 1), one_transfer_gas_creating());
    assert_eq!(tx_min_gas(&tx.body), one_transfer_gas());
    assert_eq!(tx_max_gas(&tx.body), one_transfer_gas_creating());
    // The test body's price leaves room for its whole priority at the highest base price.
    assert_eq!(*tx.body.price, MAX_BASE_PRICE + 5);
    let gas = u128::from(one_transfer_gas_creating());
    assert_eq!(
        tx_max_cost(&tx.body, one_transfer_gas_creating()),
        Some(Amount(100 + gas * (MAX_BASE_PRICE + 5)))
    );
    // At the test rules' base price of 1: the base price and the whole priority.
    assert_eq!(
        tx_debit(&tx.body, one_transfer_gas_creating(), 1),
        Some(Amount(100 + gas * (1 + 5)))
    );
}

/// The table the test helpers read addresses from holds, for each seed, the address of the
/// key the helpers sign with. Derives every key of the table.
#[test]
fn the_pinned_addresses_are_the_keys() {
    assert_eq!(PINNED_ADDRESSES.len(), 43);
    for &(seed, address_hex) in PINNED_ADDRESSES {
        let derived = signing_key(seed).address();
        // `Display`: 64 lowercase hex digits, no `0x`.
        assert_eq!(derived.to_string(), address_hex, "seed {seed}");
        assert_eq!(address(seed), derived, "seed {seed}");
    }
    // A seed the table does not hold has its key derived.
    assert!(PINNED_ADDRESSES.iter().all(|(seed, _)| *seed != 250));
    assert_eq!(address(250), signing_key(250).address());
    // A transaction's sender, read from the table, is the address its signature verifies for.
    assert_eq!(transaction(1, 0, 5, 2, 100).verify(), Ok(()));
}
