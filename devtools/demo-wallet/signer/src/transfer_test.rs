use ledger_core::{
    Address, Amount, Digest, Nonce, SignatureScheme, SigningKey, Transaction, decode_exact,
};

use super::{
    TransferError, TransferLine, TransferRequest, preview_transfer, sign_transfer, transfer_body,
};
use crate::decimal_amount::AmountError;
use crate::hex_bytes::{HexError, from_hex, to_hex};

fn address(byte: u8) -> Address {
    Address(Digest([byte; 32]))
}

fn address_hex(byte: u8) -> String {
    to_hex(&[byte; 32])
}

fn request(transfers: &[(u8, &str)]) -> TransferRequest {
    TransferRequest {
        nonce: 7,
        price: "2".to_owned(),
        priority: "1".to_owned(),
        transfers: transfers
            .iter()
            .map(|(recipient, amount)| TransferLine {
                recipient: address_hex(*recipient),
                amount: (*amount).to_owned(),
            })
            .collect(),
    }
}

fn slh_sha2_key() -> SigningKey {
    SigningKey::from_seed(SignatureScheme::SlhDsaSha2_128s, &[7; 48])
        .expect("48 bytes is SLH-DSA-SHA2-128s's seed")
}

#[test]
fn builds_the_body_the_request_names() {
    let body = transfer_body(address(1), &request(&[(2, "250000"), (3, "5")])).unwrap();
    assert_eq!(body.sender, address(1));
    assert_eq!(body.nonce, Nonce(7));
    assert_eq!(body.price, Amount(2));
    assert_eq!(body.priority, Amount(1));
    assert_eq!(body.definition, None);
    let transfers: Vec<(Address, Amount)> = body
        .transfers
        .as_slice()
        .iter()
        .map(|transfer| (transfer.recipient, transfer.amount))
        .collect();
    assert_eq!(
        transfers,
        vec![(address(2), Amount(250_000)), (address(3), Amount(5))]
    );
}

#[test]
fn refuses_a_request_the_node_would_refuse() {
    assert_eq!(
        transfer_body(address(1), &request(&[])),
        Err(TransferError::NoTransfers)
    );
    assert_eq!(
        transfer_body(address(1), &request(&[(2, "10"), (3, "0")])),
        Err(TransferError::ZeroAmount { index: 1 })
    );
    let seventeen: Vec<(u8, &str)> = (0..17).map(|index| (index, "1")).collect();
    assert_eq!(
        transfer_body(address(1), &request(&seventeen)),
        Err(TransferError::TooManyTransfers { num_transfers: 17 })
    );
    let max = u128::MAX.to_string();
    assert_eq!(
        transfer_body(address(1), &request(&[(2, &max), (3, "1")])),
        Err(TransferError::Overflow)
    );
}

#[test]
fn names_the_field_that_is_malformed() {
    let mut bad_price = request(&[(2, "1")]);
    bad_price.price = "1.5".to_owned();
    assert_eq!(
        transfer_body(address(1), &bad_price),
        Err(TransferError::Amount {
            field: "price".to_owned(),
            error: AmountError::NotADigit { position: 1 }
        })
    );
    let mut bad_recipient = request(&[(2, "1")]);
    bad_recipient.transfers[0].recipient = "0x12".to_owned();
    assert_eq!(
        transfer_body(address(1), &bad_recipient),
        Err(TransferError::Recipient {
            index: 0,
            error: HexError::WrongLength {
                expected: 32,
                found: 1
            }
        })
    );
    assert_eq!(
        transfer_body(address(1), &request(&[(2, "-5")])),
        Err(TransferError::Amount {
            field: "amount of transfer 0".to_owned(),
            error: AmountError::NotADigit { position: 0 }
        })
    );
}

#[test]
fn prices_a_transfer_as_the_node_does() {
    // The body of today's format is 80 bytes and 48 per transfer. Gas: one signature
    // (50,000), a balance change for the sender and one per transfer (500 each), 16 per body
    // byte, and 20,000 per record the transfer creates.
    let body = transfer_body(address(1), &request(&[(2, "250000")])).unwrap();
    let preview = preview_transfer(&body, 0, 1, 1_000_000).unwrap();
    assert_eq!(preview.body_bytes, 128);
    assert_eq!(preview.gas, 50_000 + 2 * 500 + 128 * 16);
    assert_eq!(preview.gas, 53_048);
    assert_eq!(preview.total_amount, "250000");
    assert_eq!(preview.max_fee, "106096");
    assert_eq!(preview.fee_at_base_price.as_deref(), Some("106096"));
    assert_eq!(preview.burned_at_base_price.as_deref(), Some("53048"));
    assert_eq!(preview.tip_at_base_price.as_deref(), Some("53048"));
    assert_eq!(preview.balance_after.as_deref(), Some("643904"));

    let creating = preview_transfer(&body, 1, 1, 1_000_000).unwrap();
    assert_eq!(creating.gas, 73_048);
}

#[test]
fn says_when_the_price_is_below_the_base_price_or_the_balance_is_short() {
    let body = transfer_body(address(1), &request(&[(2, "250000")])).unwrap();
    let above_price = preview_transfer(&body, 0, 3, 1_000_000).unwrap();
    assert_eq!(above_price.fee_at_base_price, None);
    assert_eq!(above_price.burned_at_base_price, None);
    assert_eq!(above_price.tip_at_base_price, None);
    // 250,000 plus the most the fee can be, 106,096, is 356,096.
    let short = preview_transfer(&body, 0, 1, 356_095).unwrap();
    assert_eq!(short.balance_after, None);
    let exact = preview_transfer(&body, 0, 1, 356_096).unwrap();
    assert_eq!(exact.balance_after.as_deref(), Some("0"));
}

#[test]
fn refuses_a_transfer_whose_amount_and_fee_do_not_fit_a_u128() {
    // The amount fits, and so does the most the fee can be, 106,096; their sum does not.
    let amount = (u128::MAX - 100_000).to_string();
    let body = transfer_body(address(1), &request(&[(2, &amount)])).unwrap();
    assert_eq!(
        preview_transfer(&body, 0, 1, u128::MAX),
        Err(TransferError::Overflow)
    );
}

#[test]
fn signs_a_transaction_the_node_decodes_and_verifies() {
    let key = slh_sha2_key();
    let body = transfer_body(key.address(), &request(&[(2, "250000")])).unwrap();
    let expected_hash = body.tx_hash();
    let signed = sign_transfer(&key, body.clone()).unwrap();
    assert_eq!(signed.hash, to_hex(expected_hash.as_bytes()));
    let raw = from_hex(&signed.raw).unwrap();
    assert_eq!(raw.len(), signed.transaction_bytes);
    assert_eq!(signed.body_bytes, 128);
    let transaction: Transaction = decode_exact(&raw).unwrap();
    assert_eq!(transaction.body, body);
    assert_eq!(transaction.verify(), Ok(()));
}

#[test]
fn signs_under_the_devnet_scheme() {
    let key = SigningKey::from_seed(SignatureScheme::SlhBlake2s128s, &[9; 48])
        .expect("48 bytes is SLH-BLAKE2s-128s's seed");
    let body = transfer_body(key.address(), &request(&[(2, "1")])).unwrap();
    let signed = sign_transfer(&key, body).unwrap();
    let transaction: Transaction = decode_exact(&from_hex(&signed.raw).unwrap()).unwrap();
    assert_eq!(transaction.verify(), Ok(()));
    assert_eq!(
        transaction.authorization.signature().as_bytes().len(),
        SignatureScheme::SlhBlake2s128s.signature_bytes()
    );
}

#[test]
fn a_body_signed_for_another_sender_does_not_verify() {
    let key = slh_sha2_key();
    let body = transfer_body(address(1), &request(&[(2, "1")])).unwrap();
    let signed = sign_transfer(&key, body).unwrap();
    let transaction: Transaction = decode_exact(&from_hex(&signed.raw).unwrap()).unwrap();
    assert!(transaction.verify().is_err());
}
