use ledger_core::{SignatureScheme, SigningKey};

use super::{TransferView, view_transaction};
use crate::hex_bytes::{from_hex, to_hex};
use crate::transfer::{TransferLine, TransferRequest, sign_transfer, transfer_body};

fn signed_raw() -> (SigningKey, Vec<u8>, String) {
    let key = SigningKey::from_seed(SignatureScheme::SlhBlake2s128s, &[3; 48])
        .expect("48 bytes is SLH-BLAKE2s-128s's seed");
    let request = TransferRequest {
        nonce: 4,
        price: "3".to_owned(),
        priority: "2".to_owned(),
        transfers: vec![TransferLine {
            recipient: to_hex(&[5; 32]),
            amount: "1200000".to_owned(),
        }],
    };
    let body = transfer_body(key.address(), &request).unwrap();
    let signed = sign_transfer(&key, body).unwrap();
    (key, from_hex(&signed.raw).unwrap(), signed.hash)
}

#[test]
fn shows_every_field_of_a_signed_transfer() {
    let (key, raw, hash) = signed_raw();
    let view = view_transaction(&raw).unwrap();
    assert_eq!(view.hash, hash);
    assert_eq!(view.sender, to_hex(key.address().as_bytes()));
    assert_eq!(view.nonce, 4);
    assert_eq!(view.price, "3");
    assert_eq!(view.priority, "2");
    assert_eq!(
        view.transfers,
        vec![TransferView {
            recipient: to_hex(&[5; 32]),
            amount: "1200000".to_owned()
        }]
    );
    assert_eq!(view.definition_bytes, None);
    assert_eq!(view.scheme, "SLH-BLAKE2s-128s");
    assert_eq!(view.public_key, to_hex(key.public_key().as_bytes()));
    assert_eq!(
        view.signature_bytes,
        SignatureScheme::SlhBlake2s128s.signature_bytes()
    );
    assert!(view.signature_verifies);
    assert_eq!(view.transaction_bytes, raw.len());
}

#[test]
fn says_a_tampered_signature_does_not_verify() {
    let (_, mut raw, _) = signed_raw();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    let view = view_transaction(&raw).unwrap();
    assert!(!view.signature_verifies);
}

#[test]
fn refuses_bytes_that_are_not_one_transaction() {
    let (_, raw, _) = signed_raw();
    assert!(view_transaction(&raw[..raw.len() - 1]).is_err());
    let mut longer = raw.clone();
    longer.push(0);
    assert!(view_transaction(&longer).is_err());
    assert!(view_transaction(&[]).is_err());
}
