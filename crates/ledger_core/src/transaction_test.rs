use crate::authorization::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use crate::output::{MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TX_BODY_BYTES};
use crate::transaction::{MAX_TRANSACTION_BYTES, Transaction};
use crate::{
    Address, Amount, DecodeError, Definition, Digest, Encode, Nonce, SigningKey, Transfer,
    Transfers, TxBody, decode_exact,
};

#[test]
fn test_transaction_layout_is_body_then_authorization_and_round_trips() {
    let transaction = signed(body(1, None));
    let mut expected = transaction.body.encode();
    expected.extend(transaction.authorization.public_key.as_bytes());
    expected.extend(transaction.authorization.signature.as_bytes());
    assert_eq!(transaction.encode(), expected);
    assert_eq!(decode_exact::<Transaction>(&expected), Ok(transaction));
}

#[test]
fn test_maximum_length_is_the_longest_body_and_an_authorization() {
    assert_eq!(
        MAX_TRANSACTION_BYTES,
        MAX_TX_BODY_BYTES + PUBLIC_KEY_BYTES + SIGNATURE_BYTES
    );
    let transaction = signed(body(
        MAX_RECIPIENTS,
        Some(Definition::new(vec![0xee; MAX_DEFINITION_BYTES]).expect("at the cap")),
    ));
    let bytes = transaction.encode();
    assert_eq!(bytes.len(), MAX_TRANSACTION_BYTES);
    assert_eq!(decode_exact::<Transaction>(&bytes), Ok(transaction));
}

#[test]
fn test_every_truncated_transaction_is_an_unexpected_end() {
    let bytes = signed(body(1, None)).encode();
    for len in 0..bytes.len() {
        let result = decode_exact::<Transaction>(&bytes[..len]);
        assert!(
            matches!(result, Err(DecodeError::UnexpectedEnd { .. })),
            "transaction cut to {len} bytes: {result:?}"
        );
    }
}

#[test]
fn test_trailing_bytes_after_a_transaction_are_rejected() {
    let mut bytes = signed(body(0, None)).encode();
    bytes.push(0);
    assert_eq!(
        decode_exact::<Transaction>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

fn signed(body: TxBody) -> Transaction {
    let signing_key = SigningKey::from_seed(&[9; 32]);
    let body = TxBody {
        sender: signing_key.address(),
        ..body
    };
    let authorization = signing_key.authorize_tx(&body.tx_hash()).expect("signs");
    Transaction {
        body,
        authorization,
    }
}

fn body(num_transfers: usize, definition: Option<Definition>) -> TxBody {
    TxBody {
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(3),
        aggregator: Address(Digest([0x22; 32])),
        fee_agg: Amount(5),
        price: Amount(2),
        transfers: Transfers::new(
            (0..num_transfers)
                .map(|index| Transfer {
                    recipient: Address(Digest([u8::try_from(index).expect("small"); 32])),
                    amount: Amount(1),
                })
                .collect(),
        )
        .expect("within the cap"),
        definition,
    }
}
