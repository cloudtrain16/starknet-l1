use fakes::FakeTxGenerator;
use ledger_core::{Decode, DecodeError, Encode, SignatureScheme, decode_exact};
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;

use crate::tx_signature::TxSignature;

fn signature(scheme: SignatureScheme) -> TxSignature {
    let mut generator = FakeTxGenerator::with_scheme(21, scheme);
    TxSignature::of_transaction(&generator.transaction().expect("signs").transaction)
}

#[test]
fn test_the_entry_is_the_transaction_id_with_the_hash_of_the_key_that_signed() {
    let mut generator = FakeTxGenerator::with_scheme(21, SignatureScheme::SlhBlake2s128s);
    let (sender, signer) = (generator.account(), generator.account());
    let body = generator.body(sender.address());
    let tx_id = body.tx_hash();
    // Signed by a key that is not the sender's: the entry names the key that signed.
    let signature = TxSignature::of_transaction(&signer.sign(body).expect("signs"));
    assert_eq!(
        signature.entry(),
        AuthorizationEntry {
            tx_id,
            key_hash: signer.signing_key().public_key().key_hash(),
        }
    );
}

#[test]
fn test_the_encoding_is_the_transaction_id_then_the_authorization_and_round_trips() {
    for scheme in [SignatureScheme::SlhBlake2s128s, SignatureScheme::MlDsa44] {
        let signature = signature(scheme);
        let encoded = signature.encode();
        let expected = [
            signature.tx_id.as_bytes().to_vec(),
            signature.authorization.encode(),
        ]
        .concat();
        assert_eq!(encoded, expected);
        assert_eq!(decode_exact::<TxSignature>(&encoded), Ok(signature));
    }
}

#[test]
fn test_truncated_and_extended_encodings_are_refused() {
    let encoded = signature(SignatureScheme::SlhBlake2s128s).encode();
    for len in [0, 31, 32, 33, encoded.len() - 1] {
        assert!(
            matches!(
                decode_exact::<TxSignature>(&encoded[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes"
        );
    }
    let mut extended = encoded;
    extended.push(0);
    assert_eq!(
        decode_exact::<TxSignature>(&extended),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // `Decode` is in scope for the trait method the round trip uses.
    let _ = <TxSignature as Decode>::decode_from;
}
