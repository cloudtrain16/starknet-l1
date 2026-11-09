//! How this crate uses ML-DSA-44: the address preimage, the signed message and context strings,
//! the encodings, and the errors. ML-DSA itself is the `ml-dsa` crate's, tested against the FIPS
//! 204 vectors there; the expected framings below are spelled out, not taken from the constants
//! under test.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44};

use crate::authorization::{
    Authorization, AuthorizationError, PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, Signature,
    SigningKey,
};
use crate::{
    Address, BatchHash, DecodeError, Digest, DomainTag, Encode, LedgerHash, LedgerHasher, TxHash,
    decode_exact,
};

#[test]
fn test_sizes_are_ml_dsa_44s() {
    assert_eq!(
        EncodedVerifyingKey::<MlDsa44>::default().len(),
        PUBLIC_KEY_BYTES
    );
    assert_eq!(
        EncodedSignature::<MlDsa44>::default().len(),
        SIGNATURE_BYTES
    );
    assert_eq!(PUBLIC_KEY_BYTES, 1_312);
    assert_eq!(SIGNATURE_BYTES, 2_420);
}

#[test]
fn test_address_is_the_tagged_hash_of_the_encoded_public_key() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let expected = LedgerHasher::hash(
        DomainTag::new("SNPQ/ADDRESS/v0"),
        signing_key.public_key().as_bytes(),
    );
    assert_eq!(signing_key.address(), Address(expected));
    assert_eq!(signing_key.public_key().address(), Address(expected));
}

#[test]
fn test_public_key_is_ml_dsa_key_generation_from_the_seed() {
    let seed = [3; 32];
    let expected = ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed.into());
    let expected_bytes = ml_dsa::signature::Keypair::verifying_key(&expected).encode();
    assert_eq!(
        SigningKey::from_seed(&seed)
            .public_key()
            .as_bytes()
            .as_slice(),
        expected_bytes.as_slice()
    );
}

#[test]
fn test_keys_from_the_same_seed_match_and_from_different_seeds_differ() {
    let first = SigningKey::from_seed(&[1; 32]);
    let again = SigningKey::from_seed(&[1; 32]);
    let other = SigningKey::from_seed(&[2; 32]);
    assert_eq!(first.public_key(), again.public_key());
    assert_ne!(first.address(), other.address());
}

#[test]
fn test_tx_authorization_signs_the_hash_under_the_tx_context() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let tx_hash = TxHash(Digest([0x42; 32]));
    let authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
    assert_eq!(&authorization.public_key, signing_key.public_key());
    assert!(ml_dsa_verifies(
        &authorization,
        &[0x42; 32],
        b"SNPQ/TX-AUTHORIZATION/v0"
    ));
    assert_eq!(
        authorization.verify_tx(&signing_key.address(), &tx_hash),
        Ok(())
    );
}

#[test]
fn test_batch_authorization_signs_the_hash_under_the_batch_context() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let batch_hash = BatchHash(Digest([0x43; 32]));
    let authorization = signing_key.authorize_batch(&batch_hash).expect("signs");
    assert!(ml_dsa_verifies(
        &authorization,
        &[0x43; 32],
        b"SNPQ/BATCH-AUTHORIZATION/v0"
    ));
    assert_eq!(
        authorization.verify_batch(&signing_key.address(), &batch_hash),
        Ok(())
    );
}

#[test]
fn test_a_signature_for_one_role_never_verifies_for_the_other() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let digest = Digest([0x44; 32]);
    let address = signing_key.address();
    let batch_authorization = signing_key
        .authorize_batch(&BatchHash(digest))
        .expect("signs");
    assert_eq!(
        batch_authorization.verify_tx(&address, &TxHash(digest)),
        Err(AuthorizationError::InvalidSignature)
    );
    let tx_authorization = signing_key.authorize_tx(&TxHash(digest)).expect("signs");
    assert_eq!(
        tx_authorization.verify_batch(&address, &BatchHash(digest)),
        Err(AuthorizationError::InvalidSignature)
    );
}

#[test]
fn test_signing_is_deterministic() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let tx_hash = TxHash(Digest([0x45; 32]));
    assert_eq!(
        signing_key.authorize_tx(&tx_hash),
        signing_key.authorize_tx(&tx_hash)
    );
}

#[test]
fn test_authorization_of_another_transaction_is_invalid() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let authorization = signing_key
        .authorize_tx(&TxHash(Digest([0x46; 32])))
        .expect("signs");
    assert_eq!(
        authorization.verify_tx(&signing_key.address(), &TxHash(Digest([0x47; 32]))),
        Err(AuthorizationError::InvalidSignature)
    );
}

#[test]
fn test_key_of_another_account_is_a_mismatch_before_any_signature_check() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let other = SigningKey::from_seed(&[2; 32]);
    let tx_hash = TxHash(Digest([0x48; 32]));
    let mut authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
    // A malformed signature too: the key is checked first, so the mismatch is what is reported.
    authorization.signature = Signature::from_bytes([0xff; SIGNATURE_BYTES]);
    assert_eq!(
        authorization.verify_tx(&other.address(), &tx_hash),
        Err(AuthorizationError::KeyMismatch {
            key_address: signing_key.address()
        })
    );
}

#[test]
fn test_tampered_signature_is_invalid() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let tx_hash = TxHash(Digest([0x49; 32]));
    let mut authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
    let mut bytes = *authorization.signature.as_bytes();
    // The first bytes are the challenge hash c̃, which any value decodes as.
    bytes[0] ^= 1;
    authorization.signature = Signature::from_bytes(bytes);
    assert_eq!(
        authorization.verify_tx(&signing_key.address(), &tx_hash),
        Err(AuthorizationError::InvalidSignature)
    );
}

#[test]
fn test_signature_bytes_that_do_not_decode_are_malformed() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let tx_hash = TxHash(Digest([0x4a; 32]));
    let mut authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
    // All ones packs every z coefficient to γ1 − (2^18 − 1), whose norm is over γ1 − β, so
    // FIPS 204 Algorithm 27 rejects it.
    authorization.signature = Signature::from_bytes([0xff; SIGNATURE_BYTES]);
    assert_eq!(
        authorization.verify_tx(&signing_key.address(), &tx_hash),
        Err(AuthorizationError::MalformedSignature)
    );
}

#[test]
fn test_authorization_encodes_as_the_key_then_the_signature_and_round_trips() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let authorization = signing_key
        .authorize_tx(&TxHash(Digest([0x4b; 32])))
        .expect("signs");
    let mut expected = authorization.public_key.as_bytes().to_vec();
    expected.extend(authorization.signature.as_bytes());
    assert_eq!(authorization.encode(), expected);
    assert_eq!(expected.len(), PUBLIC_KEY_BYTES + SIGNATURE_BYTES);
    assert_eq!(decode_exact::<Authorization>(&expected), Ok(authorization));
}

#[test]
fn test_truncated_authorization_is_an_unexpected_end() {
    let bytes = vec![0; PUBLIC_KEY_BYTES + SIGNATURE_BYTES - 1];
    assert_eq!(
        decode_exact::<Authorization>(&bytes),
        Err(DecodeError::UnexpectedEnd {
            needed: SIGNATURE_BYTES,
            remaining: SIGNATURE_BYTES - 1
        })
    );
    assert_eq!(
        decode_exact::<PublicKey>(&bytes[..10]),
        Err(DecodeError::UnexpectedEnd {
            needed: PUBLIC_KEY_BYTES,
            remaining: 10
        })
    );
}

#[test]
fn test_debug_shows_addresses_never_key_material() {
    let signing_key = SigningKey::from_seed(&[1; 32]);
    let address = signing_key.address();
    assert_eq!(
        format!("{signing_key:?}"),
        format!("SigningKey(address={address})")
    );
    assert_eq!(
        format!("{:?}", signing_key.public_key()),
        format!("PublicKey(address={address})")
    );
    let mut signature_bytes = [0; SIGNATURE_BYTES];
    signature_bytes[..8].copy_from_slice(&[0, 1, 2, 3, 0xa4, 0xb5, 0xc6, 0xd7]);
    assert_eq!(
        format!("{:?}", Signature::from_bytes(signature_bytes)),
        "Signature(00010203a4b5c6d7…)"
    );
}

#[test]
fn test_authorization_error_messages() {
    let key_address = Address(Digest([0xab; 32]));
    assert_eq!(
        AuthorizationError::KeyMismatch { key_address }.to_string(),
        format!("the public key belongs to {key_address}")
    );
    assert_eq!(
        AuthorizationError::MalformedSignature.to_string(),
        "malformed signature"
    );
    assert_eq!(
        AuthorizationError::InvalidSignature.to_string(),
        "invalid signature"
    );
}

/// Whether ML-DSA-44, called directly, accepts `authorization`'s signature on `message` under
/// `context`.
fn ml_dsa_verifies(authorization: &Authorization, message: &[u8], context: &[u8]) -> bool {
    let encoded_key =
        EncodedVerifyingKey::<MlDsa44>::try_from(authorization.public_key.as_bytes().as_slice())
            .expect("key size");
    let encoded_signature =
        EncodedSignature::<MlDsa44>::try_from(authorization.signature.as_bytes().as_slice())
            .expect("signature size");
    let signature =
        ml_dsa::Signature::<MlDsa44>::decode(&encoded_signature).expect("a real signature");
    ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded_key)
        .verify_with_context(message, context, &signature)
}
