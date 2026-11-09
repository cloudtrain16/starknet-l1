//! How this crate uses ML-DSA-44 and SLH-DSA-SHA2-128s: the scheme tags and sizes, the address
//! preimage, key derivation from seeds, the signed message and context strings, the encodings, and
//! the errors. The schemes themselves are the `ml-dsa` and `slh-dsa` crates', tested against the
//! FIPS 204 and FIPS 205 vectors there; the expected framings below are spelled out, not taken
//! from the constants under test.

use crate::slh_blake2s::Blake2sSlh;
use crate::slh_dsa as slh;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44};
use slh_dsa::Sha2_128s;

use crate::authorization::{
    Authorization, AuthorizationError, MAX_AUTHORIZATION_BYTES, PublicKey, SchemeLengthError,
    SchemeMismatch, Signature, SignatureScheme, SigningKey,
};
use crate::{
    Address, BatchHash, DecodeError, Digest, DomainTag, Encode, LedgerHash, LedgerHasher, TxHash,
    decode_exact,
};

const ML_DSA: SignatureScheme = SignatureScheme::MlDsa44;
const SLH_DSA: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;
const SLH_BLAKE2S: SignatureScheme = SignatureScheme::SlhBlake2s128s;

#[test]
fn test_scheme_sizes_are_the_standards() {
    assert_eq!(ML_DSA.public_key_bytes(), 1_312);
    assert_eq!(ML_DSA.signature_bytes(), 2_420);
    assert_eq!(ML_DSA.seed_bytes(), 32);
    assert_eq!(SLH_DSA.public_key_bytes(), 32);
    assert_eq!(SLH_DSA.signature_bytes(), 7_856);
    assert_eq!(SLH_DSA.seed_bytes(), 48);
    // SLH-BLAKE2s has SLH-DSA-128s's sizes: only the hash differs.
    assert_eq!(SLH_BLAKE2S.public_key_bytes(), 32);
    assert_eq!(SLH_BLAKE2S.signature_bytes(), 7_856);
    assert_eq!(SLH_BLAKE2S.seed_bytes(), 48);
    assert_eq!(
        EncodedVerifyingKey::<MlDsa44>::default().len(),
        ML_DSA.public_key_bytes()
    );
    assert_eq!(
        EncodedSignature::<MlDsa44>::default().len(),
        ML_DSA.signature_bytes()
    );
    // A tag, then an SLH key and signature, 32 and 7,856 bytes, the longest pair.
    assert_eq!(MAX_AUTHORIZATION_BYTES, 1 + 32 + 7_856);
}

#[test]
fn test_scheme_tags_names_and_order_are_pinned() {
    assert_eq!(ML_DSA.encode(), vec![0]);
    assert_eq!(SLH_DSA.encode(), vec![1]);
    assert_eq!(decode_exact::<SignatureScheme>(&[0]), Ok(ML_DSA));
    assert_eq!(decode_exact::<SignatureScheme>(&[1]), Ok(SLH_DSA));
    assert_eq!(SLH_BLAKE2S.encode(), vec![2]);
    assert_eq!(decode_exact::<SignatureScheme>(&[2]), Ok(SLH_BLAKE2S));
    assert_eq!(
        decode_exact::<SignatureScheme>(&[3]),
        Err(DecodeError::UnknownTag {
            type_name: "SignatureScheme",
            tag: 3
        })
    );
    assert_eq!(SignatureScheme::ALL, [ML_DSA, SLH_DSA, SLH_BLAKE2S]);
    assert_eq!(ML_DSA.to_string(), "ML-DSA-44");
    assert_eq!(SLH_DSA.to_string(), "SLH-DSA-SHA2-128s");
    assert_eq!(SLH_BLAKE2S.to_string(), "SLH-BLAKE2s-128s");
}

#[test]
fn test_address_is_the_tagged_hash_of_the_scheme_tag_then_the_key() {
    for (scheme, tag) in [(ML_DSA, 0u8), (SLH_DSA, 1), (SLH_BLAKE2S, 2)] {
        let signing_key = key(scheme, 1);
        let mut preimage = vec![tag];
        preimage.extend(signing_key.public_key().as_bytes());
        let expected = LedgerHasher::hash(DomainTag::new("SNPQ/ADDRESS/v0"), &preimage);
        assert_eq!(signing_key.address(), Address(expected), "{scheme}");
    }
}

#[test]
fn test_ml_dsa_key_is_ml_dsa_key_generation_from_the_seed() {
    let seed = [3; 32];
    let expected = ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed.into());
    let expected_bytes = ml_dsa::signature::Keypair::verifying_key(&expected).encode();
    assert_eq!(
        SigningKey::ml_dsa_44(&seed).public_key().as_bytes(),
        expected_bytes.as_slice()
    );
}

#[test]
fn test_slh_dsa_seed_is_sk_seed_then_sk_prf_then_pk_seed() {
    let mut seed = [0u8; 48];
    seed[..16].fill(1);
    seed[16..32].fill(2);
    seed[32..].fill(3);
    let expected =
        slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
    let expected: &slh_dsa::VerifyingKey<Sha2_128s> = expected.as_ref();
    let public_key = SigningKey::slh_dsa_sha2_128s(&seed).public_key().clone();
    assert_eq!(public_key.as_bytes(), expected.to_bytes().as_slice());
    // The public key is PK.seed || PK.root, so it starts with the seed's last third.
    assert_eq!(&public_key.as_bytes()[..16], &[3; 16]);
}

#[test]
fn test_slh_blake2s_key_is_slh_keygen_over_blake2s_and_signs_the_pure_message() {
    let mut seed = [0u8; 48];
    seed[..16].fill(1);
    seed[16..32].fill(2);
    seed[32..].fill(3);
    let signing_key = SigningKey::slh_blake2s_128s(&seed);
    let pk_root = slh::keygen_internal::<Blake2sSlh>(&[1; 16], &[3; 16]);
    assert_eq!(
        signing_key.public_key().as_bytes(),
        [[3; 16], pk_root].concat().as_slice()
    );
    // Pure signing: 0x00, the context's length and the context, then the transaction hash.
    let authorization = signing_key
        .authorize_tx(&TxHash(Digest([0x42; 32])))
        .expect("signs");
    let message = [
        [0u8, 24].as_slice(),
        b"SNPQ/TX-AUTHORIZATION/v0",
        &[0x42; 32],
    ]
    .concat();
    assert!(slh::verify_internal::<Blake2sSlh>(
        &message,
        authorization.signature().as_bytes(),
        &[3; 16],
        &pk_root
    ));
}

#[test]
fn test_from_seed_checks_the_seed_length_of_the_scheme() {
    assert_eq!(
        SigningKey::from_seed(ML_DSA, &[3; 32])
            .expect("32 bytes")
            .public_key(),
        SigningKey::ml_dsa_44(&[3; 32]).public_key()
    );
    assert_eq!(
        SigningKey::from_seed(SLH_DSA, &[3; 48])
            .expect("48 bytes")
            .public_key(),
        SigningKey::slh_dsa_sha2_128s(&[3; 48]).public_key()
    );
    let error = SigningKey::from_seed(SLH_DSA, &[3; 32]).expect_err("32 bytes");
    assert_eq!(
        error,
        SchemeLengthError {
            scheme: SLH_DSA,
            expected: 48,
            len: 32
        }
    );
    assert_eq!(
        error.to_string(),
        "SLH-DSA-SHA2-128s needs 48 bytes, got 32"
    );
    assert_eq!(
        SigningKey::from_seed(ML_DSA, &[3; 48]).map(|key| key.address()),
        Err(SchemeLengthError {
            scheme: ML_DSA,
            expected: 32,
            len: 48
        })
    );
}

#[test]
fn test_tx_and_batch_authorizations_sign_the_hash_under_their_context() {
    for scheme in SignatureScheme::ALL {
        let signing_key = key(scheme, 1);
        let address = signing_key.address();
        let tx_authorization = signing_key
            .authorize_tx(&TxHash(Digest([0x42; 32])))
            .expect("signs");
        assert_eq!(tx_authorization.scheme(), scheme);
        assert_eq!(tx_authorization.public_key(), signing_key.public_key());
        assert!(
            scheme_verifies(&tx_authorization, &[0x42; 32], b"SNPQ/TX-AUTHORIZATION/v0"),
            "{scheme}"
        );
        assert_eq!(
            tx_authorization.verify_tx(&address, &TxHash(Digest([0x42; 32]))),
            Ok(())
        );
        let batch_authorization = signing_key
            .authorize_batch(&BatchHash(Digest([0x42; 32])))
            .expect("signs");
        assert!(
            scheme_verifies(
                &batch_authorization,
                &[0x42; 32],
                b"SNPQ/BATCH-AUTHORIZATION/v0"
            ),
            "{scheme}"
        );
        assert_eq!(
            batch_authorization.verify_batch(&address, &BatchHash(Digest([0x42; 32]))),
            Ok(())
        );
        // The same digest under the other role never verifies.
        assert_eq!(
            batch_authorization.verify_tx(&address, &TxHash(Digest([0x42; 32]))),
            Err(AuthorizationError::InvalidSignature),
            "{scheme}"
        );
        assert_eq!(
            tx_authorization.verify_batch(&address, &BatchHash(Digest([0x42; 32]))),
            Err(AuthorizationError::InvalidSignature),
            "{scheme}"
        );
        // Nor does it verify for another transaction.
        assert_eq!(
            tx_authorization.verify_tx(&address, &TxHash(Digest([0x43; 32]))),
            Err(AuthorizationError::InvalidSignature),
            "{scheme}"
        );
    }
}

#[test]
fn test_signing_is_deterministic() {
    for scheme in SignatureScheme::ALL {
        let signing_key = key(scheme, 1);
        let tx_hash = TxHash(Digest([0x45; 32]));
        assert_eq!(
            signing_key.authorize_tx(&tx_hash),
            signing_key.authorize_tx(&tx_hash),
            "{scheme}"
        );
    }
}

#[test]
fn test_key_of_another_account_is_a_mismatch_before_any_signature_check() {
    for scheme in SignatureScheme::ALL {
        let signing_key = key(scheme, 1);
        let other = key(scheme, 2);
        let tx_hash = TxHash(Digest([0x48; 32]));
        let authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
        // A tampered signature too: the key is checked first, so the mismatch is what is reported.
        let authorization = with_signature_bytes(&authorization, |bytes| bytes.fill(0xff));
        assert_eq!(
            authorization.verify_tx(&other.address(), &tx_hash),
            Err(AuthorizationError::KeyMismatch {
                key_address: signing_key.address()
            }),
            "{scheme}"
        );
    }
}

#[test]
fn test_tampered_signature_is_invalid() {
    for scheme in SignatureScheme::ALL {
        let signing_key = key(scheme, 1);
        let tx_hash = TxHash(Digest([0x49; 32]));
        let authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
        // ML-DSA's challenge hash c̃, or SLH-DSA's randomizer R: any value decodes as either.
        let tampered = with_signature_bytes(&authorization, |bytes| bytes[0] ^= 1);
        assert_eq!(
            tampered.verify_tx(&signing_key.address(), &tx_hash),
            Err(AuthorizationError::InvalidSignature),
            "{scheme}"
        );
    }
}

#[test]
fn test_all_ones_is_malformed_for_ml_dsa_and_merely_invalid_for_slh_dsa() {
    for (scheme, expected) in [
        // All ones packs every z coefficient to γ1 − (2^18 − 1), whose norm is over γ1 − β, so
        // FIPS 204 Algorithm 27 rejects it.
        (ML_DSA, AuthorizationError::MalformedSignature),
        // Every SLH byte string of the right length is a signature, of nothing.
        (SLH_DSA, AuthorizationError::InvalidSignature),
        (SLH_BLAKE2S, AuthorizationError::InvalidSignature),
    ] {
        let signing_key = key(scheme, 1);
        let tx_hash = TxHash(Digest([0x4a; 32]));
        let authorization = signing_key.authorize_tx(&tx_hash).expect("signs");
        let all_ones = with_signature_bytes(&authorization, |bytes| bytes.fill(0xff));
        assert_eq!(
            all_ones.verify_tx(&signing_key.address(), &tx_hash),
            Err(expected),
            "{scheme}"
        );
    }
}

#[test]
fn test_key_and_signature_must_be_of_one_scheme() {
    let ml_dsa_key = key(ML_DSA, 1).public_key().clone();
    let slh_dsa_signature =
        Signature::new(SLH_DSA, &[0; 7_856]).expect("an SLH-DSA signature is 7,856 bytes");
    let error = Authorization::new(ml_dsa_key, slh_dsa_signature).expect_err("two schemes");
    assert_eq!(
        error,
        SchemeMismatch {
            key: ML_DSA,
            signature: SLH_DSA
        }
    );
    assert_eq!(
        error.to_string(),
        "a ML-DSA-44 key with a SLH-DSA-SHA2-128s signature"
    );
}

#[test]
fn test_keys_and_signatures_must_have_their_schemes_length() {
    assert_eq!(
        PublicKey::new(SLH_DSA, &[0; 33]),
        Err(SchemeLengthError {
            scheme: SLH_DSA,
            expected: 32,
            len: 33
        })
    );
    assert_eq!(
        Signature::new(ML_DSA, &[0; 7_856]),
        Err(SchemeLengthError {
            scheme: ML_DSA,
            expected: 2_420,
            len: 7_856
        })
    );
}

#[test]
fn test_authorization_encodes_as_the_tag_the_key_then_the_signature_and_round_trips() {
    for (scheme, tag) in [(ML_DSA, 0u8), (SLH_DSA, 1), (SLH_BLAKE2S, 2)] {
        let authorization = key(scheme, 1)
            .authorize_tx(&TxHash(Digest([0x4b; 32])))
            .expect("signs");
        let mut expected = vec![tag];
        expected.extend(authorization.public_key().as_bytes());
        expected.extend(authorization.signature().as_bytes());
        assert_eq!(authorization.encode(), expected);
        assert_eq!(
            expected.len(),
            1 + scheme.public_key_bytes() + scheme.signature_bytes()
        );
        assert_eq!(decode_exact::<Authorization>(&expected), Ok(authorization));
    }
}

#[test]
fn test_truncated_or_unknown_authorizations_are_rejected() {
    // An SLH-DSA tag and key with the signature one byte short.
    let mut bytes = vec![1];
    bytes.extend([0; 32 + 7_855]);
    assert_eq!(
        decode_exact::<Authorization>(&bytes),
        Err(DecodeError::UnexpectedEnd {
            needed: 7_856,
            remaining: 7_855
        })
    );
    // The same bytes under the ML-DSA tag have room for the key and the signature, with bytes left
    // over.
    bytes[0] = 0;
    assert_eq!(
        decode_exact::<Authorization>(&bytes),
        Err(DecodeError::TrailingBytes {
            num_bytes: 32 + 7_855 - 1_312 - 2_420
        })
    );
    bytes[0] = 3;
    assert_eq!(
        decode_exact::<Authorization>(&bytes),
        Err(DecodeError::UnknownTag {
            type_name: "SignatureScheme",
            tag: 3
        })
    );
    assert_eq!(
        decode_exact::<PublicKey>(&[0, 1, 2]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1_312,
            remaining: 2
        })
    );
}

#[test]
fn test_debug_shows_schemes_and_addresses_never_key_material() {
    for scheme in SignatureScheme::ALL {
        let signing_key = key(scheme, 1);
        let address = signing_key.address();
        assert_eq!(
            format!("{signing_key:?}"),
            format!("SigningKey({scheme}, address={address})")
        );
        assert_eq!(
            format!("{:?}", signing_key.public_key()),
            format!("PublicKey({scheme}, address={address})")
        );
    }
    let mut signature_bytes = [0; 2_420];
    signature_bytes[..8].copy_from_slice(&[0, 1, 2, 3, 0xa4, 0xb5, 0xc6, 0xd7]);
    assert_eq!(
        format!(
            "{:?}",
            Signature::new(ML_DSA, &signature_bytes).expect("2,420 bytes")
        ),
        "Signature(ML-DSA-44, 00010203a4b5c6d7…)"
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

/// A key of `scheme` from a seed filled with `byte`.
fn key(scheme: SignatureScheme, byte: u8) -> SigningKey {
    SigningKey::from_seed(scheme, &vec![byte; scheme.seed_bytes()]).expect("the scheme's length")
}

/// `authorization` with its signature bytes changed by `change`.
fn with_signature_bytes(
    authorization: &Authorization,
    change: impl FnOnce(&mut Vec<u8>),
) -> Authorization {
    let mut bytes = authorization.signature().as_bytes().to_vec();
    change(&mut bytes);
    let signature = Signature::new(authorization.scheme(), &bytes).expect("same length");
    Authorization::new(authorization.public_key().clone(), signature).expect("same scheme")
}

/// Whether the scheme's crate, called directly, accepts `authorization`'s signature on `message`
/// under `context`.
fn scheme_verifies(authorization: &Authorization, message: &[u8], context: &[u8]) -> bool {
    let key_bytes = authorization.public_key().as_bytes();
    let signature_bytes = authorization.signature().as_bytes();
    match authorization.scheme() {
        SignatureScheme::MlDsa44 => {
            let encoded_key =
                EncodedVerifyingKey::<MlDsa44>::try_from(key_bytes).expect("key size");
            let encoded_signature =
                EncodedSignature::<MlDsa44>::try_from(signature_bytes).expect("signature size");
            let signature =
                ml_dsa::Signature::<MlDsa44>::decode(&encoded_signature).expect("a signature");
            ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded_key)
                .verify_with_context(message, context, &signature)
        }
        SignatureScheme::SlhBlake2s128s => slh::verify_internal::<Blake2sSlh>(
            &slh::pure_message(context, message).expect("a short context"),
            signature_bytes,
            key_bytes[..16].try_into().expect("PK.seed"),
            key_bytes[16..].try_into().expect("PK.root"),
        ),
        SignatureScheme::SlhDsaSha2_128s => {
            let verifying_key =
                slh_dsa::VerifyingKey::<Sha2_128s>::try_from(key_bytes).expect("key size");
            let signature =
                slh_dsa::Signature::<Sha2_128s>::try_from(signature_bytes).expect("signature size");
            verifying_key
                .try_verify_with_context(message, context, &signature)
                .is_ok()
        }
    }
}
