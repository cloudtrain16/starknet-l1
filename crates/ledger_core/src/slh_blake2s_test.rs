//! The BLAKE2s instantiation: its preimages spelled out byte by byte (no official vectors exist
//! for it), and signatures under it. The algorithms themselves are checked against the FIPS 205
//! vectors in `slh_dsa_test`.

use blake2::Digest as _;

use crate::slh_blake2s::{
    Blake2sSlh, F_TAG, H_MSG_TAG, H_TAG, PRF_MSG_TAG, PRF_TAG, T_TAG, adrs_words,
};
use crate::slh_dsa::{
    Adrs, AdrsType, N, SIGNATURE_BYTES, SecretKey, SlhHash, keygen_internal, sign_internal,
    verify_internal,
};

/// BLAKE2s-256 of `parts`, concatenated, with no framing: the plain hash the instantiation is
/// built on.
fn blake2s(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake2::Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn sample_adrs() -> Adrs {
    Adrs {
        layer: 3,
        tree: 0x0012_3456_789a_bcde,
        kind: AdrsType::Tree as u32,
        keypair: 0x1ff,
        chain_or_height: 7,
        hash_or_index: 0xdead_beef,
    }
}

#[test]
fn test_tags_are_pinned_and_eight_bytes() {
    let tags = [F_TAG, H_TAG, T_TAG, PRF_TAG, PRF_MSG_TAG, H_MSG_TAG];
    let names: Vec<&str> = tags.iter().map(|tag| tag.as_str()).collect();
    assert_eq!(
        names,
        [
            "SLH-F/v0", "SLH-H/v0", "SLH-T/v0", "SLH-P/v0", "SLH-R/v0", "SLH-D/v0"
        ]
    );
}

#[test]
fn test_address_packs_into_five_little_endian_words() {
    assert_eq!(
        adrs_words(&sample_adrs()),
        [
            3 | (2 << 16),
            0x789a_bcde,
            0x0012_3456,
            0x1ff | (7 << 16),
            0xdead_beef
        ]
    );
}

#[test]
fn test_f_hashes_one_block_of_framing_seed_address_and_value() {
    let pk_seed = [0x11; N];
    let value = [0x22; N];
    let mut address = Vec::new();
    for word in [
        3u32 | (2 << 16),
        0x789a_bcde,
        0x0012_3456,
        0x1ff | (7 << 16),
        0xdead_beef,
    ] {
        address.extend(word.to_le_bytes());
    }
    let framing = [8u8, 0, 0, 0, b'S', b'L', b'H', b'-', b'F', b'/', b'v', b'0'];
    let preimage = [framing.as_slice(), &pk_seed, &address, &value].concat();
    // One BLAKE2s block: the circuit relies on it.
    assert_eq!(preimage.len(), 64);
    assert_eq!(
        Blake2sSlh::f(&pk_seed, &sample_adrs(), &value).as_slice(),
        &blake2s(&[&preimage])[..N]
    );
}

#[test]
fn test_h_t_prf_and_prf_msg_hash_their_inputs_under_their_tags() {
    let pk_seed = [0x11; N];
    let adrs = sample_adrs();
    let address: Vec<u8> = adrs_words(&adrs)
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let framing = |tag: &str| [[8u8, 0, 0, 0].as_slice(), tag.as_bytes()].concat();
    let (left, right) = ([0x33; N], [0x44; N]);
    assert_eq!(
        Blake2sSlh::h(&pk_seed, &adrs, &left, &right).as_slice(),
        &blake2s(&[&framing("SLH-H/v0"), &pk_seed, &address, &left, &right])[..N]
    );
    assert_eq!(
        Blake2sSlh::t(&pk_seed, &adrs, &[left, right, left]).as_slice(),
        &blake2s(&[
            &framing("SLH-T/v0"),
            &pk_seed,
            &address,
            &left,
            &right,
            &left
        ])[..N]
    );
    assert_eq!(
        Blake2sSlh::prf(&pk_seed, &[0x55; N], &adrs).as_slice(),
        &blake2s(&[&framing("SLH-P/v0"), &pk_seed, &address, &[0x55; N]])[..N]
    );
    assert_eq!(
        Blake2sSlh::prf_msg(&[0x66; N], &[0x77; N], b"message").as_slice(),
        &blake2s(&[&framing("SLH-R/v0"), &[0x66; N], &[0x77; N], b"message"])[..N]
    );
}

#[test]
fn test_h_msg_is_the_first_thirty_bytes() {
    let digest = Blake2sSlh::h_msg(&[1; N], &[2; N], &[3; N], b"message");
    let framing = [[8u8, 0, 0, 0].as_slice(), b"SLH-D/v0"].concat();
    assert_eq!(
        digest.as_slice(),
        &blake2s(&[&framing, &[1; N], &[2; N], &[3; N], b"message"])[..30]
    );
}

#[test]
fn test_signatures_verify_for_their_message_and_key_only() {
    let key = SecretKey {
        sk_seed: [1; N],
        sk_prf: [2; N],
        pk_seed: [3; N],
        pk_root: keygen_internal::<Blake2sSlh>(&[1; N], &[3; N]),
    };
    let signature = sign_internal::<Blake2sSlh>(b"message", &key, &key.pk_seed);
    assert_eq!(signature.len(), SIGNATURE_BYTES);
    assert!(verify_internal::<Blake2sSlh>(
        b"message",
        &signature,
        &key.pk_seed,
        &key.pk_root
    ));
    assert!(!verify_internal::<Blake2sSlh>(
        b"messagf",
        &signature,
        &key.pk_seed,
        &key.pk_root
    ));
    assert!(!verify_internal::<Blake2sSlh>(
        b"message",
        &signature,
        &key.pk_seed,
        &[0; N]
    ));
    // Every part of the signature matters: the randomizer, the FORS signature, and the last
    // XMSS signature's authentication path.
    for index in [0, N, SIGNATURE_BYTES - 1] {
        let mut tampered = signature.clone();
        tampered[index] ^= 1;
        assert!(
            !verify_internal::<Blake2sSlh>(b"message", &tampered, &key.pk_seed, &key.pk_root),
            "byte {index}"
        );
    }
    // Deterministic: signing again gives the same bytes.
    assert_eq!(
        sign_internal::<Blake2sSlh>(b"message", &key, &key.pk_seed),
        signature
    );
}
