//! The generic SLH-DSA against the FIPS 205 known-answer vectors, under the SHAKE instantiation of
//! FIPS 205 Section 11.1 at the 128s parameters (SLH-DSA-SHAKE-128s). The vectors are a subset of
//! NIST's ACVP-Server, recorded with their source in `vectors/slh_dsa_shake_128s.txt`.

use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

use crate::slh_dsa::{
    Adrs, DIGEST_BYTES, LEN, N, Node, SIGNATURE_BYTES, SecretKey, SlhHash, base_2b,
    keygen_internal, pure_message, sign_internal, split_digest, verify_internal, wots_digits,
};

const VECTORS: &str = include_str!("../vectors/slh_dsa_shake_128s.txt");

/// FIPS 205 Section 11.1: every function is SHAKE256 of its inputs concatenated, with the 32-byte
/// address.
struct Shake;

fn shake<const OUT: usize>(parts: &[&[u8]]) -> [u8; OUT] {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0; OUT];
    hasher.finalize_xof().read(&mut out);
    out
}

impl SlhHash for Shake {
    fn prf(pk_seed: &Node, sk_seed: &Node, adrs: &Adrs) -> Node {
        shake(&[pk_seed, &adrs.fips_bytes(), sk_seed])
    }

    fn prf_msg(sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Node {
        shake(&[sk_prf, opt_rand, message])
    }

    fn h_msg(randomizer: &Node, pk_seed: &Node, pk_root: &Node, message: &[u8]) -> [u8; 30] {
        shake(&[randomizer, pk_seed, pk_root, message])
    }

    fn f(pk_seed: &Node, adrs: &Adrs, value: &Node) -> Node {
        shake(&[pk_seed, &adrs.fips_bytes(), value])
    }

    fn h(pk_seed: &Node, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        shake(&[pk_seed, &adrs.fips_bytes(), left, right])
    }

    fn t(pk_seed: &Node, adrs: &Adrs, values: &[Node]) -> Node {
        let adrs_bytes = adrs.fips_bytes();
        let mut parts: Vec<&[u8]> = vec![pk_seed, &adrs_bytes];
        parts.extend(values.iter().map(|value| value.as_slice()));
        shake(&parts)
    }
}

#[test]
fn test_key_generation_matches_the_fips_205_vectors() {
    let records = records("keygen");
    assert_eq!(records.len(), 4);
    for record in records {
        let sk_seed = node(&record, "skSeed");
        let pk_seed = node(&record, "pkSeed");
        let pk = hex(field(&record, "pk"));
        let pk_root = keygen_internal::<Shake>(&sk_seed, &pk_seed);
        assert_eq!(
            [pk_seed, pk_root].concat(),
            pk,
            "tcId {}",
            field(&record, "tcId")
        );
        let sk = hex(field(&record, "sk"));
        assert_eq!(
            [sk_seed, node(&record, "skPrf"), pk_seed, pk_root].concat(),
            sk,
            "tcId {}",
            field(&record, "tcId")
        );
    }
}

#[test]
fn test_deterministic_internal_signing_matches_the_fips_205_vectors() {
    let records = records("sign-internal");
    assert_eq!(records.len(), 2);
    for record in records {
        let key = secret_key(&hex(field(&record, "sk")));
        let message = hex(field(&record, "message"));
        let signature = sign_internal::<Shake>(&message, &key, &key.pk_seed);
        assert_eq!(
            signature,
            hex(field(&record, "signature")),
            "tcId {}",
            field(&record, "tcId")
        );
        assert!(verify_internal::<Shake>(
            &message,
            &signature,
            &key.pk_seed,
            &key.pk_root
        ));
    }
}

#[test]
fn test_deterministic_pure_signing_with_a_context_matches_the_fips_205_vectors() {
    let records = records("sign-pure");
    assert_eq!(records.len(), 2);
    for record in records {
        let key = secret_key(&hex(field(&record, "sk")));
        let message = pure_message(
            &hex(field(&record, "context")),
            &hex(field(&record, "message")),
        )
        .expect("ACVP contexts are at most 255 bytes");
        let signature = sign_internal::<Shake>(&message, &key, &key.pk_seed);
        assert_eq!(
            signature,
            hex(field(&record, "signature")),
            "tcId {}",
            field(&record, "tcId")
        );
    }
}

#[test]
fn test_verification_matches_the_fips_205_vectors() {
    let records = records("verify-internal");
    // One record per reason: a valid signature, one too long, one too short, and modified R,
    // FORS signature, message and hypertree signature.
    assert_eq!(records.len(), 7);
    for record in records {
        let pk = hex(field(&record, "pk"));
        let (pk_seed, pk_root) = pk.split_at(N);
        let expected = field(&record, "testPassed") == "true";
        assert_eq!(
            verify_internal::<Shake>(
                &hex(field(&record, "message")),
                &hex(field(&record, "signature")),
                pk_seed.try_into().expect("n bytes"),
                pk_root.try_into().expect("n bytes"),
            ),
            expected,
            "tcId {}: {}",
            field(&record, "tcId"),
            field(&record, "reason")
        );
    }
}

#[test]
fn test_base_2b_reads_big_endian_bits() {
    // 0xab 0xcd 0xef as 4-bit digits, then as 12-bit digits.
    assert_eq!(
        base_2b(&[0xab, 0xcd, 0xef], 4, 6),
        vec![0xa, 0xb, 0xc, 0xd, 0xe, 0xf]
    );
    assert_eq!(base_2b(&[0xab, 0xcd, 0xef], 12, 2), vec![0xabc, 0xdef]);
    // 1010_1011_1 then 100_1101_11 of 1010_1011 1100_1101 1110_1111.
    assert_eq!(
        base_2b(&[0xab, 0xcd, 0xef], 9, 2),
        vec![0b1_0101_0111, 0b1_0011_0111]
    );
    // Long reads of 12-bit digits never overflow the accumulator.
    assert_eq!(base_2b(&[0xff; 21], 12, 14), vec![0xfff; 14]);
}

#[test]
fn test_wots_digits_append_the_shifted_checksum() {
    // All zero digits: the checksum is 32·15 = 480 = 0x1e0, shifted left by 4 to 0x1e00, whose
    // first three nibbles are 1, e and 0.
    let digits = wots_digits(&[0; N]);
    assert_eq!(digits.len(), LEN);
    assert_eq!(&digits[..32], &[0; 32]);
    assert_eq!(&digits[32..], &[0x1, 0xe, 0x0]);
    // All fifteen: the checksum is zero.
    let digits = wots_digits(&[0xff; N]);
    assert_eq!(&digits[..32], &[0xf; 32]);
    assert_eq!(&digits[32..], &[0, 0, 0]);
}

#[test]
fn test_digest_splits_into_fors_digest_tree_and_leaf() {
    let mut digest = [0u8; DIGEST_BYTES];
    digest[21..28].copy_from_slice(&[0xff; 7]);
    digest[28..30].copy_from_slice(&[0xff, 0xff]);
    let (md, tree, leaf) = split_digest(&digest);
    assert_eq!(md, &[0; 21]);
    // 56 bits of ones, cut to 54; 16 bits of ones, cut to 9.
    assert_eq!(tree, (1 << 54) - 1);
    assert_eq!(leaf, (1 << 9) - 1);
}

#[test]
fn test_a_signature_of_the_wrong_length_never_verifies() {
    let key = secret_key(&hex(field(&records("sign-internal")[0], "sk")));
    assert!(!verify_internal::<Shake>(
        b"m",
        &vec![0; SIGNATURE_BYTES - 1],
        &key.pk_seed,
        &key.pk_root
    ));
}

#[test]
fn test_pure_message_frames_the_context() {
    assert_eq!(
        pure_message(b"ctx", b"msg"),
        Some(vec![0, 3, b'c', b't', b'x', b'm', b's', b'g'])
    );
    assert_eq!(pure_message(&[0; 256], b"msg"), None);
    assert_eq!(pure_message(&[], b""), Some(vec![0, 0]));
}

/// The records of `section` in the vector file, each as `(field, value)` pairs.
fn records(section: &str) -> Vec<Vec<(&'static str, &'static str)>> {
    let header = format!("[{section}]");
    let mut records = Vec::new();
    let mut current: Option<Vec<(&str, &str)>> = None;
    for line in VECTORS.lines() {
        if line.starts_with('[') {
            records.extend(current.take());
            current = (line == header).then(Vec::new);
        } else if let (Some(record), Some((name, value))) =
            (current.as_mut(), line.split_once(" = "))
        {
            record.push((name, value));
        }
    }
    records.extend(current);
    records
}

fn field(record: &[(&'static str, &'static str)], name: &str) -> &'static str {
    record
        .iter()
        .find(|(field_name, _)| *field_name == name)
        .map(|(_, value)| *value)
        .unwrap_or_else(|| panic!("the record has {name}"))
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

fn node(record: &[(&'static str, &'static str)], name: &str) -> Node {
    hex(field(record, name)).try_into().expect("n bytes")
}

/// A secret key from its 4n-byte encoding SK.seed || SK.prf || PK.seed || PK.root.
fn secret_key(bytes: &[u8]) -> SecretKey {
    let part = |index: usize| -> Node {
        bytes[index * N..(index + 1) * N]
            .try_into()
            .expect("n bytes")
    };
    SecretKey {
        sk_seed: part(0),
        sk_prf: part(1),
        pk_seed: part(2),
        pk_root: part(3),
    }
}
