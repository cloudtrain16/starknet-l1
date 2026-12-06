use crate::proof_config::AuthorizationProofConfig;
use starknet_pq_p2p::authorization_proof::STANDARD_PROOF_FORMAT;

use crate::proof_format::{INSECURE_TEST_PROOF_FORMAT, ProofFormat, digest_of_hex};

#[test]
fn test_each_format_round_trips_through_its_tag() {
    assert_eq!(ProofFormat::Standard.tag(), STANDARD_PROOF_FORMAT);
    assert_eq!(ProofFormat::InsecureTest.tag(), INSECURE_TEST_PROOF_FORMAT);
    for format in [ProofFormat::Standard, ProofFormat::InsecureTest] {
        assert_eq!(ProofFormat::from_tag(format.tag()), Some(format));
    }
}

#[test]
fn test_a_tag_of_no_format_is_unknown() {
    for tag in (0..=u8::MAX).filter(|tag| ![0, 255].contains(tag)) {
        assert_eq!(ProofFormat::from_tag(tag), None, "tag {tag}");
    }
}

#[test]
fn test_the_standard_format_is_the_standard_config() {
    assert_eq!(
        ProofFormat::Standard.config(),
        AuthorizationProofConfig::STANDARD
    );
}

#[test]
fn test_the_insecure_test_format_is_one_signature_per_leaf_and_four_queries() {
    let config = ProofFormat::InsecureTest.config();
    assert_eq!(config.leaf_signatures, 1);
    assert_eq!(config.fri_config.n_queries, 4);
    assert_eq!(config.fri_config.pow_bits, 10);
    assert_eq!(config.fri_config.log_blowup_factor, 1);
    assert_eq!(config.target_sizes.blake_g_gate, 1 << 19);
}

#[test]
fn test_a_pinned_digest_is_its_hex_digits_read_two_by_two() {
    let mut expected = [0u8; 32];
    expected[0] = 0x0a;
    expected[1] = 0xf5;
    expected[31] = 0x9c;
    assert_eq!(
        digest_of_hex(b"0af500000000000000000000000000000000000000000000000000000000009c"),
        expected
    );
}

#[test]
fn test_each_format_pins_keys_of_its_own() {
    // The first bytes of each, so that a pasted value is seen to have landed where it belongs;
    // that they are the circuits' is the prover workspace's test.
    let standard = ProofFormat::Standard.circuit_keys();
    assert_eq!(standard.leaf_circuit_hash[..2], [0x0a, 0x57]);
    assert_eq!(standard.fold_circuit_hash[..2], [0xbb, 0xf5]);
    assert_eq!(standard.fold_root[..2], [0x04, 0x62]);
    let insecure_test = ProofFormat::InsecureTest.circuit_keys();
    assert_eq!(insecure_test.leaf_circuit_hash[..2], [0xc2, 0x18]);
    assert_eq!(insecure_test.fold_circuit_hash[..2], [0xcc, 0x9e]);
    assert_eq!(insecure_test.fold_root[..2], [0x75, 0x8f]);
    assert_eq!(
        ProofFormat::ALL,
        [ProofFormat::Standard, ProofFormat::InsecureTest]
    );
}
