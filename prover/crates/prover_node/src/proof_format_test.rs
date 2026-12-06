use circuit_proofs::AuthorizationProofConfig;
use starknet_pq_p2p::authorization_proof::STANDARD_PROOF_FORMAT;

use crate::proof_format::{INSECURE_TEST_PROOF_FORMAT, ProofFormat};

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
