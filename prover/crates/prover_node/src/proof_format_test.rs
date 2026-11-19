use std::path::{Path, PathBuf};

use circuit_proofs::AuthorizationProofConfig;
use starknet_pq_p2p::authorization_proof::STANDARD_PROOF_FORMAT;

use crate::proof_format::{
    DataDirFormatError, INSECURE_TEST_PROOF_FORMAT, PROOF_FORMAT_FILE_NAME, ProofFormat,
    bind_data_dir,
};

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

/// A directory of its own under the system's temporary directory, removed when dropped.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "spq-prover-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after the epoch")
                .as_nanos()
        ));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_a_data_dir_keeps_the_format_of_its_first_run() {
    let scratch = ScratchDir::new("format-binding");
    // The directory need not exist yet: the first run creates it and records its format.
    let data_dir = scratch.path().join("data");
    bind_data_dir(&data_dir, ProofFormat::InsecureTest).expect("a new directory binds");
    assert_eq!(
        std::fs::read_to_string(data_dir.join(PROOF_FORMAT_FILE_NAME)).unwrap(),
        "255\n"
    );
    // The same format again, any number of runs later.
    bind_data_dir(&data_dir, ProofFormat::InsecureTest).expect("the same format binds again");
    // Another format is refused, and the record stays.
    assert!(matches!(
        bind_data_dir(&data_dir, ProofFormat::Standard),
        Err(DataDirFormatError::Mismatch {
            stored: INSECURE_TEST_PROOF_FORMAT,
            configured: STANDARD_PROOF_FORMAT,
        })
    ));
    assert_eq!(
        std::fs::read_to_string(data_dir.join(PROOF_FORMAT_FILE_NAME)).unwrap(),
        "255\n"
    );
}

#[test]
fn test_a_format_file_that_is_not_a_canonical_tag_is_refused() {
    let scratch = ScratchDir::new("format-malformed");
    let data_dir = scratch.path();
    std::fs::create_dir_all(data_dir).unwrap();
    for contents in [
        "", "0", "255", "00\n", "+0\n", "256\n", "0\n\n", " 0\n", "zero\n", "0\r\n",
    ] {
        std::fs::write(data_dir.join(PROOF_FORMAT_FILE_NAME), contents).unwrap();
        assert!(
            matches!(
                bind_data_dir(data_dir, ProofFormat::Standard),
                Err(DataDirFormatError::Malformed(read)) if read == contents
            ),
            "{contents:?}"
        );
    }
    // A long file is read up to a cap, and refused.
    std::fs::write(data_dir.join(PROOF_FORMAT_FILE_NAME), "0".repeat(1 << 20)).unwrap();
    assert!(matches!(
        bind_data_dir(data_dir, ProofFormat::Standard),
        Err(DataDirFormatError::Malformed(read)) if read.len() == 16
    ));
    std::fs::write(data_dir.join(PROOF_FORMAT_FILE_NAME), "0\n").unwrap();
    bind_data_dir(data_dir, ProofFormat::Standard).expect("the standard format's file");
}
