//! The verifier of each format: it refuses an empty list, and bytes that are not a proof in its
//! layout.

use ledger_core::{Digest, KeyHash, TxHash};

use crate::authorization_verifier::{
    AuthorizationVerifier, MAX_AUTHORIZATION_PROOF_BYTES, NoLeafSignaturesError, VerifyError,
};
use crate::proof_config::AuthorizationProofConfig;
use crate::proof_format::ProofFormat;
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;

#[test]
fn test_empty_list_has_no_proof_and_short_bytes_are_malformed() {
    for format in ProofFormat::ALL {
        let verifier = AuthorizationVerifier::of_format(format);
        assert_eq!(verifier.verify(&[0; 64], &[]), Err(VerifyError::Empty));
        // Short, and one byte over the cap. Neither is a proof; that the cap is checked before
        // any parsing is the code's to show, not this test's: zeros would not parse either.
        assert_eq!(MAX_AUTHORIZATION_PROOF_BYTES, 2_097_152);
        for len in [0, 1, 64, MAX_AUTHORIZATION_PROOF_BYTES + 1] {
            assert_eq!(
                verifier.verify(&vec![0; len], &[entry(1)]),
                Err(VerifyError::Malformed),
                "{format:?}, {len}-byte proof"
            );
        }
    }
}

fn entry(byte: u8) -> AuthorizationEntry {
    AuthorizationEntry {
        tx_id: TxHash(Digest([byte; 32])),
        key_hash: KeyHash(Digest([byte; 32])),
    }
}

#[test]
fn test_a_config_whose_leaves_verify_no_signature_makes_no_verifier() {
    let no_signatures = AuthorizationProofConfig {
        leaf_signatures: 0,
        ..AuthorizationProofConfig::STANDARD
    };
    let keys = ProofFormat::Standard.circuit_keys();
    assert_eq!(
        AuthorizationVerifier::new(&no_signatures, &keys).err(),
        Some(NoLeafSignaturesError)
    );
    // With one signature a leaf, the config makes one.
    let one_signature = AuthorizationProofConfig {
        leaf_signatures: 1,
        ..AuthorizationProofConfig::STANDARD
    };
    let verifier = AuthorizationVerifier::new(&one_signature, &keys).expect("one a leaf");
    assert_eq!(verifier.verify(&[0; 64], &[]), Err(VerifyError::Empty));
}
