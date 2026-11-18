//! The verifier of the standard config: it refuses an empty list, and bytes that are not a proof
//! in its layout.

use ledger_core::{Address, Digest, TxHash};

use crate::authorization_list::TxSender;
use crate::authorization_verifier::{
    AuthorizationVerifier, MAX_AUTHORIZATION_PROOF_BYTES, VerifyError,
};
use crate::proof_config::AuthorizationProofConfig;

#[test]
fn test_empty_list_has_no_proof_and_short_bytes_are_malformed() {
    let verifier =
        AuthorizationVerifier::new(&AuthorizationProofConfig::STANDARD).expect("the config fits");
    assert_eq!(verifier.verify(&[0; 64], &[]), Err(VerifyError::Empty));
    // Short, and one byte over the cap, which is refused before anything is parsed.
    assert_eq!(MAX_AUTHORIZATION_PROOF_BYTES, 262_144);
    for len in [0, 1, 64, MAX_AUTHORIZATION_PROOF_BYTES + 1] {
        assert_eq!(
            verifier.verify(&vec![0; len], &[tx_sender(1)]),
            Err(VerifyError::Malformed),
            "{len}-byte proof"
        );
    }
}

fn tx_sender(byte: u8) -> TxSender {
    TxSender {
        tx_hash: TxHash(Digest([byte; 32])),
        sender: Address(Digest([byte; 32])),
    }
}
