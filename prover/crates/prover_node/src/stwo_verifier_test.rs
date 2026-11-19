//! The adapter checks the pairs the peer protocol names against a real proof of the insecure
//! test format.

use circuit_proofs::AuthorizationProver;
use fakes::FakeTxGenerator;
use ledger_core::{Address, Digest, SignatureScheme, Transaction};
use starknet_pq_p2p::authorization_proof::{
    AuthorizationProofVerifier, MAX_AUTHORIZATION_PROOF_BYTES, ProofRejected, TxSender,
};

use crate::proof_format::{INSECURE_TEST_PROOF_FORMAT, ProofFormat};
use crate::stwo_verifier::StwoProofVerifier;

#[test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
fn test_the_verifier_accepts_a_proof_for_its_own_pairs_only() {
    let format = ProofFormat::InsecureTest;
    let verifier = StwoProofVerifier::new(format).expect("the format's config builds");
    assert_eq!(verifier.format(), INSECURE_TEST_PROOF_FORMAT);
    let prover = AuthorizationProver::new(&format.config()).expect("the format's config builds");
    let transactions: Vec<Transaction> = {
        let mut generator = FakeTxGenerator::with_scheme(21, SignatureScheme::SlhBlake2s128s);
        (0..2)
            .map(|_| generator.transaction().expect("signs").transaction)
            .collect()
    };
    let proof = prover.prove(&transactions).expect("both are authorized");
    let pairs: Vec<TxSender> = transactions
        .iter()
        .map(|transaction| TxSender {
            tx_id: transaction.tx_hash(),
            sender: transaction.body.sender,
        })
        .collect();
    assert_eq!(verifier.verify(&pairs, &proof), Ok(()));

    let mut other_sender = pairs.clone();
    other_sender[1].sender = Address(Digest([9; 32]));
    assert_eq!(verifier.verify(&other_sender, &proof), Err(ProofRejected));
    let reversed: Vec<TxSender> = pairs.iter().rev().copied().collect();
    assert_eq!(verifier.verify(&reversed, &proof), Err(ProofRejected));
    assert_eq!(verifier.verify(&pairs, b"not a proof"), Err(ProofRejected));
    assert_eq!(
        verifier.verify(&pairs, &vec![0; MAX_AUTHORIZATION_PROOF_BYTES + 1]),
        Err(ProofRejected)
    );
}
