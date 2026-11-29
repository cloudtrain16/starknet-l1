//! The stwo verifier of authorization proofs, behind the peer protocol's verifier trait: what a
//! node built in this workspace supplies to check proofs (design §8.4).

use circuit_proofs::{AuthorizationVerifier, SetupError, TxSender as ProvenPair};
use ledger_core::Digest;
use starknet_pq_p2p::authorization_proof::{
    AuthorizationProofVerifier, ProofOutput, ProofRejected, TxSender,
};

use crate::proof_format::ProofFormat;

/// Checks proofs of one format with [`AuthorizationVerifier`].
pub struct StwoProofVerifier {
    format: ProofFormat,
    verifier: AuthorizationVerifier,
}

impl StwoProofVerifier {
    /// A verifier of `format`'s proofs. Builds and commits to both circuits of its tree once,
    /// which takes seconds.
    ///
    /// # Errors
    ///
    /// The format's config does not build a tree; a fault of this build.
    pub fn new(format: ProofFormat) -> Result<Self, SetupError> {
        Ok(Self {
            format,
            verifier: AuthorizationVerifier::new(&format.config())?,
        })
    }
}

impl AuthorizationProofVerifier for StwoProofVerifier {
    fn format(&self) -> u8 {
        self.format.tag()
    }

    fn verify(&self, tx_senders: &[TxSender], proof: &[u8]) -> Result<(), ProofRejected> {
        self.verifier
            .verify(proof, &proven_pairs(tx_senders))
            .map_err(|_| ProofRejected)
    }

    fn list_output(&self, tx_senders: &[TxSender]) -> ProofOutput {
        let output = self
            .verifier
            .list_output(&proven_pairs(tx_senders))
            .expect("the protocol never asks for the output of an empty list");
        ProofOutput(output.0)
    }

    fn combined_output(&self, left: &ProofOutput, right: &ProofOutput) -> ProofOutput {
        ProofOutput(
            self.verifier
                .combined_output(&Digest(left.0), &Digest(right.0))
                .0,
        )
    }

    fn verify_output(&self, output: &ProofOutput, proof: &[u8]) -> Result<(), ProofRejected> {
        self.verifier
            .verify_output(proof, &Digest(output.0))
            .map_err(|_| ProofRejected)
    }
}

fn proven_pairs(tx_senders: &[TxSender]) -> Vec<ProvenPair> {
    tx_senders
        .iter()
        .map(|pair| ProvenPair {
            tx_hash: pair.tx_id,
            sender: pair.sender,
        })
        .collect()
}

#[cfg(test)]
#[path = "stwo_verifier_test.rs"]
mod stwo_verifier_test;
