//! The stwo verifier of authorization proofs, behind the peer protocol's verifier trait: what a
//! node built in this workspace supplies to check proofs (design §8.4).

use circuit_proofs::{AuthorizationVerifier, SetupError, TxSender as ProvenPair};
use starknet_pq_p2p::authorization_proof::{AuthorizationProofVerifier, ProofRejected, TxSender};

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
        let pairs: Vec<ProvenPair> = tx_senders
            .iter()
            .map(|pair| ProvenPair {
                tx_hash: pair.tx_id,
                sender: pair.sender,
            })
            .collect();
        self.verifier
            .verify(proof, &pairs)
            .map_err(|_| ProofRejected)
    }
}

#[cfg(test)]
#[path = "stwo_verifier_test.rs"]
mod stwo_verifier_test;
