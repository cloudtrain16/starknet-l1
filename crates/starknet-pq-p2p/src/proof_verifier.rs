//! What a node asks of a verifier of authorization proofs (design §8.8).
//!
//! The protocol crate does not know how a proof is made or checked, so the caller supplies the
//! verifier: `starknet-pq-proof-verifier` implements this for each proof format, and a test
//! supplies its own.

use crate::authorization_proof::{AuthorizationEntry, ProofBytes, ProofOutput};

/// A verifier of the proofs of one format. A node derives the entries a proof must cover, asks
/// the verifier what the proof's output is then, and whether the bytes it was sent are a proof
/// with that output (design §8.4, §8.5 step 5).
pub trait ProofVerifier {
    /// The tag of the format whose proofs this verifies (design §8.1). A node accepts proofs
    /// of this format alone.
    fn format(&self) -> u8;

    /// The digest of a range whose entries are `entries`, in chain order and block order: the
    /// output of the range's proof. `None` for no entries, which no proof covers.
    fn range_digest(&self, entries: &[AuthorizationEntry]) -> Option<ProofOutput>;

    /// The output of the chain proof that ends at a range, from `chain_output`, the output of
    /// the chain proof that ends at the range before, and `range_digest`, the range's digest.
    /// The chain proof that ends at the first range is that range's proof, and its output the
    /// range's digest.
    fn fold_output(&self, chain_output: &ProofOutput, range_digest: &ProofOutput) -> ProofOutput;

    /// Whether `proof` is a proof of this format with the public output `output`.
    fn verifies(&self, proof: &ProofBytes, output: &ProofOutput) -> bool;
}

/// Names a proof the node asked to have verified ([`crate::node::Action::VerifyProof`]),
/// until it is told whether the proof verifies. A node names no two of its checks alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProofCheckId(pub u64);
