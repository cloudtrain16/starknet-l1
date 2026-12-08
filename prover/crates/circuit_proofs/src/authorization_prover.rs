//! Proving a list of signatures: a leaf proof per `leaf_signatures` of them, folded two by two
//! into one root proof (see `starknet_pq_proof_verifier::authorization_tree`), all at once or as
//! the signatures arrive.

use core::fmt;

use circuit_prover::prover::{BaseColumnPool, SimdBackend};
use ledger_core::{AuthorizationError, Digest, SignatureScheme};
use starknet_pq_proof_verifier::authorization_tree::{TreeBuilder, combined_output};
use starknet_pq_proof_verifier::{AuthorizationProofConfig, AuthorizationVerifier, VerifyError};

use crate::authorization_circuit::{AuthorizationWitness, leaf_with_witness};
use crate::stwo_backend::{
    ProvenNode, deserialize_proof, fold_with_witness, output_value, prove_padded, serialize_proof,
};
use crate::tree_circuits::{CommittedTree, SetupError, TreeCircuits, TreeKeys};
use crate::tx_signature::TxSignature;

/// Why no authorization proof was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The list is empty: there is nothing to prove.
    Empty,
    /// The signature at `signature_index` is of a scheme the circuit does not verify.
    UnsupportedScheme {
        signature_index: usize,
        scheme: SignatureScheme,
    },
    /// The signature at `signature_index` does not verify on its transaction ID under its key,
    /// so the statement is false.
    InvalidSignature {
        signature_index: usize,
        error: AuthorizationError,
    },
    /// A circuit did not hold, or the proving backend failed, on a true statement: a fault of
    /// this crate or of the backend.
    ProvingFailed,
    /// A proof given to combine is not exactly one proof in the tree's layout.
    MalformedProof { side: CombinedSide },
    /// A proof given to combine is not a proof of the tree's fold circuit with the output
    /// given for it.
    RejectedProof { side: CombinedSide },
}

/// One of the two proofs [`AuthorizationProver::combine`] takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CombinedSide {
    Left,
    Right,
}

impl CombinedSide {
    const fn name(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
        }
    }
}

impl fmt::Display for ProveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "no signatures to prove"),
            Self::UnsupportedScheme {
                signature_index,
                scheme,
            } => write!(
                formatter,
                "signature {signature_index} is of {}, which the circuit does not verify",
                scheme.name()
            ),
            Self::InvalidSignature {
                signature_index,
                error,
            } => write!(
                formatter,
                "signature {signature_index} does not verify: {error}"
            ),
            Self::ProvingFailed => write!(formatter, "the proving backend failed"),
            Self::MalformedProof { side } => {
                write!(formatter, "the {} proof is malformed", side.name())
            }
            Self::RejectedProof { side } => write!(
                formatter,
                "the {} proof does not have the output given for it",
                side.name()
            ),
        }
    }
}

impl std::error::Error for ProveError {}

/// Makes authorization proofs under one config. Holds both circuits' preprocessed traces and the
/// commitments to them, which every proof borrows: about 3.3 GB under
/// [`AuthorizationProofConfig::STANDARD`], 2.8 GB of it the commitments.
pub struct AuthorizationProver {
    circuits: CommittedTree,
    keys: TreeKeys,
    /// The verifier of this tree's proofs, which checks a proof given to combine.
    verifier: AuthorizationVerifier,
    base_column_pool: BaseColumnPool<SimdBackend>,
}

impl AuthorizationProver {
    /// A prover for `config`'s tree. Builds and commits to both circuits, which takes seconds.
    ///
    /// # Errors
    ///
    /// The [`SetupError`] of a config whose circuits do not fit its target.
    pub fn new(config: &AuthorizationProofConfig) -> Result<Self, SetupError> {
        let base_column_pool = BaseColumnPool::new();
        let circuits = TreeCircuits::build(config)?.commit(&base_column_pool);
        let keys = circuits.keys();
        // The circuits were built, so the config has at least one signature a leaf.
        let verifier = AuthorizationVerifier::new(config, &keys.circuit_keys())
            .map_err(|_| SetupError::NoLeafSignatures)?;
        Ok(Self {
            circuits,
            keys,
            verifier,
            base_column_pool,
        })
    }

    /// Proves of every one of `signatures` that its key signed its transaction, and returns
    /// the root proof's bytes. Its public output is the root output of the tree over the
    /// signatures' entries ([`TxSignature::entry`]) in this order; an
    /// [`crate::AuthorizationVerifier`] of the same config recomputes it.
    ///
    /// Each signature is first verified natively, so a false statement is reported with the
    /// signature it concerns rather than as a failed proof. Then the leaves are proven one by
    /// one, each folded in as soon as its partner exists: `⌈n / leaf_signatures⌉` leaf proofs
    /// and one fewer folds (one fold for a single leaf), each at the config's trace size. Beyond
    /// `signatures`, the prover holds one leaf's witnesses, the circuit being proven, and at
    /// most ⌊log2(leaves)⌋ + 1 finished proofs.
    ///
    /// # Errors
    ///
    /// [`ProveError::Empty`] for no signatures; [`ProveError::UnsupportedScheme`] for the first
    /// one that is not SLH-BLAKE2s-128s; [`ProveError::InvalidSignature`] for the first one
    /// that does not verify; [`ProveError::ProvingFailed`] if a circuit does not hold or the
    /// backend fails.
    pub fn prove(&self, signatures: &[TxSignature]) -> Result<Vec<u8>, ProveError> {
        check_signatures(signatures)?;
        let mut proof = self.start();
        for signature in signatures {
            proof.push_checked(signature)?;
        }
        proof.finish()
    }

    /// A proof to which signatures are pushed as they arrive. Each leaf is proven, and folded
    /// in, as soon as its signatures are pushed, so [`ProofInProgress::finish`] has only the
    /// last leaf and the folds of the trailing subtrees left to prove.
    pub fn start(&self) -> ProofInProgress<'_> {
        ProofInProgress {
            prover: self,
            leaf_witnesses: Vec::with_capacity(self.circuits.config.leaf_signatures),
            tree: TreeBuilder::new(),
            num_signatures: 0,
            failed: false,
        }
    }

    /// Combines two proofs into one of the same size: the proof with output `left_output`,
    /// then the one with output `right_output`. Each is a proof of a list
    /// ([`Self::prove`]) or itself a combined proof, so a chain of lists is proven by one
    /// proof, extended one list at a time. The result's output is
    /// [`crate::AuthorizationVerifier::combined_output`] of the two, and it attests what both
    /// attest: every entry of every list under them.
    ///
    /// Each proof is verified first, so one that is not what it is said to be is reported,
    /// with its side, and not as a failed proof. Then one fold is proven, at the config's
    /// trace size: the cost of one fold of a list's tree, whatever the proofs cover.
    ///
    /// # Errors
    ///
    /// [`ProveError::MalformedProof`] for bytes that are not one proof in the tree's layout;
    /// [`ProveError::RejectedProof`] for a proof that the fold circuit's verifier rejects for
    /// the output given; [`ProveError::ProvingFailed`] if the fold does not hold or the
    /// backend fails.
    pub fn combine(
        &self,
        left_proof: &[u8],
        left_output: &Digest,
        right_proof: &[u8],
        right_output: &Digest,
    ) -> Result<Vec<u8>, ProveError> {
        let left = self.fold_proof(CombinedSide::Left, left_proof, left_output)?;
        let right = self.fold_proof(CombinedSide::Right, right_proof, right_output)?;
        let combined = self.prove_fold(&left, &right)?;
        Ok(serialize_proof(&combined.proof))
    }

    /// A verifier of this prover's proofs, made with the keys of the circuits it built.
    pub fn verifier(&self) -> AuthorizationVerifier {
        self.verifier.clone()
    }

    /// The public output of the proof [`Self::combine`] makes of proofs with outputs `left` and
    /// `right`, in this order: [`crate::AuthorizationVerifier::combined_output`], for a prover
    /// that combines onto its own result.
    pub fn combined_output(&self, left: &Digest, right: &Digest) -> Digest {
        combined_output(left, right, &self.keys.hashes)
    }

    /// `proof_bytes` as a node the fold verifies, once it is checked to be a proof of the fold
    /// circuit with output `output`.
    fn fold_proof(
        &self,
        side: CombinedSide,
        proof_bytes: &[u8],
        output: &Digest,
    ) -> Result<ProvenNode, ProveError> {
        self.verifier
            .verify_output(proof_bytes, output)
            .map_err(|error| match error {
                VerifyError::Rejected => ProveError::RejectedProof { side },
                VerifyError::Malformed | VerifyError::Empty => ProveError::MalformedProof { side },
            })?;
        let proof = deserialize_proof(
            proof_bytes,
            &self.keys.preprocessed_column_log_sizes,
            self.keys.pcs_config,
        )
        .map_err(|_| ProveError::MalformedProof { side })?;
        Ok(ProvenNode {
            proof,
            preprocessed_root: self.keys.fold_root,
            output_digest: output_value(output),
        })
    }

    fn prove_leaf(&self, witnesses: &[AuthorizationWitness]) -> Result<ProvenNode, ProveError> {
        // Every signature verified natively, so the circuit holds; one that does not is a
        // fault of this crate.
        let context = leaf_with_witness(witnesses);
        if !context.is_circuit_valid() {
            return Err(ProveError::ProvingFailed);
        }
        prove_padded(
            context,
            &self.circuits.config.target_sizes,
            &self.circuits.leaf,
            &self.circuits.twiddles,
            &self.base_column_pool,
            self.circuits.shared_config.pcs_config,
        )
        .map_err(|_| ProveError::ProvingFailed)
    }

    fn prove_fold(&self, left: &ProvenNode, right: &ProvenNode) -> Result<ProvenNode, ProveError> {
        // Each child was proven here, or accepted by the fold circuit's verifier for the output
        // it is folded under (`fold_proof`), so the fold holds.
        let context = fold_with_witness(left, right, &self.circuits.shared_config);
        if !context.is_circuit_valid() {
            return Err(ProveError::ProvingFailed);
        }
        prove_padded(
            context,
            &self.circuits.config.target_sizes,
            &self.circuits.fold,
            &self.circuits.twiddles,
            &self.base_column_pool,
            self.circuits.shared_config.pcs_config,
        )
        .map_err(|_| ProveError::ProvingFailed)
    }
}

/// The proof of a list of signatures pushed one by one: [`AuthorizationProver::prove`] of the
/// same signatures in the same order gives the same proof.
///
/// It holds the witnesses of the leaf being filled and at most ⌊log2(leaves)⌋ + 1 finished
/// proofs, not the signatures.
pub struct ProofInProgress<'prover> {
    prover: &'prover AuthorizationProver,
    /// The witnesses of the leaf not proven yet, fewer than `leaf_signatures`.
    leaf_witnesses: Vec<AuthorizationWitness>,
    tree: TreeBuilder<ProvenNode>,
    num_signatures: usize,
    /// A leaf or a fold failed, so the tree lost a node: every later call fails.
    failed: bool,
}

impl ProofInProgress<'_> {
    /// Adds `signature` after those pushed before. It is verified natively first; when it
    /// completes a leaf, the leaf and the folds it completes are proven before this returns.
    ///
    /// # Errors
    ///
    /// [`ProveError::UnsupportedScheme`] or [`ProveError::InvalidSignature`], with
    /// `signature_index` the signature's position in the list, if the circuit cannot prove it:
    /// it is not added, and the proof can go on without it, as the proof of a list without it.
    /// A caller that must prove a given list, such as the signatures of a range of blocks,
    /// cannot use it then. [`ProveError::ProvingFailed`] if a circuit does not hold or the
    /// backend fails, now or on an earlier call: the proof is lost.
    pub fn push(&mut self, signature: &TxSignature) -> Result<(), ProveError> {
        if self.failed {
            return Err(ProveError::ProvingFailed);
        }
        check_signature(self.num_signatures, signature)?;
        self.push_checked(signature)
    }

    /// Signatures pushed so far.
    pub const fn num_signatures(&self) -> usize {
        self.num_signatures
    }

    /// The root proof's bytes over every signature pushed. The last leaf, if not full, is
    /// filled by repeating the last signature, as [`AuthorizationProver::prove`] does.
    ///
    /// # Errors
    ///
    /// [`ProveError::Empty`] if nothing was pushed; [`ProveError::ProvingFailed`] if a circuit
    /// does not hold or the backend fails, now or on an earlier call.
    pub fn finish(mut self) -> Result<Vec<u8>, ProveError> {
        if self.failed {
            return Err(ProveError::ProvingFailed);
        }
        if self.num_signatures == 0 {
            return Err(ProveError::Empty);
        }
        if let Some(last) = self.leaf_witnesses.last().cloned() {
            let leaf_signatures = self.prover.circuits.config.leaf_signatures;
            self.leaf_witnesses.resize(leaf_signatures, last);
            self.prove_full_leaf()?;
        }
        let prover = self.prover;
        let root = self
            .tree
            .finish(&mut |left, right| prover.prove_fold(left, right))?;
        Ok(serialize_proof(&root.proof))
    }

    /// [`Self::push`] of a signature that was verified natively.
    fn push_checked(&mut self, signature: &TxSignature) -> Result<(), ProveError> {
        self.leaf_witnesses
            .push(AuthorizationWitness::of(signature));
        self.num_signatures += 1;
        if self.leaf_witnesses.len() == self.prover.circuits.config.leaf_signatures {
            self.prove_full_leaf()?;
        }
        Ok(())
    }

    /// Proves the full leaf of `leaf_witnesses` and folds it in, or marks the proof failed.
    fn prove_full_leaf(&mut self) -> Result<(), ProveError> {
        let prover = self.prover;
        let witnesses = std::mem::take(&mut self.leaf_witnesses);
        let result = prover.prove_leaf(&witnesses).and_then(|leaf| {
            self.tree
                .push_leaf(leaf, &mut |left, right| prover.prove_fold(left, right))
        });
        self.failed = result.is_err();
        result
    }
}

/// Checks natively what the leaf circuit proves of `signatures`, so a list the prover cannot
/// prove is refused before any circuit is built.
///
/// # Errors
///
/// [`ProveError::Empty`] for no signatures; [`ProveError::UnsupportedScheme`] for the first one
/// that is not SLH-BLAKE2s-128s; [`ProveError::InvalidSignature`] for the first one that does
/// not verify.
fn check_signatures(signatures: &[TxSignature]) -> Result<(), ProveError> {
    if signatures.is_empty() {
        return Err(ProveError::Empty);
    }
    for (signature_index, signature) in signatures.iter().enumerate() {
        check_signature(signature_index, signature)?;
    }
    Ok(())
}

/// Checks natively what the leaf circuit proves of `signature`, at `signature_index` in its
/// list: that its key signed its transaction ID. The key's hash is the entry's by
/// construction ([`TxSignature::entry`]).
///
/// # Errors
///
/// [`ProveError::UnsupportedScheme`] if it is not SLH-BLAKE2s-128s;
/// [`ProveError::InvalidSignature`] if it does not verify.
fn check_signature(signature_index: usize, signature: &TxSignature) -> Result<(), ProveError> {
    let scheme = signature.authorization.scheme();
    if scheme != SignatureScheme::SlhBlake2s128s {
        return Err(ProveError::UnsupportedScheme {
            signature_index,
            scheme,
        });
    }
    signature
        .authorization
        .verify_tx_signature(&signature.tx_id)
        .map_err(|error| ProveError::InvalidSignature {
            signature_index,
            error,
        })
}

#[cfg(test)]
#[path = "authorization_prover_test.rs"]
mod authorization_prover_test;
