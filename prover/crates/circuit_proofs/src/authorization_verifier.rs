//! Verifying an authorization proof against the list it claims to cover.

use core::fmt;

use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use ledger_core::Digest;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::authorization_list::TxSender;
use crate::authorization_tree::{TreeHashes, combined_output, root_output};
use crate::proof_config::AuthorizationProofConfig;
use crate::stwo_backend::{BackendError, verify_serialized};
use crate::tree_circuits::{SetupError, TreeCircuits};

/// Longest proof bytes the verifier reads, checked before anything is parsed. The standard
/// config's proof is 173,300 bytes; the peer protocol carries at most the same 256 KiB
/// (`MAX_AUTHORIZATION_PROOF_BYTES` of `starknet-pq-p2p`).
pub const MAX_AUTHORIZATION_PROOF_BYTES: usize = 256 * 1024;

/// Why an authorization proof was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The list is empty: no authorization proof covers it.
    Empty,
    /// The bytes are longer than [`MAX_AUTHORIZATION_PROOF_BYTES`], or not exactly one proof in
    /// the layout of the config's tree.
    Malformed,
    /// The bytes are a proof in that layout, but not of this list under this config: the
    /// circuit verifier rejects it.
    Rejected,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "no proof covers an empty list"),
            Self::Malformed => write!(formatter, "malformed authorization proof"),
            Self::Rejected => write!(formatter, "the proof does not prove this list"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verifies authorization proofs made under one config. Keeps a few kilobytes: the fold circuit's
/// layout and preprocessed root, and both circuits' hashes.
pub struct AuthorizationVerifier {
    hashes: TreeHashes,
    preprocessed_column_log_sizes: OrderedHashMap<PreProcessedColumnId, u32>,
    pcs_config: PcsConfig,
    fold_root: Blake2sHash,
}

impl AuthorizationVerifier {
    /// A verifier for `config`'s tree. Builds and commits to both circuits once, which takes
    /// seconds; each proof after that costs one proof verification and hashing the list.
    ///
    /// # Errors
    ///
    /// The [`SetupError`] of a config whose circuits do not fit its target.
    pub fn new(config: &AuthorizationProofConfig) -> Result<Self, SetupError> {
        let keys = TreeCircuits::build(config)?.keys();
        Ok(Self {
            hashes: keys.hashes,
            preprocessed_column_log_sizes: keys.preprocessed_column_log_sizes,
            pcs_config: keys.pcs_config,
            fold_root: keys.fold_root,
        })
    }

    /// Accepts `proof_bytes` only if it proves that every transaction of `tx_senders` is
    /// authorized by its sender under the default definition: it must be a proof of the fold
    /// circuit whose public output is the root output of the tree over `tx_senders`, in this
    /// order (see the `authorization_tree` module).
    ///
    /// # Errors
    ///
    /// [`VerifyError::Empty`] if `tx_senders` is empty; [`VerifyError::Malformed`] if
    /// `proof_bytes` is over [`MAX_AUTHORIZATION_PROOF_BYTES`], checked before any parsing, or
    /// not exactly one proof in the tree's layout; [`VerifyError::Rejected`] if
    /// the circuit verifier rejects it, which includes a proof of another list.
    pub fn verify(&self, proof_bytes: &[u8], tx_senders: &[TxSender]) -> Result<(), VerifyError> {
        let output = self.list_output(tx_senders).ok_or(VerifyError::Empty)?;
        self.verify_output(proof_bytes, &output)
    }

    /// The public output of the proof of `tx_senders`, in this order: what
    /// [`Self::verify`] checks a proof against. `None` for an empty list, which has no proof.
    pub fn list_output(&self, tx_senders: &[TxSender]) -> Option<Digest> {
        (!tx_senders.is_empty()).then(|| root_output(tx_senders, &self.hashes))
    }

    /// The public output of the proof that combines two proofs, in this order, whose outputs
    /// are `left` and `right` ([`crate::AuthorizationProver::combine`]). Each is the output of
    /// a list ([`Self::list_output`]) or of an earlier combination.
    pub fn combined_output(&self, left: &Digest, right: &Digest) -> Digest {
        combined_output(left, right, &self.hashes)
    }

    /// The public output of the one proof that covers lists with outputs `list_outputs`, in
    /// this order, combined one after the other from the left: the first list's proof, then
    /// each next one combined onto what came before. `None` for no list.
    pub fn chain_output(&self, list_outputs: &[Digest]) -> Option<Digest> {
        let (first, rest) = list_outputs.split_first()?;
        Some(
            rest.iter()
                .fold(*first, |chain, next| self.combined_output(&chain, next)),
        )
    }

    /// Accepts `proof_bytes` only if it is a proof of the tree's fold circuit with public
    /// output `output`. With the output of a list this is [`Self::verify`]; with a combined
    /// output ([`Self::combined_output`], [`Self::chain_output`]) it attests that every
    /// transaction of every list the output was computed from is authorized by its sender.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Malformed`] if `proof_bytes` is over [`MAX_AUTHORIZATION_PROOF_BYTES`],
    /// checked before any parsing, or not exactly one proof in the tree's layout;
    /// [`VerifyError::Rejected`] if the circuit verifier rejects it, which includes a proof
    /// with another output.
    pub fn verify_output(&self, proof_bytes: &[u8], output: &Digest) -> Result<(), VerifyError> {
        if proof_bytes.len() > MAX_AUTHORIZATION_PROOF_BYTES {
            return Err(VerifyError::Malformed);
        }
        verify_serialized(
            proof_bytes,
            &self.preprocessed_column_log_sizes,
            self.pcs_config,
            self.fold_root,
            output,
        )
        .map_err(|error| match error {
            BackendError::Malformed => VerifyError::Malformed,
            BackendError::Rejected => VerifyError::Rejected,
        })
    }
}

#[cfg(test)]
#[path = "authorization_verifier_test.rs"]
mod authorization_verifier_test;
