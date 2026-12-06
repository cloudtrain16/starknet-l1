//! Verifying an authorization proof against the entries it claims to cover (design §8.8).
//!
//! A verifier needs no circuit: the layout of a proof and its commitment config follow from the
//! format's config, and of the two circuits it needs three hashes ([`CircuitKeys`]), which a
//! node holds as constants pinned per format ([`ProofFormat::circuit_keys`]).

use core::fmt;

use circuit_common::preprocessed::layout_and_pcs_config;
use circuit_serialize::deserialize::deserialize_proof_with_config;
use circuit_verifier::statement::circuit_verifier_proof_config;
use circuit_verifier::verify::{CircuitConfig, CircuitPublicData, verify_circuit};
use circuits::blake::HashValue;
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use ledger_core::{DIGEST_LEN, Digest};
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;
pub use starknet_pq_p2p::authorization_proof::MAX_AUTHORIZATION_PROOF_BYTES;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::authorization_tree::{TreeHashes, combined_output, root_output};
use crate::proof_config::AuthorizationProofConfig;
use crate::proof_format::ProofFormat;

/// What a verifier needs of the two circuits of a format's tree: the hash of each, which the
/// fold computes of the child it verifies and the root's output depends on, and the root of
/// the fold circuit's preprocessed trace, which every root proof and combined proof is checked
/// against. Building the circuits gives them; a node holds them pinned
/// ([`ProofFormat::circuit_keys`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitKeys {
    pub leaf_circuit_hash: [u8; DIGEST_LEN],
    pub fold_circuit_hash: [u8; DIGEST_LEN],
    pub fold_root: [u8; DIGEST_LEN],
}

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

/// A config whose leaves verify no signature: no tree is built of such leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoLeafSignaturesError;

impl fmt::Display for NoLeafSignaturesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "a leaf must verify at least one signature")
    }
}

impl std::error::Error for NoLeafSignaturesError {}

/// Verifies authorization proofs made under one config. Keeps a few kilobytes: the layout of
/// a proof, the fold circuit's preprocessed root, and both circuits' hashes.
#[derive(Clone, Debug)]
pub struct AuthorizationVerifier {
    hashes: TreeHashes,
    preprocessed_column_log_sizes: OrderedHashMap<PreProcessedColumnId, u32>,
    pcs_config: PcsConfig,
    fold_root: Blake2sHash,
}

impl AuthorizationVerifier {
    /// The verifier of `format`'s proofs, from the format's config and its pinned circuit
    /// keys. It builds no circuit, so it costs nothing to make.
    pub fn of_format(format: ProofFormat) -> Self {
        Self::new(&format.config(), &format.circuit_keys())
            .expect("every format's leaf verifies at least one signature")
    }

    /// A verifier of the proofs of the tree of `config`, whose circuits have `keys`. The keys
    /// are the caller's word: with keys that are not those of `config`'s circuits it accepts
    /// no proof of them. A prover, which builds the circuits, gives the keys it computed; a
    /// node uses [`Self::of_format`].
    ///
    /// # Errors
    ///
    /// [`NoLeafSignaturesError`] if `config.leaf_signatures` is zero.
    pub fn new(
        config: &AuthorizationProofConfig,
        keys: &CircuitKeys,
    ) -> Result<Self, NoLeafSignaturesError> {
        if config.leaf_signatures == 0 {
            return Err(NoLeafSignaturesError);
        }
        let (preprocessed_column_log_sizes, pcs_config) =
            layout_and_pcs_config(&config.target_sizes, config.fri_config);
        Ok(Self {
            hashes: TreeHashes {
                leaf_signatures: config.leaf_signatures,
                leaf_circuit_hash: keys.leaf_circuit_hash,
                fold_circuit_hash: keys.fold_circuit_hash,
            },
            preprocessed_column_log_sizes,
            pcs_config,
            fold_root: Blake2sHash(keys.fold_root),
        })
    }

    /// Accepts `proof_bytes` only if it proves of every one of `entries` that a key with its
    /// key hash signed its transaction: it must be a proof of the fold circuit whose public
    /// output is the root output of the tree over `entries`, in this order (see the
    /// `authorization_tree` module).
    ///
    /// # Errors
    ///
    /// [`VerifyError::Empty`] if `entries` is empty; [`VerifyError::Malformed`] if
    /// `proof_bytes` is over [`MAX_AUTHORIZATION_PROOF_BYTES`], checked before any parsing, or
    /// not exactly one proof in the tree's layout; [`VerifyError::Rejected`] if
    /// the circuit verifier rejects it, which includes a proof of another list.
    pub fn verify(
        &self,
        proof_bytes: &[u8],
        entries: &[AuthorizationEntry],
    ) -> Result<(), VerifyError> {
        let output = self.list_output(entries).ok_or(VerifyError::Empty)?;
        self.verify_output(proof_bytes, &output)
    }

    /// The public output of the proof of `entries`, in this order: what
    /// [`Self::verify`] checks a proof against. `None` for an empty list, which has no proof.
    pub fn list_output(&self, entries: &[AuthorizationEntry]) -> Option<Digest> {
        (!entries.is_empty()).then(|| root_output(entries, &self.hashes))
    }

    /// The public output of the proof that combines two proofs, in this order, whose outputs
    /// are `left` and `right` (the prover's `combine`). Each is the output of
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
    /// output ([`Self::combined_output`], [`Self::chain_output`]) it attests every entry of
    /// every list the output was computed from.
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
        let proof_config =
            circuit_verifier_proof_config(&self.preprocessed_column_log_sizes, &self.pcs_config);
        let mut remaining = proof_bytes;
        let proof = deserialize_proof_with_config(&mut remaining, &proof_config)
            .map_err(|_| VerifyError::Malformed)?;
        if !remaining.is_empty() {
            return Err(VerifyError::Malformed);
        }
        verify_circuit(
            CircuitConfig {
                config: self.pcs_config,
                preprocessed_column_log_sizes: self.preprocessed_column_log_sizes.clone(),
            },
            HashValue::from(self.fold_root),
            proof,
            CircuitPublicData {
                output_digest: HashValue::from(Blake2sHash(*output.as_bytes())),
            },
        )
        .map(|_verified_circuit| ())
        .map_err(|_| VerifyError::Rejected)
    }
}

#[cfg(test)]
#[path = "authorization_verifier_test.rs"]
mod authorization_verifier_test;
