//! The two circuits of an authorization proof tree, built once per config: the leaf, which
//! verifies `leaf_signatures` signatures, and the fold, which verifies two proofs of either. Both
//! are padded to the config's target sizes, and must then have the one preprocessed layout the
//! fold expects of its children; this is the proving repo's homogeneous recursion (its
//! `CanonicalCircuit`).
//!
//! A prover commits to both once ([`TreeCircuits::commit`]): every proof of a circuit opens the
//! same commitment to its preprocessed trace, so no proof makes it again.

use core::fmt;

use circuit_common::finalize::{ComponentSizes, raw_component_sizes};
use circuit_common::preprocessed::{PreprocessedCircuit, layout_and_pcs_config};
use circuit_multiverifier::verify::{SharedConfig, shared_config};
use circuit_prover::prover::{BaseColumnPool, SimdBackend};
use circuits::context::FinalizedContext;
use circuits::ivalue::NoValue;
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use starknet_pq_proof_verifier::authorization_tree::TreeHashes;
use starknet_pq_proof_verifier::{AuthorizationProofConfig, CircuitKeys};
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::authorization_circuit::leaf_shape;
use crate::stwo_backend::{
    CommittedCircuit, commit_circuit, fold_shape, pad_and_preprocess, precompute_twiddles,
};

/// One of the tree's two circuits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeCircuit {
    Leaf,
    Fold,
}

/// Why a config cannot build a tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    /// `leaf_signatures` is zero.
    NoLeafSignatures,
    /// `circuit` needs `rows` rows of `component` before padding, over the target's `target`.
    CircuitExceedsTarget {
        circuit: TreeCircuit,
        component: &'static str,
        rows: usize,
        target: usize,
    },
    /// Padded to the target, `circuit` does not have the layout the fold expects of its children.
    LayoutMismatch { circuit: TreeCircuit },
}

impl fmt::Display for SetupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLeafSignatures => {
                write!(formatter, "a leaf must verify at least one signature")
            }
            Self::CircuitExceedsTarget {
                circuit,
                component,
                rows,
                target,
            } => write!(
                formatter,
                "the {circuit:?} circuit needs {rows} {component} rows, over the target's {target}"
            ),
            Self::LayoutMismatch { circuit } => write!(
                formatter,
                "padded to the target, the {circuit:?} circuit does not have the shared layout"
            ),
        }
    }
}

impl std::error::Error for SetupError {}

/// Both circuits of a tree, padded and preprocessed, not yet committed to.
pub(crate) struct TreeCircuits {
    pub config: AuthorizationProofConfig,
    /// The layout and commitment config of every proof of the tree, as the fold verifies them.
    pub shared_config: SharedConfig,
    pub leaf: PreprocessedCircuit,
    pub fold: PreprocessedCircuit,
}

impl TreeCircuits {
    /// Builds and checks both circuits of `config`'s tree.
    ///
    /// # Errors
    ///
    /// [`SetupError::NoLeafSignatures`] if `config.leaf_signatures` is zero;
    /// [`SetupError::CircuitExceedsTarget`] for the first component of the leaf, then of the fold,
    /// that does not fit `config.target_sizes`; [`SetupError::LayoutMismatch`] if a circuit
    /// padded to the target does not have the layout the target prescribes.
    pub(crate) fn build(config: &AuthorizationProofConfig) -> Result<Self, SetupError> {
        if config.leaf_signatures == 0 {
            return Err(SetupError::NoLeafSignatures);
        }
        let (layout, pcs_config) = layout_and_pcs_config(&config.target_sizes, config.fri_config);
        let shared_config = shared_config(layout, pcs_config);
        let leaf = padded(
            TreeCircuit::Leaf,
            leaf_shape(config.leaf_signatures),
            config,
            &shared_config,
        )?;
        let fold = padded(
            TreeCircuit::Fold,
            fold_shape(&shared_config),
            config,
            &shared_config,
        )?;
        Ok(Self {
            config: config.clone(),
            shared_config,
            leaf,
            fold,
        })
    }

    /// Commits to both circuits' preprocessed traces, the costly part of setup: what a prover
    /// proves against. The twiddles are computed here too. Both are made once, and every proof
    /// borrows them.
    pub(crate) fn commit(self, base_column_pool: &BaseColumnPool<SimdBackend>) -> CommittedTree {
        let pcs_config = &self.shared_config.pcs_config;
        // Both circuits have the shared layout (`padded`), so one trace size.
        let twiddles = precompute_twiddles(self.leaf.trace_log_size(), pcs_config);
        let leaf = commit_circuit(self.leaf, &twiddles, base_column_pool, pcs_config);
        let fold = commit_circuit(self.fold, &twiddles, base_column_pool, pcs_config);
        CommittedTree {
            config: self.config,
            shared_config: self.shared_config,
            twiddles,
            leaf,
            fold,
        }
    }
}

/// Both circuits of a tree with the commitments to their preprocessed traces, and the twiddles
/// of their one trace size: everything about proving a node that does not depend on what the
/// node proves. Under [`AuthorizationProofConfig::STANDARD`] the two commitments are about
/// 2.8 GB, kept as long as the prover.
pub(crate) struct CommittedTree {
    pub config: AuthorizationProofConfig,
    /// The layout and commitment config of every proof of the tree, as the fold verifies them.
    pub shared_config: SharedConfig,
    pub twiddles: TwiddleTree<SimdBackend>,
    pub leaf: CommittedCircuit,
    pub fold: CommittedCircuit,
}

impl CommittedTree {
    /// What proving and verifying need of the circuits: their hashes, the fold's root, and the
    /// layout.
    pub(crate) fn keys(&self) -> TreeKeys {
        TreeKeys {
            hashes: TreeHashes {
                leaf_signatures: self.config.leaf_signatures,
                leaf_circuit_hash: self.leaf.circuit_hash.0,
                fold_circuit_hash: self.fold.circuit_hash.0,
            },
            preprocessed_column_log_sizes: self.shared_config.preprocessed_column_log_sizes.clone(),
            pcs_config: self.shared_config.pcs_config,
            fold_root: self.fold.preprocessed_root,
        }
    }
}

/// What the prover and the verifier keep of a tree's circuits: a few kilobytes.
pub(crate) struct TreeKeys {
    pub hashes: TreeHashes,
    pub preprocessed_column_log_sizes: OrderedHashMap<PreProcessedColumnId, u32>,
    pub pcs_config: PcsConfig,
    pub fold_root: Blake2sHash,
}

impl TreeKeys {
    /// The part of the keys a verifier needs.
    pub(crate) const fn circuit_keys(&self) -> CircuitKeys {
        CircuitKeys {
            leaf_circuit_hash: self.hashes.leaf_circuit_hash,
            fold_circuit_hash: self.hashes.fold_circuit_hash,
            fold_root: self.fold_root.0,
        }
    }
}

/// The keys of the two circuits of `config`'s tree, from building both and committing to their
/// preprocessed traces, which takes seconds: what a verifier of `config`'s proofs is made
/// with, and what a node pins per format.
///
/// # Errors
///
/// The [`SetupError`] of a config whose circuits do not fit its target.
pub fn circuit_keys(config: &AuthorizationProofConfig) -> Result<CircuitKeys, SetupError> {
    let TreeCircuits {
        shared_config,
        leaf,
        fold,
        ..
    } = TreeCircuits::build(config)?;
    let pcs_config = &shared_config.pcs_config;
    let base_column_pool = BaseColumnPool::new();
    let twiddles = precompute_twiddles(leaf.trace_log_size(), pcs_config);
    // One commitment at a time: only the hashes are kept, so the leaf's is dropped before the
    // fold's is made.
    let leaf_circuit_hash = commit_circuit(leaf, &twiddles, &base_column_pool, pcs_config)
        .circuit_hash
        .0;
    let fold = commit_circuit(fold, &twiddles, &base_column_pool, pcs_config);
    Ok(CircuitKeys {
        leaf_circuit_hash,
        fold_circuit_hash: fold.circuit_hash.0,
        fold_root: fold.preprocessed_root.0,
    })
}

/// `context` padded to the target and preprocessed, once it is checked to fit the target and to
/// have the shared layout after padding.
fn padded(
    circuit: TreeCircuit,
    context: FinalizedContext<NoValue>,
    config: &AuthorizationProofConfig,
    shared_config: &SharedConfig,
) -> Result<PreprocessedCircuit, SetupError> {
    check_fits(
        circuit,
        &raw_component_sizes(&context),
        &config.target_sizes,
    )?;
    let preprocessed = pad_and_preprocess(context, &config.target_sizes);
    if preprocessed.preprocessed_trace.log_sizes() != shared_config.preprocessed_column_log_sizes {
        return Err(SetupError::LayoutMismatch { circuit });
    }
    Ok(preprocessed)
}

/// Checks every component of `rows` against `target_sizes`, in the order padding visits them.
fn check_fits(
    circuit: TreeCircuit,
    rows: &ComponentSizes,
    target_sizes: &ComponentSizes,
) -> Result<(), SetupError> {
    let components = [
        ("eq", rows.eq, target_sizes.eq),
        ("qm31_ops", rows.qm31_ops, target_sizes.qm31_ops),
        ("triple_xor", rows.triple_xor, target_sizes.triple_xor),
        ("m31_to_u32", rows.m31_to_u32, target_sizes.m31_to_u32),
        ("blake_g_gate", rows.blake_g_gate, target_sizes.blake_g_gate),
    ];
    match components
        .into_iter()
        .find(|(_, component_rows, target)| component_rows > target)
    {
        Some((component, rows, target)) => Err(SetupError::CircuitExceedsTarget {
            circuit,
            component,
            rows,
            target,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
#[path = "tree_circuits_test.rs"]
mod tree_circuits_test;
