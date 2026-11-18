//! Proving that a list of transactions is authorized: a leaf proof per `leaf_signatures`
//! transactions, folded two by two into one root proof (see the `authorization_tree` module).

use core::fmt;

use circuit_prover::prover::{BaseColumnPool, SimdBackend};
use ledger_core::{AuthorizationError, SignatureScheme, Transaction};

use crate::authorization_circuit::{AuthorizationWitness, leaf_with_witness};
use crate::authorization_tree::{leaves, reduce};
use crate::proof_config::AuthorizationProofConfig;
use crate::stwo_backend::{ProvenNode, fold_with_witness, prove_padded, serialize_proof};
use crate::tree_circuits::{SetupError, TreeCircuits, TreeKeys};

/// Why no authorization proof was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// The list is empty: there is nothing to prove.
    Empty,
    /// The transaction at `tx_index` is signed with a scheme the circuit does not verify.
    UnsupportedScheme {
        tx_index: usize,
        scheme: SignatureScheme,
    },
    /// The transaction at `tx_index` is not authorized by its sender, so the statement is false.
    Unauthorized {
        tx_index: usize,
        error: AuthorizationError,
    },
    /// A circuit did not hold, or the proving backend failed, on a true statement: a fault of
    /// this crate or of the backend.
    ProvingFailed,
}

impl fmt::Display for ProveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "no transactions to prove"),
            Self::UnsupportedScheme { tx_index, scheme } => write!(
                formatter,
                "transaction {tx_index} is signed with {}, which the circuit does not verify",
                scheme.name()
            ),
            Self::Unauthorized { tx_index, error } => write!(
                formatter,
                "transaction {tx_index} is not authorized: {error}"
            ),
            Self::ProvingFailed => write!(formatter, "the proving backend failed"),
        }
    }
}

impl std::error::Error for ProveError {}

/// Makes authorization proofs under one config. Holds both circuits' preprocessed traces, a few
/// hundred megabytes under [`AuthorizationProofConfig::STANDARD`].
pub struct AuthorizationProver {
    circuits: TreeCircuits,
    keys: TreeKeys,
    base_column_pool: BaseColumnPool<SimdBackend>,
}

impl AuthorizationProver {
    /// A prover for `config`'s tree. Builds and commits to both circuits, which takes seconds.
    ///
    /// # Errors
    ///
    /// The [`SetupError`] of a config whose circuits do not fit its target.
    pub fn new(config: &AuthorizationProofConfig) -> Result<Self, SetupError> {
        let circuits = TreeCircuits::build(config)?;
        let keys = circuits.keys();
        Ok(Self {
            circuits,
            keys,
            base_column_pool: BaseColumnPool::new(),
        })
    }

    /// Proves that every one of `transactions` is authorized by its sender under the default
    /// definition, and returns the root proof's bytes. Its public output is the root output of
    /// the tree over the transactions' `(tx_hash, sender)` pairs in this order; an
    /// [`crate::AuthorizationVerifier`] of the same config recomputes it.
    ///
    /// Each authorization is first verified natively, so a false statement is reported with the
    /// transaction it concerns rather than as a failed proof. Then the leaves are proven one by
    /// one, each folded in as soon as its partner exists: `⌈n / leaf_signatures⌉` leaf proofs
    /// and one fewer folds (one fold for a single leaf), each at the config's trace size. Beyond
    /// `transactions`, the prover holds one leaf's witnesses, the circuit being proven, and at
    /// most ⌊log2(leaves)⌋ + 1 finished proofs.
    ///
    /// # Errors
    ///
    /// [`ProveError::Empty`] for no transactions; [`ProveError::UnsupportedScheme`] for the first
    /// transaction not signed with SLH-BLAKE2s-128s; [`ProveError::Unauthorized`] for the first
    /// one its authorization does not authorize; [`ProveError::ProvingFailed`] if a circuit does
    /// not hold or the backend fails.
    pub fn prove(&self, transactions: &[Transaction]) -> Result<Vec<u8>, ProveError> {
        check_authorizations(transactions)?;
        // Each leaf's witnesses are built only when it is proven, and each proof is folded as
        // soon as its partner exists.
        let leaf_proofs = leaves(transactions, self.circuits.config.leaf_signatures).map(|leaf| {
            let witnesses: Vec<AuthorizationWitness> =
                leaf.into_iter().map(AuthorizationWitness::of).collect();
            self.prove_leaf(&witnesses)
        });
        let root = reduce(leaf_proofs, |left, right| self.prove_fold(left, right))?;
        Ok(serialize_proof(&root.proof))
    }

    fn prove_leaf(&self, witnesses: &[AuthorizationWitness]) -> Result<ProvenNode, ProveError> {
        // Every authorization verified natively, so the circuit holds; one that does not is a
        // fault of this crate.
        let context = leaf_with_witness(witnesses);
        if !context.is_circuit_valid() {
            return Err(ProveError::ProvingFailed);
        }
        prove_padded(
            context,
            &self.circuits.config.target_sizes,
            &self.circuits.leaf,
            self.keys.leaf_root,
            &self.base_column_pool,
            self.circuits.shared_config.pcs_config,
        )
        .map_err(|_| ProveError::ProvingFailed)
    }

    fn prove_fold(&self, left: &ProvenNode, right: &ProvenNode) -> Result<ProvenNode, ProveError> {
        // Both children are proofs this prover made, so the fold holds.
        let context = fold_with_witness(left, right, &self.circuits.shared_config);
        if !context.is_circuit_valid() {
            return Err(ProveError::ProvingFailed);
        }
        prove_padded(
            context,
            &self.circuits.config.target_sizes,
            &self.circuits.fold,
            self.keys.fold_root,
            &self.base_column_pool,
            self.circuits.shared_config.pcs_config,
        )
        .map_err(|_| ProveError::ProvingFailed)
    }
}

/// Checks natively what the leaf circuit proves of `transactions`, so a list the prover cannot
/// prove is refused before any circuit is built.
///
/// # Errors
///
/// [`ProveError::Empty`] for no transactions; [`ProveError::UnsupportedScheme`] for the first
/// transaction not signed with SLH-BLAKE2s-128s; [`ProveError::Unauthorized`] for the first one
/// its authorization does not authorize.
fn check_authorizations(transactions: &[Transaction]) -> Result<(), ProveError> {
    if transactions.is_empty() {
        return Err(ProveError::Empty);
    }
    for (tx_index, transaction) in transactions.iter().enumerate() {
        let scheme = transaction.authorization.scheme();
        if scheme != SignatureScheme::SlhBlake2s128s {
            return Err(ProveError::UnsupportedScheme { tx_index, scheme });
        }
        transaction
            .authorization
            .verify_tx(&transaction.body.sender, &transaction.body.tx_hash())
            .map_err(|error| ProveError::Unauthorized { tx_index, error })?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "authorization_prover_test.rs"]
mod authorization_prover_test;
