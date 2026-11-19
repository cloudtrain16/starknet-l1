//! Proving that a list of transactions is authorized: a leaf proof per `leaf_signatures`
//! transactions, folded two by two into one root proof (see the `authorization_tree` module),
//! all at once or as the transactions arrive.

use core::fmt;

use circuit_prover::prover::{BaseColumnPool, SimdBackend};
use ledger_core::{AuthorizationError, SignatureScheme, Transaction};

use crate::authorization_circuit::{AuthorizationWitness, leaf_with_witness};
use crate::authorization_tree::TreeBuilder;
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
        let mut proof = self.start();
        for transaction in transactions {
            proof.push_checked(transaction)?;
        }
        proof.finish()
    }

    /// A proof to which transactions are pushed as they arrive. Each leaf is proven, and folded
    /// in, as soon as its transactions are pushed, so [`ProofInProgress::finish`] has only the
    /// last leaf and the folds of the trailing subtrees left to prove.
    pub fn start(&self) -> ProofInProgress<'_> {
        ProofInProgress {
            prover: self,
            leaf_witnesses: Vec::with_capacity(self.circuits.config.leaf_signatures),
            tree: TreeBuilder::new(),
            num_transactions: 0,
            failed: false,
        }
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

/// The proof of a list of transactions pushed one by one: [`AuthorizationProver::prove`] of the
/// same transactions in the same order gives the same proof.
///
/// It holds the witnesses of the leaf being filled and at most ⌊log2(leaves)⌋ + 1 finished
/// proofs, not the transactions.
pub struct ProofInProgress<'prover> {
    prover: &'prover AuthorizationProver,
    /// The witnesses of the leaf not proven yet, fewer than `leaf_signatures`.
    leaf_witnesses: Vec<AuthorizationWitness>,
    tree: TreeBuilder<ProvenNode>,
    num_transactions: usize,
    /// A leaf or a fold failed, so the tree lost a node: every later call fails.
    failed: bool,
}

impl ProofInProgress<'_> {
    /// Adds `transaction` after those pushed before. Its authorization is verified natively
    /// first; when it completes a leaf, the leaf and the folds it completes are proven before
    /// this returns.
    ///
    /// # Errors
    ///
    /// [`ProveError::UnsupportedScheme`] or [`ProveError::Unauthorized`], with `tx_index` the
    /// transaction's position in the list, if the circuit cannot prove its authorization: it
    /// is not added, and the proof can go on without it, as the proof of a list without it. A
    /// caller that must prove a given list, such as the transactions of a range of blocks,
    /// cannot use it then: the prover node's worker ends the range instead.
    /// [`ProveError::ProvingFailed`] if a circuit does not hold or the backend fails, now or on
    /// an earlier call: the proof is lost.
    pub fn push(&mut self, transaction: &Transaction) -> Result<(), ProveError> {
        if self.failed {
            return Err(ProveError::ProvingFailed);
        }
        check_authorization(self.num_transactions, transaction)?;
        self.push_checked(transaction)
    }

    /// Transactions pushed so far.
    pub const fn num_transactions(&self) -> usize {
        self.num_transactions
    }

    /// The root proof's bytes over every transaction pushed. The last leaf, if not full, is
    /// filled by repeating the last transaction, as [`AuthorizationProver::prove`] does.
    ///
    /// # Errors
    ///
    /// [`ProveError::Empty`] if nothing was pushed; [`ProveError::ProvingFailed`] if a circuit
    /// does not hold or the backend fails, now or on an earlier call.
    pub fn finish(mut self) -> Result<Vec<u8>, ProveError> {
        if self.failed {
            return Err(ProveError::ProvingFailed);
        }
        if self.num_transactions == 0 {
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

    /// [`Self::push`] of a transaction whose authorization was verified natively.
    fn push_checked(&mut self, transaction: &Transaction) -> Result<(), ProveError> {
        self.leaf_witnesses
            .push(AuthorizationWitness::of(transaction));
        self.num_transactions += 1;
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
        check_authorization(tx_index, transaction)?;
    }
    Ok(())
}

/// Checks natively what the leaf circuit proves of `transaction`, at `tx_index` in its list.
///
/// # Errors
///
/// [`ProveError::UnsupportedScheme`] if it is not signed with SLH-BLAKE2s-128s;
/// [`ProveError::Unauthorized`] if its authorization does not authorize it.
fn check_authorization(tx_index: usize, transaction: &Transaction) -> Result<(), ProveError> {
    let scheme = transaction.authorization.scheme();
    if scheme != SignatureScheme::SlhBlake2s128s {
        return Err(ProveError::UnsupportedScheme { tx_index, scheme });
    }
    transaction
        .authorization
        .verify_tx(&transaction.body.sender, &transaction.body.tx_hash())
        .map_err(|error| ProveError::Unauthorized { tx_index, error })
}

#[cfg(test)]
#[path = "authorization_prover_test.rs"]
mod authorization_prover_test;
