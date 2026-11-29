//! Authorization proofs on the stwo circuit prover, and the circuit gadgets they are built from.
//!
//! An authorization proof covers an ordered list of transactions, each named by its hash and its
//! sender. It attests that every one is authorized by its sender under the default definition:
//! an SLH-BLAKE2s-128s key that hashes to the sender signed the transaction hash. This is the
//! authorization half of the original design's settlement proof (§6.1), without the state root or
//! execution, and it is sound only while the default definition is the only one.
//!
//! The proof is recursive: a leaf proof verifies the signatures of a few transactions, and folds
//! verify two proofs each, up to one root proof. The root proof has the same size whatever the
//! number of transactions. The prover proves one leaf or fold at a time and folds each proof in
//! as soon as its partner exists, so besides the transactions it holds one circuit and at most
//! one finished proof per level of the tree. A verifier recomputes the root's output from the
//! list and checks the one root proof.
//!
//! Root proofs combine: the fold verifies two of them as it verifies any two nodes, so the
//! proofs of several lists become one proof of the same size, whose output a verifier
//! recomputes from the lists' outputs in the order they were combined.
//!
//! - `byte_wires`: byte, word and bit gadgets, and BLAKE2s hashing of bytes.
//! - `slh_circuit`: SLH-BLAKE2s-128s verification in the circuit.
//! - `authorization_list`: the statement, [`TxSender`] pairs, and the digest of a list of them.
//! - `authorization_circuit`: the leaf circuit.
//! - `authorization_tree`: the tree's shape and the output at its root.
//! - `proof_config`: [`AuthorizationProofConfig`], the parameters of a tree.
//! - `tree_circuits`: building and checking the leaf and fold circuits of a config.
//! - `authorization_prover`: [`AuthorizationProver`], and [`ProofInProgress`] for transactions
//!   that arrive over time.
//! - `authorization_verifier`: [`AuthorizationVerifier`].
//! - `stwo_backend`: the only module that calls the proving repo's prover, verifier and
//!   multiverifier.

mod authorization_circuit;
mod authorization_list;
mod authorization_prover;
mod authorization_tree;
mod authorization_verifier;
pub mod byte_wires;
mod proof_config;
pub mod slh_circuit;
mod stwo_backend;
mod tree_circuits;

pub use authorization_list::{
    AUTHORIZATION_LIST_TAG, TX_SENDER_BYTES, TxSender, authorization_list_hash,
};
pub use authorization_prover::{AuthorizationProver, CombinedSide, ProofInProgress, ProveError};
pub use authorization_verifier::{
    AuthorizationVerifier, MAX_AUTHORIZATION_PROOF_BYTES, VerifyError,
};
pub use proof_config::AuthorizationProofConfig;
pub use tree_circuits::{SetupError, TreeCircuit};
