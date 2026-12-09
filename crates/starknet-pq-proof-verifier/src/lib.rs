//! The verifier of Starknet L1 authorization proofs, for every node (design §8.8).
//!
//! A proof is made in the prover workspace, on the proving repo's nightly toolchain. Checking
//! one needs none of that: this crate builds on the stable toolchain, on the proving repo's
//! verifier crates alone, and builds no circuit. What it must know of a format's two circuits
//! is three hashes, pinned here per format; a test in the prover workspace builds the circuits
//! and checks that they still give them.
//!
//! - `proof_config`: [`AuthorizationProofConfig`], the parameters of a proof tree.
//! - `proof_format`: [`ProofFormat`], the formats by their tag, each with its config and its
//!   pinned [`CircuitKeys`].
//! - `authorization_tree`: the tree's shape and the output at its root, which a prover and a
//!   verifier must agree on.
//! - `authorization_verifier`: [`AuthorizationVerifier`].
//! - `format_verifier`: [`FormatVerifier`], the verifier of one format as the peer protocol
//!   asks for one.

pub mod authorization_tree;
mod authorization_verifier;
mod format_verifier;
mod proof_config;
mod proof_format;

pub use authorization_verifier::{
    AuthorizationVerifier, CircuitKeys, MAX_AUTHORIZATION_PROOF_BYTES, NoLeafSignaturesError,
    VerifyError,
};
pub use format_verifier::FormatVerifier;
pub use proof_config::AuthorizationProofConfig;
pub use proof_format::{INSECURE_TEST_PROOF_FORMAT, ProofFormat};
