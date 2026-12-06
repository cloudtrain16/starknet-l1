//! The values of an authorization proof that the peer protocol fixes (design §8): the tag
//! that names a proof's format, and the most bytes a proof takes.
//!
//! The protocol crate does not know how a proof is made or checked. The prover workspace makes
//! proofs of these formats; the node's side of fast sync is not built yet.

/// Longest proof, in bytes. The standard format's proof is 173,300 bytes (design §8.1).
pub const MAX_AUTHORIZATION_PROOF_BYTES: usize = 256 * 1024;

/// The format tag of the standard proof (design §8.1): `AuthorizationProofConfig::STANDARD` of
/// the prover workspace.
pub const STANDARD_PROOF_FORMAT: u8 = 0;
