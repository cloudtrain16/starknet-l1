//! The proof formats a prover makes, by the one-byte tag a proof names its
//! format with (design §8.1).

use circuit_common::finalize::ComponentSizes;
use circuit_proofs::AuthorizationProofConfig;
use starknet_pq_p2p::authorization_proof::STANDARD_PROOF_FORMAT;
use stwo::core::fri::FriConfig;

/// The tag of [`ProofFormat::InsecureTest`].
pub const INSECURE_TEST_PROOF_FORMAT: u8 = 255;

/// A proof format: the parameters of the proofs a network uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofFormat {
    /// [`AuthorizationProofConfig::STANDARD`]: 96 bits of security, a 173,300-byte proof, about
    /// 13 GB to prove.
    Standard,
    /// One signature per leaf, a 2^19-row trace and 4 FRI queries with 10 bits of grinding: **no
    /// security at all**. The same circuits and tree, a prover in 3.4 GB at its peak and a
    /// verifier in 0.6 GB (measured on 2026-11-18), for tests and local runs on a laptop; never
    /// for a network that settles anything. It is no faster per signature than the standard
    /// format, and its proof is 33,056 bytes.
    InsecureTest,
}

impl ProofFormat {
    /// The tag proofs of this format carry.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Standard => STANDARD_PROOF_FORMAT,
            Self::InsecureTest => INSECURE_TEST_PROOF_FORMAT,
        }
    }

    /// The format a tag names; `None` for a tag this build does not know.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            STANDARD_PROOF_FORMAT => Some(Self::Standard),
            INSECURE_TEST_PROOF_FORMAT => Some(Self::InsecureTest),
            _ => None,
        }
    }

    /// The parameters proofs of this format are made and checked with.
    pub fn config(self) -> AuthorizationProofConfig {
        match self {
            Self::Standard => AuthorizationProofConfig::STANDARD,
            Self::InsecureTest => AuthorizationProofConfig {
                leaf_signatures: 1,
                fri_config: FriConfig {
                    pow_bits: 10,
                    log_blowup_factor: 1,
                    log_last_layer_degree_bound: 0,
                    n_queries: 4,
                    fold_step: 4,
                },
                target_sizes: ComponentSizes {
                    eq: 1 << 14,
                    qm31_ops: 1 << 18,
                    m31_to_u32: 1 << 15,
                    triple_xor: 1 << 17,
                    blake_g_gate: 1 << 19,
                },
            },
        }
    }
}

#[cfg(test)]
#[path = "proof_format_test.rs"]
mod proof_format_test;
