//! The proof formats, by the one-byte tag a proof names its format with (design §8.1), each
//! with the config its proofs are made and checked with and the keys of its circuits.

use circuit_common::finalize::ComponentSizes;
use ledger_core::DIGEST_LEN;
use starknet_pq_p2p::authorization_proof::STANDARD_PROOF_FORMAT;
use stwo::core::fri::FriConfig;

use crate::authorization_verifier::CircuitKeys;
use crate::proof_config::AuthorizationProofConfig;

/// The tag of [`ProofFormat::InsecureTest`].
pub const INSECURE_TEST_PROOF_FORMAT: u8 = 255;

/// A proof format: the parameters of the proofs a network uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofFormat {
    /// [`AuthorizationProofConfig::STANDARD`]: 103.5 bits in the query phase of FRI, a
    /// 1,185,676-byte proof, about 29 GB to prove.
    Standard,
    /// One signature per leaf, a 2^19-row trace and 4 FRI queries with 10 bits of grinding: **no
    /// security at all**. The same circuits and tree, a prover in up to 3.8 GB at its peak (on
    /// lists of 1, 4 and 8 signatures, the prover holding both circuits' commitments), for tests
    /// and local runs on a laptop; never for a network that settles anything. Its proof is
    /// 33,056 bytes.
    InsecureTest,
}

impl ProofFormat {
    /// Every format this build knows.
    pub const ALL: [Self; 2] = [Self::Standard, Self::InsecureTest];

    /// The tag proofs of this format carry.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Standard => STANDARD_PROOF_FORMAT,
            Self::InsecureTest => INSECURE_TEST_PROOF_FORMAT,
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

    /// The keys of the two circuits of this format's tree, pinned: what the circuits built
    /// from [`Self::config`] give at the proving revision of the workspace's `Cargo.toml`. A
    /// test of the prover workspace builds the circuits and compares
    /// (`test_the_pinned_circuit_keys_are_those_of_the_circuits`); a change to a circuit, to a
    /// config or to the proving revision changes them, and is a new format unless no network
    /// runs the old one.
    pub const fn circuit_keys(self) -> CircuitKeys {
        match self {
            Self::Standard => CircuitKeys {
                leaf_circuit_hash: digest_of_hex(
                    b"95dc68871dac83f00fac09df8baf35f680f6ca164ba290a49ae0b11eeed154a8",
                ),
                fold_circuit_hash: digest_of_hex(
                    b"47dc059e580744a000d4177cdc313bb85f7832ae91938de2f385abda83b0e373",
                ),
                fold_root: digest_of_hex(
                    b"45ed9fbd98d286a67d1a08a5738b2ff97c9c115acc08879930264a1a4ea41b31",
                ),
            },
            Self::InsecureTest => CircuitKeys {
                leaf_circuit_hash: digest_of_hex(
                    b"c21865a758068824cc0d13a2f2a8c7f20c99d01bf5f079eb4ff252bf83c19acc",
                ),
                fold_circuit_hash: digest_of_hex(
                    b"cc9ea6760ef925ba707f7072602fcd57f915dbc1c8f452c12e4fd8f834f6c288",
                ),
                fold_root: digest_of_hex(
                    b"758f0f06b8b42698bcabb76b625f91079fcab8300ce7c1c955707d63bc0971b7",
                ),
            },
        }
    }
}

/// The 32 bytes that `hex` writes as 64 lowercase hexadecimal digits. For the constants of
/// this module, which are compared with other tools' output digit by digit.
///
/// # Panics
///
/// At compile time, if `hex` is not 64 digits of `0-9a-f`.
const fn digest_of_hex(hex: &[u8; 2 * DIGEST_LEN]) -> [u8; DIGEST_LEN] {
    const fn digit(character: u8) -> u8 {
        match character {
            b'0'..=b'9' => character - b'0',
            b'a'..=b'f' => character - b'a' + 10,
            _ => panic!("not a lowercase hexadecimal digit"),
        }
    }
    let mut bytes = [0; DIGEST_LEN];
    let mut index = 0;
    while index < DIGEST_LEN {
        bytes[index] = digit(hex[2 * index]) << 4 | digit(hex[2 * index + 1]);
        index += 1;
    }
    bytes
}

#[cfg(test)]
#[path = "proof_format_test.rs"]
mod proof_format_test;
