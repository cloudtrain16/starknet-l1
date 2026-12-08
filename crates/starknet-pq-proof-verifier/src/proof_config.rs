//! What an authorization proof tree is built from. The prover and the verifier must use the same
//! config: it fixes both circuits of the tree, and with them every proof's layout.

use circuit_common::finalize::ComponentSizes;
use stwo::core::fri::FriConfig;

/// The parameters of an authorization proof tree.
///
/// Every circuit of the tree, the leaf and the fold, is padded to `target_sizes`, so every proof
/// has one layout and the fold verifies a leaf proof and a fold proof alike. Both circuits must
/// fit those sizes, which whoever builds them checks: the prover.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthorizationProofConfig {
    /// Signatures one leaf proof verifies, at least 1.
    pub leaf_signatures: usize,
    /// FRI config of every proof of the tree.
    pub fri_config: FriConfig,
    /// Rows of each component every circuit of the tree is padded to, each a power of two.
    pub target_sizes: ComponentSizes,
}

impl AuthorizationProofConfig {
    /// The config proofs are made and checked with.
    ///
    /// - FRI: 96 bits of security, from 27 bits of grinding plus 23 queries at a blowup factor of
    ///   8, the proving repo's config for its own recursive proofs. The higher the blowup, the
    ///   fewer the queries, so the smaller the proof and the circuit that verifies it.
    /// - Target: a 2^20-row trace. A signature is 338,480 BLAKE2s G-gate rows, so 3 fill 97% of
    ///   that component; the fold, which verifies two proofs at this FRI config, needs 772,320
    ///   of them. The fold's 558,503 rows of `qm31_ops` and 141,762 of `m31_to_u32` are what
    ///   those components' targets, 2^20 and 2^18, are sized for; the leaf needs fewer of
    ///   both. A larger target fits more signatures per leaf but pads every fold to it too:
    ///   the work per signature stays the same and the prover's memory doubles.
    pub const STANDARD: Self = Self {
        leaf_signatures: 3,
        fri_config: FriConfig {
            pow_bits: 27,
            log_blowup_factor: 3,
            log_last_layer_degree_bound: 0,
            n_queries: 23,
            fold_step: 4,
        },
        target_sizes: ComponentSizes {
            eq: 1 << 15,
            qm31_ops: 1 << 20,
            m31_to_u32: 1 << 18,
            triple_xor: 1 << 17,
            blake_g_gate: 1 << 20,
        },
    };
}
