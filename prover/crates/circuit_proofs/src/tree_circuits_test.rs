//! Building a config's two circuits: the standard config's fit one shared 2^20-row layout, and a
//! config whose circuits do not fit is refused with the component at fault.

use stwo::core::fri::FriConfig;

use crate::proof_config::AuthorizationProofConfig;
use crate::tree_circuits::{SetupError, TreeCircuit, TreeCircuits};

#[test]
fn test_standard_circuits_share_one_layout() {
    let circuits =
        TreeCircuits::build(&AuthorizationProofConfig::STANDARD).expect("the config fits");
    let layout = &circuits.shared_config.preprocessed_column_log_sizes;
    assert_eq!(&circuits.leaf.preprocessed_trace.log_sizes(), layout);
    assert_eq!(&circuits.fold.preprocessed_trace.log_sizes(), layout);
    assert_eq!(circuits.leaf.trace_log_size(), 20);
    assert_eq!(circuits.fold.trace_log_size(), 20);
    // The two circuits differ, so their hashes tell a leaf proof from a fold proof.
    assert!(circuits.leaf != circuits.fold);
    let keys = circuits.keys();
    assert_eq!(keys.hashes.leaf_signatures, 3);
    assert!(keys.hashes.leaf_circuit_hash != keys.hashes.fold_circuit_hash);
    assert!(keys.leaf_root != keys.fold_root);
}

#[test]
fn test_a_leaf_of_no_signatures_is_refused() {
    let config = AuthorizationProofConfig {
        leaf_signatures: 0,
        ..AuthorizationProofConfig::STANDARD
    };
    assert_eq!(
        TreeCircuits::build(&config).err(),
        Some(SetupError::NoLeafSignatures)
    );
}

#[test]
fn test_a_leaf_over_the_target_is_refused() {
    // Four signatures need 135,368 triple-XOR rows, over 2^17, before their 1,353,680 G-gate
    // rows overflow 2^20: components are checked in the order padding visits them.
    let config = AuthorizationProofConfig {
        leaf_signatures: 4,
        ..AuthorizationProofConfig::STANDARD
    };
    assert_eq!(
        TreeCircuits::build(&config).err(),
        Some(SetupError::CircuitExceedsTarget {
            circuit: TreeCircuit::Leaf,
            component: "triple_xor",
            rows: 135_368,
            target: 1 << 17,
        })
    );
}

#[test]
fn test_a_fold_over_the_target_is_refused() {
    // At a blowup factor of 2 a proof needs 70 queries, and verifying two such proofs does not
    // fit the target.
    let config = AuthorizationProofConfig {
        fri_config: FriConfig {
            pow_bits: 26,
            log_blowup_factor: 1,
            log_last_layer_degree_bound: 0,
            n_queries: 70,
            fold_step: 4,
        },
        ..AuthorizationProofConfig::STANDARD
    };
    assert_eq!(
        TreeCircuits::build(&config).err(),
        Some(SetupError::CircuitExceedsTarget {
            circuit: TreeCircuit::Fold,
            component: "eq",
            rows: 55_468,
            target: 1 << 15,
        })
    );
}
