//! Building a config's two circuits: the standard config's fit one shared 2^20-row layout, and a
//! config whose circuits do not fit is refused with the component at fault.

use stwo::core::fri::FriConfig;

use starknet_pq_proof_verifier::{AuthorizationProofConfig, ProofFormat};

use crate::tree_circuits::{SetupError, TreeCircuit, TreeCircuits, circuit_keys};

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

/// The keys a node pins for each format (design §8.8) are the keys of the circuits this
/// workspace builds from the format's config. A failure here means a circuit, a config or the
/// proving revision changed what the proofs are: pin the new keys only as a new format, or
/// where no network runs the old one.
#[test]
fn test_the_pinned_circuit_keys_are_those_of_the_circuits() {
    let mut differing = Vec::new();
    for format in ProofFormat::ALL {
        let built = circuit_keys(&format.config()).expect("the format's config fits");
        if format.circuit_keys() != built {
            differing.push(format!(
                "{format:?}: leaf_circuit_hash {}, fold_circuit_hash {}, fold_root {}",
                hex(&built.leaf_circuit_hash),
                hex(&built.fold_circuit_hash),
                hex(&built.fold_root),
            ));
        }
    }
    assert!(
        differing.is_empty(),
        "the circuits give other keys than the pinned ones:\n{}",
        differing.join("\n")
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
