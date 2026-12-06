//! The tree's shape, and the root output's exact preimages.

use std::cell::{Cell, RefCell};

use blake2::{Blake2s256, Digest as _};
use ledger_core::{Digest, KeyHash, TxHash};

use crate::authorization_tree::{
    NodeOutput, TreeBuilder, TreeHashes, fold_output, leaves, reduce, root_output,
};
use starknet_pq_p2p::authorization_proof::{AuthorizationEntry, authorization_list_hash};

#[test]
fn test_leaves_cut_in_order_and_fill_the_last_with_the_last_item() {
    let items = [1, 2, 3, 4, 5];
    assert_eq!(
        owned_leaves(&items, 1),
        vec![vec![1], vec![2], vec![3], vec![4], vec![5]]
    );
    assert_eq!(
        owned_leaves(&items, 2),
        vec![vec![1, 2], vec![3, 4], vec![5, 5]]
    );
    assert_eq!(owned_leaves(&items, 3), vec![vec![1, 2, 3], vec![4, 5, 5]]);
    assert_eq!(owned_leaves(&items, 5), vec![vec![1, 2, 3, 4, 5]]);
    assert_eq!(owned_leaves(&items, 7), vec![vec![1, 2, 3, 4, 5, 5, 5]]);
    assert_eq!(owned_leaves(&[], 3), Vec::<Vec<u8>>::new());
}

#[test]
fn test_layers_fold_adjacent_pairs_and_carry_a_last_node_up() {
    let shapes: Vec<String> = (1..=8).map(tree_shape).collect();
    assert_eq!(
        shapes,
        [
            "(0,0)",
            "(0,1)",
            "((0,1),2)",
            "((0,1),(2,3))",
            "(((0,1),(2,3)),4)",
            "(((0,1),(2,3)),(4,5))",
            "(((0,1),(2,3)),((4,5),6))",
            "(((0,1),(2,3)),((4,5),(6,7)))",
        ]
    );
}

#[test]
fn test_streaming_builds_the_layered_tree() {
    // The proving repo's tree, built layer by layer, against `reduce`, which folds as leaves
    // arrive.
    for num_leaves in 1..=300 {
        assert_eq!(
            tree_shape(num_leaves),
            layered_tree_shape(num_leaves),
            "{num_leaves} leaves"
        );
    }
}

#[test]
fn test_each_fold_runs_as_soon_as_both_children_exist() {
    let events = RefCell::new(Vec::new());
    let leaves = (0..5).map(|leaf| {
        events.borrow_mut().push(format!("leaf {leaf}"));
        Ok::<_, ()>(leaf.to_string())
    });
    let root = reduce(leaves, |left, right| {
        let node = format!("({left},{right})");
        events.borrow_mut().push(format!("fold {node}"));
        Ok(node)
    });
    assert_eq!(root, Ok("(((0,1),(2,3)),4)".to_string()));
    assert_eq!(
        events.into_inner(),
        [
            "leaf 0",
            "leaf 1",
            "fold (0,1)",
            "leaf 2",
            "leaf 3",
            "fold (2,3)",
            "fold ((0,1),(2,3))",
            "leaf 4",
            "fold (((0,1),(2,3)),4)",
        ]
    );
}

#[test]
fn test_a_builder_runs_on_each_push_the_folds_that_leaf_completes() {
    let folds = RefCell::new(Vec::new());
    let mut fold = |left: &String, right: &String| {
        let node = format!("({left},{right})");
        folds.borrow_mut().push(node.clone());
        Ok::<_, ()>(node)
    };
    let mut tree = TreeBuilder::new();
    let mut num_folds_after_each_push = Vec::new();
    for leaf in 0..5 {
        tree.push_leaf(leaf.to_string(), &mut fold)
            .expect("no fold fails");
        num_folds_after_each_push.push(folds.borrow().len());
    }
    assert_eq!(num_folds_after_each_push, [0, 1, 1, 3, 3]);
    let root = tree.finish(&mut fold);
    assert_eq!(root, Ok("(((0,1),(2,3)),4)".to_string()));
    assert_eq!(
        folds.into_inner(),
        ["(0,1)", "(2,3)", "((0,1),(2,3))", "(((0,1),(2,3)),4)"]
    );
}

#[test]
fn test_a_builder_builds_the_layered_tree() {
    for num_leaves in 1..=40 {
        let mut fold = |left: &String, right: &String| Ok::<_, ()>(format!("({left},{right})"));
        let mut tree = TreeBuilder::new();
        for leaf in 0..num_leaves {
            tree.push_leaf(leaf.to_string(), &mut fold)
                .expect("no fold fails");
        }
        assert_eq!(
            tree.finish(&mut fold),
            Ok(layered_tree_shape(num_leaves)),
            "{num_leaves} leaves"
        );
    }
}

#[test]
fn test_reduce_stops_at_the_first_failed_fold() {
    let mut num_folds = 0;
    let result = reduce((0..4).map(Ok), |left, right| {
        num_folds += 1;
        if *left == 2 {
            Err("fold failed")
        } else {
            Ok(left + right)
        }
    });
    assert_eq!(result, Err("fold failed"));
    assert_eq!(num_folds, 2);
}

#[test]
fn test_reduce_stops_at_the_first_failed_leaf_without_pulling_another() {
    let num_pulled = Cell::new(0);
    let leaves = (0..4).map(|leaf| {
        num_pulled.set(num_pulled.get() + 1);
        if leaf == 2 {
            Err("leaf failed")
        } else {
            Ok(leaf)
        }
    });
    let result = reduce(leaves, |left, right| Ok(left + right));
    assert_eq!(result, Err("leaf failed"));
    assert_eq!(num_pulled.get(), 3);
}

#[test]
fn test_fold_output_is_blake2s_of_each_childs_circuit_hash_then_output() {
    let left = node(1, 2);
    let right = node(3, 4);
    let preimage = [[1u8; 32], [2; 32], [3; 32], [4; 32]].concat();
    let expected: [u8; 32] = Blake2s256::digest(&preimage).into();
    assert_eq!(fold_output(&left, &right), expected);
}

#[test]
fn test_root_output_folds_leaf_list_hashes_under_the_circuit_hashes() {
    let hashes = TreeHashes {
        leaf_signatures: 2,
        leaf_circuit_hash: [0x1e; 32],
        fold_circuit_hash: [0xf0; 32],
    };
    let [a, b, c] = [1, 2, 3].map(entry);
    // Two leaves, [a, b] and [c, c], under one fold.
    let first_leaf = node(0x1e, 0);
    let first_leaf = NodeOutput {
        output: authorization_list_hash(&[a, b]).0,
        ..first_leaf
    };
    let second_leaf = NodeOutput {
        output: authorization_list_hash(&[c, c]).0,
        ..first_leaf
    };
    assert_eq!(
        root_output(&[a, b, c], &hashes),
        Digest(fold_output(&first_leaf, &second_leaf))
    );
    // A list that fills the last leaf with the same repeat has the same root.
    assert_eq!(
        root_output(&[a, b, c, c], &hashes),
        root_output(&[a, b, c], &hashes)
    );
    // A single leaf is folded with itself.
    let only_leaf = NodeOutput {
        output: authorization_list_hash(&[a, a]).0,
        ..first_leaf
    };
    assert_eq!(
        root_output(&[a], &hashes),
        Digest(fold_output(&only_leaf, &only_leaf))
    );
    // Three leaves of one entry: the third is carried up and folded with the first fold.
    let one_per_leaf = TreeHashes {
        leaf_signatures: 1,
        ..hashes
    };
    let leaf = |entry: AuthorizationEntry| NodeOutput {
        circuit_hash: [0x1e; 32],
        output: authorization_list_hash(&[entry]).0,
    };
    let first_fold = NodeOutput {
        circuit_hash: [0xf0; 32],
        output: fold_output(&leaf(a), &leaf(b)),
    };
    assert_eq!(
        root_output(&[a, b, c], &one_per_leaf),
        Digest(fold_output(&first_fold, &leaf(c)))
    );
}

/// The tree `reduce` builds over leaves `0..num_leaves`, written with each fold as
/// `(left,right)`.
fn tree_shape(num_leaves: usize) -> String {
    let leaf_names = (0..num_leaves).map(|leaf| Ok::<_, ()>(leaf.to_string()));
    match reduce(leaf_names, |left, right| Ok(format!("({left},{right})"))) {
        Ok(shape) => shape,
        Err(()) => unreachable!("neither a leaf nor a fold fails"),
    }
}

/// The proving repo's tree over leaves `0..num_leaves`, built layer by layer: adjacent nodes fold
/// two by two, a last node without a partner moves up, and a single leaf folds with itself.
fn layered_tree_shape(num_leaves: usize) -> String {
    let mut layer: Vec<String> = (0..num_leaves).map(|leaf| leaf.to_string()).collect();
    if layer.len() == 1 {
        return format!("({0},{0})", layer[0]);
    }
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| match pair {
                [left, right] => format!("({left},{right})"),
                [last] => last.clone(),
                _ => unreachable!("chunks of two"),
            })
            .collect();
    }
    layer.remove(0)
}

/// `leaves(items, leaf_size)` as owned values.
fn owned_leaves(items: &[u8], leaf_size: usize) -> Vec<Vec<u8>> {
    leaves(items, leaf_size)
        .map(|leaf| leaf.into_iter().copied().collect())
        .collect()
}

fn node(circuit_hash_byte: u8, output_byte: u8) -> NodeOutput {
    NodeOutput {
        circuit_hash: [circuit_hash_byte; 32],
        output: [output_byte; 32],
    }
}

fn entry(byte: u8) -> AuthorizationEntry {
    AuthorizationEntry {
        tx_id: TxHash(Digest([byte; 32])),
        key_hash: KeyHash(Digest([byte + 0x80; 32])),
    }
}
