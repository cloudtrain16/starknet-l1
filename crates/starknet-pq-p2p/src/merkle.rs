//! The batch-list commitment: a Merkle root over a block's ordered batch hashes (design §6.1).
//!
//! The tree is RFC 6962-shaped: leaves and inner nodes hash under different tags, and an
//! unpaired node is carried up unchanged instead of being duplicated, so no two lists share a
//! root. An empty list has its own constant root.

use crate::hash::{BatchHash, Digest, DomainTag, ledger_hash};

/// Domain tag of a leaf: `H(tag, batch_hash)`.
pub const LEAF_TAG: DomainTag = DomainTag::new("SNPQ/BATCH-LIST/LEAF/v0");
/// Domain tag of an inner node: `H(tag, left || right)`.
pub const NODE_TAG: DomainTag = DomainTag::new("SNPQ/BATCH-LIST/NODE/v0");
/// Domain tag of the root of an empty list: `H(tag)`.
pub const EMPTY_TAG: DomainTag = DomainTag::new("SNPQ/BATCH-LIST/EMPTY/v0");

/// The commitment to `batch_ids` in that order.
pub fn batch_list_root(batch_ids: &[BatchHash]) -> Digest {
    if batch_ids.is_empty() {
        return ledger_hash(EMPTY_TAG, &[]);
    }
    let mut level: Vec<Digest> = batch_ids
        .iter()
        .map(|id| ledger_hash(LEAF_TAG, &[id.as_bytes()]))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(match pair {
                [left, right] => ledger_hash(NODE_TAG, &[left.as_bytes(), right.as_bytes()]),
                [alone] => *alone,
                _ => unreachable!("chunks(2) yields one or two items"),
            });
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> BatchHash {
        BatchHash::from([byte; 32])
    }

    #[test]
    fn empty_list_has_a_constant_root_distinct_from_any_leaf() {
        assert_eq!(batch_list_root(&[]), ledger_hash(EMPTY_TAG, &[]));
        assert_ne!(batch_list_root(&[]), batch_list_root(&[id(0)]));
    }

    #[test]
    fn single_leaf_root_is_the_leaf_hash() {
        assert_eq!(
            batch_list_root(&[id(1)]),
            ledger_hash(LEAF_TAG, &[id(1).as_bytes()])
        );
    }

    #[test]
    fn three_leaves_carry_the_odd_leaf_up() {
        let leaf = |byte| ledger_hash(LEAF_TAG, &[id(byte).as_bytes()]);
        let node = |left: Digest, right: Digest| {
            ledger_hash(NODE_TAG, &[left.as_bytes(), right.as_bytes()])
        };
        let expected = node(node(leaf(1), leaf(2)), leaf(3));
        assert_eq!(batch_list_root(&[id(1), id(2), id(3)]), expected);
    }

    #[test]
    fn order_matters_and_duplicating_the_last_leaf_changes_the_root() {
        assert_ne!(
            batch_list_root(&[id(1), id(2)]),
            batch_list_root(&[id(2), id(1)])
        );
        assert_ne!(
            batch_list_root(&[id(1), id(2), id(3)]),
            batch_list_root(&[id(1), id(2), id(3), id(3)])
        );
    }

    #[test]
    fn leaf_and_node_tags_separate_domains() {
        // A node over two leaves must not equal a leaf whose id is the leaves' concatenation
        // prefix; checked by construction of distinct tags.
        assert_ne!(LEAF_TAG, NODE_TAG);
        assert_ne!(
            ledger_hash(LEAF_TAG, &[&[0; 32]]),
            ledger_hash(NODE_TAG, &[&[0; 32]])
        );
    }
}
