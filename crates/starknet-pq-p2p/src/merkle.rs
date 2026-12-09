//! The transaction-list commitment: a simple Merkle root over a block's ordered transaction
//! IDs (design §6.1).
//!
//! The hash function is a placeholder until the protocol's is decided. The tree is RFC
//! 6962-shaped: leaves and inner nodes hash under different tags, and an unpaired node is
//! carried up unchanged instead of being duplicated, so no two lists share a root. An empty
//! list has its own constant root.

use crate::hash::{Digest, DomainTag, TxHash, ledger_hash};

/// Domain tag of a leaf: `H(tag, tx_id)`.
pub const LEAF_TAG: DomainTag = DomainTag::new("SNPQ/TX-LIST/LEAF/v0");
/// Domain tag of an inner node: `H(tag, left || right)`.
pub const NODE_TAG: DomainTag = DomainTag::new("SNPQ/TX-LIST/NODE/v0");
/// Domain tag of the root of an empty list: `H(tag)`.
pub const EMPTY_TAG: DomainTag = DomainTag::new("SNPQ/TX-LIST/EMPTY/v0");

/// The three domain tags of one list's tree. Two lists under different tags never share a
/// root.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ListTags {
    /// Of a leaf: `H(tag, leaf bytes)`.
    pub(crate) leaf: DomainTag,
    /// Of an inner node: `H(tag, left || right)`.
    pub(crate) node: DomainTag,
    /// Of the root of an empty list: `H(tag)`.
    pub(crate) empty: DomainTag,
}

/// The tags of the transaction list's tree.
const TX_LIST_TAGS: ListTags = ListTags {
    leaf: LEAF_TAG,
    node: NODE_TAG,
    empty: EMPTY_TAG,
};

/// On which side of a node a path's sibling stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SiblingSide {
    Left,
    Right,
}

/// What a path holds for one node on the way from a leaf to the root: the node's other child,
/// and the side it stands on. A node carried up unpaired adds nothing to a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathSibling {
    pub side: SiblingSide,
    pub digest: Digest,
}

/// The root of the tree over `leaves`, the encoded leaves of a list in its order, under `tags`.
pub(crate) fn list_root<'a>(leaves: impl IntoIterator<Item = &'a [u8]>, tags: ListTags) -> Digest {
    let mut level: Vec<Digest> = leaves
        .into_iter()
        .map(|leaf| ledger_hash(tags.leaf, &[leaf]))
        .collect();
    if level.is_empty() {
        return ledger_hash(tags.empty, &[]);
    }
    while level.len() > 1 {
        level = next_level(&level, tags.node);
    }
    level[0]
}

/// The level above `level`: each pair of nodes hashed under `node_tag`, and an unpaired last
/// node carried up unchanged.
fn next_level(level: &[Digest], node_tag: DomainTag) -> Vec<Digest> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [left, right] => ledger_hash(node_tag, &[left.as_bytes(), right.as_bytes()]),
            [alone] => *alone,
            _ => unreachable!("chunks(2) yields one or two items"),
        })
        .collect()
}

/// The path from the leaf at `leaf_index` of `leaves` to the root of their tree under `tags`:
/// the sibling of each node on the way up, lowest first. `None` when the list has no leaf at
/// `leaf_index`.
pub(crate) fn list_path<'a>(
    leaves: impl IntoIterator<Item = &'a [u8]>,
    leaf_index: usize,
    tags: ListTags,
) -> Option<Vec<PathSibling>> {
    let mut level: Vec<Digest> = leaves
        .into_iter()
        .map(|leaf| ledger_hash(tags.leaf, &[leaf]))
        .collect();
    if leaf_index >= level.len() {
        return None;
    }
    let mut index = leaf_index;
    let mut path = Vec::new();
    while level.len() > 1 {
        // The node's sibling is the other node of its pair; the last node of a level of odd
        // length has none.
        let sibling_index = index ^ 1;
        if let Some(sibling) = level.get(sibling_index) {
            path.push(PathSibling {
                side: if sibling_index < index {
                    SiblingSide::Left
                } else {
                    SiblingSide::Right
                },
                digest: *sibling,
            });
        }
        level = next_level(&level, tags.node);
        index /= 2;
    }
    Some(path)
}

/// The root that `path` gives the encoded `leaf` under `tags`. A path proves that the leaf is
/// in the list whose root this is, and nothing about its position.
pub(crate) fn root_of_path(leaf: &[u8], path: &[PathSibling], tags: ListTags) -> Digest {
    path.iter()
        .fold(ledger_hash(tags.leaf, &[leaf]), |node, sibling| {
            let (left, right) = match sibling.side {
                SiblingSide::Left => (sibling.digest, node),
                SiblingSide::Right => (node, sibling.digest),
            };
            ledger_hash(tags.node, &[left.as_bytes(), right.as_bytes()])
        })
}

/// The commitment to `tx_ids` in that order.
pub fn tx_list_root(tx_ids: &[TxHash]) -> Digest {
    list_root(
        tx_ids.iter().map(|tx_id| tx_id.as_bytes().as_slice()),
        TX_LIST_TAGS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> TxHash {
        TxHash::from([byte; 32])
    }

    #[test]
    fn empty_list_has_a_constant_root_distinct_from_any_leaf() {
        assert_eq!(tx_list_root(&[]), ledger_hash(EMPTY_TAG, &[]));
        assert_ne!(tx_list_root(&[]), tx_list_root(&[id(0)]));
    }

    #[test]
    fn single_leaf_root_is_the_leaf_hash() {
        assert_eq!(
            tx_list_root(&[id(1)]),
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
        assert_eq!(tx_list_root(&[id(1), id(2), id(3)]), expected);
    }

    #[test]
    fn order_matters_and_duplicating_the_last_leaf_changes_the_root() {
        assert_ne!(tx_list_root(&[id(1), id(2)]), tx_list_root(&[id(2), id(1)]));
        assert_ne!(
            tx_list_root(&[id(1), id(2), id(3)]),
            tx_list_root(&[id(1), id(2), id(3), id(3)])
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
