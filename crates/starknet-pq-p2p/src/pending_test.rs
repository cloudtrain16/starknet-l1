use super::*;
use crate::block::test_support::{header, seal};

fn block_hash(byte: u8) -> BlockHash {
    BlockHash::from([byte; 32])
}

fn tx_id(byte: u8) -> TxHash {
    TxHash::from([byte; 32])
}

fn block(parent: BlockHash, missing: &[TxHash], received: u64, peer: u64) -> PendingBlock {
    let header = header(parent, received);
    PendingBlock {
        header,
        seal: Box::new(seal(&header)),
        tx_ids: missing.to_vec(),
        height: Height(1),
        total_work: Work(1),
        missing: missing.iter().copied().collect(),
        announcers: vec![PeerId(peer)],
        first_received: received,
        origin: BlockOrigin::Announce,
        forwarded: false,
    }
}

#[test]
fn listed_transactions_are_tracked_until_the_last_block_listing_them_leaves() {
    let mut pending = PendingBlocks::new();
    let first = block_hash(1);
    let second = block_hash(2);
    let mut shared = block(block_hash(0), &[tx_id(1)], 10, 1);
    shared.tx_ids.push(tx_id(2));
    shared.missing.clear();
    pending.insert(first, shared, false);
    pending.insert(second, block(block_hash(0), &[tx_id(2)], 11, 1), false);
    assert!(pending.lists(tx_id(1)));
    assert!(pending.lists(tx_id(2)));
    assert!(!pending.lists(tx_id(3)));

    pending.remove(first);
    assert!(!pending.lists(tx_id(1)));
    assert!(pending.lists(tx_id(2)));
    pending.remove(second);
    assert!(!pending.lists(tx_id(2)));
    assert_eq!(pending.remove(second), None);
}

#[test]
fn tx_arrival_completes_blocks_that_miss_nothing_else() {
    let mut pending = PendingBlocks::new();
    let one_missing = block_hash(1);
    let two_missing = block_hash(2);
    pending.insert(one_missing, block(block_hash(0), &[tx_id(1)], 10, 1), false);
    pending.insert(
        two_missing,
        block(block_hash(0), &[tx_id(1), tx_id(2)], 11, 1),
        false,
    );
    assert_eq!(
        pending.waiting_on_tx(tx_id(1)),
        vec![one_missing, two_missing]
    );
    assert_eq!(pending.tx_arrived(tx_id(1)), vec![one_missing]);
    assert_eq!(pending.waiting_on_tx(tx_id(1)), vec![]);
    assert!(pending.get(one_missing).unwrap().missing.is_empty());
    assert_eq!(pending.tx_arrived(tx_id(2)), vec![two_missing]);
    assert_eq!(pending.tx_arrived(tx_id(9)), vec![]);
    assert_eq!(pending.len(), 2);
}

#[test]
fn remove_unregisters_every_wait() {
    let mut pending = PendingBlocks::new();
    let child = block_hash(2);
    pending.insert(child, block(block_hash(1), &[tx_id(1)], 10, 1), true);
    assert_eq!(
        pending.with_descendants(block_hash(1)),
        vec![block_hash(1), child]
    );
    assert!(pending.remove(child).is_some());
    assert!(pending.remove(child).is_none());
    assert_eq!(pending.tx_arrived(tx_id(1)), vec![]);
    assert_eq!(pending.take_children(block_hash(1)), vec![]);
    assert!(pending.is_empty());
}

#[test]
fn children_are_released_once() {
    let mut pending = PendingBlocks::new();
    let parent = block_hash(1);
    let child_a = block_hash(2);
    let child_b = block_hash(3);
    pending.insert(child_a, block(parent, &[], 10, 1), true);
    pending.insert(child_b, block(parent, &[], 10, 1), true);
    assert_eq!(pending.take_children(parent), vec![child_a, child_b]);
    assert_eq!(pending.take_children(parent), vec![]);
}

#[test]
fn descendants_are_listed_parents_first() {
    let mut pending = PendingBlocks::new();
    pending.insert(block_hash(1), block(block_hash(0), &[], 10, 1), false);
    pending.insert(block_hash(2), block(block_hash(1), &[], 10, 1), true);
    pending.insert(block_hash(3), block(block_hash(2), &[], 10, 1), true);
    pending.insert(block_hash(4), block(block_hash(1), &[], 10, 2), true);
    assert_eq!(
        pending.with_descendants(block_hash(1)),
        vec![block_hash(1), block_hash(2), block_hash(4), block_hash(3)]
    );
    assert_eq!(pending.with_descendants(block_hash(3)), vec![block_hash(3)]);
    assert_eq!(pending.count_from(PeerId(1)), 3);
    assert_eq!(pending.count_from(PeerId(2)), 1);
}

#[test]
fn the_count_per_first_announcer_follows_inserts_removes_and_later_announcers() {
    let mut pending = PendingBlocks::new();
    assert_eq!(pending.count_from(PeerId(1)), 0);
    pending.insert(block_hash(1), block(block_hash(0), &[], 10, 1), false);
    pending.insert(block_hash(2), block(block_hash(0), &[], 10, 1), false);
    pending.insert(block_hash(3), block(block_hash(0), &[], 10, 2), false);
    // A block already pending is not counted twice.
    pending.insert(block_hash(1), block(block_hash(0), &[], 99, 2), false);
    assert_eq!(pending.count_from(PeerId(1)), 2);
    assert_eq!(pending.count_from(PeerId(2)), 1);

    // A later announcer of a block is a source for it, and is not counted for it.
    pending
        .get_mut(block_hash(1))
        .unwrap()
        .announcers
        .push(PeerId(2));
    assert_eq!(pending.count_from(PeerId(1)), 2);
    assert_eq!(pending.count_from(PeerId(2)), 1);

    assert!(pending.remove(block_hash(1)).is_some());
    assert!(pending.remove(block_hash(1)).is_none());
    // Removing a block moves the count of its first announcer alone: peer 2 announced it
    // later, and still has the block it announced first.
    assert_eq!(pending.count_from(PeerId(2)), 1);
    assert_eq!(pending.count_from(PeerId(1)), 1);
    assert!(pending.remove(block_hash(2)).is_some());
    assert_eq!(pending.count_from(PeerId(1)), 0);
    assert!(pending.remove(block_hash(3)).is_some());
    assert_eq!(pending.count_from(PeerId(2)), 0);
    assert!(pending.is_empty());
    // A peer with no pending block left has no entry: the map does not grow with the peers
    // the node has ever had.
    assert!(pending.num_first_announced.is_empty());

    // Counted again from nothing.
    pending.insert(block_hash(4), block(block_hash(0), &[], 10, 1), false);
    assert_eq!(pending.count_from(PeerId(1)), 1);
}

#[test]
fn received_before_and_duplicate_insert() {
    let mut pending = PendingBlocks::new();
    pending.insert(block_hash(1), block(block_hash(0), &[], 10, 1), false);
    pending.insert(block_hash(2), block(block_hash(0), &[], 20, 1), false);
    pending.insert(block_hash(1), block(block_hash(0), &[], 99, 1), false);
    assert_eq!(pending.get(block_hash(1)).unwrap().first_received, 10);
    assert_eq!(pending.received_before(20), vec![block_hash(1)]);
    assert_eq!(
        pending.received_before(21),
        vec![block_hash(1), block_hash(2)]
    );
    assert_eq!(pending.iter().count(), 2);
    assert!(pending.get_mut(block_hash(2)).is_some());
}
