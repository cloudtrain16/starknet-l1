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
        txs_asked_at: received,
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

#[test]
fn a_transaction_is_held_only_while_a_pending_block_lists_it() {
    use crate::transaction::test_support::transaction;

    let (shared, own) = (transaction(1, 0, 2, 2, 5), transaction(2, 0, 2, 3, 5));
    let unlisted = transaction(3, 0, 2, 1, 5);
    let mut pending = PendingBlocks::new();
    let (first, second) = (block_hash(1), block_hash(2));
    pending.insert(
        first,
        block(block_hash(0), &[shared.tx_hash(), own.tx_hash()], 10, 1),
        false,
    );
    pending.insert(
        second,
        block(block_hash(0), &[shared.tx_hash()], 11, 1),
        false,
    );

    assert!(!pending.hold(unlisted.clone()), "no pending block lists it");
    assert!(!pending.holds(unlisted.tx_hash()));
    assert!(pending.hold(shared.clone()));
    assert!(pending.hold(shared.clone()), "holding twice counts once");
    assert!(pending.hold(own.clone()));
    assert_eq!(pending.held(shared.tx_hash()), Some(&shared));
    assert_eq!(pending.held_bytes(), size_bytes(&shared) + size_bytes(&own));

    // The first block goes: `own` is released, `shared` stays held for the second.
    let removed = pending.remove(first).unwrap();
    assert_eq!(removed.block.tx_ids, vec![shared.tx_hash(), own.tx_hash()]);
    assert_eq!(removed.released, vec![HeldTx::Verified(own.clone())]);
    assert!(pending.holds(shared.tx_hash()));
    assert!(!pending.holds(own.tx_hash()));
    assert_eq!(pending.held_bytes(), size_bytes(&shared));

    // Taken by the tables: no longer held, and nothing left to release.
    assert_eq!(
        pending.unhold(shared.tx_hash()),
        Some(HeldTx::Verified(shared.clone()))
    );
    assert_eq!(pending.unhold(shared.tx_hash()), None);
    assert_eq!(pending.held_bytes(), 0);
    assert_eq!(pending.remove(second).unwrap().released, vec![]);
}

#[test]
fn a_body_held_on_a_proof_has_no_authorization_and_gives_way_to_a_verified_copy() {
    use crate::transaction::test_support::transaction;

    let (proven, verified) = (transaction(1, 0, 2, 2, 5), transaction(2, 0, 2, 3, 5));
    let after = block_hash(9);
    let mut pending = PendingBlocks::new();
    let listing = block_hash(1);
    pending.insert(
        listing,
        block(
            block_hash(0),
            &[proven.tx_hash(), verified.tx_hash()],
            10,
            1,
        ),
        false,
    );
    assert!(
        !pending.hold_proven(transaction(3, 0, 2, 1, 5).body, after),
        "no pending block lists it"
    );

    // Held as its body alone: it counts for the body's bytes, and is no transaction to serve.
    assert!(pending.hold_proven(proven.body.clone(), after));
    assert!(pending.holds(proven.tx_hash()));
    assert_eq!(pending.held(proven.tx_hash()), None);
    assert_eq!(pending.held_body(proven.tx_hash()), Some(&proven.body));
    assert_eq!(pending.held_proven_by(proven.tx_hash()), Some(after));
    assert_eq!(pending.held_bytes(), proven.body.encoded_len());

    // A verified copy held already stays when a proof names it.
    assert!(pending.hold(verified.clone()));
    assert!(pending.hold_proven(verified.body.clone(), after));
    assert_eq!(pending.held(verified.tx_hash()), Some(&verified));
    assert_eq!(pending.held_proven_by(verified.tx_hash()), None);

    // A verified copy replaces the body held on a proof, and the bytes follow.
    assert!(pending.hold(proven.clone()));
    assert_eq!(pending.held(proven.tx_hash()), Some(&proven));
    assert_eq!(pending.held_proven_by(proven.tx_hash()), None);
    assert_eq!(
        pending.held_bytes(),
        size_bytes(&proven) + size_bytes(&verified)
    );

    // Each is written as it is held (E3).
    assert!(pending.hold_proven(proven.body.clone(), after));
    assert_eq!(
        pending.unhold(verified.tx_hash()).map(HeldTx::into_write),
        Some(WriteOp::PutTx {
            transaction: verified
        })
    );
    let mut other = PendingBlocks::new();
    other.insert(
        listing,
        block(block_hash(0), &[proven.tx_hash()], 10, 1),
        false,
    );
    assert!(other.hold_proven(proven.body.clone(), after));
    assert_eq!(
        other.remove(listing).unwrap().released,
        vec![HeldTx::Proven {
            body: proven.body.clone(),
            after
        }]
    );
    assert_eq!(other.held_bytes(), 0);
    assert_eq!(
        HeldTx::Proven {
            body: proven.body.clone(),
            after
        }
        .into_write(),
        WriteOp::PutProvenBody {
            body: proven.body,
            after
        }
    );
}

#[test]
fn the_forget_order_is_deepest_first_then_first_received_then_hash() {
    let mut pending = PendingBlocks::new();
    assert_eq!(pending.forget_order(), vec![]);
    let stored = block_hash(0);
    // Two chains on stored parents: 1 <- 2 <- 4, and 3 alone. Depths 0, 1, 2 and 0.
    pending.insert(block_hash(1), block(stored, &[], 10, 1), false);
    pending.insert(block_hash(2), block(block_hash(1), &[], 30, 1), true);
    pending.insert(block_hash(4), block(block_hash(2), &[], 5, 1), true);
    let mut synced = block(stored, &[], 20, 2);
    synced.origin = BlockOrigin::Sync;
    pending.insert(block_hash(3), synced, false);
    // Equally deep and received together: the lowest hash first.
    pending.insert(block_hash(5), block(stored, &[], 20, 1), false);
    assert_eq!(
        pending.forget_order(),
        vec![
            block_hash(4),
            block_hash(2),
            block_hash(1),
            block_hash(3),
            block_hash(5),
        ]
    );
    // The bottom of the chain goes: the rest is one block shallower, so 2 now sorts by when it
    // was received among the blocks on stored parents.
    pending.remove(block_hash(1));
    assert_eq!(
        pending.forget_order(),
        vec![block_hash(4), block_hash(3), block_hash(5), block_hash(2)]
    );
}

#[test]
fn a_block_lists_held_bytes_alone_or_shared_but_not_when_nothing_of_it_is_held() {
    use crate::transaction::test_support::transaction;

    let (shared, own, unheld) = (
        transaction(1, 0, 2, 2, 5),
        transaction(2, 0, 2, 3, 5),
        transaction(3, 0, 2, 1, 5),
    );
    let mut pending = PendingBlocks::new();
    let (with_own, with_shared, empty) = (block_hash(1), block_hash(2), block_hash(3));
    pending.insert(
        with_own,
        block(block_hash(0), &[shared.tx_hash(), own.tx_hash()], 10, 1),
        false,
    );
    pending.insert(
        with_shared,
        block(block_hash(0), &[shared.tx_hash()], 11, 1),
        false,
    );
    pending.insert(
        empty,
        block(block_hash(0), &[unheld.tx_hash()], 12, 1),
        false,
    );
    assert!(pending.hold(shared.clone()));
    assert!(pending.hold(own.clone()));

    assert!(pending.lists_held(with_own));
    assert!(pending.lists_held(with_shared), "shared with another block");
    assert!(!pending.lists_held(empty), "nothing of it is held");
    assert!(!pending.lists_held(block_hash(9)), "not pending");
}
