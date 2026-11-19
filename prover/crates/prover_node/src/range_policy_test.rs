use starknet_pq_p2p::authorization_proof::{
    MAX_AUTHORIZATION_PROOF_BLOCKS, MAX_AUTHORIZATION_PROOF_TXS,
};

use crate::range_policy::{NextBlock, RangePolicy};

const POLICY: RangePolicy = RangePolicy {
    max_txs: 10,
    max_blocks: 4,
    depth: 2,
};

#[test]
fn test_a_range_closes_at_the_block_that_reaches_n_transactions() {
    assert_eq!(POLICY.next_block(0, 0, 9), NextBlock::Add { close: false });
    assert_eq!(POLICY.next_block(1, 9, 1), NextBlock::Add { close: true });
    // A block that carries the range past N closes it with that block in it.
    assert_eq!(POLICY.next_block(1, 8, 5), NextBlock::Add { close: true });
}

#[test]
fn test_a_range_closes_at_its_kth_block_even_without_transactions() {
    assert_eq!(POLICY.next_block(2, 0, 0), NextBlock::Add { close: false });
    assert_eq!(POLICY.next_block(3, 0, 0), NextBlock::Add { close: true });
    assert_eq!(POLICY.next_block(3, 2, 1), NextBlock::Add { close: true });
}

#[test]
fn test_a_block_that_would_pass_the_transaction_cap_starts_the_next_range() {
    let policy = RangePolicy {
        max_txs: MAX_AUTHORIZATION_PROOF_TXS,
        max_blocks: MAX_AUTHORIZATION_PROOF_BLOCKS,
        depth: 0,
    };
    assert_eq!(
        policy.next_block(3, MAX_AUTHORIZATION_PROOF_TXS - 10, 11),
        NextBlock::CloseBefore
    );
    assert_eq!(
        policy.next_block(3, MAX_AUTHORIZATION_PROOF_TXS - 10, 10),
        NextBlock::Add { close: true }
    );
    // A block alone always fits, at the most transactions one block holds on the wire.
    assert_eq!(
        policy.next_block(0, 0, MAX_AUTHORIZATION_PROOF_TXS),
        NextBlock::Add { close: true }
    );
}

#[test]
fn test_a_range_never_spans_more_blocks_than_the_wire_cap() {
    let policy = RangePolicy {
        max_txs: MAX_AUTHORIZATION_PROOF_TXS,
        max_blocks: MAX_AUTHORIZATION_PROOF_BLOCKS,
        depth: 0,
    };
    assert_eq!(
        policy.next_block(MAX_AUTHORIZATION_PROOF_BLOCKS - 1, 0, 0),
        NextBlock::Add { close: true }
    );
    // Only reachable with a range the caller kept open past K: it still never passes the cap.
    assert_eq!(
        policy.next_block(MAX_AUTHORIZATION_PROOF_BLOCKS, 0, 0),
        NextBlock::CloseBefore
    );
}

#[test]
fn test_the_default_policy_fits_the_wire_caps() {
    let policy = RangePolicy::DEFAULT;
    assert!((1..=MAX_AUTHORIZATION_PROOF_TXS).contains(&policy.max_txs));
    assert!((1..=MAX_AUTHORIZATION_PROOF_BLOCKS).contains(&policy.max_blocks));
}
