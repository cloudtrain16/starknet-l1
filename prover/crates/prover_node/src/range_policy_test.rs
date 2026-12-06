use crate::range_policy::{MAX_RANGE_BLOCKS, MAX_RANGE_SIGNATURES, NextBlock, RangePolicy};

const POLICY: RangePolicy = RangePolicy {
    max_signatures: 10,
    max_blocks: 4,
    depth: 2,
};

#[test]
fn test_a_range_closes_at_the_block_that_reaches_n_signatures() {
    assert_eq!(POLICY.next_block(0, 0, 9), NextBlock::Add { close: false });
    assert_eq!(POLICY.next_block(1, 9, 1), NextBlock::Add { close: true });
    // A block that carries the range past N closes it with that block in it.
    assert_eq!(POLICY.next_block(1, 8, 5), NextBlock::Add { close: true });
}

#[test]
fn test_a_range_closes_at_its_kth_block_even_without_signatures() {
    assert_eq!(POLICY.next_block(2, 0, 0), NextBlock::Add { close: false });
    assert_eq!(POLICY.next_block(3, 0, 0), NextBlock::Add { close: true });
    assert_eq!(POLICY.next_block(3, 2, 1), NextBlock::Add { close: true });
}

#[test]
fn test_a_block_that_would_pass_the_signature_cap_starts_the_next_range() {
    let policy = RangePolicy {
        max_signatures: MAX_RANGE_SIGNATURES,
        max_blocks: MAX_RANGE_BLOCKS,
        depth: 0,
    };
    assert_eq!(
        policy.next_block(3, MAX_RANGE_SIGNATURES - 10, 11),
        NextBlock::CloseBefore
    );
    assert_eq!(
        policy.next_block(3, MAX_RANGE_SIGNATURES - 10, 10),
        NextBlock::Add { close: true }
    );
    // A block alone is always added to an empty range, here at the most a range holds.
    assert_eq!(
        policy.next_block(0, 0, MAX_RANGE_SIGNATURES),
        NextBlock::Add { close: true }
    );
}

#[test]
fn test_a_range_never_spans_more_blocks_than_the_cap() {
    let policy = RangePolicy {
        max_signatures: MAX_RANGE_SIGNATURES,
        max_blocks: MAX_RANGE_BLOCKS,
        depth: 0,
    };
    assert_eq!(
        policy.next_block(MAX_RANGE_BLOCKS - 1, 0, 0),
        NextBlock::Add { close: true }
    );
    // Only reachable with a range the caller kept open past K: it still never passes the cap.
    assert_eq!(
        policy.next_block(MAX_RANGE_BLOCKS, 0, 0),
        NextBlock::CloseBefore
    );
}

#[test]
fn test_the_default_policy_fits_the_caps() {
    let policy = RangePolicy::DEFAULT;
    assert!((1..=MAX_RANGE_SIGNATURES).contains(&policy.max_signatures));
    assert!((1..=MAX_RANGE_BLOCKS).contains(&policy.max_blocks));
}
