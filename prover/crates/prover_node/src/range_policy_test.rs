use starknet_pq_p2p::proven_ranges_reply::MAX_RECORDS_PER_REPLY;

use crate::range_policy::{
    MAX_RANGE_BLOCKS, MAX_RANGE_SIGNATURES, NextBlock, RangePolicy, RecordsRoom, records_room,
};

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
fn test_a_range_with_a_signature_closes_at_its_kth_block() {
    assert_eq!(POLICY.next_block(2, 1, 0), NextBlock::Add { close: false });
    assert_eq!(POLICY.next_block(3, 1, 0), NextBlock::Add { close: true });
    assert_eq!(POLICY.next_block(3, 2, 1), NextBlock::Add { close: true });
    // The Kth block brings the range's first signature.
    assert_eq!(POLICY.next_block(3, 0, 1), NextBlock::Add { close: true });
}

#[test]
fn test_a_range_without_a_signature_stays_open_however_many_blocks_it_spans() {
    for num_blocks in [0, 3, 4, MAX_RANGE_BLOCKS, 1_000_000] {
        assert_eq!(
            POLICY.next_block(num_blocks, 0, 0),
            NextBlock::Add { close: false },
            "after {num_blocks} blocks"
        );
    }
    // Past K, the first block with a signature closes it, that block included.
    assert_eq!(
        POLICY.next_block(1_000_000, 0, 1),
        NextBlock::Add { close: true }
    );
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
fn test_the_default_policy_fits_the_caps() {
    let policy = RangePolicy::DEFAULT;
    assert!((1..=MAX_RANGE_SIGNATURES).contains(&policy.max_signatures));
    assert!((1..=MAX_RANGE_BLOCKS).contains(&policy.max_blocks));
}

#[test]
fn test_a_range_takes_a_block_only_while_its_records_fit_one_listing() {
    // Up to the number of records a listing holds, and not one more.
    assert_eq!(
        records_room(MAX_RECORDS_PER_REPLY - 10, 5, 10),
        RecordsRoom::Fits
    );
    assert_eq!(records_room(0, 0, MAX_RECORDS_PER_REPLY), RecordsRoom::Fits);
    // Past it, a range that holds a signature closes without the block.
    assert_eq!(
        records_room(MAX_RECORDS_PER_REPLY - 10, 5, 11),
        RecordsRoom::CloseBefore
    );
    assert_eq!(
        records_room(MAX_RECORDS_PER_REPLY, 1, 1),
        RecordsRoom::CloseBefore
    );
    // One with no signature cannot close, so nothing can list it.
    assert_eq!(
        records_room(MAX_RECORDS_PER_REPLY - 10, 0, 11),
        RecordsRoom::CannotBeListed
    );
}
