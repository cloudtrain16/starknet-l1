//! How deep a range is before the chain proof takes it (design §8.7).

use starknet_pq_p2p::units::Height;

use super::deepest_height_to_combine;

#[test]
fn a_range_is_combined_once_depth_blocks_are_above_its_last_block() {
    // The default: with the tip at 250, ranges that end at 150 or below.
    assert_eq!(
        deepest_height_to_combine(Height(250), 100),
        Some(Height(150))
    );
    assert_eq!(deepest_height_to_combine(Height(100), 100), Some(Height(0)));
    // A chain shorter than the depth has nothing deep enough.
    assert_eq!(deepest_height_to_combine(Height(99), 100), None);
    assert_eq!(deepest_height_to_combine(Height(0), 1), None);
    // No depth: everything up to the tip.
    assert_eq!(deepest_height_to_combine(Height(7), 0), Some(Height(7)));
    assert_eq!(
        deepest_height_to_combine(Height(u64::MAX), 10_000),
        Some(Height(u64::MAX - 10_000))
    );
}
