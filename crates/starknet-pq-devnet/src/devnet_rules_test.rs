use std::num::NonZeroU64;

use starknet_pq_p2p::storage::BlockStatus;
use starknet_pq_p2p::units::{Height, Work};

use super::*;

const START_TARGET: Target = Target(u128::MAX / 10);
/// A target other than the one the network started at.
const EASED_TARGET: Target = Target(u128::MAX / 5);

fn rules(difficulty_adjustment: Option<DifficultyAdjustment>) -> DevnetRules {
    DevnetRules {
        chain_id: ChainId(0x5350),
        start_target: START_TARGET,
        difficulty_adjustment,
        base_price: BasePriceRule::constant(NonZeroU64::new(3).unwrap()),
        reward: 1_000_000,
    }
}

/// A header at `height` carrying `target`, 60 seconds a block after second 1000.
fn stored(height: u64, target: Target) -> StoredHeader {
    StoredHeader {
        header: BlockHeader {
            parent_hash: BlockHash::from([u8::try_from(height).unwrap(); 32]),
            tx_list_commitment: starknet_pq_p2p::hash::Digest::default(),
            release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
            gas: 0,
            base_price: 3,
            reward_address: starknet_pq_p2p::hash::Address::default(),
            timestamp: 1_000 + 60 * height,
            difficulty_target: target,
        },
        height: Height(height),
        total_work: Work::ZERO,
        status: BlockStatus::Stored,
    }
}

#[test]
fn a_fixed_difficulty_gives_every_block_the_start_target() {
    let fixed = rules(None);
    let no_ancestor = |_| None;
    // Whatever the parent's height and target.
    for parent in [
        stored(0, START_TARGET),
        stored(7, EASED_TARGET),
        stored(60, EASED_TARGET),
    ] {
        assert_eq!(fixed.next_target(&parent, &no_ancestor), Some(START_TARGET));
    }
}

#[test]
fn an_adjusted_difficulty_gives_every_block_the_target_of_the_adjustment() {
    let adjustment = DifficultyAdjustment {
        block_interval_secs: 60,
        period_blocks: 4,
    };
    let adjusted = rules(Some(adjustment));
    // Blocks 0 to 4 at the eased target, on time, each the parent of the next by the hash
    // `stored` gives it; the adjustment walks them.
    let chain: Vec<StoredHeader> = (0..=4).map(|height| stored(height, EASED_TARGET)).collect();
    let ancestor = |hash: BlockHash| {
        chain
            .iter()
            .find(|stored| {
                BlockHash::from([u8::try_from(stored.height.0 + 1).unwrap(); 32]) == hash
            })
            .copied()
    };
    for parent in &chain {
        assert_eq!(
            adjusted.next_target(parent, &ancestor),
            adjustment.next_target(parent, &ancestor)
        );
    }
    // Inside a period that is the parent's target, not the start one.
    assert_eq!(
        adjusted.next_target(&chain[2], &ancestor),
        Some(EASED_TARGET)
    );
    // At the end of the first period, three on-time intervals keep it.
    assert_eq!(
        adjusted.next_target(&chain[4], &ancestor),
        Some(EASED_TARGET)
    );
    // A period that took no time tightens it: the child of block 4 stamped as block 1 is.
    let burst = StoredHeader {
        header: BlockHeader {
            timestamp: chain[1].header.timestamp,
            ..chain[4].header
        },
        ..chain[4]
    };
    assert_eq!(
        adjusted.next_target(&burst, &ancestor),
        Some(Target(
            EASED_TARGET.0 / 180 * 45 + EASED_TARGET.0 % 180 * 45 / 180
        ))
    );
}

#[test]
fn the_base_price_and_the_reward_are_constant() {
    let rules = rules(None);
    let empty = stored(5, START_TARGET).header;
    let full = BlockHeader {
        gas: 30_000_000,
        ..empty
    };
    assert_eq!(rules.next_base_price(&empty), 3);
    assert_eq!(rules.next_base_price(&full), 3);
    assert_eq!(rules.block_reward(&empty), 1_000_000);
    assert_eq!(rules.block_reward(&full), 1_000_000);
}
