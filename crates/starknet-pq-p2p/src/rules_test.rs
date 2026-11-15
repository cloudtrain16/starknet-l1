use super::test_support::rules;
use super::*;
use crate::block::test_support::header;
use crate::storage::BlockStatus;
use crate::units::{Height, Work};

fn rule() -> BasePriceRule {
    BasePriceRule {
        block_gas_limit: 1_000,
        gas_target: 800,
        step_up_per_mille: 250,
        step_down_per_mille: 125,
        min_base_price: 1,
    }
}

#[test]
fn base_price_follows_the_parent_gas_with_asymmetric_steps() {
    // At the target: unchanged. Full block: the full up-step. Empty block: the full down-step.
    assert_eq!(rule().next(800, 1_000), 1_000);
    assert_eq!(rule().next(1_000, 1_000), 1_250);
    assert_eq!(rule().next(0, 1_000), 875);
    // Half the room on each side moves half a step.
    assert_eq!(rule().next(900, 1_000), 1_125);
    assert_eq!(rule().next(400, 1_000), 938);
    // Gas above the limit is clamped to the full step; the floor holds.
    assert_eq!(rule().next(5_000, 1_000), 1_250);
    assert_eq!(rule().next(0, 1), 1);
    assert_eq!(rule().next(0, 0), 1);
}

#[test]
fn constant_rule_and_degenerate_targets() {
    assert_eq!(BasePriceRule::constant(7).next(0, 7), 7);
    assert_eq!(BasePriceRule::constant(7).next(1_000, 7), 7);
    assert_eq!(BasePriceRule::constant(7).next(0, 3), 7);
    let target_is_limit = BasePriceRule {
        gas_target: 1_000,
        ..rule()
    };
    assert_eq!(target_is_limit.next(1_000, 1_000), 1_000);
    assert_eq!(target_is_limit.next(500, 1_000), 938);
    assert_eq!(rule().next(1_000, u64::MAX), u64::MAX);
}

#[test]
fn fixed_target_rules_read_the_parent_header() {
    let rules = FixedTargetRules {
        target: Target(7),
        base_price: rule(),
        ..rules()
    };
    let parent = StoredHeader {
        header: header(BlockHash::default(), 0),
        height: Height(0),
        total_work: Work(1),
        status: BlockStatus::Stored,
    };
    assert_eq!(rules.next_target(&parent, &|_| None), Target(7));
    assert_eq!(
        rules.next_base_price(&BlockHeader {
            gas: 1_000,
            base_price: 1_000,
            ..parent.header
        }),
        1_250
    );
}

#[test]
fn the_reward_is_constant() {
    let rules = rules();
    let block = BlockHeader {
        gas: 30,
        ..header(BlockHash::default(), 0)
    };
    assert_eq!(rules.block_reward(&block), 1_000_000);
    assert_eq!(
        rules.block_reward(&header(BlockHash::default(), 0)),
        1_000_000
    );
}

#[test]
fn default_pow_hash_is_the_domain_separated_header_hash() {
    let rules = rules();
    let block = header(BlockHash::default(), 3);
    assert_eq!(
        rules.pow_hash(&block),
        ledger_hash(POW_TAG, &[&block.encode()])
    );
    assert_ne!(rules.pow_hash(&block), block.hash().0);
}
