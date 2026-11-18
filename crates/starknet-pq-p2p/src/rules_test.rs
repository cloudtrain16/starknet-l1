use super::test_support::rules;
use super::*;
use crate::block::test_support::header;
use crate::storage::BlockStatus;
use crate::units::{Height, Work};

fn price(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("a positive price")
}

/// A limit of 1000 with the target at 800, up by a quarter, down by an eighth, never below 1.
fn rule() -> BasePriceRule {
    BasePriceRule::new(1_000, 800, 250, 125, price(1)).expect("the original design's shape of parameters")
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
fn a_price_too_small_for_its_step_still_moves_by_one_unit() {
    // A quarter of 1, 2 or 3 rounds down to nothing; the price moves by one unit all the same.
    assert_eq!(rule().next(1_000, 1), 2);
    assert_eq!(rule().next(1_000, 2), 3);
    assert_eq!(rule().next(1_000, 3), 4);
    assert_eq!(rule().next(1_000, 4), 5);
    // One unit of gas above the target is enough, and the target itself moves nothing.
    assert_eq!(rule().next(801, 1), 2);
    assert_eq!(rule().next(800, 1), 1);
    assert_eq!(rule().next(800, 7), 7);
    // Going down: an eighth of 7 rounds down to nothing, and the price still falls.
    assert_eq!(rule().next(0, 7), 6);
    assert_eq!(rule().next(799, 7), 6);
    assert_eq!(rule().next(0, 2), 1);
}

#[test]
fn full_blocks_raise_the_price_from_the_minimum_and_empty_ones_bring_it_back() {
    let mut base_price = 1;
    let mut prices_going_up = vec![];
    for _ in 0..12 {
        base_price = rule().next(1_000, base_price);
        prices_going_up.push(base_price);
    }
    assert_eq!(prices_going_up, [2, 3, 4, 5, 6, 7, 8, 10, 12, 15, 18, 22]);
    let mut num_empty_blocks = 0;
    while base_price > 1 {
        base_price = rule().next(0, base_price);
        num_empty_blocks += 1;
    }
    assert_eq!(num_empty_blocks, 17);
}

#[test]
fn constant_rule_and_degenerate_targets() {
    let constant = BasePriceRule::constant(price(7));
    assert_eq!(constant.next(0, 7), 7);
    assert_eq!(constant.next(1_000, 7), 7);
    assert_eq!(constant.next(0, 3), 7);
    // It never lowers a price either: a parent above it is carried over.
    assert_eq!(constant.next(0, 9), 9);
    assert_eq!(constant.next(1_000, 9), 9);
    let target_is_limit = BasePriceRule::new(1_000, 1_000, 250, 125, price(1)).unwrap();
    assert_eq!(target_is_limit.next(1_000, 1_000), 1_000);
    assert_eq!(target_is_limit.next(5_000, 1_000), 1_000);
    assert_eq!(target_is_limit.next(500, 1_000), 938);
    assert_eq!(rule().next(1_000, u64::MAX), u64::MAX);
    // No steps at all is a rule that holds any price above its minimum.
    let no_steps = BasePriceRule::new(1_000, 800, 0, 0, price(5)).unwrap();
    assert_eq!(no_steps.next(1_000, 9), 9);
    assert_eq!(no_steps.next(0, 9), 9);
    assert_eq!(no_steps.next(0, 2), 5);
}

#[test]
fn the_largest_steps_and_prices_are_computed_exactly() {
    // The whole price down in an empty block, and doubled in a full one.
    let whole_steps = BasePriceRule::new(1_000, 800, 1_000, 1_000, price(1)).unwrap();
    assert_eq!(whole_steps.next(0, 1_000), 1);
    assert_eq!(whole_steps.next(0, u64::MAX), 1);
    assert_eq!(whole_steps.next(400, u64::MAX), u64::MAX / 2 + 1);
    assert_eq!(whole_steps.next(1_000, 1_000), 2_000);
    assert_eq!(whole_steps.next(1_000, u64::MAX), u64::MAX);
    // The largest gas limit a quarter step admits: 2^64 · 250 · room must fit 128 bits.
    let largest_room = u64::MAX / 250;
    let wide = BasePriceRule::new(largest_room, 0, 250, 0, price(1)).unwrap();
    assert_eq!(wide.next(largest_room, u64::MAX), u64::MAX);
    assert_eq!(wide.next(largest_room, 1_000), 1_250);
}

#[test]
fn parameters_the_design_excludes_are_refused() {
    assert_eq!(
        BasePriceRule::new(1_000, 1_001, 250, 125, price(1)),
        Err(BasePriceRuleError::TargetAboveLimit {
            gas_target: 1_001,
            block_gas_limit: 1_000
        })
    );
    assert_eq!(
        BasePriceRule::new(1_000, 800, 1_500, 1_001, price(1)),
        Err(BasePriceRuleError::StepDownAboveWhole {
            step_down_per_mille: 1_001
        })
    );
    assert_eq!(
        BasePriceRule::new(1_000, 800, 124, 125, price(1)),
        Err(BasePriceRuleError::StepUpBelowStepDown {
            step_up_per_mille: 124,
            step_down_per_mille: 125
        })
    );
    // One more unit of room than the largest that fits, going up; and a target too large for
    // the down-step.
    assert_eq!(
        BasePriceRule::new(u64::MAX / 250 + 1, 0, 250, 0, price(1)),
        Err(BasePriceRuleError::StepTooLargeForTheGas)
    );
    assert_eq!(
        BasePriceRule::new(u64::MAX, u64::MAX, 125, 125, price(1)),
        Err(BasePriceRuleError::StepTooLargeForTheGas)
    );
    // The boundaries themselves are accepted.
    BasePriceRule::new(1_000, 1_000, 125, 125, price(1)).unwrap();
    BasePriceRule::new(1_000, 0, 1_000, 1_000, price(1)).unwrap();
}

#[test]
fn errors_say_which_parameter_is_wrong() {
    assert_eq!(
        BasePriceRuleError::TargetAboveLimit {
            gas_target: 9,
            block_gas_limit: 8
        }
        .to_string(),
        "the gas target 9 is above the block gas limit 8"
    );
    assert_eq!(
        BasePriceRuleError::StepDownAboveWhole {
            step_down_per_mille: 1_001
        }
        .to_string(),
        "the down-step 1001 is above 1000 per mille"
    );
    assert_eq!(
        BasePriceRuleError::StepUpBelowStepDown {
            step_up_per_mille: 1,
            step_down_per_mille: 2
        }
        .to_string(),
        "the up-step 1 is below the down-step 2"
    );
    assert_eq!(
        BasePriceRuleError::StepTooLargeForTheGas.to_string(),
        "the steps are too large for the gas limit: the update would overflow"
    );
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
