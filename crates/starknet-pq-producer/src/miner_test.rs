use starknet_pq_p2p::hash::{BlockHash, Digest, StateRoot};
use starknet_pq_p2p::producer::Template;
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::types::{BlockHeader, Height, Target};

use super::*;

fn template(target: Target) -> Template {
    Template {
        height: Height(1),
        header: BlockHeader {
            parent_hash: BlockHash(Digest([1; 32])),
            batch_list_commitment: Digest([2; 32]),
            gas: 5,
            base_price: 1,
            lagged_state_root: StateRoot::from([3; 32]),
            lagged_paid_gas: 0,
            reward_address: Digest([4; 32]),
            timestamp: 1_762_000_000,
            difficulty_target: target,
            nonce: 0,
        },
        batch_ids: vec![],
    }
}

fn rules(target: Target) -> FixedTargetRules {
    FixedTargetRules {
        target,
        base_price: BasePriceRule::constant(1),
    }
}

#[test]
fn the_easiest_target_is_met_by_the_first_nonce() {
    let template = template(Target::EASIEST);
    let result = grind(&rules(Target::EASIEST), &template, 7, NONCES_PER_CHUNK);
    assert_eq!(
        result,
        GrindResult {
            header: Some(BlockHeader {
                nonce: 7,
                ..template.header
            }),
            num_hashes: 1,
        }
    );
}

#[test]
fn an_impossible_target_exhausts_the_range() {
    let template = template(Target(0));
    let result = grind(&rules(Target(0)), &template, 0, 100);
    assert_eq!(
        result,
        GrindResult {
            header: None,
            num_hashes: 100,
        }
    );
}

#[test]
fn a_real_target_is_met_at_the_first_qualifying_nonce_in_order() {
    // One nonce in 16 qualifies on average, so a chunk holds many; the search must stop at
    // the first, counted from `first_nonce`.
    let target = Target(u128::MAX / 16);
    let template = template(target);
    let rules = rules(target);
    let first_nonce = 1_000;
    let expected_nonce = (first_nonce..)
        .find(|&nonce| {
            let header = BlockHeader {
                nonce,
                ..template.header
            };
            target.is_met_by(&rules.pow_hash(&header))
        })
        .unwrap();

    let result = grind(&rules, &template, first_nonce, NONCES_PER_CHUNK);
    let header = result.header.unwrap();
    assert_eq!(header.nonce, expected_nonce);
    assert_eq!(result.num_hashes, expected_nonce - first_nonce + 1);
    assert!(template.produced(&header));
    assert!(target.is_met_by(&rules.pow_hash(&header)));
}

#[test]
fn the_nonce_range_wraps_around() {
    let easy = template(Target::EASIEST);
    let result = grind(&rules(Target::EASIEST), &easy, u64::MAX, 2);
    assert_eq!(result.header.map(|header| header.nonce), Some(u64::MAX));
    let impossible = template(Target(0));
    assert_eq!(
        grind(&rules(Target(0)), &impossible, u64::MAX, 2).num_hashes,
        2
    );
}
