use starknet_pq_p2p::hash::Digest;
use starknet_pq_p2p::rules::ConsensusRules;
use starknet_pq_p2p::types::{NetworkId, Target};

use super::*;

fn params(network: u64, difficulty: u64) -> ChainParams {
    ChainParams {
        network: NetworkId(network),
        difficulty,
    }
}

#[test]
fn difficulty_one_is_the_easiest_target_and_higher_difficulty_divides_it() {
    assert_eq!(params(1, 1).target(), Target::EASIEST);
    assert_eq!(params(1, 2).target(), Target(u128::MAX / 2));
    assert_eq!(params(1, 1_000_000).target(), Target(u128::MAX / 1_000_000));
}

#[test]
fn genesis_differs_per_network_and_carries_the_genesis_root_and_target() {
    let genesis_7 = params(7, 10).genesis();
    let genesis_8 = params(8, 10).genesis();
    assert_eq!(genesis_7.lagged_state_root, params(7, 10).genesis_root());
    assert_ne!(genesis_7.lagged_state_root, genesis_8.lagged_state_root);
    assert_eq!(genesis_7.difficulty_target, Target(u128::MAX / 10));
    assert_eq!(genesis_7.timestamp, GENESIS_TIMESTAMP);
    assert_eq!(genesis_7.base_price, BASE_PRICE);
    assert_eq!(genesis_7.nonce, 0);
    assert_eq!(params(7, 10).genesis(), genesis_7);
}

#[test]
fn rules_hold_the_target_and_base_price_fixed() {
    let rules = params(7, 10).rules();
    let genesis = params(7, 10).genesis();
    assert_eq!(rules.target, Target(u128::MAX / 10));
    assert_eq!(rules.next_base_price(&genesis), BASE_PRICE);
}

#[test]
fn node_config_validates_for_a_relay_node_and_a_producer() {
    let relay = params(7, 10).node_config(None);
    assert_eq!(relay.validate(), Ok(()));
    assert_eq!(relay.producer, None);
    assert_eq!(relay.lag, LAG);
    assert_eq!(relay.anchor_window.d_max, ANCHOR_D_MAX);
    assert_eq!(relay.genesis, params(7, 10).genesis());

    let producer = ChainParams::producer_config(reward_address(3));
    let producing = params(7, 10).node_config(Some(producer));
    assert_eq!(producing.validate(), Ok(()));
    assert_eq!(producing.producer, Some(producer));
    assert_eq!(producer.reward_address, reward_address(3));
    assert_eq!(producer.rebuild_interval_secs, REBUILD_INTERVAL_SECS);
}

#[test]
fn reward_address_puts_the_id_in_the_last_bytes() {
    let mut expected = [0; 32];
    expected[31] = 3;
    assert_eq!(reward_address(3), Digest(expected));
    assert_eq!(
        reward_address(0x0102_0304_0506_0708).to_string(),
        "0000000000000000000000000000000000000000000000000102030405060708"
    );
}
