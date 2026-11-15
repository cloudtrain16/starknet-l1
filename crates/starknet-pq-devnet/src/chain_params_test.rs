use starknet_pq_p2p::rules::ConsensusRules;

use super::*;

fn params(network: u64, difficulty: u64) -> ChainParams {
    ChainParams {
        network: NetworkId(network),
        difficulty,
        scheme: SignatureScheme::MlDsa44,
    }
}

#[test]
fn difficulty_one_is_the_easiest_target_and_higher_difficulty_divides_it() {
    assert_eq!(params(1, 1).target(), Target::EASIEST);
    assert_eq!(params(1, 2).target(), Target(u128::MAX / 2));
    assert_eq!(params(1, 1_000_000).target(), Target(u128::MAX / 1_000_000));
}

#[test]
fn genesis_differs_per_network_and_carries_the_target_and_no_transactions() {
    let genesis_7 = params(7, 10).genesis();
    let genesis_8 = params(8, 10).genesis();
    assert_ne!(genesis_7.hash(), genesis_8.hash());
    assert_eq!(genesis_7.difficulty_target, Target(u128::MAX / 10));
    assert_eq!(genesis_7.timestamp, GENESIS_TIMESTAMP);
    assert_eq!(genesis_7.base_price, BASE_PRICE);
    assert_eq!(genesis_7.tx_list_commitment, tx_list_root(&[]));
    assert_eq!(genesis_7.gas, 0);
    assert_eq!(genesis_7.nonce, 0);
    assert_eq!(params(7, 10).genesis(), genesis_7);
}

#[test]
fn funded_accounts_are_distinct_reproducible_and_differ_per_network() {
    let accounts = FundedAccounts::new(&params(7, 10));
    assert_eq!(accounts.len(), NUM_FUNDED_ACCOUNTS as usize);
    assert!(!accounts.is_empty());
    let genesis = accounts.genesis_accounts();
    let addresses: std::collections::HashSet<_> =
        genesis.iter().map(|(address, _)| *address).collect();
    assert_eq!(addresses.len(), genesis.len());
    assert!(
        genesis
            .iter()
            .all(|(_, balance)| *balance == FUNDED_BALANCE)
    );
    assert_eq!(genesis[3].0, accounts.address(3));
    assert_eq!(accounts.key(3).address(), accounts.address(3));
    assert_eq!(accounts.key(3).scheme(), SignatureScheme::MlDsa44);
    let keys = accounts.keys();
    assert_eq!(keys.len(), accounts.len());
    assert_eq!(keys[3].address(), accounts.address(3));
    // The same network gives the same accounts; another network, others.
    assert_eq!(
        FundedAccounts::new(&params(7, 99)).address(3),
        accounts.address(3)
    );
    assert_ne!(
        FundedAccounts::new(&params(8, 10)).address(3),
        accounts.address(3)
    );
}

#[test]
fn seeds_have_the_length_of_every_scheme() {
    for scheme in SignatureScheme::ALL {
        let params = ChainParams {
            scheme,
            ..params(7, 10)
        };
        assert_eq!(params.funded_seed(0).len(), scheme.seed_bytes());
        assert_ne!(params.funded_seed(0), params.funded_seed(1));
    }
}

#[test]
fn rules_hold_the_target_the_base_price_and_the_reward_fixed() {
    let rules = params(7, 10).rules();
    let genesis = params(7, 10).genesis();
    assert_eq!(rules.target, Target(u128::MAX / 10));
    assert_eq!(rules.next_base_price(&genesis), BASE_PRICE);
    assert_eq!(rules.block_reward(&genesis), BLOCK_REWARD);
    let full = BlockHeader {
        gas: BLOCK_GAS_LIMIT,
        ..genesis
    };
    assert_eq!(rules.block_reward(&full), BLOCK_REWARD);
}

#[test]
fn node_config_validates_for_a_relay_node_and_a_producer() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let relay = params(7, 10).node_config(accounts.genesis_accounts(), true, None);
    assert_eq!(relay.validate(), Ok(()));
    assert_eq!(relay.producer, None);
    assert!(relay.relay_txs);
    let wallet = params(7, 10).node_config(accounts.genesis_accounts(), false, None);
    assert_eq!(wallet.validate(), Ok(()));
    assert!(!wallet.relay_txs);
    assert_eq!(relay.genesis, params(7, 10).genesis());
    assert_eq!(relay.genesis_accounts, accounts.genesis_accounts());
    assert_eq!(relay.signature_scheme, SignatureScheme::MlDsa44);
    assert_eq!(relay.block_gas_limit, BLOCK_GAS_LIMIT);
    assert_eq!(relay.gas_max, GAS_MAX);

    let producer = ChainParams::producer_config(reward_address(3));
    let producing = params(7, 10).node_config(accounts.genesis_accounts(), true, Some(producer));
    assert_eq!(producing.validate(), Ok(()));
    assert_eq!(producing.producer, Some(producer));
    assert_eq!(producer.reward_address, reward_address(3));
    assert_eq!(producer.rebuild_interval_secs, REBUILD_INTERVAL_SECS);
}

#[test]
fn reward_address_puts_the_id_in_the_last_bytes() {
    let mut expected = [0; 32];
    expected[31] = 3;
    assert_eq!(reward_address(3), Address::from(expected));
    assert_eq!(
        reward_address(0x0102_0304_0506_0708).to_string(),
        "0000000000000000000000000000000000000000000000000102030405060708"
    );
}
