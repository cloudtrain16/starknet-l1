use super::*;

fn params(network: u64, difficulty: u64) -> ChainParams {
    ChainParams {
        network: NetworkId(network),
        difficulty,
        scheme: SignatureScheme::SlhBlake2s128s,
        // `FundedAccounts::new` derives a key for each, and the tests here read the first few.
        num_funded_accounts: 8,
        block_interval_secs: 10,
        difficulty_period_blocks: None,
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
    assert_eq!(params(7, 10).genesis(), genesis_7);
}

#[test]
fn funded_accounts_are_distinct_reproducible_and_differ_per_network() {
    let accounts = FundedAccounts::new(&params(7, 10));
    assert_eq!(accounts.len(), 8);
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
    assert_eq!(accounts.key(3).scheme(), SignatureScheme::SlhBlake2s128s);
    let wallet_accounts = accounts.wallet_accounts();
    assert_eq!(wallet_accounts.len(), accounts.len());
    assert_eq!(wallet_accounts[3].key().address(), accounts.address(3));
    assert_eq!(wallet_accounts[3].declaration(), accounts.declaration(3));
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

const SLH_SHA2: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;
const SLH_BLAKE2S: SignatureScheme = SignatureScheme::SlhBlake2s128s;

/// Funded accounts' addresses as `(network, scheme, index, address hex)`. The demo wallet
/// (`devtools/demo-wallet/signer/src/funded_seed_test.rs`) keeps a copy of the derivation and
/// pins these same addresses: a change that fails this test changes the wallet's accounts too.
#[rustfmt::skip]
const PINNED_FUNDED_ADDRESSES: &[(u64, SignatureScheme, u64, &str)] = &[
    (1, SLH_SHA2, 0, "226b2db38968ce2e5b653e8595c052f822900ef2e2a043cdf74cbda6b5798006"),
    (1, SLH_SHA2, 1, "eb325ddd226f84374c3b4e4b8387c456e1fd5dbe125f25bf23ea4dc06596dcfc"),
    (1, SLH_SHA2, 2, "c1da43a15d861cf6befea055fda3096ae3490367ebba19ab46f36812b41fc115"),
    (1, SLH_BLAKE2S, 0, "117616b21a68d949f5813f8b7589c46a010a69fcf8786ae3b0fc184ad4563aef"),
    (1, SLH_BLAKE2S, 1, "744da027e2d9fa49c926c03359a3d76fb7e436e98b929c8a9a6ab9d70d7c30cb"),
    (1, SLH_BLAKE2S, 2, "cd6ca6f6d1f65c53d3907e638f13d46730a5d1c3557774e2bcbabc46ef605187"),
    (1, SLH_BLAKE2S, 500, "0f9450c47841801ab60e943a4e83c59e47a5cb464eea3dd132104df8ef1492d3"),
    (1, SLH_BLAKE2S, 511, "1a4eafcf6e443b78b953e13bab5146287aab9320f9cb070975f867b705a7315c"),
    (7, SLH_BLAKE2S, 0, "905a3f0e9e3225e200d506acb4192011dd57020410f1fcfe2614c755bc295042"),
    (7, SLH_BLAKE2S, 1, "0e8d933c88893aae1f551f16580c49ca3fbf4a680df3ad95f3ff0027cbf814ba"),
];

#[test]
fn funded_accounts_have_the_addresses_the_demo_wallet_pins() {
    for &(network, scheme, index, address_hex) in PINNED_FUNDED_ADDRESSES {
        let params = ChainParams {
            scheme,
            ..params(network, 10)
        };
        let address = SigningKey::from_seed(scheme, &params.funded_seed(index))
            .expect("the seed has the scheme's length")
            .address();
        // `Display`: 64 lowercase hex digits, no `0x`.
        let hex = address.to_string();
        assert_eq!(
            hex,
            address_hex,
            "network {network}, {}, account {index}",
            scheme.name()
        );
    }
}

#[test]
fn a_funded_account_declares_its_key_alone_under_a_salt_of_its_network_and_index() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let salt = |network: u64, index: u64| {
        let digest = ledger_hash(
            FUNDED_SALT_TAG,
            &[&network.to_be_bytes(), &index.to_be_bytes()],
        );
        Salt(*digest.as_bytes())
    };
    assert_eq!(
        accounts.declaration(3),
        &AccountDeclaration {
            definition: AccountDefinition::single_key(accounts.key(3).public_key().key_hash()),
            salt: salt(7, 3),
        }
    );
    // The key signs alone, at once, with no watchtowers or guardian.
    let definition = &accounts.declaration(3).definition;
    assert_eq!(
        definition.key_hashes(),
        [accounts.key(3).public_key().key_hash()]
    );
    assert_eq!(definition.threshold(), 1);
    assert_eq!(definition.transfer_delay_seconds(), 0);
    assert!(definition.watchtowers().is_empty());
    assert_eq!(definition.guardian(), None);
    // The salt differs per index and per network, and repeats for the same two.
    assert_ne!(accounts.declaration(3).salt, accounts.declaration(4).salt);
    assert_eq!(
        FundedAccounts::new(&params(7, 99)).declaration(3),
        accounts.declaration(3)
    );
    assert_eq!(
        FundedAccounts::new(&params(8, 10)).declaration(3).salt,
        salt(8, 3)
    );
    assert_ne!(salt(8, 3), salt(7, 3));
    // The declared account is not the key's account under the default definition, which is
    // the one the genesis state funds.
    assert_ne!(accounts.declaration(3).address(), accounts.address(3));
}

#[test]
fn seeds_have_the_length_of_every_scheme() {
    for scheme in SignatureScheme::ALL {
        let params = ChainParams {
            scheme,
            num_funded_accounts: 32,
            block_interval_secs: 10,
            difficulty_period_blocks: None,
            ..params(7, 10)
        };
        assert_eq!(params.funded_seed(0).len(), scheme.seed_bytes());
        assert_ne!(params.funded_seed(0), params.funded_seed(1));
    }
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
    assert_eq!(relay.signature_scheme, SignatureScheme::SlhBlake2s128s);
    assert_eq!(relay.block_gas_limit, BLOCK_GAS_LIMIT);
    assert_eq!(relay.gas_max, GAS_MAX);

    let producer = ChainParams::producer_config(reward_address(3));
    let producing = params(7, 10).node_config(accounts.genesis_accounts(), true, Some(producer));
    assert_eq!(producing.validate(), Ok(()));
    assert_eq!(producing.producer, Some(producer));
    assert_eq!(producer.reward_address, reward_address(3));
    assert_eq!(producer.rebuild_interval_secs, REBUILD_INTERVAL_SECS);
    assert_eq!(producer.candidate_refresh.get(), 60);
    assert_eq!(producer.candidate_cap.get(), 1_000);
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

#[test]
fn the_number_of_funded_accounts_is_the_network_s_and_keeps_each_account() {
    let with_accounts = |num_funded_accounts: u64| {
        FundedAccounts::new(&ChainParams {
            num_funded_accounts,
            ..params(7, 10)
        })
    };
    let few = with_accounts(2);
    let default = with_accounts(32);
    // The keys are derived on every core, each thread taking every n-th account. 67 is more
    // than the cores of a development machine or a CI runner, so every thread derives several,
    // and it is prime, so it is a multiple of no smaller number of threads and the threads
    // derive unequal shares. Each key costs hundreds of thousands of hashes, so no more.
    let many = with_accounts(67);
    assert_eq!((few.len(), default.len(), many.len()), (2, 32, 67));
    // Account `index` is the same account in each, in the same place.
    for index in 0..2 {
        assert_eq!(few.address(index), many.address(index));
    }
    for index in 0..32 {
        assert_eq!(default.address(index), many.address(index));
    }
    let addresses: std::collections::HashSet<_> =
        (0..67).map(|index| many.address(index)).collect();
    assert_eq!(addresses.len(), 67);
    // Each is the key of its own seed, whichever thread derived it.
    let params = ChainParams {
        num_funded_accounts: 67,
        ..params(7, 10)
    };
    for index in [0, 1, 33, 65, 66] {
        let key = SigningKey::from_seed(params.scheme, &params.funded_seed(index)).unwrap();
        assert_eq!(many.address(index as usize), key.address());
    }
}

#[test]
fn the_timeouts_are_multiples_of_the_block_interval() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let minute_blocks = ChainParams {
        block_interval_secs: 60,
        ..params(7, 10)
    };
    let config = minute_blocks.node_config(accounts.genesis_accounts(), true, None);
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.block_interval_secs, 60);
    assert_eq!(config.waiting_limits.ttl_secs, 180);
    assert_eq!(config.pending_forget_intervals, 6);
    let default = params(7, 10).node_config(accounts.genesis_accounts(), true, None);
    assert_eq!(default.block_interval_secs, 10);
    assert_eq!(default.waiting_limits.ttl_secs, 30);
}

#[test]
fn a_stored_chain_is_bound_to_its_difficulty_adjustment() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let config = params(7, 10).node_config(accounts.genesis_accounts(), true, None);
    let fixed = network_params(&config, None);
    // A chain of a fixed difficulty is bound as before there was an adjustment.
    assert!(fixed.starts_with(&format!(
        "genesis={} scheme=SLH-BLAKE2s-128s genesis-accounts=",
        config.genesis.hash()
    )));
    assert!(!fixed.contains("difficulty-period-blocks"));
    let adjustment = |block_interval_secs, period_blocks| {
        Some(DifficultyAdjustment {
            block_interval_secs,
            period_blocks,
        })
    };
    let minute = network_params(&config, adjustment(60, 60));
    assert_eq!(
        minute,
        format!("{fixed} block-interval-secs=60 difficulty-period-blocks=60")
    );
    // Another interval or another period is another network.
    assert_ne!(network_params(&config, adjustment(180, 60)), minute);
    assert_ne!(network_params(&config, adjustment(60, 30)), minute);
    // So is another number of funded accounts.
    let more_accounts = FundedAccounts::new(&ChainParams {
        num_funded_accounts: 9,
        ..params(7, 10)
    });
    let more = params(7, 10).node_config(more_accounts.genesis_accounts(), true, None);
    assert_ne!(network_params(&more, None), fixed);
}

#[test]
fn the_rules_are_the_network_s_target_adjustment_base_price_and_reward() {
    let fixed = params(7, 10);
    assert_eq!(fixed.difficulty_adjustment(), None);
    assert_eq!(
        fixed.rules(),
        DevnetRules {
            chain_id: ChainId(0x5350),
            start_target: Target(u128::MAX / 10),
            difficulty_adjustment: None,
            base_price: BasePriceRule::constant(NonZeroU64::new(BASE_PRICE).unwrap()),
            reward: BLOCK_REWARD,
        }
    );
    let adjusted = ChainParams {
        block_interval_secs: 60,
        difficulty_period_blocks: Some(DIFFICULTY_PERIOD_BLOCKS),
        ..fixed
    };
    let adjustment = DifficultyAdjustment {
        block_interval_secs: 60,
        period_blocks: 60,
    };
    assert_eq!(adjusted.difficulty_adjustment(), Some(adjustment));
    assert_eq!(
        adjusted.rules(),
        DevnetRules {
            difficulty_adjustment: Some(adjustment),
            ..fixed.rules()
        }
    );
}

#[test]
fn a_transaction_stays_in_the_pool_an_hour_or_sixty_intervals() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let pool_ttl = |block_interval_secs: u64| {
        ChainParams {
            block_interval_secs,
            ..params(7, 10)
        }
        .node_config(accounts.genesis_accounts(), true, None)
        .pool_tx_ttl_secs
    };
    assert_eq!(pool_ttl(10), 3_600);
    assert_eq!(pool_ttl(60), 3_600);
    assert_eq!(pool_ttl(61), 3_660);
    assert_eq!(pool_ttl(600), 36_000);
    assert_eq!(pool_ttl(86_400), 5_184_000);
}

#[test]
fn a_node_of_a_devnet_seals_no_candidates_until_it_is_made_a_miner() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let config = params(7, 10).node_config(accounts.genesis_accounts(), false, None);
    assert!(!config.seals_candidates);
}

#[test]
fn every_node_of_a_devnet_has_the_devnet_s_delay_parameters() {
    let delay_params = delay_params();
    let delay_bounds = delay_params.delay_bounds();
    assert_eq!(delay_bounds.min_transfer_delay_seconds(), 2);
    assert_eq!(delay_bounds.max_transfer_delay_seconds(), 604_800);
    assert_eq!(delay_bounds.max_owner_delay_seconds(), 31_536_000);
    assert_eq!(delay_bounds.max_recovery_delay_seconds(), 31_536_000);
    assert_eq!(delay_bounds.time_grid().seconds(), 1);
    assert_eq!(delay_params.alert_delays().steps(), [4, 6, 8]);
    let accounts = FundedAccounts::new(&params(7, 10));
    for relay_txs in [true, false] {
        let config = params(7, 10).node_config(accounts.genesis_accounts(), relay_txs, None);
        assert_eq!(config.delay_params, delay_params);
    }
}

#[test]
fn a_stored_chain_is_not_bound_to_the_delay_parameters_yet() {
    let accounts = FundedAccounts::new(&params(7, 10));
    let config = params(7, 10).node_config(accounts.genesis_accounts(), true, None);
    let other_delay_params = DelayParams::new(
        DelayBounds::new(60, 604_800, 31_536_000, 31_536_000, 60)
            .expect("the bounds are in order, and the grid is within the shortest delay"),
        AlertDelays::new(&[1, 2, 3]).expect("three steps in increasing order"),
        WatchtowerWhitelist::EMPTY,
        TipCaps {
            max_config_change_tip: Amount(1),
            max_alert_tip: Amount(1),
        },
        BLOCK_GAS_LIMIT,
    )
    .expect("the alert delays are within the longest transfer delay");
    assert_ne!(other_delay_params, config.delay_params);
    let other = NodeConfig {
        delay_params: other_delay_params,
        ..config.clone()
    };
    // No rule reads them yet, so a data directory written before they existed still opens.
    assert_eq!(network_params(&other, None), network_params(&config, None));
}
