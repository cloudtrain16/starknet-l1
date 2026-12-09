use ledger_core::{
    AlertDelays, Amount, BLOCK_GAS_LIMIT, DelayBounds, TipCaps, WatchtowerWhitelist,
};

use super::test_support::config;
use super::*;
use crate::candidate_book::{CandidateCap, CandidateRefreshSecs};

#[test]
fn default_test_config_is_valid() {
    assert_eq!(config().validate(), Ok(()));
}

#[test]
fn the_execution_params_are_the_network_the_gas_cap_and_the_delay_parameters() {
    let alert_delays = AlertDelays::new(&[10, 20, 30])
        .expect("each step is at least a second and longer than the one before");
    let delay_params = DelayParams::new(
        DelayBounds::new(120, 604_800, 31_536_000, 31_536_000, 120)
            .expect("the bounds are in order, and the grid is within the shortest delay"),
        alert_delays,
        WatchtowerWhitelist::EMPTY,
        TipCaps {
            max_config_change_tip: Amount(3),
            max_alert_tip: Amount(4),
        },
        BLOCK_GAS_LIMIT,
    )
    .expect("the alert delays are within the longest transfer delay");
    let mut config = config();
    config.network = NetworkId(7);
    config.gas_max = 1_234;
    config.delay_params = delay_params;
    assert_eq!(
        config.execution_params(),
        ExecutionParams {
            network: NetworkId(7),
            gas_max: 1_234,
            delay_params,
        }
    );
}

#[test]
fn invalid_configs_are_named() {
    let mut too_many = config();
    too_many.max_txs_per_block = MAX_TXS_PER_BLOCK_WIRE + 1;
    assert_eq!(
        too_many.validate(),
        Err(ConfigError::TxsPerBlock {
            value: MAX_TXS_PER_BLOCK_WIRE + 1
        })
    );
    let mut no_headers = config();
    no_headers.max_headers_per_reply = 0;
    assert_eq!(
        no_headers.validate(),
        Err(ConfigError::HeadersPerReply { value: 0 })
    );
    let mut versions = config();
    versions.min_version = ProtocolVersion(10);
    assert_eq!(versions.validate(), Err(ConfigError::VersionRange));
    let mut gas_max = config();
    gas_max.gas_max = gas_max.block_gas_limit + 1;
    assert_eq!(
        gas_max.validate(),
        Err(ConfigError::GasMax {
            value: gas_max.block_gas_limit + 1
        })
    );
    let mut zero = config();
    zero.request_timeout_secs = 0;
    assert_eq!(
        zero.validate(),
        Err(ConfigError::Zero {
            what: "request_timeout_secs"
        })
    );
    let mut no_held_bytes = config();
    no_held_bytes.max_held_bytes = 0;
    assert_eq!(
        no_held_bytes.validate(),
        Err(ConfigError::Zero {
            what: "max_held_bytes"
        })
    );
    let mut no_ttl = config();
    no_ttl.waiting_limits.ttl_secs = 0;
    assert_eq!(
        no_ttl.validate(),
        Err(ConfigError::Zero {
            what: "waiting_limits.ttl_secs"
        })
    );
    let mut producer = config();
    producer.producer = Some(ProducerConfig {
        reward_address: Address::default(),
        maturity_secs: 0,
        rebuild_interval_secs: 0,
        candidate_refresh: CandidateRefreshSecs::new(30).unwrap(),
        candidate_cap: CandidateCap::DEFAULT,
    });
    assert_eq!(
        producer.validate(),
        Err(ConfigError::Zero {
            what: "producer.rebuild_interval_secs"
        })
    );
    assert_eq!(
        ConfigError::VersionRange.to_string(),
        "min_version is above max_version"
    );
}
