//! A producer whose difficulty starts far too easy for its block interval mines several
//! adjustment periods: every block carries the target the rule gives it from the headers
//! before it, and the difficulty rises. Stopped and started again on its data directory, it
//! continues the same chain under the same rule, through adjustments that follow the time its
//! blocks' timestamps span. The blocks come faster than one a second, so each is stamped a
//! second after its parent (P2P design §6.3) and a period spans a second per block. A node that joins later validates the whole chain under the rule and
//! follows it, and a node that takes the difficulty for fixed refuses the chain and drops the
//! peer that offers it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::ChainParams;
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch};
use starknet_pq_devnet::difficulty_adjustment::DifficultyAdjustment;
use starknet_pq_net::service::NodeEvent;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::storage::StoredHeader;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{Height, NetworkId};

const WAIT: Duration = Duration::from_secs(120);
/// Blocks per adjustment: short, so that a test sees several.
const PERIOD_BLOCKS: u64 = 4;
/// Four periods, and the first block of the fifth.
const TARGET_HEIGHT: Height = Height(4 * PERIOD_BLOCKS + 1);

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(48),
    // A few milliseconds a block where two seconds are asked for. Tests run unoptimized, where
    // a thread hashes a few hundred thousand headers per second.
    difficulty: 500,
    // The scheme the devnet runs by default.
    scheme: SignatureScheme::SlhBlake2s128s,
    num_funded_accounts: 2,
    // Above a second: timestamps a second apart are the fastest a chain can show, and the
    // difficulty rises only if that is faster than asked for.
    block_interval_secs: 2,
    difficulty_period_blocks: Some(PERIOD_BLOCKS),
};

/// A node of `params`' network that keeps a pool, in memory; a producer when `producer_id` is
/// given.
fn config(params: ChainParams, peers: Vec<SocketAddr>, producer_id: Option<u64>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params,
        relay_txs: true,
        producer_id,
        miner: false,
        job_refresh: Duration::from_secs(1),
        payment_interval: None,
        split_accounts: false,
        seed: 1,
        data_dir: None,
        metrics_listen: None,
        api_listen: None,
        wallet_accounts: None,
        status_interval: Duration::from_secs(1),
        run_for: None,
        verbose: false,
        proof_format: None,
        replace_proven_signatures: false,
    }
}

/// Polls `check` until it returns `true`, failing after [`WAIT`].
async fn wait_for<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let started = Instant::now();
    while !check().await {
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn height(node: &DevnetProducer) -> Height {
    node.handle().tip().await.unwrap().height
}

/// The headers of `node`'s chain from `tip` down to genesis, by hash and by height.
async fn chain(
    node: &DevnetProducer,
    tip: BlockHash,
) -> (HashMap<BlockHash, StoredHeader>, Vec<StoredHeader>) {
    let mut by_hash = HashMap::new();
    let mut by_height = Vec::new();
    let mut block_hash = tip;
    loop {
        let stored = node
            .handle()
            .header(block_hash)
            .await
            .unwrap()
            .expect("a block of the chain is stored");
        by_hash.insert(block_hash, stored);
        by_height.push(stored);
        if stored.height == Height::GENESIS {
            break;
        }
        block_hash = stored.header.parent_hash;
    }
    by_height.reverse();
    (by_hash, by_height)
}

/// The adjustments in the chain `by_height` whose period took a time inside the limits, so
/// that the new target follows the blocks' timestamps and not a limit: at 4 blocks of two
/// seconds, more than 2 seconds and less than 32.
fn num_measured_adjustments(by_height: &[StoredHeader]) -> usize {
    let expected_secs = PERIOD_BLOCKS * PARAMS.block_interval_secs;
    let timestamp = |height: u64| by_height[height as usize].header.timestamp;
    let tip_height = by_height.len() as u64 - 1;
    (2 * PERIOD_BLOCKS..=tip_height)
        .step_by(PERIOD_BLOCKS as usize)
        .filter(|period_end| {
            let took_secs =
                timestamp(*period_end).saturating_sub(timestamp(period_end - PERIOD_BLOCKS));
            took_secs > expected_secs / 4 && took_secs < expected_secs * 4
        })
        .count()
}

/// Every block of the chain carries exactly the target `adjustment` gives it from the
/// headers before it.
fn assert_every_target_follows_the_rule(
    adjustment: &DifficultyAdjustment,
    by_hash: &HashMap<BlockHash, StoredHeader>,
    by_height: &[StoredHeader],
) {
    for block in &by_height[1..] {
        let parent = by_hash[&block.header.parent_hash];
        assert_eq!(
            Some(block.header.difficulty_target),
            adjustment.next_target(&parent, &|hash| by_hash.get(&hash).copied()),
            "at height {}",
            block.height
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_difficulty_follows_the_rule_and_every_node_of_the_network_agrees() {
    let data_dir = tempfile::TempDir::new().unwrap();
    let producer_config = DevnetConfig {
        data_dir: Some(data_dir.path().to_path_buf()),
        ..config(PARAMS, vec![], Some(1))
    };
    let producer = launch(&producer_config).await.unwrap();
    // The miner checks every candidate's target under the same rule before it seals it.
    let miner_config = |producer_addr| producer_config.miner_of_network(vec![producer_addr]);
    let miner = launch(&miner_config(producer.handle().local_addr().unwrap()))
        .await
        .unwrap();
    wait_for("four periods", || async {
        height(&producer).await >= TARGET_HEIGHT
    })
    .await;

    // The chain up to the first block of the fifth period, read back from the producer.
    let tip = producer.handle().tip().await.unwrap();
    let (by_hash, by_height) = chain(&producer, tip.hash).await;
    let adjustment = DifficultyAdjustment {
        block_interval_secs: PARAMS.block_interval_secs,
        period_blocks: PERIOD_BLOCKS,
    };
    let genesis_target = by_height[0].header.difficulty_target;
    assert_eq!(genesis_target, PARAMS.target());
    assert_every_target_follows_the_rule(&adjustment, &by_hash, &by_height);
    // The first period is mined at the genesis target, and a period has one target.
    let target_at = |height: u64| by_height[height as usize].header.difficulty_target;
    for period_start in [1, 5, 9, 13] {
        for height in period_start..period_start + PERIOD_BLOCKS {
            assert_eq!(
                target_at(height),
                target_at(period_start),
                "at height {height}"
            );
        }
    }
    assert_eq!(target_at(1), genesis_target);
    // The first period is measured over the three intervals from its first block to its last.
    // Its target is the genesis target scaled by the seconds those timestamps span over the
    // six asked for, within the factor of four. The blocks come milliseconds apart and are
    // stamped a second apart, so the span is three seconds, or more on a machine so loaded
    // that a block takes over a second: the test reads the span instead of assuming it.
    let timestamp_at = |height: u64| by_height[height as usize].header.timestamp;
    let first_period_span_secs = timestamp_at(PERIOD_BLOCKS).saturating_sub(timestamp_at(1));
    let first_period_expected_secs = (PERIOD_BLOCKS - 1) * PARAMS.block_interval_secs;
    let first_period_secs = first_period_span_secs.clamp(
        first_period_expected_secs.div_ceil(4),
        first_period_expected_secs * 4,
    );
    assert_eq!(
        target_at(5).0,
        genesis_target.0 * u128::from(first_period_secs) / u128::from(first_period_expected_secs),
        "the first period's timestamps span {first_period_span_secs} s, counted as \
         {first_period_secs} s"
    );
    for period_start in [5, 9, 13, 17] {
        let (before, after) = (target_at(period_start - 1).0, target_at(period_start).0);
        assert!(
            after >= before / 4 && after <= before.saturating_mul(4),
            "at {period_start}"
        );
    }
    // Four periods on, the chain is harder than it started.
    assert!(target_at(17) < target_at(5), "{:?}", target_at(17));

    // Stopped and started again, the producer continues its chain from its data directory:
    // the headers the rule reads are the stored ones. It mines on through an adjustment that
    // follows the time a period's timestamps span, and not a limit.
    miner.shutdown().await;
    producer.shutdown().await;
    let producer = launch(&producer_config).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let miner = launch(&miner_config(producer_addr)).await.unwrap();
    let stored_tip = producer.handle().tip().await.unwrap();
    assert!(stored_tip.height >= TARGET_HEIGHT);
    assert_eq!(
        producer.handle().header(tip.hash).await.unwrap(),
        Some(by_hash[&tip.hash])
    );
    let continued_height = Height(stored_tip.height.0 + 2 * PERIOD_BLOCKS);
    let mut continued = (by_hash, by_height);
    let started = Instant::now();
    while continued.1.len() as u64 <= continued_height.0
        || num_measured_adjustments(&continued.1) == 0
    {
        assert!(
            started.elapsed() < WAIT,
            "no adjustment followed a period's timestamps: {} blocks",
            continued.1.len()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let tip = producer.handle().tip().await.unwrap();
        continued = chain(&producer, tip.hash).await;
    }
    let (by_hash, by_height) = continued;
    // The chain mined before the restart is the start of the one mined after it.
    assert_eq!(by_height[tip.height.0 as usize].header.hash(), tip.hash);
    assert_every_target_follows_the_rule(&adjustment, &by_hash, &by_height);

    // A node that joins now validates every header's target under the same rule and follows
    // the chain.
    let joiner = launch(&config(PARAMS, vec![producer_addr], None))
        .await
        .unwrap();
    let continued_tip = *by_height.last().expect("the chain has a tip");
    wait_for("the joiner to sync", || async {
        height(&joiner).await >= continued_tip.height
    })
    .await;
    let joined = joiner
        .handle()
        .header(continued_tip.header.hash())
        .await
        .unwrap();
    assert_eq!(joined, Some(continued_tip));

    // A node that takes the difficulty for fixed shares the genesis block and nothing else:
    // the headers it is sent hold a target its rule does not give, so it drops the peer that
    // sent them and stays at genesis.
    let fixed_params = ChainParams {
        difficulty_period_blocks: None,
        ..PARAMS
    };
    assert_eq!(fixed_params.genesis(), PARAMS.genesis());
    let fixed = launch(&config(fixed_params, vec![], None)).await.unwrap();
    let mut events = fixed.handle().subscribe();
    fixed.handle().add_static_peer(producer_addr).await.unwrap();
    let dropped = async {
        let mut connected = false;
        loop {
            match events.recv().await.unwrap() {
                NodeEvent::PeerConnected { .. } => connected = true,
                NodeEvent::PeerDisconnected { .. } if connected => break,
                _ => {}
            }
        }
    };
    tokio::time::timeout(WAIT, dropped)
        .await
        .expect("the fixed node drops the producer");
    assert_eq!(height(&fixed).await, Height::GENESIS);
    assert!(
        fixed
            .handle()
            .header(by_height[5].header.hash())
            .await
            .unwrap()
            .is_none()
    );

    fixed.shutdown().await;
    joiner.shutdown().await;
    miner.shutdown().await;
    producer.shutdown().await;
}
