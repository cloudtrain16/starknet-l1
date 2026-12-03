//! Producers and a miner make a chain between them: producers alone make no block; once a
//! miner is connected to all three, blocks of more than one producer join one chain on every
//! node; every block carries a seal that names the miner and holds the work of the block's
//! target; and the reward goes to the producers, none of it to the miner.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{
    BLOCK_REWARD, CHAIN_ID, ChainParams, miner_address, reward_address,
};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch};
use starknet_pq_p2p::storage::AccountRecord;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{Height, NetworkId};

/// Expected hashes per block; see `three_producers.rs`.
const TEST_DIFFICULTY: u64 = 100_000;
/// Blocks on the chain before the checks. The chance that one producer's candidates were drawn
/// for all of them is about `3 · 3^-12`.
const TARGET_HEIGHT: Height = Height(12);
const MINER: u64 = 7;
const WAIT: Duration = Duration::from_secs(120);

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(48),
    difficulty: TEST_DIFFICULTY,
    // The fastest scheme to sign with.
    scheme: SignatureScheme::MlDsa44,
    num_funded_accounts: 32,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A producer when `producer_id` is given; otherwise the network's wallet, which sends ten
/// payments a second.
fn config(peers: Vec<SocketAddr>, producer_id: Option<u64>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: PARAMS,
        relay_txs: producer_id.is_some(),
        producer_id,
        miner_id: None,
        job_refresh: Duration::from_millis(200),
        payment_interval: producer_id.is_none().then_some(Duration::from_millis(100)),
        split_accounts: false,
        seed: 3,
        status_interval: Duration::from_secs(1),
        run_for: None,
        data_dir: None,
        metrics_listen: None,
        api_listen: None,
        wallet_accounts: None,
        verbose: false,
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
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn all_tips_agree_at(nodes: &[&DevnetProducer], height: Height) -> bool {
    let mut tips = Vec::with_capacity(nodes.len());
    for node in nodes {
        tips.push(node.handle().tip().await.unwrap());
    }
    tips.iter().all(|tip| tip.hash == tips[0].hash) && tips[0].height >= height
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn producers_make_blocks_only_with_a_miner_which_seals_for_all_of_them_unpaid() {
    let producer_0 = launch(&config(vec![], Some(1))).await.unwrap();
    let addr_0 = producer_0.handle().local_addr().unwrap();
    let producer_1 = launch(&config(vec![addr_0], Some(2))).await.unwrap();
    let addr_1 = producer_1.handle().local_addr().unwrap();
    let producer_2 = launch(&config(vec![addr_0, addr_1], Some(3)))
        .await
        .unwrap();
    let addr_2 = producer_2.handle().local_addr().unwrap();
    let wallet = launch(&config(vec![addr_0, addr_1], None)).await.unwrap();
    wait_for("the producers and the wallet connected", || async {
        producer_0.handle().num_peers().await.unwrap() == 3
            && producer_1.handle().num_peers().await.unwrap() == 3
            && producer_2.handle().num_peers().await.unwrap() == 2
    })
    .await;

    // Without a miner the producers have candidates and nobody to seal them: the chain stays
    // at genesis, over a time in which a miner would have sealed several blocks.
    tokio::time::sleep(Duration::from_secs(2)).await;
    for producer in [&producer_0, &producer_1, &producer_2] {
        assert!(producer.handle().template().await.unwrap().is_some());
        assert_eq!(
            producer.handle().tip().await.unwrap().height,
            Height::GENESIS
        );
    }

    let miner =
        launch(&config(vec![], Some(1)).miner_of_network(MINER, vec![addr_0, addr_1, addr_2]))
            .await
            .unwrap();
    let nodes = [&producer_0, &producer_1, &producer_2, &wallet, &miner];
    wait_for("every node on one tip at the target height", || {
        all_tips_agree_at(&nodes, TARGET_HEIGHT)
    })
    .await;

    // The chain, from the first producer's tip down to genesis.
    let reward_addresses: BTreeSet<_> = (1..=3).map(reward_address).collect();
    let mut producers_on_chain = BTreeSet::new();
    let mut block_hash = producer_0.handle().tip().await.unwrap().hash;
    let mut num_blocks = 0u64;
    loop {
        let stored = producer_0
            .handle()
            .header(block_hash)
            .await
            .unwrap()
            .expect("a block of the chain is stored");
        let seal = producer_0.handle().seal(block_hash).await.unwrap();
        if stored.height == Height::GENESIS {
            assert_eq!(seal, None, "genesis has no seal");
            break;
        }
        let seal = seal.expect("every block but genesis has a seal");
        assert_eq!(seal.miner_address, miner_address(MINER));
        assert_eq!(
            seal.check(&block_hash, CHAIN_ID, stored.header.difficulty_target),
            Ok(())
        );
        assert!(reward_addresses.contains(&stored.header.reward_address));
        producers_on_chain.insert(stored.header.reward_address);
        num_blocks += 1;
        block_hash = stored.header.parent_hash;
    }
    assert!(num_blocks >= TARGET_HEIGHT.0);
    assert!(
        producers_on_chain.len() >= 2,
        "all {num_blocks} blocks are one producer's"
    );

    // The rewards went to the producers; the miner's address was never credited, on any node.
    let mut rewards = 0;
    for producer_id in 1..=3 {
        let record = producer_0
            .handle()
            .account(reward_address(producer_id))
            .await
            .unwrap();
        rewards += *record.balance;
    }
    assert!(rewards >= BLOCK_REWARD * u128::from(TARGET_HEIGHT.0));
    for node in nodes {
        assert_eq!(
            node.handle().account(miner_address(MINER)).await.unwrap(),
            AccountRecord::default()
        );
    }
    let sealing = miner.status().await.unwrap().miner.unwrap();
    assert!(sealing.seals_sent >= TARGET_HEIGHT.0, "{sealing}");

    wallet.shutdown().await;
    miner.shutdown().await;
    producer_2.shutdown().await;
    producer_1.shutdown().await;
    producer_0.shutdown().await;
}
