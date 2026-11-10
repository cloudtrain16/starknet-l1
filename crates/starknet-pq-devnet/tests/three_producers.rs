//! Three producers on localhost mine one chain: their tips converge, every main-chain block
//! was mined by one of them, more than one producer's blocks survive, and the fabricated
//! batches one of them injects end up in blocks on all of them.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{ChainParams, reward_address};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch};
use starknet_pq_p2p::types::{Height, NetworkId};

/// Expected hashes per block per producer. Tests run unoptimized, where a thread hashes
/// a few hundred thousand headers per second, so three producers find a block every few
/// hundred milliseconds between them.
const TEST_DIFFICULTY: u64 = 100_000;
/// Blocks every producer must see on the main chain before the checks. The chance that one
/// producer mined all of them is about `3 · 3^-20`.
const TARGET_HEIGHT: Height = Height(20);
const WAIT: Duration = Duration::from_secs(120);

fn config(peers: Vec<SocketAddr>, producer_id: u64, batches_per_minute: u64) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        params: ChainParams {
            network: NetworkId(42),
            difficulty: TEST_DIFFICULTY,
        },
        producer_id: Some(producer_id),
        batches_per_minute,
        seed: 1,
        status_interval: Duration::from_secs(1),
        run_for: None,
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

async fn all_tips_agree_at(producers: &[DevnetProducer], height: Height) -> bool {
    let mut tips = Vec::with_capacity(producers.len());
    for producer in producers {
        tips.push(producer.handle().tip().await.unwrap());
    }
    tips.iter().all(|tip| tip.hash == tips[0].hash) && tips[0].height >= height
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_producers_converge_on_one_chain_that_carries_their_blocks_and_batches() {
    let producer_0 = launch(&config(vec![], 1, 120)).await.unwrap();
    let addr_0 = producer_0.handle().local_addr().unwrap();
    let producer_1 = launch(&config(vec![addr_0], 2, 0)).await.unwrap();
    let addr_1 = producer_1.handle().local_addr().unwrap();
    let producer_2 = launch(&config(vec![addr_0, addr_1], 3, 0)).await.unwrap();
    let producers = [producer_0, producer_1, producer_2];

    wait_for("full mesh", || async {
        producers[0].handle().num_peers().await.unwrap() == 2
            && producers[1].handle().num_peers().await.unwrap() == 2
            && producers[2].handle().num_peers().await.unwrap() == 2
    })
    .await;
    wait_for("tips agreeing at the target height", || {
        all_tips_agree_at(&producers, TARGET_HEIGHT)
    })
    .await;
    wait_for("a block with batches on every producer", || async {
        let mut all = true;
        for producer in &producers {
            all &= producer.chain_watch().await.blocks_with_batches() > 0;
        }
        all
    })
    .await;

    for producer in &producers {
        let chain = producer.chain_watch().await;
        let height = chain.height();
        assert!(height >= TARGET_HEIGHT, "height {height}");
        // Every block came from one of the three producers, and not all from one.
        let per_producer: Vec<u64> = (1..=3)
            .map(|producer_id| chain.blocks_by(reward_address(producer_id)))
            .collect();
        assert_eq!(
            per_producer.iter().sum::<u64>(),
            height.0,
            "{per_producer:?}"
        );
        assert!(
            per_producer.iter().filter(|&&blocks| blocks > 0).count() >= 2,
            "{per_producer:?}"
        );
    }
    let status_0 = producers[0].status().await.unwrap();
    assert!(status_0.batches_injected > 0);
    assert_eq!(
        status_0.producer.batches_admitted,
        status_0.batches_injected
    );
    for producer in &producers {
        let status = producer.status().await.unwrap();
        assert!(
            status.producer.blocks_found >= status.producer.own_in_chain,
            "{status}"
        );
        assert!(
            status.producer.hashes >= status.producer.blocks_found,
            "{status}"
        );
    }
    for producer in producers {
        producer.shutdown().await;
    }
}
