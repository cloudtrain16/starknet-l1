//! A producer that followed one producer meets a heavier chain mined apart from it and switches:
//! the switch is counted once, at the full depth of the abandoned chain; the abandoned
//! blocks' batches return to its pool; and it follows the new chain from then on.
//!
//! The partition is made deterministic by shutting the first producer down before the
//! second one is started, so the follower's chain stands still while the heavier one grows.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{ChainParams, reward_address};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, launch};
use starknet_pq_p2p::types::{Height, NetworkId};

/// Expected hashes per block per producer; see `three_producers.rs`.
const TEST_DIFFICULTY: u64 = 100_000;
/// Blocks of the first producer the follower must hold before the partition.
const STALE_BLOCKS: Height = Height(3);
/// Blocks the second producer must be ahead by; one would do, since every block carries the
/// same work, but the lead is read before the connection and the producer keeps mining.
const LEAD: u64 = 3;
const FIRST_PRODUCER: u64 = 1;
const SECOND_PRODUCER: u64 = 2;
const WAIT: Duration = Duration::from_secs(120);

fn config(
    peers: Vec<SocketAddr>,
    producer_id: Option<u64>,
    batches_per_minute: u64,
) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        params: ChainParams {
            network: NetworkId(43),
            difficulty: TEST_DIFFICULTY,
        },
        producer_id,
        batches_per_minute,
        seed: 2,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_switches_to_a_heavier_chain_mined_apart_and_its_batches_return_to_the_pool() {
    // The first producer mines with batches; the follower relays and holds its chain.
    let first_producer = launch(&config(vec![], Some(FIRST_PRODUCER), 600))
        .await
        .unwrap();
    let first_addr = first_producer.handle().local_addr().unwrap();
    let follower = launch(&config(vec![first_addr], None, 0)).await.unwrap();
    wait_for("the follower holding batched blocks", || async {
        let chain = follower.chain_watch().await;
        chain.height() >= STALE_BLOCKS && chain.blocks_with_batches() >= 1
    })
    .await;

    // Partition: the first producer goes away and the follower's chain stands still.
    first_producer.shutdown().await;
    wait_for("the follower losing its peer", || async {
        follower.handle().num_peers().await.unwrap() == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stale_height = follower.chain_watch().await.height();
    assert_eq!(follower.handle().tip().await.unwrap().height, stale_height);
    let stale_status = follower.status().await.unwrap();
    assert_eq!(stale_status.producer.num_reorgs, 0);
    assert_eq!(
        follower
            .chain_watch()
            .await
            .blocks_by(reward_address(FIRST_PRODUCER)),
        stale_height.0
    );
    // Some of the batches the follower admitted sit in the stale blocks, not in its pool.
    assert!(
        stale_status.producer.pool_size
            < usize::try_from(stale_status.producer.batches_admitted).unwrap(),
        "{stale_status}"
    );

    // The second producer mines a heavier chain on its own, without batches.
    let second_producer = launch(&config(vec![], Some(SECOND_PRODUCER), 0))
        .await
        .unwrap();
    let second_addr = second_producer.handle().local_addr().unwrap();
    wait_for("the second producer's lead", || async {
        second_producer.chain_watch().await.height() >= stale_height.plus(LEAD)
    })
    .await;
    assert_eq!(second_producer.chain_watch().await.blocks_with_batches(), 0);

    // The follower meets the heavier chain and switches to it.
    follower.handle().add_candidate(second_addr).await.unwrap();
    wait_for("the switch", || async {
        follower.chain_watch().await.num_reorgs() == 1
    })
    .await;
    let switched_status = follower.status().await.unwrap();
    {
        let chain = follower.chain_watch().await;
        assert_eq!(chain.num_reorgs(), 1);
        assert_eq!(chain.max_reorg_depth(), stale_height.0);
        assert_eq!(chain.blocks_dropped(), stale_height.0);
        assert_eq!(chain.blocks_by(reward_address(FIRST_PRODUCER)), 0);
        assert_eq!(
            chain.blocks_by(reward_address(SECOND_PRODUCER)),
            chain.height().0
        );
        assert!(chain.height() > stale_height, "{}", chain.height());
    }
    // Every batch the follower holds came from the abandoned chain and is back in the pool;
    // the new chain includes none of them, since nothing announces returned batches.
    assert_eq!(
        switched_status.producer.pool_size,
        usize::try_from(switched_status.producer.batches_admitted).unwrap(),
        "{switched_status}"
    );
    assert_eq!(switched_status.producer.blocks_found, 0);
    assert_eq!(switched_status.producer.own_in_chain, 0);

    // From then on the follower tracks the second producer without further switches.
    let switched_height = follower.chain_watch().await.height();
    wait_for("the follower following the new chain", || async {
        let follower_tip = follower.handle().tip().await.unwrap();
        follower_tip.height >= switched_height.plus(LEAD)
            && follower_tip.hash == second_producer.handle().tip().await.unwrap().hash
    })
    .await;
    assert_eq!(follower.chain_watch().await.num_reorgs(), 1);

    follower.shutdown().await;
    second_producer.shutdown().await;
}
