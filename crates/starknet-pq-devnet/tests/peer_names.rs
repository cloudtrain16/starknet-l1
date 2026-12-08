//! A peer given by name: the name is resolved, the peer is dialed, and the two nodes sync.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::ChainParams;
use starknet_pq_devnet::devnet_producer::{DevnetConfig, launch};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{Height, NetworkId};

const WAIT: Duration = Duration::from_secs(120);

fn config(producer_id: Option<u64>, peer_names: Vec<String>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers: vec![],
        peer_names,
        params: ChainParams {
            network: NetworkId(47),
            difficulty: 100_000,
            scheme: SignatureScheme::SlhBlake2s128s,
            // The fewest a network may fund: nothing here pays, and every process derives the
            // funded accounts' keys when it starts.
            num_funded_accounts: 2,
            block_interval_secs: 10,
            difficulty_period_blocks: None,
        },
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_given_by_name_is_resolved_and_dialed() {
    let producer = launch(&config(Some(1), vec![])).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let port = producer_addr.port();
    let miner = launch(&config(None, vec![]).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    // `localhost` may resolve to an IPv6 address too, where nothing listens: the IPv4 one
    // connects all the same. The second name does not resolve at all and is only retried.
    let names = vec![
        format!("localhost:{port}"),
        "no-such-host.invalid:9000".to_string(),
    ];
    let follower = launch(&config(None, names)).await.unwrap();
    let started = Instant::now();
    loop {
        let synced = follower.handle().num_peers().await.unwrap() == 1
            && follower.handle().tip().await.unwrap().height >= Height(3);
        if synced {
            break;
        }
        assert!(
            started.elapsed() < WAIT,
            "the follower never synced by name"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    follower.shutdown().await;
    miner.shutdown().await;
    producer.shutdown().await;
}
