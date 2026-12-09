//! Three producers on localhost, with one miner that seals for all of them, make one chain:
//! their tips converge, every main-chain block is one of theirs, more than one producer's
//! blocks survive, the fabricated
//! transactions a wallet node sends end up in blocks on all of them, and applying those blocks
//! leaves all of them with the same account state.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{ChainParams, reward_address};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch};
use starknet_pq_p2p::storage::{AccountRecord, ChainTip};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{Height, NetworkId};

/// Expected hashes per block. Tests run unoptimized but for the hash itself, so the miner's
/// one thread finds a block within a few hundred milliseconds.
const TEST_DIFFICULTY: u64 = 100_000;
/// Blocks every producer must see on the main chain before the checks. The chance that one
/// producer mined all of them is about `3 · 3^-20`.
const TARGET_HEIGHT: Height = Height(20);
const WAIT: Duration = Duration::from_secs(120);

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(42),
    difficulty: TEST_DIFFICULTY,
    // The scheme the devnet runs by default.
    scheme: SignatureScheme::SlhBlake2s128s,
    // Every process derives the funded accounts' keys when it starts, and the wallet needs few.
    num_funded_accounts: 8,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A producer when `producer_id` is given; otherwise the network's wallet, a node that does not
/// mine or keep a pool and sends ten payments a second.
fn config(peers: Vec<SocketAddr>, producer_id: Option<u64>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: PARAMS,
        relay_txs: producer_id.is_some(),
        producer_id,
        miner: false,
        job_refresh: Duration::from_secs(1),
        payment_interval: producer_id.is_none().then_some(Duration::from_millis(100)),
        // Each account's payments go to one of the wallet's two producers only.
        split_accounts: producer_id.is_none(),
        seed: 1,
        status_interval: Duration::from_secs(1),
        run_for: None,
        data_dir: None,
        metrics_listen: None,
        api_listen: None,
        wallet_accounts: None,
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
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A producer's tip and the records of the funded accounts and the three reward accounts,
/// read before and after to make sure the tip did not move in between.
async fn snapshot(producer: &DevnetProducer) -> (ChainTip, Vec<AccountRecord>) {
    loop {
        let tip = producer.handle().tip().await.unwrap();
        let mut accounts = Vec::new();
        for index in 0..producer.accounts.len() {
            let address = producer.accounts.address(index);
            accounts.push(producer.handle().account(address).await.unwrap());
        }
        for producer_id in 1..=3 {
            let address = reward_address(producer_id);
            accounts.push(producer.handle().account(address).await.unwrap());
        }
        if producer.handle().tip().await.unwrap() == tip {
            return (tip, accounts);
        }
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
async fn three_producers_converge_on_one_chain_and_one_state() {
    let producer_0 = launch(&config(vec![], Some(1))).await.unwrap();
    let addr_0 = producer_0.handle().local_addr().unwrap();
    let producer_1 = launch(&config(vec![addr_0], Some(2))).await.unwrap();
    let addr_1 = producer_1.handle().local_addr().unwrap();
    let producer_2 = launch(&config(vec![addr_0, addr_1], Some(3)))
        .await
        .unwrap();
    let addr_2 = producer_2.handle().local_addr().unwrap();
    let producers = [producer_0, producer_1, producer_2];
    // Candidates are not relayed: the miner is connected to every producer.
    let miner = launch(&config(vec![], Some(1)).miner_of_network(vec![addr_0, addr_1, addr_2]))
        .await
        .unwrap();
    // The wallet reaches the network through two of the producers; the third learns the
    // transactions from them.
    let wallet = launch(&config(vec![addr_0, addr_1], None)).await.unwrap();

    wait_for("full mesh", || async {
        producers[0].handle().num_peers().await.unwrap() == 4
            && producers[1].handle().num_peers().await.unwrap() == 4
            && producers[2].handle().num_peers().await.unwrap() == 3
            && wallet.handle().num_peers().await.unwrap() == 2
            && miner.handle().num_peers().await.unwrap() == 3
    })
    .await;
    wait_for("tips agreeing at the target height", || {
        all_tips_agree_at(&producers, TARGET_HEIGHT)
    })
    .await;
    wait_for("a block with transactions on every producer", || async {
        let mut all = true;
        for producer in &producers {
            all &= producer.chain_watch().await.blocks_with_txs() > 0;
        }
        all
    })
    .await;
    // No header says anything about the state: the producers agree on it because they applied
    // the same blocks. Read each one's tip and accounts; at a moment when the tips agree, the
    // accounts must too.
    wait_for("the same state at the same tip", || async {
        let mut snapshots = Vec::with_capacity(producers.len());
        for producer in &producers {
            snapshots.push(snapshot(producer).await);
        }
        let same_tip = snapshots
            .iter()
            .all(|(tip, _)| tip.hash == snapshots[0].0.hash);
        if same_tip {
            assert!(
                snapshots
                    .iter()
                    .all(|(_, accounts)| *accounts == snapshots[0].1),
                "one tip, different states"
            );
            let spent = snapshots[0].1.iter().any(|record| *record.nonce > 0);
            assert!(spent, "transactions were applied");
        }
        same_tip
    })
    .await;

    // The waits above read each node's tip. The chain watch follows the tip in a task of its
    // own, so it reaches a height some time after the node does: wait for it as well.
    wait_for("every chain watch at the target height", || async {
        let mut all = true;
        for producer in &producers {
            all &= producer.chain_watch().await.height() >= TARGET_HEIGHT;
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
    // The wallet: its payments were included, and what it tracks is the chain's state.
    wait_for("the wallet seeing its payments confirmed", || async {
        wallet
            .status()
            .await
            .unwrap()
            .wallet
            .is_some_and(|stats| stats.confirmed >= 3)
    })
    .await;
    let wallet_status = wallet.status().await.unwrap();
    let wallet_stats = wallet_status.wallet.expect("the process runs a wallet");
    assert_eq!(wallet_stats.num_accounts, wallet.accounts.len());
    assert!(
        wallet_stats.sent >= wallet_stats.confirmed,
        "{wallet_status}"
    );
    assert!(wallet_stats.balance > 0, "{wallet_status}");
    assert_eq!(wallet_status.miner, None, "a wallet does not mine");
    assert!(wallet_status.to_string().contains("| wallet: accounts="));
    // Every producer pooled the wallet's transactions, the one it is not connected to included.
    for producer in &producers {
        let status = producer.status().await.unwrap();
        assert_eq!(status.wallet, None);
        assert!(status.producer.txs_pooled > 0, "{status}");
    }
    // The producers hashed nothing; the miner sealed every block of the chain, and more when
    // two candidates were sealed on one tip.
    let mut own_blocks = 0;
    for producer in &producers {
        let status = producer.status().await.unwrap();
        assert_eq!(status.miner, None, "{status}");
        own_blocks += status.producer.own_in_chain;
    }
    let miner_status = miner.status().await.unwrap();
    let sealing = miner_status.miner.expect("the process runs a miner");
    assert!(sealing.seals_sent >= own_blocks, "{miner_status}");
    assert!(own_blocks >= TARGET_HEIGHT.0, "{own_blocks}");
    assert!(sealing.hashes >= sealing.seals_sent, "{miner_status}");
    assert!(sealing.jobs_started >= sealing.seals_sent, "{miner_status}");
    assert_eq!(miner_status.producer.own_in_chain, 0);
    assert!(miner_status.to_string().contains("| miner: sealed="));
    wallet.shutdown().await;
    miner.shutdown().await;
    for producer in producers {
        producer.shutdown().await;
    }
}
