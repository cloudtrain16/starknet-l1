//! A producer and a wallet that keep their tables on disk are stopped and started again: the
//! producer comes back with the tip and the account state it stopped at, without a peer to
//! sync from, and that state is what a new node computes by validating the stored chain; then
//! the two continue the chain. A data directory of another network is refused. And the order
//! in which processes start does not matter.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{ChainParams, reward_address};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch};
use starknet_pq_p2p::storage::{AccountRecord, ChainTip};
use starknet_pq_p2p::transaction::{Nonce, SignatureScheme};
use starknet_pq_p2p::units::{Height, NetworkId};
use tempfile::TempDir;

const PRODUCER: u64 = 1;
const OTHER_PRODUCER: u64 = 2;
const WAIT: Duration = Duration::from_secs(120);

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(44),
    // Expected hashes per block. Tests run unoptimized, where a thread hashes a few hundred
    // thousand headers per second.
    difficulty: 100_000,
    // The scheme the devnet runs by default.
    scheme: SignatureScheme::SlhBlake2s128s,
    // Every process derives the funded accounts' keys when it starts, and the wallet needs few.
    num_funded_accounts: 8,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A node that keeps a pool and does not mine or pay, on `data_dir` if given.
fn config(peers: Vec<SocketAddr>, data_dir: Option<&Path>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: PARAMS,
        relay_txs: true,
        producer_id: None,
        miner: false,
        job_refresh: Duration::from_secs(1),
        payment_interval: None,
        split_accounts: false,
        seed: 1,
        data_dir: data_dir.map(Path::to_path_buf),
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

fn producer_config(data_dir: &Path) -> DevnetConfig {
    DevnetConfig {
        producer_id: Some(PRODUCER),
        ..config(vec![], Some(data_dir))
    }
}

fn wallet_config(producer: SocketAddr, data_dir: &Path) -> DevnetConfig {
    DevnetConfig {
        relay_txs: false,
        payment_interval: Some(Duration::from_millis(100)),
        ..config(vec![producer], Some(data_dir))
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

/// The tip and the records of the funded accounts and the producer's reward account. Only
/// for a node whose tip stands still.
async fn snapshot(node: &DevnetProducer) -> (ChainTip, Vec<AccountRecord>) {
    let tip = node.handle().tip().await.unwrap();
    let mut accounts = Vec::new();
    for index in 0..node.accounts.len() {
        let address = node.accounts.address(index);
        accounts.push(node.handle().account(address).await.unwrap());
    }
    accounts.push(
        node.handle()
            .account(reward_address(PRODUCER))
            .await
            .unwrap(),
    );
    assert_eq!(node.handle().tip().await.unwrap(), tip);
    (tip, accounts)
}

async fn confirmed(wallet: &DevnetProducer) -> u64 {
    wallet
        .status()
        .await
        .unwrap()
        .wallet
        .expect("the process runs a wallet")
        .confirmed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_producer_continues_from_its_stored_tip_and_state() {
    let directory = TempDir::new().unwrap();
    let producer_dir = directory.path().join("producer");
    let wallet_dir = directory.path().join("wallet");

    // First run: the producer's blocks, sealed by a miner, hold the wallet's payments.
    let producer = launch(&producer_config(&producer_dir)).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let miner = launch(&config(vec![], None).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    let wallet = launch(&wallet_config(producer_addr, &wallet_dir))
        .await
        .unwrap();
    wait_for("payments in blocks", || async {
        confirmed(&wallet).await >= 5 && producer.handle().tip().await.unwrap().height >= Height(5)
    })
    .await;
    let seen_tip = producer.handle().tip().await.unwrap();
    wallet.shutdown().await;
    miner.shutdown().await;
    producer.shutdown().await;

    // Second run, alone and without mining: the tip and the state come from the disk.
    let restarted = launch(&config(vec![], Some(&producer_dir))).await.unwrap();
    let (tip, accounts) = snapshot(&restarted).await;
    assert!(
        tip.height >= seen_tip.height,
        "{tip:?} is behind {seen_tip:?}"
    );
    // The status reports the stored chain before any new block arrives.
    let status = restarted.status().await.unwrap().producer;
    assert_eq!((status.height, status.tip), (tip.height, tip.hash));
    assert!(status.blocks_with_txs >= 1, "{status}");
    assert!(
        restarted
            .handle()
            .header(seen_tip.hash)
            .await
            .unwrap()
            .is_some(),
        "the tip seen before the stop is not stored"
    );
    assert!(
        accounts
            .iter()
            .filter(|record| record.nonce > Nonce(0))
            .count()
            >= 5,
        "the payments are not in the stored state"
    );
    let reward_account = accounts.last().unwrap();
    assert!(
        reward_account.balance.0 > 0,
        "the rewards are not in the stored state"
    );

    // A new node in memory syncs the stored chain from it, validates every block, and arrives
    // at the same state: what was stored is the state of the stored chain.
    let restarted_addr = restarted.handle().local_addr().unwrap();
    let verifier = launch(&config(vec![restarted_addr], None)).await.unwrap();
    wait_for("the new node syncing the stored chain", || async {
        verifier.handle().tip().await.unwrap() == tip
    })
    .await;
    assert_eq!(snapshot(&verifier).await, (tip, accounts.clone()));
    verifier.shutdown().await;
    restarted.shutdown().await;

    // Third run: the same again from the disk, then the producer and the wallet continue. The
    // miner starts from genesis and syncs the chain from the producer before it seals.
    let producer = launch(&producer_config(&producer_dir)).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let miner = launch(&config(vec![], None).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    let wallet = launch(&wallet_config(producer_addr, &wallet_dir))
        .await
        .unwrap();
    // The wallet's node kept its own copy of the chain, at most a block behind the producer's.
    assert!(wallet.handle().tip().await.unwrap().height + 1 >= seen_tip.height);
    wait_for("the chain and the payments continuing", || async {
        let now = producer.handle().tip().await.unwrap();
        now.height >= Height(tip.height.0 + 3)
            && wallet.handle().tip().await.unwrap().height >= Height(tip.height.0 + 3)
            && confirmed(&wallet).await >= 3
    })
    .await;
    // The continued chain is on top of the stored one.
    assert!(producer.handle().header(tip.hash).await.unwrap().is_some());
    wallet.shutdown().await;
    miner.shutdown().await;
    producer.shutdown().await;

    // The directory belongs to this network.
    let other_network = DevnetConfig {
        params: ChainParams {
            network: NetworkId(PARAMS.network.0 + 1),
            ..PARAMS
        },
        ..config(vec![], Some(&producer_dir))
    };
    let Err(error) = launch(&other_network).await else {
        panic!("a data directory of another network was accepted");
    };
    assert!(error.to_string().contains("another network"), "{error}");
    // And to this signature scheme, which the genesis block does not say.
    let other_scheme = DevnetConfig {
        params: ChainParams {
            scheme: SignatureScheme::SlhDsaSha2_128s,
            ..PARAMS
        },
        ..config(vec![], Some(&producer_dir))
    };
    let Err(error) = launch(&other_scheme).await else {
        panic!("a data directory of another signature scheme was accepted");
    };
    assert!(error.to_string().contains("other parameters"), "{error}");
    // And to the rule its targets follow: this chain's difficulty is fixed, and a run that
    // adjusts it would reject the chain's own blocks after the first period.
    let adjusted = DevnetConfig {
        params: ChainParams {
            difficulty_period_blocks: Some(60),
            ..PARAMS
        },
        ..config(vec![], Some(&producer_dir))
    };
    let Err(error) = launch(&adjusted).await else {
        panic!("a data directory of a fixed difficulty was accepted by a run that adjusts it");
    };
    assert!(error.to_string().contains("other parameters"), "{error}");
    assert!(
        error.to_string().contains("difficulty-period-blocks=60"),
        "{error}"
    );
    // And to the accounts its state started with.
    let more_accounts = DevnetConfig {
        params: ChainParams {
            num_funded_accounts: PARAMS.num_funded_accounts + 1,
            ..PARAMS
        },
        ..config(vec![], Some(&producer_dir))
    };
    let Err(error) = launch(&more_accounts).await else {
        panic!("a data directory of other funded accounts was accepted");
    };
    assert!(error.to_string().contains("other parameters"), "{error}");
    // None of the refusals changed what the directory is bound to.
    launch(&config(vec![], Some(&producer_dir)))
        .await
        .unwrap()
        .shutdown()
        .await;
}

/// The tip and the account records of two nodes at a moment when both are on the same tip.
async fn common_snapshot(
    first: &DevnetProducer,
    second: &DevnetProducer,
) -> (ChainTip, Vec<AccountRecord>, Vec<AccountRecord>) {
    let started = Instant::now();
    loop {
        let before = first.handle().tip().await.unwrap();
        let (second_tip, second_accounts) = moving_snapshot(second).await;
        let (first_tip, first_accounts) = moving_snapshot(first).await;
        if before == first_tip && first_tip == second_tip {
            return (first_tip, first_accounts, second_accounts);
        }
        assert!(started.elapsed() < WAIT, "the two nodes never shared a tip");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// [`snapshot`] of a node whose tip moves: read again until the tip stood still meanwhile.
async fn moving_snapshot(node: &DevnetProducer) -> (ChainTip, Vec<AccountRecord>) {
    loop {
        let tip = node.handle().tip().await.unwrap();
        let mut accounts = Vec::new();
        for index in 0..node.accounts.len() {
            let address = node.accounts.address(index);
            accounts.push(node.handle().account(address).await.unwrap());
        }
        for producer_id in [PRODUCER, OTHER_PRODUCER] {
            let address = reward_address(producer_id);
            accounts.push(node.handle().account(address).await.unwrap());
        }
        if node.handle().tip().await.unwrap() == tip {
            return (tip, accounts);
        }
    }
}

/// A producer on disk is stopped and started again while another producer keeps mining the
/// wallet's payments: it comes back at its stored tip or later, catches up, mines again, and
/// the two agree on the account state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_producer_restarted_while_another_mines_catches_up_and_mines_again() {
    let directory = TempDir::new().unwrap();
    let restarted_dir = directory.path().join("restarted");

    let running = launch(&DevnetConfig {
        producer_id: Some(OTHER_PRODUCER),
        ..config(vec![], None)
    })
    .await
    .unwrap();
    let running_addr = running.handle().local_addr().unwrap();
    let wallet = launch(&DevnetConfig {
        relay_txs: false,
        payment_interval: Some(Duration::from_millis(100)),
        ..config(vec![running_addr], None)
    })
    .await
    .unwrap();
    let on_disk = DevnetConfig {
        peers: vec![running_addr],
        ..producer_config(&restarted_dir)
    };
    let first_run = launch(&on_disk).await.unwrap();
    // One miner seals for both producers.
    let first_run_addr = first_run.handle().local_addr().unwrap();
    let miner = launch(&config(vec![], None).miner_of_network(vec![running_addr, first_run_addr]))
        .await
        .unwrap();
    wait_for("both producers mining payments", || async {
        let status = first_run.status().await.unwrap().producer;
        status.own_in_chain >= 2 && status.height >= Height(6) && confirmed(&wallet).await >= 3
    })
    .await;
    let stopped_at = first_run.handle().tip().await.unwrap();
    first_run.shutdown().await;

    // The chain goes on without it.
    wait_for("the other producer continuing alone", || async {
        running.handle().tip().await.unwrap().height >= Height(stopped_at.height.0 + 5)
    })
    .await;

    let second_run = launch(&on_disk).await.unwrap();
    // Before anything else, it stands at least where it stopped.
    assert!(second_run.handle().tip().await.unwrap().height >= stopped_at.height);
    let own_blocks_stored = second_run.status().await.unwrap().producer.own_in_chain;
    // It listens on a new port: the miner is told where.
    let second_run_addr = second_run.handle().local_addr().unwrap();
    miner
        .handle()
        .add_static_peer(second_run_addr)
        .await
        .unwrap();
    let rejoined_at = running.handle().tip().await.unwrap().height;
    wait_for(
        "the restarted producer mining on the common chain",
        || async {
            let status = second_run.status().await.unwrap().producer;
            status.own_in_chain >= own_blocks_stored + 2
                && status.height >= Height(rejoined_at.0 + 3)
        },
    )
    .await;
    let (tip, running_accounts, restarted_accounts) = common_snapshot(&running, &second_run).await;
    assert!(tip.height > rejoined_at);
    assert_eq!(running_accounts, restarted_accounts);
    // The block it stopped at is still part of what it stores.
    assert!(
        second_run
            .handle()
            .header(stopped_at.hash)
            .await
            .unwrap()
            .is_some()
    );
    wallet.shutdown().await;
    miner.shutdown().await;
    second_run.shutdown().await;
    running.shutdown().await;
}

/// The order in which the processes of a network start does not matter: a peer that is not
/// listening yet is dialed again until it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_starts_later_is_dialed_again() {
    // The early node's first dial reaches a listener that closes it, so that the connection
    // below can only come from a later dial.
    let first_dial_target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let late_addr = first_dial_target.local_addr().unwrap();
    let early = launch(&config(vec![late_addr], None)).await.unwrap();
    let (first_dial, _) = tokio::time::timeout(Duration::from_secs(30), first_dial_target.accept())
        .await
        .expect("the early node dials the late node's address")
        .unwrap();
    drop(first_dial);
    drop(first_dial_target);
    let late = launch(&DevnetConfig {
        listen: late_addr,
        ..config(vec![], None)
    })
    .await
    .unwrap();
    wait_for("the early node reaching the late one", || async {
        early.handle().num_peers().await.unwrap() == 1
            && late.handle().num_peers().await.unwrap() == 1
    })
    .await;
    early.shutdown().await;
    late.shutdown().await;
}
