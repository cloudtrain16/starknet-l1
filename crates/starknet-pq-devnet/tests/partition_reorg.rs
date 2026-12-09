//! A producer that followed one producer meets a heavier chain mined apart from it and switches:
//! the switch is counted once, at the full depth of the abandoned chain; the abandoned
//! blocks are reverted, which takes the account state back to genesis before the new chain is
//! applied; their transactions return to its pool; and it follows the new chain from then on.
//!
//! The partition is made deterministic by shutting the first producer down before the
//! second one is started, so the follower's chain stands still while the heavier one grows.
//! Each side has its own miner, connected to that side's producer alone.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{BLOCK_REWARD, ChainParams, FUNDED_BALANCE, reward_address};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch};
use starknet_pq_p2p::storage::{AccountRecord, AlertLevel};
use starknet_pq_p2p::transaction::{Amount, Nonce, SignatureScheme};
use starknet_pq_p2p::units::{Height, NetworkId};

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

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(43),
    difficulty: TEST_DIFFICULTY,
    // The scheme the devnet runs by default.
    scheme: SignatureScheme::SlhBlake2s128s,
    num_funded_accounts: 32,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A node that keeps a pool: a producer when `producer_id` is given, a relay otherwise.
fn config(peers: Vec<SocketAddr>, producer_id: Option<u64>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: PARAMS,
        relay_txs: true,
        producer_id,
        miner: false,
        job_refresh: Duration::from_secs(1),
        payment_interval: None,
        split_accounts: false,
        seed: 2,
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

/// The records of the accounts the genesis state funds, as `producer` holds them.
async fn funded_accounts(producer: &DevnetProducer) -> Vec<AccountRecord> {
    let mut accounts = Vec::new();
    for index in 0..producer.accounts.len() {
        let address = producer.accounts.address(index);
        accounts.push(producer.handle().account(address).await.unwrap());
    }
    accounts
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
async fn a_follower_switches_to_a_heavier_chain_mined_apart_and_reverts_its_state() {
    // The first producer mines the wallet's transactions; the follower relays and holds its
    // chain.
    let first_producer = launch(&config(vec![], Some(FIRST_PRODUCER))).await.unwrap();
    let first_addr = first_producer.handle().local_addr().unwrap();
    let first_miner = launch(&config(vec![], None).miner_of_network(vec![first_addr]))
        .await
        .unwrap();
    let follower = launch(&config(vec![first_addr], None)).await.unwrap();
    let wallet = launch(&DevnetConfig {
        relay_txs: false,
        payment_interval: Some(Duration::from_millis(100)),
        ..config(vec![first_addr], None)
    })
    .await
    .unwrap();
    wait_for("the follower holding blocks with transactions", || async {
        let chain = follower.chain_watch().await;
        chain.height() >= STALE_BLOCKS && chain.blocks_with_txs() >= 1
    })
    .await;

    // Partition: the wallet, the first producer and its miner go away and the follower's chain
    // stands still.
    wallet.shutdown().await;
    first_miner.shutdown().await;
    first_producer.shutdown().await;
    wait_for("the follower losing its peer", || async {
        follower.handle().num_peers().await.unwrap() == 0
    })
    .await;
    // The service handles or drops what it read from a peer before it reports the peer gone,
    // and the node ignores a peer it no longer has, so the follower's tip no longer moves. The
    // chain watch follows the tip on its own task, so it is waited for.
    let stale_height = follower.handle().tip().await.unwrap().height;
    wait_for("the chain watch reaching the follower's tip", || async {
        follower.chain_watch().await.height() == stale_height
    })
    .await;
    let stale_status = follower.status().await.unwrap();
    assert_eq!(stale_status.producer.num_reorgs, 0);
    assert_eq!(
        follower
            .chain_watch()
            .await
            .blocks_by(reward_address(FIRST_PRODUCER)),
        stale_height.0
    );
    // The follower applied the stale blocks: funded accounts spent, and the first producer was
    // paid for every block.
    let stale_accounts = funded_accounts(&follower).await;
    assert!(stale_accounts.iter().any(|record| *record.nonce > 0));
    let first_reward = follower
        .handle()
        .account(reward_address(FIRST_PRODUCER))
        .await
        .unwrap();
    // The constant reward for every block, and the tips of the transactions on top.
    assert!(*first_reward.balance > BLOCK_REWARD * u128::from(stale_height.0));

    // The second producer mines a heavier chain on its own, without transactions.
    let second_producer = launch(&config(vec![], Some(SECOND_PRODUCER)))
        .await
        .unwrap();
    let second_addr = second_producer.handle().local_addr().unwrap();
    let second_miner = launch(&config(vec![], None).miner_of_network(vec![second_addr]))
        .await
        .unwrap();
    wait_for("the second producer's lead", || async {
        second_producer.chain_watch().await.height() >= stale_height.plus(LEAD)
    })
    .await;
    assert_eq!(second_producer.chain_watch().await.blocks_with_txs(), 0);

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
    // The stale blocks were reverted, each from its undo record: every
    // funded account is back at its genesis record, and the first producer's rewards are gone.
    // The new chain holds no transaction, and nothing announces returned ones, so it stays so.
    let genesis_record = AccountRecord {
        balance: Amount(FUNDED_BALANCE),
        nonce: Nonce(0),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    };
    assert!(
        funded_accounts(&follower)
            .await
            .iter()
            .all(|record| *record == genesis_record)
    );
    assert_eq!(
        follower
            .handle()
            .account(reward_address(FIRST_PRODUCER))
            .await
            .unwrap(),
        AccountRecord::default()
    );
    // The reverted blocks' transactions are live again: one per sender is back in the pool,
    // a sender's later ones wait behind it.
    assert!(switched_status.producer.pool_size >= 1, "{switched_status}");
    assert!(
        switched_status.producer.pool_size <= usize::try_from(PARAMS.num_funded_accounts).unwrap(),
        "{switched_status}"
    );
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
    second_miner.shutdown().await;
    second_producer.shutdown().await;
}
