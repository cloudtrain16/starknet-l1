//! A devnet's wallet told to pay between its first accounts only leaves the others alone: it
//! neither spends from them nor pays them, so a person who uses one sees no nonce or balance
//! move but by what they sent.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{ChainParams, FUNDED_BALANCE};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, launch};
use starknet_pq_p2p::storage::AccountRecord;
use starknet_pq_p2p::transaction::{Amount, Nonce, SignatureScheme};
use starknet_pq_p2p::units::NetworkId;
use starknet_pq_producer::runner::RunError;

const WAIT: Duration = Duration::from_secs(120);
const NUM_FUNDED_ACCOUNTS: usize = 8;
/// The accounts the wallet pays between: the first ones.
const NUM_WALLET_ACCOUNTS: usize = 3;
/// Transactions of the wallet that must be included before the check: several per account.
const TARGET_WALLET_TXS: u64 = 12;

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(46),
    // Tests run unoptimized but for the hash itself: a block every few hundred milliseconds.
    difficulty: 100_000,
    // The scheme the devnet runs by default.
    scheme: SignatureScheme::SlhBlake2s128s,
    num_funded_accounts: NUM_FUNDED_ACCOUNTS as u64,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A producer when `producer_id` is given; otherwise the network's wallet, limited to its
/// first accounts.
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
        payment_interval: producer_id.is_none().then_some(Duration::from_millis(50)),
        split_accounts: false,
        seed: 3,
        status_interval: Duration::from_secs(1),
        run_for: None,
        data_dir: None,
        metrics_listen: None,
        api_listen: None,
        wallet_accounts: producer_id.is_none().then_some(NUM_WALLET_ACCOUNTS as u64),
        verbose: false,
        proof_format: None,
        replace_proven_signatures: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limited_wallet_leaves_the_other_funded_accounts_untouched() {
    let producer = launch(&config(vec![], Some(1))).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let miner = launch(&config(vec![], Some(1)).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    let wallet = launch(&config(vec![producer_addr], None)).await.unwrap();

    // Wait until the wallet's accounts have had several transactions included each.
    let started = Instant::now();
    loop {
        let mut wallet_txs_included = 0;
        for index in 0..NUM_WALLET_ACCOUNTS {
            let address = producer.accounts.address(index);
            wallet_txs_included += producer.handle().account(address).await.unwrap().nonce.0;
        }
        if wallet_txs_included >= TARGET_WALLET_TXS {
            break;
        }
        assert!(
            started.elapsed() < WAIT,
            "timed out waiting for the wallet's payments: {wallet_txs_included} included"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The wallet's accounts moved; every other funded account is exactly as the genesis made it.
    for index in NUM_WALLET_ACCOUNTS..NUM_FUNDED_ACCOUNTS {
        let address = producer.accounts.address(index);
        assert_eq!(
            producer.handle().account(address).await.unwrap(),
            AccountRecord {
                balance: Amount(FUNDED_BALANCE),
                nonce: Nonce(0),
                ..AccountRecord::default()
            },
            "funded account {index} is outside the wallet's"
        );
    }
    wallet.shutdown().await;
    miner.shutdown().await;
    producer.shutdown().await;
}

#[tokio::test]
async fn a_wallet_limited_to_one_account_does_not_start() {
    let config = DevnetConfig {
        wallet_accounts: Some(1),
        ..config(vec![], None)
    };
    let Err(error) = launch(&config).await else {
        panic!("a wallet with one account started");
    };
    assert!(
        matches!(&error, RunError::Io(io_error)
            if io_error.kind() == std::io::ErrorKind::InvalidInput),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "a wallet needs two accounts to pay between, and has 1"
    );
}
