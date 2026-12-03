//! A prover proves the authorizations of a devnet's chain, and a node that starts later syncs
//! that chain from it, taking every transaction on a proof and verifying no signature.
//!
//! A producer mines and a wallet sends three payments or four, signed with SLH-BLAKE2s-128s.
//! Then both stop, so the chain is fixed. The prover's node followed it, verifying signatures;
//! the prover then proves it under the insecure test format, one range per block with
//! transactions (N = 1), each block taken once one block is above it (D = 1), and its node
//! checks, keeps and serves each proof. A node with the stwo verifier then syncs from the prover
//! alone. Its first proof request is answered with every proof, since there are at most four
//! ranges, and the bodies follow the proofs on the same connection. So every transaction is
//! fetched as a body alone and taken on its proof, no signature is verified and no
//! authorization is fetched, and the node ends in the prover's state. The prover keeps the
//! authorizations of what it proved; the syncing node holds none (design §8.8).
//!
//! The same flow runs twice: with the prover proving on its own thread, and with it proving on
//! two proving workers that connect to it over localhost.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prover_node::chain_proof_loop::ChainProofLoop;
use prover_node::proof_format::ProofFormat;
use prover_node::prover_loop::ProverLoop;
use prover_node::prover_metrics::ProverMetrics;
use prover_node::proving_worker::ProvingWorker;
use prover_node::range_policy::RangePolicy;
use prover_node::range_prover::RangeProver;
use prover_node::stwo_verifier::StwoProofVerifier;
use prover_node::worker_pool::WorkerPool;
use prover_node::worker_process::{WorkerConfig, run_worker};
use starknet_pq_devnet::chain_params::{ChainParams, reward_address};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, DevnetProducer, launch, launch_with};
use starknet_pq_net::service::NodeHandle;
use starknet_pq_p2p::authorization_proof::AuthorizationProofSettings;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::message::Message;
use starknet_pq_p2p::storage::AccountRecord;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{Height, NetworkId};
use starknet_pq_producer::runner::ProofVerification;

/// Expected hashes per block: the producer is unoptimized in tests, so a block every few
/// hundred milliseconds.
const TEST_DIFFICULTY: u64 = 100_000;
const WAIT: Duration = Duration::from_secs(300);
const FORMAT: ProofFormat = ProofFormat::InsecureTest;
/// Slow enough that the wallet is stopped before a fifth payment.
const PAYMENT_INTERVAL: Duration = Duration::from_secs(2);

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(44),
    difficulty: TEST_DIFFICULTY,
    // The scheme the proofs cover.
    scheme: SignatureScheme::SlhBlake2s128s,
    num_funded_accounts: 4,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A producer with `producer_id`, a wallet with `payment_interval`, or else a node that does
/// neither.
fn config(
    peers: Vec<SocketAddr>,
    producer_id: Option<u64>,
    payment_interval: Option<Duration>,
) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: PARAMS,
        relay_txs: producer_id.is_some(),
        producer_id,
        miner_id: None,
        job_refresh: Duration::from_secs(1),
        payment_interval,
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

/// `verifier` for a node that discards the authorizations of proven blocks or, a prover's node,
/// keeps them.
fn verification(
    verifier: StwoProofVerifier,
    discard_proven_authorizations: bool,
) -> Option<ProofVerification> {
    Some(ProofVerification {
        verifier: Box::new(verifier),
        settings: AuthorizationProofSettings {
            discard_proven_authorizations,
            ..AuthorizationProofSettings::DEFAULT
        },
    })
}

/// The index of the kind of message named `name` in the message statistics.
fn kind(name: &str) -> usize {
    Message::KIND_NAMES
        .iter()
        .position(|kind_name| *kind_name == name)
        .expect("a kind of message")
}

/// The blocks of the node's chain that hold transactions, in chain order.
async fn blocks_with_txs(handle: &NodeHandle) -> Vec<BlockHash> {
    let tip = handle.tip().await.unwrap();
    let mut blocks = Vec::new();
    for height in 1..=tip.height.0 {
        let block_hash = handle.main_chain_at(Height(height)).await.unwrap().unwrap();
        if handle.num_block_txs(block_hash).await.unwrap().unwrap() > 0 {
            blocks.push(block_hash);
        }
    }
    blocks
}

/// Polls `check` until it returns `true`, failing after [`WAIT`] with the step's name.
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

/// Transactions in the node's chain, and blocks holding any.
async fn chain_txs(handle: &NodeHandle) -> (u64, u64) {
    let tip = handle.tip().await.unwrap();
    let (mut num_txs, mut num_blocks_with_txs) = (0, 0);
    for height in 1..=tip.height.0 {
        let block_hash = handle.main_chain_at(Height(height)).await.unwrap().unwrap();
        let block_txs =
            u64::try_from(handle.num_block_txs(block_hash).await.unwrap().unwrap()).unwrap();
        num_txs += block_txs;
        num_blocks_with_txs += u64::from(block_txs > 0);
    }
    (num_txs, num_blocks_with_txs)
}

/// The records of the funded accounts and the producer's reward account.
async fn accounts(process: &DevnetProducer) -> Vec<AccountRecord> {
    let mut records = Vec::new();
    for index in 0..process.accounts.len() {
        let address = process.accounts.address(index);
        records.push(process.handle().account(address).await.unwrap());
    }
    records.push(process.handle().account(reward_address(1)).await.unwrap());
    records
}

/// Proving workers of the test that proves on workers.
const NUM_WORKERS: usize = 2;

/// What proves the prover's ranges in a run of the flow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProvesOn {
    /// The prover's own proving thread.
    Thread,
    /// [`NUM_WORKERS`] proving workers connected to it.
    Workers,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
async fn a_late_node_syncs_the_proven_chain_without_verifying_a_signature() {
    a_late_node_syncs_the_chain_proven_on(ProvesOn::Thread).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
async fn a_late_node_syncs_the_chain_that_two_proving_workers_proved() {
    a_late_node_syncs_the_chain_proven_on(ProvesOn::Workers).await;
}

async fn a_late_node_syncs_the_chain_proven_on(proves_on: ProvesOn) {
    // Builds both circuits of the format's tree: seconds.
    let verifier = tokio::task::spawn_blocking(|| {
        StwoProofVerifier::new(FORMAT).expect("the format's config builds")
    })
    .await
    .unwrap();
    let mut workers = Vec::new();
    let range_prover = match proves_on {
        ProvesOn::Thread => RangeProver::on_thread(
            tokio::task::spawn_blocking(|| {
                ProvingWorker::start(FORMAT.config()).expect("the format's config builds")
            })
            .await
            .unwrap(),
        ),
        ProvesOn::Workers => {
            let pool = WorkerPool::listen(SocketAddr::from(([127, 0, 0, 1], 0)), FORMAT.tag())
                .await
                .unwrap();
            for _ in 0..NUM_WORKERS {
                let worker = WorkerConfig {
                    prover: pool.local_addr().to_string(),
                    format: FORMAT,
                    redial_interval: Duration::from_millis(100),
                };
                workers.push(tokio::spawn(async move { run_worker(&worker).await }));
            }
            RangeProver::on_workers(pool, 4)
        }
    };
    let producer = launch(&config(vec![], Some(1), None)).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    // A producer does no proof of work: the miner seals its blocks.
    let miner = launch(&config(vec![], None, None).miner_of_network(1, vec![producer_addr]))
        .await
        .unwrap();
    let prover = launch_with(
        &config(vec![producer_addr], None, None),
        verification(verifier, false),
    )
    .await
    .unwrap();
    let prover_addr = prover.handle().local_addr().unwrap();
    let wallet = launch(&config(vec![producer_addr], None, Some(PAYMENT_INTERVAL)))
        .await
        .unwrap();

    // A few payments; then the wallet stops, the producer includes what it got and has two
    // more blocks sealed, and stops too, with its miner.
    wait_for("the wallet sending three payments", || async {
        let status = wallet.status().await.unwrap();
        status.wallet.is_some_and(|stats| stats.sent >= 3)
    })
    .await;
    wallet.shutdown().await;
    wait_for("the producer's pool emptying", || async {
        producer.handle().pool_size().await.unwrap() == 0
    })
    .await;
    let last_payment_height = producer.handle().tip().await.unwrap().height;
    let final_height = Height(last_payment_height.0 + 2);
    wait_for("two blocks past the payments", || async {
        producer.handle().tip().await.unwrap().height >= final_height
    })
    .await;
    miner.shutdown().await;
    producer.shutdown().await;
    wait_for("the prover's node reaching the last blocks", || async {
        prover.handle().tip().await.unwrap().height >= final_height
    })
    .await;

    // The prover proves the chain its node holds.
    let (total_txs, num_blocks_with_txs) = chain_txs(prover.handle()).await;
    assert!(
        (1..=4).contains(&num_blocks_with_txs),
        "at most four ranges, so one reply carries them all: {num_blocks_with_txs} blocks with \
         transactions"
    );
    let metrics = Arc::new(ProverMetrics::default());
    let combiner = range_prover.combiner();
    tokio::spawn(
        ProverLoop {
            handle: prover.handle().clone(),
            prover: range_prover,
            policy: RangePolicy {
                max_txs: 1,
                max_blocks: 1_024,
                depth: 1,
            },
            format: FORMAT,
            metrics: Arc::clone(&metrics),
            poll_interval: Duration::from_millis(200),
            failure_backoff: Duration::from_secs(1),
        }
        .run(),
    );
    wait_for("the prover proving every transaction", || async {
        metrics.figures().txs_proven == total_txs
    })
    .await;
    let figures = metrics.figures();
    assert_eq!(figures.ranges_proven, num_blocks_with_txs);
    assert_eq!(figures.failures, 0);
    assert_eq!(figures.ranges_abandoned, 0);
    assert_eq!(
        figures.num_workers,
        (proves_on == ProvesOn::Workers).then_some(NUM_WORKERS as u64)
    );
    // A root proof has one size whatever it covers.
    assert_eq!(
        figures.proof_bytes_total,
        figures.ranges_proven * figures.last_proof_bytes
    );
    assert!(
        metrics
            .render()
            .contains(&format!("spq_prover_txs_proven_total {total_txs}\n"))
    );

    // The prover combines the ranges' proofs into its chain proof: one proof, of the size of
    // one range's, for every range with transactions. Its node checked it against them. The
    // loop starts once every range is proven, so one job folds them all, in order.
    tokio::spawn(
        ChainProofLoop {
            handle: prover.handle().clone(),
            combiner,
            format: FORMAT,
            metrics: Arc::clone(&metrics),
            // The chain is not mined on from here: every range is deep enough.
            depth: 0,
            poll_interval: Duration::from_millis(200),
            failure_backoff: Duration::from_secs(1),
        }
        .run(),
    );
    wait_for("the chain proof reaching the last range", || async {
        prover
            .handle()
            .next_chain_proof_step(1, Height(u64::MAX))
            .await
            .unwrap()
            .is_none()
            && prover.handle().chain_proof().await.unwrap().is_some()
    })
    .await;
    let chain_proof = prover.handle().chain_proof().await.unwrap().unwrap();
    assert_eq!(chain_proof.format, FORMAT.tag());
    assert_eq!(
        chain_proof.proof.as_slice().len() as u64,
        figures.last_proof_bytes
    );
    let chain_proof_height = prover
        .handle()
        .header(chain_proof.last)
        .await
        .unwrap()
        .expect("the chain proof ends at a stored block")
        .height;
    assert!(
        (Height(1)..=last_payment_height).contains(&chain_proof_height),
        "the chain proof ends at {chain_proof_height:?}, the last range with transactions"
    );
    // The loop records its figures once the node's reply reaches it, after the node holds the
    // proof: wait for them.
    wait_for("the chain proof's figures", || async {
        metrics.figures().chain_proof_height == chain_proof_height.0
    })
    .await;
    let figures = metrics.figures();
    assert_eq!(figures.chain_proofs_combined, num_blocks_with_txs - 1);
    assert_eq!(figures.chain_proof_failures, 0);
    // The prover holds that one proof in place of the ranges' own: it dropped each as the
    // chain proof came to cover it.
    assert_eq!(
        prover
            .handle()
            .metrics()
            .await
            .unwrap()
            .range_proofs_dropped_under_chain_proof,
        num_blocks_with_txs
    );

    // A node with the verifier syncs from the prover alone.
    let verifier = tokio::task::spawn_blocking(|| StwoProofVerifier::new(FORMAT))
        .await
        .unwrap()
        .expect("the format's config builds");
    let syncing = launch_with(
        &config(vec![prover_addr], None, None),
        verification(verifier, true),
    )
    .await
    .unwrap();
    wait_for("the late node reaching the prover's tip", || async {
        syncing.handle().tip().await.unwrap() == prover.handle().tip().await.unwrap()
    })
    .await;
    let synced = syncing.handle().metrics().await.unwrap();
    assert_eq!(synced.authorization_proofs_verified, figures.ranges_proven);
    assert_eq!(synced.txs_authorized_by_proof, total_txs);
    assert_eq!(synced.signatures_verified, 0);
    // It took the ranges on the prover's one chain proof: it verified that proof once, holds
    // it, and holds no range's own proof of the ranges it covers.
    assert_eq!(synced.chain_proofs_verified, 1);
    assert_eq!(
        syncing.handle().chain_proof().await.unwrap(),
        Some(chain_proof)
    );
    assert_eq!(accounts(&syncing).await, accounts(&prover).await);
    assert_eq!(
        syncing.handle().authorization_proofs_end().await.unwrap(),
        prover.handle().authorization_proofs_end().await.unwrap()
    );
    // Every transaction came as a body alone, and none with its authorization. The requests
    // of consecutive blocks join into one message, so there are at most as many as blocks that
    // hold a transaction, and each got its reply.
    let messages = syncing.handle().message_stats();
    let num_body_requests = messages[kind("GetBodies")].num_sent;
    assert!(
        (1..=num_blocks_with_txs).contains(&num_body_requests),
        "{num_body_requests} body requests for {num_blocks_with_txs} blocks with transactions"
    );
    assert_eq!(messages[kind("Bodies")].num_received, num_body_requests);
    assert_eq!(messages[kind("GetTxs")].num_sent, 0);
    assert_eq!(messages[kind("Txs")].num_received, 0);
    // The ranges came listed, without their proofs: at most a few kilobytes of pairs and one
    // proof, where each range's own proof is as large as that one.
    assert!(messages[kind("ProvenRanges")].num_received >= 1);
    assert!(
        messages[kind("AuthorizationProofs")].received_bytes < figures.last_proof_bytes,
        "the syncing node received {} bytes of range proofs",
        messages[kind("AuthorizationProofs")].received_bytes
    );
    // The prover still holds every authorization; the syncing node holds none.
    for block_hash in blocks_with_txs(prover.handle()).await {
        let held = prover
            .handle()
            .block_transactions(block_hash)
            .await
            .unwrap();
        assert!(
            held.is_some(),
            "the prover keeps {block_hash}'s authorizations"
        );
        let synced = syncing
            .handle()
            .block_transactions(block_hash)
            .await
            .unwrap();
        assert_eq!(
            synced, None,
            "the syncing node holds none of {block_hash}'s"
        );
    }

    syncing.shutdown().await;
    prover.shutdown().await;
    for worker in workers {
        worker.abort();
    }
}
