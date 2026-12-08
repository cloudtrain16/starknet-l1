//! A prover proves the authorizations of a devnet's chain and its node keeps the result: the
//! ranges, the records and one chain proof, which the stable verifier accepts for the entries
//! of the chain's transactions.
//!
//! A producer and a miner make blocks, and a wallet sends a few payments signed with
//! SLH-BLAKE2s-128s and is then stopped, so the transactions are fixed while the chain goes
//! on with empty blocks. The prover's node follows the chain, verifying signatures. The
//! prover proves under the insecure test format on one proving worker that connects to it
//! over localhost: one range per block with transactions (N = 1), each block taken once one
//! block is above it (D = 1). Blocks without transactions close no range.
//!
//! A false worker connects first, says of the first range it is given that it cannot be
//! proven, and leaves: the prover gives that range to the workers again and loses nothing
//! else. Another node, connected to the prover's, follows the chain by its signatures, asks
//! the prover's node for its proven ranges, and ends with the same proven chain; set to replace
//! the signatures a proof covers, it then holds the proven transactions without them. A node
//! that starts once the chain is proven syncs it from the proof, with no signature of the
//! proven blocks, and ends in the same state.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ledger_core::Digest;
use prover_node::chain_prover::{ChainProver, PROVEN_SCHEME};
use prover_node::range_policy::RangePolicy;
use prover_node::worker_pool::WorkerPool;
use prover_node::worker_process::{WorkerConfig, run_worker};
use prover_node::worker_protocol::{
    JobId, MAX_PROVER_MESSAGE_BYTES, NotProvenReason, ProverMessage, WorkerMessage, read_message,
    write_message,
};
use starknet_pq_devnet::chain_params::ChainParams;
use starknet_pq_devnet::devnet_producer::{DevnetConfig, launch};
use starknet_pq_net::service::NodeHandle;
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::interval_size::IntervalSize;
use starknet_pq_p2p::node::ProvenTip;
use starknet_pq_p2p::units::{Height, NetworkId};
use starknet_pq_proof_verifier::{AuthorizationVerifier, ProofFormat};
use tokio::net::TcpStream;

/// Expected hashes per block: the miner is unoptimized in tests, so a block every few hundred
/// milliseconds.
const TEST_DIFFICULTY: u64 = 100_000;
const WAIT: Duration = Duration::from_secs(300);
const FORMAT: ProofFormat = ProofFormat::InsecureTest;
/// Slow enough that the wallet is stopped after a few payments.
const PAYMENT_INTERVAL: Duration = Duration::from_secs(2);
/// Payments in blocks before the wallet is stopped.
const MIN_PAYMENTS: usize = 3;

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(44),
    difficulty: TEST_DIFFICULTY,
    scheme: PROVEN_SCHEME,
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
        miner: false,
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
        proof_format: None,
        replace_proven_signatures: false,
    }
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

/// The blocks of the node's chain that hold transactions, in chain order, each with the
/// entries of its transactions: every one is signed by its sender's one key.
async fn blocks_with_txs(handle: &NodeHandle) -> Vec<(BlockHash, Vec<AuthorizationEntry>)> {
    let tip = handle.tip().await.unwrap();
    let mut blocks = Vec::new();
    for height in 1..=tip.height.0 {
        let block_hash = handle.main_chain_at(Height(height)).await.unwrap().unwrap();
        let transactions = handle
            .block_transactions(block_hash)
            .await
            .unwrap()
            .expect("a node that verified signatures holds them");
        if !transactions.is_empty() {
            let entries = transactions
                .iter()
                .map(|transaction| AuthorizationEntry {
                    tx_id: transaction.tx_hash(),
                    key_hash: transaction.authorization.public_key().key_hash(),
                })
                .collect();
            blocks.push((block_hash, entries));
        }
    }
    blocks
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
async fn a_prover_proves_its_node_s_chain_into_one_chain_proof() {
    let producer = launch(&config(vec![], Some(1), None)).await.unwrap();
    let producer_addr = producer.handle().local_addr().unwrap();
    let miner = launch(&config(vec![], Some(1), None).miner_of_network(vec![producer_addr]))
        .await
        .unwrap();
    let wallet = launch(&config(vec![producer_addr], None, Some(PAYMENT_INTERVAL)))
        .await
        .unwrap();
    // The prover's node: it does not mine and keeps no pool, and has the format's verifier.
    let with_verifier = |peers: Vec<SocketAddr>| DevnetConfig {
        proof_format: Some(FORMAT),
        ..config(peers, None, None)
    };
    let node = launch(&with_verifier(vec![producer_addr])).await.unwrap();
    let handle = node.handle().clone();
    // A node like any other, connected to the prover's: it follows the chain by its
    // signatures, asks its peers for proven ranges, and replaces the signatures they cover.
    let node_addr = handle.local_addr().unwrap();
    let asking_node = launch(&DevnetConfig {
        replace_proven_signatures: true,
        ..with_verifier(vec![producer_addr, node_addr])
    })
    .await
    .unwrap();

    assert_eq!(handle.chain_proof().await.unwrap(), None);
    // In two blocks at least, so that the chain proof is a fold.
    wait_for("payments in blocks on the prover's node", || async {
        let blocks = blocks_with_txs(&handle).await;
        let payments: usize = blocks.iter().map(|(_, entries)| entries.len()).sum();
        blocks.len() >= 2 && payments >= MIN_PAYMENTS
    })
    .await;
    wallet.shutdown().await;
    // The transactions are fixed once the node holds every block the producer does and a
    // block is above the last one with transactions.
    wait_for("the chain's transactions to settle", || async {
        let tip = handle.tip().await.unwrap();
        let producer_tip = producer.handle().tip().await.unwrap();
        let pool_empty = producer.handle().pool_size().await.unwrap() == 0;
        let last_with_txs = blocks_with_txs(&handle).await.last().map(|(hash, _)| *hash);
        pool_empty && tip.hash == producer_tip.hash && last_with_txs != Some(tip.hash)
    })
    .await;
    let proven_blocks = blocks_with_txs(&handle).await;
    let num_entries: usize = proven_blocks.iter().map(|(_, entries)| entries.len()).sum();
    let (last_proven, _) = *proven_blocks.last().expect("blocks with transactions");

    // The prover: a pool with one worker of the same format, and the loop on the node.
    let pool = WorkerPool::listen(SocketAddr::from(([127, 0, 0, 1], 0)), FORMAT.tag())
        .await
        .unwrap();
    // A false worker, the only worker until it has failed the first range and left.
    let false_worker = tokio::spawn(fail_one_range(pool.local_addr()));
    wait_for("the false worker to connect", || async {
        pool.num_workers() == 1
    })
    .await;
    let worker_config = WorkerConfig {
        prover: pool.local_addr().to_string(),
        format: FORMAT,
        redial_interval: Duration::from_millis(200),
    };
    let prover = tokio::spawn(
        ChainProver {
            handle: handle.clone(),
            pool,
            policy: RangePolicy {
                max_signatures: 1,
                max_blocks: 1,
                depth: 1,
            },
            format: FORMAT,
            max_ranges_in_flight: 4,
            reorg_depth: 2,
            poll_interval: Duration::from_millis(100),
            failure_backoff: Duration::from_secs(1),
        }
        .run(),
    );

    // The false worker is given the first range and fails it. Only then does a real worker
    // connect: the range is proven all the same, with every range after it.
    let failed_job = tokio::time::timeout(WAIT, false_worker)
        .await
        .expect("the false worker was given a range")
        .unwrap();
    assert_eq!(failed_job, JobId(0), "the first range the prover closed");
    let worker = tokio::spawn(async move { run_worker(&worker_config).await });

    wait_for(
        "the proven chain to reach the last block with transactions",
        || async {
            assert!(!prover.is_finished(), "the prover loop stopped");
            assert!(!worker.is_finished(), "the proving worker stopped");
            handle.proven_tip().await.unwrap().end == last_proven
        },
    )
    .await;

    // One range per block with transactions, whatever lies between them, and one record and
    // one entry per transaction.
    let last_proven_height = handle
        .header(last_proven)
        .await
        .unwrap()
        .expect("a stored block")
        .height;
    assert_eq!(
        handle.proven_tip().await.unwrap(),
        ProvenTip {
            end: last_proven,
            end_height: last_proven_height,
            since_checkpoint: IntervalSize {
                num_ranges: u64::try_from(proven_blocks.len()).unwrap(),
                num_records: u64::try_from(num_entries).unwrap(),
                num_entries: u64::try_from(num_entries).unwrap(),
            },
        }
    );
    // The chain proof is one proof for all of them: the stable verifier accepts it for the
    // ranges' digests folded in chain order, and for nothing else.
    let chain_proof = handle
        .chain_proof()
        .await
        .unwrap()
        .expect("a chain proof at the proven chain's end");
    assert_eq!(chain_proof.format, FORMAT.tag());
    assert_eq!(chain_proof.last, last_proven);
    assert_eq!(chain_proof.last_height, last_proven_height);
    let verifier = AuthorizationVerifier::of_format(FORMAT);
    let digests: Vec<Digest> = proven_blocks
        .iter()
        .map(|(_, entries)| verifier.list_output(entries).expect("entries"))
        .collect();
    let output = verifier.chain_output(&digests).expect("ranges");
    assert_eq!(chain_proof.output.0, output.0);
    assert_eq!(
        verifier.verify_output(chain_proof.proof.as_slice(), &output),
        Ok(())
    );
    let without_last = verifier
        .chain_output(&digests[..digests.len() - 1])
        .expect("at least two ranges");
    assert!(
        verifier
            .verify_output(chain_proof.proof.as_slice(), &without_last)
            .is_err()
    );

    // The other node asked the prover's node for its proven ranges, verified the listing
    // against its own blocks, and holds the same proven chain and chain proof.
    wait_for(
        "the asking node's proven chain to reach the same end",
        || async { asking_node.handle().proven_tip().await.unwrap().end == last_proven },
    )
    .await;
    assert_eq!(
        asking_node.handle().proven_tip().await.unwrap(),
        handle.proven_tip().await.unwrap()
    );
    assert_eq!(
        asking_node.handle().chain_proof().await.unwrap(),
        Some(chain_proof.clone())
    );
    // On a tick after that, it holds the proven blocks' transactions without their
    // signatures.
    wait_for(
        "the asking node to replace the proven signatures",
        || async {
            let mut replaced = true;
            for (block_hash, _) in &proven_blocks {
                let transactions = asking_node.handle().block_transactions(*block_hash).await;
                replaced &= transactions.unwrap().is_none();
            }
            replaced
        },
    )
    .await;
    for (block_hash, entries) in &proven_blocks {
        assert_eq!(
            asking_node
                .handle()
                .num_block_txs(*block_hash)
                .await
                .unwrap(),
            Some(entries.len())
        );
    }
    asking_node.shutdown().await;

    // A node that starts now, connected to the prover's node alone, syncs the proven chain
    // from its proof: it fetches the proven blocks' transactions without their signatures,
    // executes them, and commits them once the chain proof verifies. The blocks past the
    // proven chain it syncs by their signatures.
    let late_node = launch(&with_verifier(vec![node_addr])).await.unwrap();
    wait_for("the late node to reach the prover's node's tip", || async {
        let tip = handle.tip().await.unwrap();
        late_node.handle().tip().await.unwrap().height >= tip.height
    })
    .await;
    assert_eq!(
        late_node.handle().proven_tip().await.unwrap().end,
        last_proven
    );
    assert_eq!(
        late_node.handle().chain_proof().await.unwrap(),
        Some(chain_proof.clone())
    );
    for (block_hash, entries) in &proven_blocks {
        // The block is there with its transactions, and none of them has a signature.
        assert_eq!(
            late_node.handle().num_block_txs(*block_hash).await.unwrap(),
            Some(entries.len())
        );
        assert_eq!(
            late_node
                .handle()
                .block_transactions(*block_hash)
                .await
                .unwrap(),
            None
        );
    }
    assert_eq!(
        late_node
            .handle()
            .metrics()
            .await
            .unwrap()
            .signatures_verified,
        0
    );
    for index in 0..node.accounts.len() {
        let address = node.accounts.address(index);
        assert_eq!(
            late_node.handle().account(address).await.unwrap(),
            handle.account(address).await.unwrap(),
            "account {index}"
        );
    }
    late_node.shutdown().await;

    // The node's proven chain is taken back to its last checkpoint, here genesis, as a
    // prover does that holds no chain proof where its node's proven chain ends. This prover
    // goes on from there, proves the ranges again, and ends with the same chain proof output.
    let rewound = handle
        .rewind_proven_chain_to_last_checkpoint()
        .await
        .unwrap();
    assert_eq!(rewound.end, genesis_hash(&handle).await);
    wait_for("the proven chain to reach the same end again", || async {
        assert!(!prover.is_finished(), "the prover loop stopped");
        assert!(!worker.is_finished(), "the proving worker stopped");
        handle.proven_tip().await.unwrap().end == last_proven
    })
    .await;
    let again = handle
        .proven_end_proof()
        .await
        .unwrap()
        .expect("a chain proof at the proven chain's end");
    assert_eq!(again.output, chain_proof.output);
    assert_eq!(
        verifier.verify_output(again.proof.as_slice(), &output),
        Ok(())
    );

    prover.abort();
    worker.abort();
    node.shutdown().await;
    miner.shutdown().await;
    producer.shutdown().await;
}

async fn genesis_hash(handle: &NodeHandle) -> BlockHash {
    handle
        .main_chain_at(Height(0))
        .await
        .unwrap()
        .expect("genesis")
}

/// A false worker of the test's format: it connects to the prover at `prover`, answers the
/// first range it is given with [`NotProvenReason::ProvingFailed`], and leaves. Returns the
/// number of that range.
async fn fail_one_range(prover: SocketAddr) -> JobId {
    let mut stream = TcpStream::connect(prover).await.unwrap();
    let hello = WorkerMessage::Hello {
        format: FORMAT.tag(),
    };
    write_message(&mut stream, &hello).await.unwrap();
    let ProverMessage::Prove { job, .. } = read_message(&mut stream, MAX_PROVER_MESSAGE_BYTES)
        .await
        .unwrap()
    else {
        panic!("the first job a prover gives is a range");
    };
    let not_proven = WorkerMessage::NotProven {
        job,
        reason: NotProvenReason::ProvingFailed,
    };
    write_message(&mut stream, &not_proven).await.unwrap();
    job
}
