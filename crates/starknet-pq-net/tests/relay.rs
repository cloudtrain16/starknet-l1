//! End to end over localhost (design §2.8): an aggregated batch reaches the batch network but
//! not a full node, a producer's block reaches every role, and a late joiner syncs the chain
//! headers-first.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use starknet_pq_net::service::{NodeEvent, NodeHandle, ServiceConfig, start};
use starknet_pq_net::transport::NoSessionAuth;
use starknet_pq_p2p::config::{NodeConfig, ProducerConfig};
use starknet_pq_p2p::hash::{BlockHash, Digest, StateRoot};
use starknet_pq_p2p::mock_proof_verifier::MockProofVerifier;
use starknet_pq_p2p::node::Node;
use starknet_pq_p2p::pool::{AnchorWindow, PoolLimits};
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::store::MemoryStore;
use starknet_pq_p2p::types::{
    Batch, BatchOutput, BlockHeader, Height, NetworkId, ProtocolVersion, Role, Target,
    TransactionSummary,
};

const NETWORK: NetworkId = NetworkId(7);
const WAIT: Duration = Duration::from_secs(20);

fn genesis() -> BlockHeader {
    BlockHeader {
        parent_hash: BlockHash::default(),
        batch_list_commitment: Digest::default(),
        gas: 0,
        base_price: 1,
        lagged_state_root: StateRoot::from([0; 32]),
        lagged_paid_gas: 0,
        reward_address: Digest::default(),
        timestamp: 1_700_000_000,
        difficulty_target: Target::EASIEST,
        nonce: 0,
    }
}

fn node_config(role: Role, producer: bool) -> NodeConfig {
    NodeConfig {
        network: NETWORK,
        role,
        min_version: ProtocolVersion::V1,
        max_version: ProtocolVersion::V1,
        genesis: genesis(),
        lag: 1_000,
        anchor_window: AnchorWindow {
            d_min: 0,
            d_max: 100,
        },
        block_gas_limit: 10_000,
        gas_max: 10_000,
        max_batches_per_block: 16,
        max_headers_per_reply: 100,
        max_pending_headers_per_peer: 200,
        max_blocks_in_flight_per_peer: 4,
        max_pending_blocks_per_peer: 64,
        block_interval_secs: 10,
        pending_forget_intervals: 6,
        pool_limits: PoolLimits {
            max_batches: 100,
            max_bytes: 1 << 24,
        },
        ban_duration_secs: 3_600,
        request_timeout_secs: 5,
        invalid_cache_size: 64,
        known_inventory_size: 256,
        producer: producer.then_some(ProducerConfig {
            reward_address: Digest([1; 32]),
            maturity_secs: 0,
            rebuild_interval_secs: 1,
        }),
    }
}

fn rules() -> FixedTargetRules {
    FixedTargetRules {
        target: Target::EASIEST,
        base_price: BasePriceRule::constant(1),
    }
}

async fn spawn_node(role: Role, producer: bool) -> NodeHandle {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let node = Node::new(
        node_config(role, producer),
        MemoryStore::new(),
        MockProofVerifier,
        rules(),
        now,
    );
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config = ServiceConfig::new(NETWORK, Some(listen));
    config.tick_interval = Duration::from_millis(50);
    let (handle, _task) = start(node, config, NoSessionAuth).await.unwrap();
    handle
}

fn valid_batch(seed: u8, gas: u64, price: u64) -> Batch {
    let output = BatchOutput::new(
        Digest([seed; 32]),
        StateRoot::from([0; 32]),
        vec![TransactionSummary { gas, price }],
    )
    .unwrap();
    let proof = MockProofVerifier::prove(&output);
    Batch::new(output, proof).unwrap()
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
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batches_and_blocks_relay_by_role_and_a_late_joiner_syncs() {
    let producer = spawn_node(Role::BatchNode, true).await;
    let batch_node = spawn_node(Role::BatchNode, false).await;
    let full_node = spawn_node(Role::FullNode, false).await;
    let producer_addr = producer.local_addr().unwrap();
    let mut producer_events = producer.subscribe();

    batch_node.add_candidate(producer_addr).await.unwrap();
    full_node.add_candidate(producer_addr).await.unwrap();
    wait_for("connections", || async {
        producer.num_peers().await.unwrap() == 2
            && batch_node.num_peers().await.unwrap() == 1
            && full_node.num_peers().await.unwrap() == 1
    })
    .await;

    // An aggregated batch: announced to the batch node, which fetches and verifies it; the
    // full node never hears of it.
    let batch = valid_batch(1, 100, 100);
    let batch_hash = batch.hash();
    assert!(producer.submit_batch(batch).await.unwrap());
    wait_for("batch relay", || async {
        batch_node.has_batch(batch_hash).await.unwrap()
    })
    .await;
    assert_eq!(batch_node.pool_size().await.unwrap(), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!full_node.has_batch(batch_hash).await.unwrap());

    // The producer's template picks the batch up; mining it (every nonce meets the easiest
    // target) yields a block announced to both peers, which validate it.
    let template = loop {
        match producer_events.recv().await.unwrap() {
            NodeEvent::Template(Some(template)) if template.batch_ids == vec![batch_hash] => {
                break template;
            }
            _ => {}
        }
    };
    let mined = BlockHeader {
        nonce: 1,
        ..template.header
    };
    let block_hash = producer.own_block_found(mined).await.unwrap().unwrap();
    assert_eq!(producer.tip().await.unwrap().hash, block_hash);
    let stored = producer.header(block_hash).await.unwrap().unwrap();
    assert_eq!(stored.height, Height(1));
    assert_eq!(stored.header, mined);
    assert_eq!(
        producer.header(BlockHash(Digest([9; 32]))).await.unwrap(),
        None
    );
    wait_for("block relay", || async {
        batch_node.tip().await.unwrap().hash == block_hash
            && full_node.tip().await.unwrap().hash == block_hash
    })
    .await;
    // The full node fetched the batch to validate the block (design §2.8, "a node outside the
    // batch network"). The block took the batch out of the pools.
    assert!(full_node.has_batch(batch_hash).await.unwrap());
    assert_eq!(producer.pool_size().await.unwrap(), 0);
    assert_eq!(batch_node.pool_size().await.unwrap(), 0);

    // A node joining later learns the chain from the producer: headers first, then the batch.
    let late = spawn_node(Role::BatchNode, false).await;
    late.add_candidate(producer_addr).await.unwrap();
    wait_for("late sync", || async {
        late.tip().await.unwrap().hash == block_hash
    })
    .await;
    assert!(late.has_batch(batch_hash).await.unwrap());

    let metrics = producer.metrics().await.unwrap();
    assert_eq!(metrics.batches_admitted, 1);
    assert_eq!(metrics.invalid_proofs, 0);
    assert_eq!(batch_node.metrics().await.unwrap().proofs_verified, 1);
    assert_eq!(producer.num_peers().await.unwrap(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_network_peers_are_dropped_after_the_handshake() {
    let node = spawn_node(Role::BatchNode, false).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut stranger_config = node_config(Role::BatchNode, false);
    stranger_config.network = NetworkId(8);
    let stranger = Node::new(
        stranger_config,
        MemoryStore::new(),
        MockProofVerifier,
        rules(),
        now,
    );
    // The stranger speaks on our transport network id but claims another in its handshake.
    let (stranger_handle, _task) =
        start(stranger, ServiceConfig::new(NETWORK, None), NoSessionAuth)
            .await
            .unwrap();
    let mut events = node.subscribe();
    stranger_handle
        .add_candidate(node.local_addr().unwrap())
        .await
        .unwrap();
    let mut connected = false;
    let started = Instant::now();
    loop {
        assert!(
            started.elapsed() < WAIT,
            "timed out waiting for the handshake to be refused"
        );
        match tokio::time::timeout(WAIT, events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            NodeEvent::PeerConnected { .. } => connected = true,
            NodeEvent::PeerDisconnected { .. } => break,
            _ => {}
        }
    }
    assert!(connected);
    wait_for("disconnect", || async {
        node.num_peers().await.unwrap() == 0
    })
    .await;
}
