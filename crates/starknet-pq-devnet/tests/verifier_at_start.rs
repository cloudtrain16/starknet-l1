//! A node started with a proof verifier asks a peer with more work for its proven ranges
//! first (design §8.5), however soon that peer's handshake arrives.

use std::net::SocketAddr;
use std::time::Duration;

use starknet_pq_devnet::chain_params::ChainParams;
use starknet_pq_devnet::devnet_producer::{DevnetConfig, launch};
use starknet_pq_net::framing::{read_message, write_message};
use starknet_pq_net::transport::accept_peer;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::message::{Handshake, Message};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{NetworkId, ProtocolVersion, Work};
use starknet_pq_proof_verifier::ProofFormat;
use tokio::net::TcpListener;

const NETWORK: NetworkId = NetworkId(48);
const WAIT: Duration = Duration::from_secs(60);

fn config(peers: Vec<SocketAddr>) -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers,
        peer_names: vec![],
        params: ChainParams {
            network: NETWORK,
            difficulty: 100_000,
            scheme: SignatureScheme::SlhBlake2s128s,
            // The fewest a network may fund: nothing here pays.
            num_funded_accounts: 2,
            block_interval_secs: 10,
            difficulty_period_blocks: None,
        },
        relay_txs: false,
        producer_id: None,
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
        proof_format: Some(ProofFormat::InsecureTest),
        replace_proven_signatures: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_started_with_a_verifier_asks_a_peer_with_more_work_for_its_proven_ranges_first() {
    let peer = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    // The peer answers while the node may still be starting.
    let node_config = config(vec![peer.local_addr().unwrap()]);
    let launching = tokio::spawn(async move { launch(&node_config).await });
    let (stream, addr) = match tokio::time::timeout(WAIT, peer.accept()).await {
        Ok(accepted) => accepted.expect("the peer's listener is up"),
        Err(_) => match launching.await.expect("launch does not panic") {
            Ok(_) => panic!("the node started and did not dial its peer"),
            Err(error) => panic!("the node did not start: {error}"),
        },
    };
    let mut stream = accept_peer(stream, addr, NETWORK, WAIT)
        .await
        .expect("the node opens its connection with the network's preamble")
        .stream;
    let peer_handshake = Handshake {
        version: ProtocolVersion::V8,
        network: NETWORK,
        relay_txs: false,
        seals_candidates: false,
        tip: BlockHash::from([7; 32]),
        work: Work(u128::MAX),
    };
    write_message(&mut stream, &Message::Handshake(peer_handshake))
        .await
        .unwrap();

    let (Message::Handshake(node_handshake), _) =
        tokio::time::timeout(WAIT, read_message(&mut stream))
            .await
            .expect("the node greets its peer")
            .unwrap()
    else {
        panic!("a node's first message is its handshake");
    };
    let (first_request, _) = tokio::time::timeout(WAIT, read_message(&mut stream))
        .await
        .expect("the node asks the peer that claims more work")
        .unwrap();
    assert_eq!(first_request, Message::GetProvenRanges(node_handshake.tip));

    let node = launching.await.unwrap().expect("the node started");
    node.shutdown().await;
}
