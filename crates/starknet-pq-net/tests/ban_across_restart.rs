//! A ban outlives a restart (design §4.8, §5.3 E9 step 4): a node started on a storage
//! that holds a ban does not dial the banned address while the ban lasts, even when the
//! address is one of its configured peers, and refuses a connection from it at accept.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU64;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ledger_core::{
    AlertDelays, Amount, BLOCK_GAS_LIMIT, DelayBounds, DelayParams, TipCaps, WatchtowerWhitelist,
};
use starknet_pq_net::service::{NodeHandle, ServiceConfig, start};
use starknet_pq_net::transport::NoSessionAuth;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::config::NodeConfig;
use starknet_pq_p2p::hash::{Address, BlockHash};
use starknet_pq_p2p::merkle::tx_list_root;
use starknet_pq_p2p::node::Node;
use starknet_pq_p2p::pool::PoolLimits;
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::storage::{MemoryStorage, Storage, WriteOp};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{NetworkId, ProtocolVersion, Target};
use starknet_pq_p2p::waiting::WaitingLimits;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

const NETWORK: NetworkId = NetworkId(7);
const BAN_DURATION_SECS: u64 = 3_600;
const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// How often the service looks for addresses to dial.
const TICK_INTERVAL: Duration = Duration::from_millis(20);

/// The delay parameters of the test network; no rule a node runs reads them yet.
fn delay_params() -> DelayParams {
    let alert_delays = AlertDelays::new(&[86_400, 172_800, 604_800])
        .expect("each step is at least a second and longer than the one before");
    DelayParams::new(
        DelayBounds::new(60, 604_800, 31_536_000, 31_536_000, 60)
            .expect("the bounds are in order, and the grid is within the shortest delay"),
        alert_delays,
        WatchtowerWhitelist::EMPTY,
        TipCaps {
            max_config_change_tip: Amount(1_000),
            max_alert_tip: Amount(1_000),
        },
        BLOCK_GAS_LIMIT,
    )
    .expect("the alert delays are within the longest transfer delay")
}

fn node_config() -> NodeConfig {
    NodeConfig {
        network: NETWORK,
        relay_txs: true,
        min_version: ProtocolVersion::V9,
        max_version: ProtocolVersion::V9,
        genesis: BlockHeader {
            parent_hash: BlockHash::default(),
            tx_list_commitment: tx_list_root(&[]),
            release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
            gas: 0,
            base_price: 1,
            reward_address: Address::default(),
            timestamp: 1_700_000_000,
            difficulty_target: Target::EASIEST,
        },
        genesis_accounts: Vec::new(),
        signature_scheme: SignatureScheme::SlhBlake2s128s,
        block_gas_limit: 10_000_000,
        gas_max: 1_000_000,
        delay_params: delay_params(),
        max_txs_per_block: 64,
        max_headers_per_reply: 100,
        max_pending_headers_per_peer: 200,
        max_blocks_in_flight_per_peer: 4,
        max_sync_txs_per_pass: 4_096,
        max_pending_blocks_per_peer: 64,
        max_held_bytes: 1 << 24,
        block_interval_secs: 10,
        max_future_timestamp_secs: 60,
        pending_forget_intervals: 6,
        pool_limits: PoolLimits {
            max_txs: 100,
            max_bytes: 1 << 24,
        },
        pool_tx_ttl_secs: 3_600,
        replace_bump_percent: 10,
        waiting_limits: WaitingLimits {
            max_txs: 100,
            ttl_secs: 60,
        },
        account_cache_size: 1_024,
        ban_duration_secs: BAN_DURATION_SECS,
        request_timeout_secs: 5,
        inbound_tx_request_delay_millis: 300,
        invalid_cache_size: 64,
        known_inventory_size: 256,
        producer: None,
        seals_candidates: false,
        replace_proven_signatures: false,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs()
}

/// Starts a node on a storage in which localhost was banned at `banned_at`, as a node that
/// banned it and was then restarted.
async fn start_with_localhost_banned_at(banned_at: u64) -> NodeHandle {
    start_listening_with_localhost_banned_at(banned_at, None).await
}

/// [`start_with_localhost_banned_at`], accepting peers on `listen`.
async fn start_listening_with_localhost_banned_at(
    banned_at: u64,
    listen: Option<SocketAddr>,
) -> NodeHandle {
    let mut storage = MemoryStorage::new();
    storage.write(vec![WriteOp::PutBan {
        ip: LOCALHOST,
        banned_at,
    }]);
    let rules = FixedTargetRules {
        chain_id: ChainId(0x5350),
        target: Target::EASIEST,
        base_price: BasePriceRule::constant(NonZeroU64::MIN),
        reward: 1,
    };
    let node = Node::new(node_config(), storage, rules, now_secs());
    let mut config = ServiceConfig::new(NETWORK, listen);
    config.tick_interval = TICK_INTERVAL;
    let (handle, _service_task) = start(node, config, NoSessionAuth).await.unwrap();
    handle
}

#[tokio::test]
async fn a_node_started_with_a_stored_ban_does_not_dial_the_banned_address() {
    let handle = start_with_localhost_banned_at(now_secs()).await;
    let banned_peer = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    handle
        .add_static_peer(banned_peer.local_addr().unwrap())
        .await
        .unwrap();
    // A fixed wait, to show that something does not happen: no connection arrives in the time
    // of many ticks, where the node below, whose ban has ended, dials in one or two.
    let dialed = tokio::time::timeout(TICK_INTERVAL * 25, banned_peer.accept()).await;
    assert!(dialed.is_err(), "the node dialed an address it has banned");
}

#[tokio::test]
async fn a_node_started_with_a_ban_that_has_ended_dials_the_address() {
    let ended_ban = now_secs() - BAN_DURATION_SECS - 1;
    let handle = start_with_localhost_banned_at(ended_ban).await;
    let peer = TcpListener::bind((LOCALHOST, 0)).await.unwrap();
    handle
        .add_static_peer(peer.local_addr().unwrap())
        .await
        .unwrap();
    let dialed = tokio::time::timeout(Duration::from_secs(20), peer.accept()).await;
    assert!(
        dialed.is_ok(),
        "the node did not dial a peer whose ban ended"
    );
}

/// Whether the node has closed `stream` within `within`, without the connection having sent
/// it a byte: the read ends at once with nothing, where an open connection leaves it waiting.
async fn closed_by_the_node(stream: &mut TcpStream, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(within, stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// A banned address is refused when its connection is accepted, not after the node has waited
/// for its preamble: the preamble timeout is five seconds, and the connection is closed well
/// within one.
#[tokio::test]
async fn a_connection_from_a_banned_address_is_closed_at_accept() {
    let listen = SocketAddr::from((LOCALHOST, 0));
    let handle = start_listening_with_localhost_banned_at(now_secs(), Some(listen)).await;
    let mut stream = TcpStream::connect(handle.local_addr().unwrap())
        .await
        .unwrap();
    assert!(closed_by_the_node(&mut stream, Duration::from_secs(1)).await);
}

#[tokio::test]
async fn a_connection_from_an_address_whose_ban_ended_is_kept_open_while_it_is_silent() {
    let ended_ban = now_secs() - BAN_DURATION_SECS - 1;
    let listen = SocketAddr::from((LOCALHOST, 0));
    let handle = start_listening_with_localhost_banned_at(ended_ban, Some(listen)).await;
    let mut stream = TcpStream::connect(handle.local_addr().unwrap())
        .await
        .unwrap();
    // A fixed wait, to show that something does not happen: the node waits for the preamble
    // (five seconds), where it closed the banned address's connection at once.
    assert!(!closed_by_the_node(&mut stream, Duration::from_millis(500)).await);
}
