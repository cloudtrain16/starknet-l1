//! End to end over localhost (design §2.8): a signed transaction reaches the nodes that keep a pool
//! but not an observer, a producer's block reaches everyone and changes the state the same way
//! everywhere, and a late joiner syncs the chain headers-first.

use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use ledger_core::{
    AlertDelays, BLOCK_GAS_LIMIT, DelayBounds, DelayParams, SigningKey, TipCaps,
    WatchtowerWhitelist,
};
use starknet_pq_net::framing::{read_message, write_message};
use starknet_pq_net::service::{
    AccountAtTip, BlockContents, BlockSelector, NodeEvent, NodeHandle, ServiceConfig, SubmitReport,
    SyncState, TipWithHeader, TxStatus, start,
};
use starknet_pq_net::transport::{NoSessionAuth, dial};
use starknet_pq_p2p::authorization_proof::{AuthorizationEntry, ProofBytes, ProofOutput};
use starknet_pq_p2p::bitcoin_job::BitcoinJob;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::candidate_book::{CandidateCap, CandidateRefreshSecs};
use starknet_pq_p2p::config::{NodeConfig, ProducerConfig};
use starknet_pq_p2p::hash::{Address, BlockHash, Digest};
use starknet_pq_p2p::interval_size::IntervalSize;
use starknet_pq_p2p::merkle::tx_list_root;
use starknet_pq_p2p::message::{Channel, Handshake, MAX_TX_IDS_PER_REQUEST, Message, TxsReply};
use starknet_pq_p2p::node::{
    ExtendProvenChainError, Node, Placement, ProvenTip, Refusal, SubmitOutcome,
};
use starknet_pq_p2p::pool::PoolLimits;
use starknet_pq_p2p::proof_verifier::ProofVerifier;
use starknet_pq_p2p::proven_ranges_reply::{ListedRange, RangeListing};
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::storage::{AccountRecord, MemoryStorage};
use starknet_pq_p2p::transaction::{
    Amount, Nonce, SignatureScheme, Transaction, Transfer, Transfers, TxBody, tx_gas,
};
use starknet_pq_p2p::tx_placement::TxPlacement;
use starknet_pq_p2p::units::{Height, NetworkId, ProtocolVersion, Target, Work};
use starknet_pq_p2p::waiting::WaitingLimits;

const NETWORK: NetworkId = NetworkId(7);
const WAIT: Duration = Duration::from_secs(20);
/// The key of the account the genesis state funds.
static PAYER: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::slh_blake2s_128s(&[1; 48]));
const PAYER_FUNDS: u128 = 1_000_000_000;
const REWARD: u128 = 1_000_000;

fn genesis() -> BlockHeader {
    BlockHeader {
        parent_hash: BlockHash::default(),
        tx_list_commitment: tx_list_root(&[]),
        release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
        gas: 0,
        base_price: 1,
        reward_address: Address::default(),
        timestamp: 1_700_000_000,
        difficulty_target: Target::EASIEST,
    }
}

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

fn node_config(relay_txs: bool, producer: bool) -> NodeConfig {
    NodeConfig {
        network: NETWORK,
        relay_txs,
        min_version: ProtocolVersion::V9,
        max_version: ProtocolVersion::V9,
        genesis: genesis(),
        genesis_accounts: vec![(PAYER.address(), PAYER_FUNDS)],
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
        ban_duration_secs: 3_600,
        request_timeout_secs: 5,
        inbound_tx_request_delay_millis: 300,
        invalid_cache_size: 64,
        known_inventory_size: 256,
        producer: producer.then_some(ProducerConfig {
            reward_address: Address::from([1; 32]),
            maturity_secs: 0,
            rebuild_interval_secs: 1,
            candidate_refresh: CandidateRefreshSecs::new(30).unwrap(),
            candidate_cap: CandidateCap::DEFAULT,
        }),
        seals_candidates: false,
        replace_proven_signatures: false,
    }
}

fn rules() -> FixedTargetRules {
    FixedTargetRules {
        chain_id: ChainId(0x5350),
        target: Target::EASIEST,
        base_price: BasePriceRule::constant(NonZeroU64::MIN),
        reward: REWARD,
    }
}

async fn spawn_node(relay_txs: bool, producer: bool) -> NodeHandle {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let node = Node::new(
        node_config(relay_txs, producer),
        MemoryStorage::new(),
        rules(),
        now,
    );
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut config = ServiceConfig::new(NETWORK, Some(listen));
    config.tick_interval = Duration::from_millis(50);
    let (handle, _task) = start(node, config, NoSessionAuth).await.unwrap();
    handle
}

/// A body of the funded account paying `amount` to `to` with a `priority` per unit of gas,
/// under a price that leaves room for all of it at a base price up to 2.
fn payment_body(nonce: u64, priority: u128, to: Address, amount: u128) -> TxBody {
    TxBody {
        sender: PAYER.address(),
        nonce: Nonce(nonce),
        price: Amount(2 + priority),
        priority: Amount(priority),
        transfers: Transfers::new(vec![Transfer {
            recipient: to,
            amount: Amount(amount),
        }])
        .unwrap(),
        definition: None,
    }
}

/// `body` signed by the funded account.
fn signed(body: TxBody) -> Transaction {
    let authorization = PAYER.authorize_tx(&body.tx_hash()).unwrap();
    Transaction {
        body,
        authorization,
    }
}

/// The funded account pays `amount` to `to` at a priority of 2 per unit of gas.
fn payment(nonce: u64, to: Address, amount: u128) -> Transaction {
    signed(payment_body(nonce, 2, to, amount))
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
async fn transactions_and_blocks_relay_and_a_late_joiner_syncs() {
    let producer = spawn_node(true, true).await;
    let pool_node = spawn_node(true, false).await;
    let observer = spawn_node(false, false).await;
    let producer_addr = producer.local_addr().unwrap();
    let mut producer_events = producer.subscribe();

    pool_node.add_candidate(producer_addr).await.unwrap();
    observer.add_candidate(producer_addr).await.unwrap();
    wait_for("connections", || async {
        producer.num_peers().await.unwrap() == 2
            && pool_node.num_peers().await.unwrap() == 1
            && observer.num_peers().await.unwrap() == 1
    })
    .await;

    // A transaction: announced to the node with a pool, which fetches and verifies it; the
    // observer never hears of it.
    let payee = Address::from([9; 32]);
    let tx = payment(0, payee, 100);
    // The payee has no record: the transfer creates it.
    let gas = u128::from(tx_gas(&tx.body, 1));
    let tx_id = tx.tx_hash();
    assert_eq!(
        producer.submit_transaction(tx.clone()).await.unwrap(),
        SubmitOutcome::Placed(Placement::Pool)
    );
    wait_for("transaction relay", || async {
        pool_node.has_tx(tx_id).await.unwrap()
    })
    .await;
    assert_eq!(pool_node.pool_size().await.unwrap(), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!observer.has_tx(tx_id).await.unwrap());

    // An account has a single live transaction: the sender's next one is refused until the
    // first is included, and so is a cheaper one with the same nonce.
    let next = payment(1, payee, 5);
    let next_id = next.tx_hash();
    assert_eq!(
        producer.submit_transaction(next.clone()).await.unwrap(),
        SubmitOutcome::Placed(Placement::Refused(Refusal::NonceAhead))
    );
    let cheaper = signed(payment_body(0, 1, payee, 7));
    assert_eq!(
        producer.submit_transaction(cheaper).await.unwrap(),
        SubmitOutcome::Placed(Placement::Refused(Refusal::MarginNotMet))
    );
    assert_eq!(producer.waiting_size().await.unwrap(), 0);

    // The producer's template picks the transaction up; sealing it (every seal meets the
    // easiest target) yields a block announced to both peers, which validate and apply it.
    let template = loop {
        match producer_events.recv().await.unwrap() {
            NodeEvent::Template(Some(template)) if template.tx_ids == vec![tx_id] => {
                break template;
            }
            _ => {}
        }
    };
    let mined = template.header;
    let seal = BitcoinJob::new(&mined.hash(), 0).unwrap().seal(0);
    let block_hash = producer
        .own_block_found(mined, seal.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(producer.tip().await.unwrap().hash, block_hash);
    let stored = producer.header(block_hash).await.unwrap().unwrap();
    assert_eq!(stored.height, Height(1));
    assert_eq!(stored.header, mined);
    // What a process built on the node reads of the chain.
    assert_eq!(
        producer.main_chain_at(Height(1)).await.unwrap(),
        Some(block_hash)
    );
    assert_eq!(producer.main_chain_at(Height(2)).await.unwrap(), None);
    assert_eq!(
        producer.block_transactions(block_hash).await.unwrap(),
        Some(vec![tx.clone()])
    );
    assert_eq!(
        producer
            .block_transactions(BlockHash(Digest([9; 32])))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        producer.header(BlockHash(Digest([9; 32]))).await.unwrap(),
        None
    );
    wait_for("block relay", || async {
        pool_node.tip().await.unwrap().hash == block_hash
            && observer.tip().await.unwrap().hash == block_hash
    })
    .await;
    // The observer fetched the transaction to validate the block (design §2.8, "a node
    // without a pool"). Every node reached the same state by applying the block.
    assert!(observer.has_tx(tx_id).await.unwrap());
    for node in [&producer, &pool_node, &observer] {
        assert_eq!(*node.account(payee).await.unwrap().balance, 100);
        let payer = node.account(PAYER.address()).await.unwrap();
        // The gas at the base price of 1 is burned; the gas at the priority of 2 goes to the
        // producer, with the block reward.
        assert_eq!(*payer.balance, PAYER_FUNDS - 100 - 3 * gas);
        assert_eq!(*payer.nonce, 1);
        let producer_account = node.account(Address::from([1; 32])).await.unwrap();
        assert_eq!(*producer_account.balance, REWARD + 2 * gas);
        // Every node keeps the block with the seal it travelled with.
        assert_eq!(node.seal(block_hash).await.unwrap(), Some(seal.clone()));
    }
    // The block took the transaction out of the pools and used its nonce. Now the wallet sends
    // the next nonce, which is relayed like the first.
    assert_eq!(producer.pool_size().await.unwrap(), 0);
    assert_eq!(producer.waiting_size().await.unwrap(), 0);
    assert_eq!(
        producer.submit_transaction(next).await.unwrap(),
        SubmitOutcome::Placed(Placement::Pool)
    );
    wait_for("the next nonce in the pools", || async {
        pool_node.has_tx(next_id).await.unwrap()
    })
    .await;
    assert_eq!(producer.pool_size().await.unwrap(), 1);
    assert_eq!(producer.waiting_size().await.unwrap(), 0);
    assert_eq!(pool_node.pool_size().await.unwrap(), 1);

    // A node joining later learns the chain from the producer: headers first, then the
    // transaction-ID lists, then the transactions.
    let late = spawn_node(true, false).await;
    late.add_candidate(producer_addr).await.unwrap();
    wait_for("late sync", || async {
        late.tip().await.unwrap().hash == block_hash
    })
    .await;
    assert!(late.has_tx(tx_id).await.unwrap());
    assert_eq!(*late.account(payee).await.unwrap().balance, 100);

    let metrics = producer.metrics().await.unwrap();
    assert_eq!(metrics.txs_pooled, 2);
    assert_eq!(metrics.invalid_signatures, 0);
    assert_eq!(pool_node.metrics().await.unwrap().signatures_verified, 2);
    assert_eq!(producer.num_peers().await.unwrap(), 3);

    // What the connections carried, per kind of message. The pool node has one peer, the
    // producer: one handshake each way, and the two transactions fetched from it.
    let kind = |name: &str| {
        Message::KIND_NAMES
            .iter()
            .position(|kind_name| *kind_name == name)
            .unwrap()
    };
    let pool_node_stats = pool_node.message_stats();
    let handshake = pool_node_stats[kind("Handshake")];
    assert_eq!((handshake.num_sent, handshake.num_received), (1, 1));
    // Both sides encode a handshake in the same number of bytes.
    assert_eq!(handshake.sent_bytes, handshake.received_bytes);
    assert!(handshake.sent_bytes > 4, "{handshake:?}");
    let txs = pool_node_stats[kind("Txs")];
    assert_eq!((txs.num_received, txs.num_sent), (2, 0));
    // Handling a payload verifies its signature, which takes time.
    assert!(txs.handling_nanos > 0, "{txs:?}");
    // Every byte the pool node read of a kind, the producer wrote, to it or to another peer.
    let producer_stats = producer.message_stats();
    for (received, sent) in pool_node_stats.iter().zip(&producer_stats) {
        assert!(received.num_received <= sent.num_sent);
        assert!(received.received_bytes <= sent.sent_bytes);
    }
    // The observer has no pool: the one payload it read is the block's transaction.
    let observer_txs = observer.message_stats()[kind("Txs")];
    assert_eq!((observer_txs.num_received, observer_txs.num_sent), (1, 0));
    assert!(observer_txs.received_bytes < txs.received_bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_network_peers_are_dropped_after_the_handshake() {
    let node = spawn_node(true, false).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut stranger_config = node_config(true, false);
    stranger_config.network = NetworkId(8);
    let stranger = Node::new(stranger_config, MemoryStorage::new(), rules(), now);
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

/// A peer that asks for more replies at once than the node queues to it, and reads none of
/// them until the queue is busy, is answered in full and stays connected (design §2, "Replies
/// wait for the peer to read").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_requests_larger_than_the_send_queue_is_answered_in_full() {
    // Replies of far more bytes together than the megabyte from which the service stops
    // handling a peer's requests, and than the socket buffers absorb.
    const NUM_REQUESTS: u64 = 300;
    let node = spawn_node(true, false).await;
    let tx = payment(0, Address::from([9; 32]), 100);
    let tx_id = tx.tx_hash();
    assert_eq!(
        node.submit_transaction(tx.clone()).await.unwrap(),
        SubmitOutcome::Placed(Placement::Pool)
    );

    let link = dial(node.local_addr().unwrap(), NETWORK, WAIT)
        .await
        .unwrap();
    let (mut replies, mut control) = link.stream.into_split();
    let genesis_hash = genesis().hash();
    let handshake = Message::Handshake(Handshake {
        version: ProtocolVersion::V9,
        network: NETWORK,
        relay_txs: false,
        seals_candidates: false,
        tip: genesis_hash,
        work: Work::default(),
    });
    write_message(&mut control, &handshake).await.unwrap();
    // Each reply carries the transaction as many times as a request can name it, so the
    // replies together are far more than the sockets buffer.
    let request = Message::GetTxs(vec![tx_id; MAX_TX_IDS_PER_REQUEST]);
    let requests = tokio::spawn(async move {
        for _ in 0..NUM_REQUESTS {
            write_message(&mut control, &request).await.unwrap();
        }
        // Kept open: closing it would end the peer.
        control
    });

    let kind = |name: &str| {
        Message::KIND_NAMES
            .iter()
            .position(|kind_name| *kind_name == name)
            .unwrap()
    };
    // The node reads every request while we read no reply, though it answers them only as we
    // read: its reader does not wait for the send queue, since the connection is also how it
    // would read our replies to it.
    wait_for("every request read", || async {
        node.message_stats()[kind("GetTxs")].num_received == NUM_REQUESTS
    })
    .await;

    let expected_reply = Message::Txs(TxsReply {
        txs: vec![tx; MAX_TX_IDS_PER_REQUEST],
        not_found: vec![],
    });
    for num_read in 0..NUM_REQUESTS {
        // The node's own messages to us, its handshake first, share the connection.
        let reply = loop {
            let (message, _) = tokio::time::timeout(WAIT, read_message(&mut replies))
                .await
                .unwrap_or_else(|_| panic!("timed out after {num_read} replies"))
                .unwrap_or_else(|error| {
                    panic!("the node dropped us after {num_read} replies: {error}")
                });
            if message.channel() == Channel::Bulk {
                break message;
            }
        };
        // Not `assert_eq!`, which would print a reply of several kilobytes on a mismatch.
        assert!(reply == expected_reply, "reply {num_read} differs");
    }
    let _control = requests.await.unwrap();
    assert_eq!(node.num_peers().await.unwrap(), 1);
    // The writer counts a reply once it is written, which can be after we read it.
    wait_for("every reply counted as sent", || async {
        node.message_stats()[kind("Txs")].num_sent == NUM_REQUESTS
    })
    .await;
}

/// The reads a process outside the node asks through the handle, as the JSON-RPC API does:
/// each answers in one turn of the service, so what it returns belongs to one tip, and a
/// refused submission comes back with the sender's account of the turn that refused it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_submission_reports_the_senders_account_of_its_own_turn() {
    let node = spawn_node(true, false).await;
    let payer = PAYER.address();
    let recipient = Address(Digest([7; 32]));
    let genesis_tip = node.tip().await.unwrap();
    assert_eq!(genesis_tip.height, Height::GENESIS);

    // Before anything is sent: the funded record, no pool transaction, nothing to catch up on.
    let funded = AccountAtTip {
        tip: genesis_tip,
        record: AccountRecord {
            balance: Amount(PAYER_FUNDS),
            ..AccountRecord::default()
        },
        pool_tx: None,
    };
    assert_eq!(node.account_at_tip(payer).await.unwrap(), funded);
    assert_eq!(
        node.sync_state().await.unwrap(),
        SyncState {
            tip_height: Height::GENESIS,
            synced: true,
            tip_is_best_stored_block: true,
            num_peers: 0,
        }
    );
    assert_eq!(
        node.tip_with_header().await.unwrap(),
        Some(TipWithHeader {
            tip: genesis_tip,
            header: genesis(),
            next_base_price: 1,
        })
    );

    // Pooled: the report's account already names it.
    let first = payment(0, recipient, 100);
    let first_id = first.tx_hash();
    let pooled = AccountAtTip {
        pool_tx: Some(first_id),
        ..funded.clone()
    };
    assert_eq!(
        node.submit_transaction_reporting(first).await.unwrap(),
        SubmitReport {
            outcome: SubmitOutcome::Placed(Placement::Pool),
            sender_account: pooled.clone(),
        }
    );
    assert_eq!(
        node.tx_status(first_id).await.unwrap(),
        TxStatus {
            receipt: None,
            tip: genesis_tip,
            placement: TxPlacement::Pool {
                price_below_base: false
            },
        }
    );

    // Refused: another transaction at the same nonce that pays no more, then the next nonce
    // before this one is included. Each report carries the pool transaction and the nonce the
    // refusal was decided against.
    let rival = payment(0, recipient, 101);
    let rival_id = rival.tx_hash();
    assert_eq!(
        node.submit_transaction_reporting(rival).await.unwrap(),
        SubmitReport {
            outcome: SubmitOutcome::Placed(Placement::Refused(Refusal::MarginNotMet)),
            sender_account: pooled.clone(),
        }
    );
    assert_eq!(
        node.submit_transaction_reporting(payment(1, recipient, 100))
            .await
            .unwrap(),
        SubmitReport {
            outcome: SubmitOutcome::Placed(Placement::Refused(Refusal::NonceAhead)),
            sender_account: pooled,
        }
    );
    assert_eq!(
        node.tx_status(rival_id).await.unwrap().placement,
        TxPlacement::Unknown
    );

    // Blocks: the genesis block by each way of naming it, with and without its bodies, and
    // nothing above the tip or under an unknown hash.
    let genesis_block = BlockContents {
        receipts: None,
        hash: genesis_tip.hash,
        stored: node.header(genesis_tip.hash).await.unwrap().unwrap(),
        tx_ids: vec![],
        bodies: None,
    };
    for selector in [
        BlockSelector::Tip,
        BlockSelector::Hash(genesis_tip.hash),
        BlockSelector::Height(Height::GENESIS),
    ] {
        assert_eq!(
            node.block_contents(selector, false).await.unwrap(),
            Some(genesis_block.clone()),
            "{selector:?}"
        );
        assert_eq!(
            node.block_contents(selector, true).await.unwrap(),
            Some(BlockContents {
                bodies: Some(vec![]),
                receipts: Some(vec![]),
                ..genesis_block.clone()
            }),
            "{selector:?} with bodies"
        );
    }
    for selector in [
        BlockSelector::Height(Height(1)),
        BlockSelector::Hash(BlockHash(Digest([9; 32]))),
    ] {
        assert_eq!(
            node.block_contents(selector, true).await.unwrap(),
            None,
            "{selector:?}"
        );
    }
}

/// A verifier of format 9 that accepts no proof: enough to tell a node that has a verifier
/// from one that has none.
struct RefusingVerifier;

impl ProofVerifier for RefusingVerifier {
    fn format(&self) -> u8 {
        9
    }

    fn range_digest(&self, _entries: &[AuthorizationEntry]) -> Option<ProofOutput> {
        None
    }

    fn fold_output(&self, chain_output: &ProofOutput, _range_digest: &ProofOutput) -> ProofOutput {
        *chain_output
    }

    fn verifies(&self, _proof: &ProofBytes, _output: &ProofOutput) -> bool {
        false
    }
}

/// A prover's entry points on the handle (design §8.4): the proven chain's end, the latest
/// chain proof, and a listing, which reaches the node's own check once it has a verifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_given_to_the_handle_is_the_node_s_to_check_once_it_has_a_verifier() {
    let node = spawn_node(false, false).await;
    let genesis_hash = genesis().hash();
    let at_genesis = ProvenTip {
        end: genesis_hash,
        end_height: Height(0),
        since_checkpoint: IntervalSize::EMPTY,
    };
    assert_eq!(node.proven_tip().await.unwrap(), at_genesis);
    assert_eq!(node.chain_proof().await.unwrap(), None);

    let unknown_block = BlockHash::from([9; 32]);
    let listing = |format: u8| {
        RangeListing::new(
            vec![ListedRange {
                last: unknown_block,
                records: vec![],
            }],
            format,
            ProofBytes::new(vec![1; 8]).unwrap(),
        )
        .unwrap()
    };
    assert_eq!(
        node.extend_proven_chain(genesis_hash, listing(9))
            .await
            .unwrap(),
        Err(ExtendProvenChainError::NoVerifier)
    );
    node.set_proof_verifier(Box::new(RefusingVerifier))
        .await
        .unwrap();
    // Now each refusal is the node's own: of the format, of where the listing starts, and
    // of the block its range ends at.
    assert_eq!(
        node.extend_proven_chain(genesis_hash, listing(0))
            .await
            .unwrap(),
        Err(ExtendProvenChainError::WrongFormat { found: 0 })
    );
    assert_eq!(
        node.extend_proven_chain(unknown_block, listing(9))
            .await
            .unwrap(),
        Err(ExtendProvenChainError::NotAtProvenEnd {
            proven_end: genesis_hash
        })
    );
    assert_eq!(
        node.extend_proven_chain(genesis_hash, listing(9))
            .await
            .unwrap(),
        Err(ExtendProvenChainError::RangeNotOnChain { index: 0 })
    );
    assert_eq!(node.proven_tip().await.unwrap(), at_genesis);
    assert_eq!(node.chain_proof().await.unwrap(), None);
    // At genesis there is no chain proof to fold onto, and nothing to go back from.
    assert_eq!(node.proven_end_proof().await.unwrap(), None);
    assert_eq!(
        node.rewind_proven_chain_to_last_checkpoint().await.unwrap(),
        at_genesis
    );
}

/// A verifier of format 9 whose every range has the same digest, and that says a proof was
/// handed to it and then waits to be told whether the proof verifies: verifying takes as long
/// as the test lets it.
struct GatedVerifier {
    started: tokio::sync::mpsc::UnboundedSender<()>,
    verdicts: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
}

impl ProofVerifier for GatedVerifier {
    fn format(&self) -> u8 {
        9
    }

    fn range_digest(&self, _entries: &[AuthorizationEntry]) -> Option<ProofOutput> {
        Some(ProofOutput([7; 32]))
    }

    fn fold_output(&self, _chain_output: &ProofOutput, range_digest: &ProofOutput) -> ProofOutput {
        *range_digest
    }

    fn verifies(&self, _proof: &ProofBytes, _output: &ProofOutput) -> bool {
        self.started.send(()).unwrap();
        self.verdicts
            .lock()
            .unwrap()
            .recv_timeout(WAIT)
            .expect("the test gives a verdict")
    }
}

/// The service verifies a proof off its own task (design §8.5): while one is being verified
/// it answers its callers, and the listing's result comes with the verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_service_goes_on_while_a_proof_is_verified_and_the_listing_s_result_follows() {
    let node = spawn_node(true, true).await;
    let genesis_hash = genesis().hash();
    // One block on genesis, with no transaction, for a listing to end at.
    wait_for("a template", || async {
        node.template().await.unwrap().is_some()
    })
    .await;
    let template = node.template().await.unwrap();
    let mined = template
        .expect("a synced producer keeps its template")
        .header;
    let seal = BitcoinJob::new(&mined.hash(), 0).unwrap().seal(0);
    let block_hash = node.own_block_found(mined, seal).await.unwrap().unwrap();

    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let (verdicts_tx, verdicts_rx) = std::sync::mpsc::channel();
    node.set_proof_verifier(Box::new(GatedVerifier {
        started: started_tx,
        verdicts: std::sync::Mutex::new(verdicts_rx),
    }))
    .await
    .unwrap();
    let listing = RangeListing::new(
        vec![ListedRange {
            last: block_hash,
            records: vec![],
        }],
        9,
        ProofBytes::new(vec![1; 8]).unwrap(),
    )
    .unwrap();

    for (verifies, result, proven_end) in [
        (
            false,
            Err(ExtendProvenChainError::ProofRejected),
            genesis_hash,
        ),
        (true, Ok(()), block_hash),
    ] {
        let extending = tokio::spawn({
            let (node, listing) = (node.clone(), listing.clone());
            async move { node.extend_proven_chain(genesis_hash, listing).await }
        });
        tokio::time::timeout(WAIT, started_rx.recv())
            .await
            .expect("the proof reaches the verifier in time")
            .expect("the verifier is alive");
        // The verifier holds the proof and has not answered: the service answers meanwhile,
        // and nothing is written.
        assert_eq!(node.proven_tip().await.unwrap().end, genesis_hash);
        assert_eq!(node.tip().await.unwrap().hash, block_hash);
        assert!(!extending.is_finished());

        verdicts_tx.send(verifies).unwrap();
        assert_eq!(extending.await.unwrap().unwrap(), result);
        assert_eq!(node.proven_tip().await.unwrap().end, proven_end);
    }
    let counts = node.proof_check_counts();
    assert_eq!((counts.num_verified, counts.num_rejected), (1, 1));
}
