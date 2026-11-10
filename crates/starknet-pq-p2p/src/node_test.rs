//! Scenario tests for the node state machine, one per flow of the design.

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::config::ProducerConfig;
use crate::config::test_support::config;
use crate::mock_proof_verifier::MockProofVerifier;
use crate::rules::{BasePriceRule, FixedTargetRules};
use crate::store::MemoryStore;
use crate::types::test_support::{root, transaction};
use crate::types::{BatchOutput, Target};

type TestNode = Node<MemoryStore, MockProofVerifier, FixedTargetRules>;

const NOW: u64 = 1_700_000_000;

/// Constant difficulty and a constant base price of 1.
fn rules() -> FixedTargetRules {
    FixedTargetRules {
        target: Target::EASIEST,
        base_price: BasePriceRule::constant(1),
    }
}

fn node_with(config: NodeConfig) -> TestNode {
    let mut node = Node::new(config, MemoryStore::new(), MockProofVerifier, rules(), NOW);
    node.drain_actions();
    node
}

fn new_node() -> TestNode {
    node_with(config())
}

fn producer_config() -> NodeConfig {
    let mut config = config();
    config.producer = Some(ProducerConfig {
        reward_address: Digest([7; 32]),
        maturity_secs: 0,
        rebuild_interval_secs: 1,
    });
    config
}

fn ip(id: u64) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, u8::try_from(id).unwrap()))
}

fn handshake(node: &TestNode, role: Role, work: Work) -> Message {
    Message::Handshake(Handshake {
        version: ProtocolVersion::V1,
        network: node.config().network,
        role,
        tip: node.tip().hash,
        work,
    })
}

/// Connects peer `id` with `role` claiming `work`, draining the resulting actions.
fn connect_with_work(node: &mut TestNode, id: u64, role: Role, work: Work) -> PeerId {
    let peer = PeerId(id);
    node.peer_connected(peer, ip(id), Direction::Outbound, NOW);
    node.handle_message(peer, handshake(node, role, work), NOW);
    node.drain_actions();
    peer
}

/// Connects peer `id` with `role` claiming genesis work.
fn connect(node: &mut TestNode, id: u64, role: Role) -> PeerId {
    connect_with_work(node, id, role, Work(1))
}

/// A batch of `num_txs` transactions of `gas` at `price`, anchored at the genesis state, with
/// a valid mock proof.
fn valid_batch(seed: u8, num_txs: usize, gas: u64, price: u64) -> Batch {
    let output = BatchOutput::new(
        Digest([seed; 32]),
        root(0),
        (0..num_txs).map(|_| transaction(gas, price)).collect(),
    )
    .unwrap();
    let proof = MockProofVerifier::prove(&output);
    Batch::new(output, proof).unwrap()
}

fn messages_to(actions: &[Action], peer: PeerId) -> Vec<Message> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send { peer: to, message } if *to == peer => Some(message.clone()),
            _ => None,
        })
        .collect()
}

fn disconnects(actions: &[Action]) -> Vec<(PeerId, DisconnectReason)> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Disconnect { peer, reason } => Some((*peer, *reason)),
            _ => None,
        })
        .collect()
}

fn templates(actions: &[Action]) -> Vec<Option<Template>> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Template(template) => Some(template.clone()),
            _ => None,
        })
        .collect()
}

fn tip_changes(actions: &[Action]) -> Vec<ChainTip> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::TipChanged(tip) => Some(*tip),
            _ => None,
        })
        .collect()
}

/// A block on `parent` including `batches`, valid under the test rules for a chain whose
/// height stays below the lag (lagged root = genesis state).
fn block_on(parent: BlockHash, batches: &[&Batch]) -> RelayedBlock {
    let batch_ids: Vec<BatchHash> = batches.iter().map(|batch| batch.hash()).collect();
    let gas = batches
        .iter()
        .map(|batch| u64::try_from(batch.output().total_gas()).unwrap())
        .sum();
    RelayedBlock {
        header: BlockHeader {
            parent_hash: parent,
            batch_list_commitment: batch_list_root(&batch_ids),
            gas,
            base_price: 1,
            lagged_state_root: root(0),
            lagged_paid_gas: 0,
            reward_address: Digest::default(),
            timestamp: NOW,
            difficulty_target: Target::EASIEST,
            nonce: 0,
        },
        batch_ids,
    }
}

fn empty_block(parent: BlockHash, nonce: u64) -> RelayedBlock {
    let mut block = block_on(parent, &[]);
    block.header.nonce = nonce;
    block
}

// -------------------------------------------------------------------------------------------
// Handshake (design §2.1)
// -------------------------------------------------------------------------------------------

#[test]
fn connecting_sends_our_handshake() {
    let mut node = new_node();
    node.peer_connected(PeerId(1), ip(1), Direction::Inbound, NOW);
    let expected = handshake(&node, Role::BatchNode, Work(1));
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: PeerId(1),
            message: expected
        }]
    );
    assert!(!node.peer(PeerId(1)).unwrap().is_handshaken());
}

#[test]
fn wrong_network_or_version_disconnects() {
    let mut node = new_node();
    node.peer_connected(PeerId(1), ip(1), Direction::Inbound, NOW);
    node.drain_actions();
    let mut wrong_network = match handshake(&node, Role::BatchNode, Work(1)) {
        Message::Handshake(handshake) => handshake,
        _ => unreachable!(),
    };
    wrong_network.network = NetworkId(99);
    node.handle_message(PeerId(1), Message::Handshake(wrong_network), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            PeerId(1),
            DisconnectReason::WrongNetwork {
                theirs: NetworkId(99)
            }
        )]
    );
    assert_eq!(node.num_peers(), 0);

    let mut config = config();
    config.min_version = ProtocolVersion(2);
    config.max_version = ProtocolVersion(3);
    let mut node = node_with(config);
    node.peer_connected(PeerId(2), ip(2), Direction::Inbound, NOW);
    node.drain_actions();
    node.handle_message(PeerId(2), handshake(&node, Role::BatchNode, Work(1)), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            PeerId(2),
            DisconnectReason::NoCommonVersion {
                theirs: ProtocolVersion::V1
            }
        )]
    );
}

#[test]
fn message_before_handshake_and_duplicate_handshake_disconnect() {
    let mut node = new_node();
    node.peer_connected(PeerId(1), ip(1), Direction::Inbound, NOW);
    node.drain_actions();
    node.handle_message(PeerId(1), Message::BatchAnnounce(BatchHash::default()), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(1), DisconnectReason::MessageBeforeHandshake)]
    );

    let peer = connect(&mut node, 2, Role::BatchNode);
    node.handle_message(peer, handshake(&node, Role::BatchNode, Work(1)), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::DuplicateHandshake)]
    );
}

#[test]
fn handshake_records_role_and_a_better_chain_starts_a_sync() {
    let mut node = new_node();
    node.peer_connected(PeerId(1), ip(1), Direction::Inbound, NOW);
    node.drain_actions();
    node.handle_message(PeerId(1), handshake(&node, Role::FullNode, Work(5)), NOW);
    let actions = node.drain_actions();
    let expected = Message::GetHeaders(GetHeaders {
        locator: vec![node.tip().hash],
        stop_hash: None,
    });
    assert_eq!(messages_to(&actions, PeerId(1)), vec![expected]);
    let peer = node.peer(PeerId(1)).unwrap();
    assert_eq!(peer.role, Some(Role::FullNode));
    assert_eq!(peer.version, Some(ProtocolVersion::V1));
    assert_eq!(peer.claimed_work, Work(5));
    assert!(peer.headers_in_flight);
    assert!(!node.is_synced());
}

#[test]
fn banned_ip_is_refused_on_connect() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let batch = valid_batch(1, 1, 10, 10);
    node.handle_message(announcer, Message::BatchAnnounce(batch.hash()), NOW);
    node.drain_actions();
    let bad = Batch::new(batch.output().clone(), vec![0; 4]).unwrap();
    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![bad],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    assert!(node.is_banned(ip(1), NOW));
    assert!(!node.is_banned(ip(1), NOW + 3_600));

    node.peer_connected(PeerId(9), ip(1), Direction::Inbound, NOW + 10);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(9), DisconnectReason::Banned)]
    );
    assert_eq!(node.store().bans(), vec![(ip(1), NOW)]);
}

// -------------------------------------------------------------------------------------------
// Batches (design §2.2–2.4, §4.1–4.2)
// -------------------------------------------------------------------------------------------

#[test]
fn announced_batch_is_fetched_verified_stored_and_forwarded() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let second_announcer = connect(&mut node, 2, Role::BatchNode);
    let other = connect(&mut node, 3, Role::BatchNode);
    let full = connect(&mut node, 4, Role::FullNode);
    let batch = valid_batch(1, 2, 10, 50);
    let batch_hash = batch.hash();

    node.handle_message(announcer, Message::BatchAnnounce(batch_hash), NOW);
    let actions = node.drain_actions();
    assert_eq!(
        actions,
        vec![Action::Send {
            peer: announcer,
            message: Message::GetBatches(vec![batch_hash])
        }]
    );

    // A second announcer while the fetch is in flight becomes a fallback, nothing is sent.
    node.handle_message(second_announcer, Message::BatchAnnounce(batch_hash), NOW);
    assert_eq!(node.drain_actions(), vec![]);

    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![batch.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    let actions = node.drain_actions();
    assert!(node.store().has_batch(batch_hash));
    assert!(node.pool().contains(batch_hash));
    assert_eq!(
        node.pool().get(batch_hash).unwrap().announced_by,
        [announcer].into()
    );
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::BatchAnnounce(batch_hash)]
    );
    assert_eq!(messages_to(&actions, announcer), vec![]);
    assert_eq!(messages_to(&actions, second_announcer), vec![]);
    assert_eq!(messages_to(&actions, full), vec![]);
    assert_eq!(node.metrics().batches_admitted, 1);
    assert_eq!(node.metrics().proofs_verified, 1);

    // Announcing a held batch is ignored, apart from remembering the announcer.
    node.handle_message(other, Message::BatchAnnounce(batch_hash), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(
        node.pool().get(batch_hash).unwrap().announced_by,
        [announcer, other].into()
    );

    // Served from the store; unknown hashes come back as not found.
    let unknown = BatchHash::from([9; 32]);
    node.handle_message(full, Message::GetBatches(vec![batch_hash, unknown]), NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: full,
            message: Message::Batches(BatchesReply {
                batches: vec![batch],
                not_found: vec![unknown]
            })
        }]
    );
}

#[test]
fn batch_announce_from_a_full_node_is_ignored() {
    let mut node = new_node();
    let full = connect(&mut node, 1, Role::FullNode);
    node.handle_message(full, Message::BatchAnnounce(BatchHash::from([1; 32])), NOW);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn not_found_and_timeout_move_to_the_next_announcer() {
    let mut node = new_node();
    let first = connect(&mut node, 1, Role::BatchNode);
    let second = connect(&mut node, 2, Role::BatchNode);
    let third = connect(&mut node, 3, Role::BatchNode);
    let batch_hash = valid_batch(1, 1, 10, 10).hash();
    for peer in [first, second, third] {
        node.handle_message(peer, Message::BatchAnnounce(batch_hash), NOW);
    }
    node.drain_actions();

    node.handle_message(
        first,
        Message::Batches(BatchesReply {
            batches: vec![],
            not_found: vec![batch_hash],
        }),
        NOW,
    );
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: second,
            message: Message::GetBatches(vec![batch_hash])
        }]
    );
    // A not-found from a peer that was not asked changes nothing.
    node.handle_message(
        first,
        Message::Batches(BatchesReply {
            batches: vec![],
            not_found: vec![batch_hash],
        }),
        NOW,
    );
    assert_eq!(node.drain_actions(), vec![]);

    node.tick(NOW + 4);
    assert_eq!(node.drain_actions(), vec![]);
    node.tick(NOW + 5);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: third,
            message: Message::GetBatches(vec![batch_hash])
        }]
    );
    node.tick(NOW + 11);
    assert_eq!(node.drain_actions(), vec![]);
    // No announcer left: a fresh announcement starts over.
    node.handle_message(first, Message::BatchAnnounce(batch_hash), NOW + 12);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: first,
            message: Message::GetBatches(vec![batch_hash])
        }]
    );
}

#[test]
fn disconnected_announcer_hands_over_to_the_fallback() {
    let mut node = new_node();
    let first = connect(&mut node, 1, Role::BatchNode);
    let second = connect(&mut node, 2, Role::BatchNode);
    let batch_hash = valid_batch(1, 1, 10, 10).hash();
    node.handle_message(first, Message::BatchAnnounce(batch_hash), NOW);
    node.handle_message(second, Message::BatchAnnounce(batch_hash), NOW);
    node.drain_actions();
    node.peer_disconnected(first, NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: second,
            message: Message::GetBatches(vec![batch_hash])
        }]
    );
}

#[test]
fn invalid_proof_bans_the_sender_and_is_not_verified_twice() {
    let mut node = new_node();
    let first = connect(&mut node, 1, Role::BatchNode);
    let second = connect(&mut node, 2, Role::BatchNode);
    let batch = valid_batch(1, 1, 10, 10);
    let batch_hash = batch.hash();
    let bad = Batch::new(batch.output().clone(), vec![1, 2, 3]).unwrap();
    node.handle_message(first, Message::BatchAnnounce(batch_hash), NOW);
    node.handle_message(second, Message::BatchAnnounce(batch_hash), NOW);
    node.drain_actions();

    node.handle_message(
        first,
        Message::Batches(BatchesReply {
            batches: vec![bad.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(
        node.drain_actions(),
        vec![
            Action::Ban {
                peer: first,
                ip: ip(1),
                until: NOW + 3_600
            },
            Action::Send {
                peer: second,
                message: Message::GetBatches(vec![batch_hash])
            },
        ]
    );
    assert_eq!(node.num_peers(), 1);
    assert!(!node.store().has_batch(batch_hash));
    assert_eq!(node.metrics().invalid_proofs, 1);
    assert_eq!(node.metrics().proofs_verified, 1);

    // The same (output, proof) pair from the fallback: banned from the cache, no verification.
    node.handle_message(
        second,
        Message::Batches(BatchesReply {
            batches: vec![bad],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(
        node.drain_actions(),
        vec![Action::Ban {
            peer: second,
            ip: ip(2),
            until: NOW + 3_600
        }]
    );
    assert_eq!(node.metrics().proofs_verified, 1);
    assert_eq!(node.metrics().invalid_proofs, 2);

    // A valid proof of the same output is still accepted later.
    let third = connect(&mut node, 3, Role::BatchNode);
    node.handle_message(third, Message::BatchAnnounce(batch_hash), NOW);
    node.drain_actions();
    node.handle_message(
        third,
        Message::Batches(BatchesReply {
            batches: vec![batch],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    assert!(node.store().has_batch(batch_hash));
}

#[test]
fn never_includable_batch_disconnects_and_unsolicited_batches_are_ignored() {
    let mut node = new_node();
    let peer = connect(&mut node, 1, Role::BatchNode);
    let empty = valid_batch(1, 0, 10, 10);
    node.handle_message(peer, Message::BatchAnnounce(empty.hash()), NOW);
    node.drain_actions();
    node.handle_message(
        peer,
        Message::Batches(BatchesReply {
            batches: vec![empty],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::NeverIncludableBatch)]
    );

    let mut node = new_node();
    let peer = connect(&mut node, 1, Role::BatchNode);
    let unsolicited = valid_batch(2, 1, 10, 10);
    node.handle_message(
        peer,
        Message::Batches(BatchesReply {
            batches: vec![unsolicited.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(node.drain_actions(), vec![]);
    assert!(!node.store().has_batch(unsolicited.hash()));
    assert_eq!(node.metrics().proofs_verified, 0);

    // A transaction over `gas_max` though under the block limit: never includable, so a
    // producer never mines a block its peers reject under the Gas rule.
    let mut config = config();
    config.gas_max = 500;
    let mut node = node_with(config);
    let peer = connect(&mut node, 1, Role::BatchNode);
    let over_gas_max = valid_batch(4, 1, 600, 1);
    assert!(!node.submit_batch(over_gas_max.clone(), NOW));
    assert!(!node.store().has_batch(over_gas_max.hash()));
    node.handle_message(peer, Message::BatchAnnounce(over_gas_max.hash()), NOW);
    node.drain_actions();
    node.handle_message(
        peer,
        Message::Batches(BatchesReply {
            batches: vec![over_gas_max],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::NeverIncludableBatch)]
    );

    // Over the block limit: never includable.
    let mut node = new_node();
    let peer = connect(&mut node, 1, Role::BatchNode);
    let over_limit = valid_batch(3, 1, 1_001, 1);
    node.handle_message(peer, Message::BatchAnnounce(over_limit.hash()), NOW);
    node.drain_actions();
    node.handle_message(
        peer,
        Message::Batches(BatchesReply {
            batches: vec![over_limit],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::NeverIncludableBatch)]
    );
}

#[test]
fn submitted_batch_is_verified_admitted_and_announced() {
    let mut node = new_node();
    let batch_peer = connect(&mut node, 1, Role::BatchNode);
    let full = connect(&mut node, 2, Role::FullNode);
    let batch = valid_batch(1, 1, 10, 10);
    assert!(node.submit_batch(batch.clone(), NOW));
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, batch_peer),
        vec![Message::BatchAnnounce(batch.hash())]
    );
    assert_eq!(messages_to(&actions, full), vec![]);
    assert!(node.submit_batch(batch.clone(), NOW));
    assert_eq!(node.drain_actions(), vec![]);
    let bad = Batch::new(valid_batch(2, 1, 10, 10).output().clone(), vec![]).unwrap();
    assert!(!node.submit_batch(bad.clone(), NOW));
    assert!(!node.store().has_batch(bad.hash()));
}

#[test]
fn pool_eviction_and_refusal_by_price() {
    let mut config = config();
    config.pool_limits.max_batches = 2;
    let mut node = node_with(config);
    let cheap = valid_batch(1, 1, 10, 20);
    let mid = valid_batch(2, 1, 10, 30);
    let dear = valid_batch(3, 1, 10, 40);
    assert!(node.submit_batch(cheap.clone(), NOW));
    assert!(node.submit_batch(mid.clone(), NOW));
    assert!(node.submit_batch(dear.clone(), NOW));
    assert!(!node.pool().contains(cheap.hash()));
    assert!(!node.store().has_batch(cheap.hash()));
    assert_eq!(node.pool().last_evicted_price(), Some(20));
    let cheaper = valid_batch(4, 1, 10, 10);
    assert!(!node.submit_batch(cheaper.clone(), NOW));
    assert!(!node.store().has_batch(cheaper.hash()));
    assert_eq!(node.metrics().batches_refused, 1);
    assert_eq!(node.pool().len(), 2);
}

// -------------------------------------------------------------------------------------------
// Blocks (design §2.5, §4.3)
// -------------------------------------------------------------------------------------------

#[test]
fn block_with_held_batches_is_validated_and_relayed_by_role() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let batch_peer = connect(&mut node, 2, Role::BatchNode);
    let full = connect(&mut node, 3, Role::FullNode);
    let batch = valid_batch(1, 2, 10, 10);
    assert!(node.submit_batch(batch.clone(), NOW));
    node.drain_actions();

    let genesis = node.tip().hash;
    let block = block_on(genesis, &[&batch]);
    node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, announcer), vec![]);
    assert_eq!(
        messages_to(&actions, batch_peer),
        vec![Message::BlockAnnounce(block.clone())]
    );
    assert_eq!(
        messages_to(&actions, full),
        vec![Message::BlockAnnounce(block.clone())]
    );
    let tip = node.tip();
    assert_eq!(tip.hash, block.hash());
    assert_eq!(tip.height, Height(1));
    assert_eq!(tip.total_work, Work(2));
    assert_eq!(tip_changes(&actions), vec![tip]);
    assert!(node.pending().is_empty());
    // Included: out of the pool, still stored.
    assert!(!node.pool().contains(batch.hash()));
    assert!(node.store().has_batch(batch.hash()));
    assert_eq!(node.store().pool_members(), vec![]);
    assert_eq!(
        node.store().block_batches(block.hash()),
        Some(vec![batch.hash()])
    );
    assert_eq!(node.store().main_chain_at(Height(1)), Some(block.hash()));

    // The same block again is ignored; a competitor at the same height is stored, not
    // forwarded and not the tip.
    node.handle_message(batch_peer, Message::BlockAnnounce(block.clone()), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    let competitor = empty_block(genesis, 1);
    node.handle_message(batch_peer, Message::BlockAnnounce(competitor.clone()), NOW);
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, announcer), vec![]);
    assert_eq!(messages_to(&actions, full), vec![]);
    assert!(node.chain().contains(competitor.hash()));
    assert!(!node.chain().is_on_main_chain(competitor.hash()));
    assert_eq!(node.tip().hash, block.hash());
}

#[test]
fn block_with_missing_batch_is_forwarded_fetched_then_validated() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let batch_peer = connect(&mut node, 2, Role::BatchNode);
    let full = connect(&mut node, 3, Role::FullNode);
    let held = valid_batch(1, 1, 10, 10);
    let missing = valid_batch(2, 1, 20, 20);
    assert!(node.submit_batch(held.clone(), NOW));
    node.drain_actions();

    let block = block_on(node.tip().hash, &[&held, &missing]);
    node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, announcer),
        vec![Message::GetBatches(vec![missing.hash()])]
    );
    assert_eq!(
        messages_to(&actions, batch_peer),
        vec![Message::BlockAnnounce(block.clone())]
    );
    assert_eq!(messages_to(&actions, full), vec![]);
    let pending = node.pending().get(block.hash()).unwrap();
    assert_eq!(pending.missing, [missing.hash()].into());
    assert!(pending.forwarded);
    assert_eq!(node.tip().height, Height(0));

    // A second announcer of the pending block is a fallback for its batches.
    node.handle_message(batch_peer, Message::BlockAnnounce(block.clone()), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![],
            not_found: vec![missing.hash()],
        }),
        NOW,
    );
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: batch_peer,
            message: Message::GetBatches(vec![missing.hash()])
        }]
    );

    node.handle_message(
        batch_peer,
        Message::Batches(BatchesReply {
            batches: vec![missing.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(
        messages_to(&actions, full),
        vec![Message::BlockAnnounce(block.clone())]
    );
    // The batch itself is not announced to peers that announced the block that includes it.
    assert_eq!(
        messages_to(&actions, announcer),
        vec![Message::BatchAnnounce(missing.hash())]
    );
    assert_eq!(messages_to(&actions, batch_peer), vec![]);
    assert!(node.pending().is_empty());
    assert!(!node.pool().contains(missing.hash()));
    assert!(node.store().has_batch(missing.hash()));
}

#[test]
fn cheap_header_failures_disconnect_but_rule_failures_only_ignore() {
    let mut node = new_node();
    let genesis = node.tip().hash;

    let peer = connect(&mut node, 1, Role::BatchNode);
    let mut wrong_target = empty_block(genesis, 0);
    wrong_target.header.difficulty_target = Target(5);
    node.handle_message(peer, Message::BlockAnnounce(wrong_target), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::WrongTarget)]
    );

    let peer = connect(&mut node, 2, Role::BatchNode);
    let mut wrong_commitment = empty_block(genesis, 0);
    wrong_commitment.batch_ids = vec![BatchHash::from([1; 32])];
    node.handle_message(peer, Message::BlockAnnounce(wrong_commitment), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::CommitmentMismatch)]
    );

    let peer = connect(&mut node, 3, Role::BatchNode);
    let ids: Vec<BatchHash> = (0..5).map(|byte| BatchHash::from([byte; 32])).collect();
    let mut too_many = empty_block(genesis, 0);
    too_many.header.batch_list_commitment = batch_list_root(&ids);
    too_many.batch_ids = ids;
    node.handle_message(peer, Message::BlockAnnounce(too_many), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::TooManyBatches { count: 5 })]
    );

    // A target no hash meets: the header carries the prescribed target but fails it.
    let mut hard_config = config();
    hard_config.genesis.difficulty_target = Target(0);
    let hard_rules = FixedTargetRules {
        target: Target(0),
        ..rules()
    };
    let mut hard: TestNode = Node::new(
        hard_config,
        MemoryStore::new(),
        MockProofVerifier,
        hard_rules,
        NOW,
    );
    hard.drain_actions();
    let hard_rules_peer = PeerId(4);
    hard.peer_connected(hard_rules_peer, ip(4), Direction::Inbound, NOW);
    hard.handle_message(
        hard_rules_peer,
        handshake(&hard, Role::BatchNode, Work(1)),
        NOW,
    );
    hard.drain_actions();
    let mut no_pow = empty_block(hard.tip().hash, 0);
    no_pow.header.difficulty_target = Target(0);
    hard.handle_message(hard_rules_peer, Message::BlockAnnounce(no_pow), NOW);
    assert_eq!(
        disconnects(&hard.drain_actions()),
        vec![(hard_rules_peer, DisconnectReason::InvalidProofOfWork)]
    );

    // Rule failures on held batches: invalid, not forwarded, no penalty.
    let peer = connect(&mut node, 5, Role::BatchNode);
    let other = connect(&mut node, 6, Role::BatchNode);
    let mut wrong_base_price = empty_block(genesis, 0);
    wrong_base_price.header.base_price = 2;
    node.handle_message(peer, Message::BlockAnnounce(wrong_base_price.clone()), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.metrics().invalid_blocks, 1);
    assert_eq!(node.num_peers(), 2);
    node.handle_message(other, Message::BlockAnnounce(wrong_base_price), NOW);
    assert_eq!(node.drain_actions(), vec![]);

    let batch = valid_batch(1, 1, 10, 5);
    assert!(node.submit_batch(batch.clone(), NOW));
    node.drain_actions();
    let mut gas_too_low = block_on(genesis, &[&batch]);
    gas_too_low.header.gas = 5;
    node.handle_message(peer, Message::BlockAnnounce(gas_too_low), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.metrics().invalid_blocks, 2);
    assert_eq!(node.num_peers(), 2);
}

#[test]
fn full_validation_failure_drops_the_block_and_its_descendants_without_penalty() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let full = connect(&mut node, 2, Role::FullNode);
    let underpaid = valid_batch(1, 1, 10, 0); // price 0 < base price 1: the Price rule
    let genesis = node.tip().hash;
    let bad = block_on(genesis, &[&underpaid]);
    let child = empty_block(bad.hash(), 0);
    node.handle_message(announcer, Message::BlockAnnounce(bad.clone()), NOW);
    node.handle_message(announcer, Message::BlockAnnounce(child.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.pending().len(), 2);

    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![underpaid],
            not_found: vec![],
        }),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, full), vec![]);
    assert!(node.pending().is_empty());
    assert_eq!(node.metrics().invalid_blocks, 2);
    assert_eq!(node.num_peers(), 2);
    assert_eq!(node.tip().hash, genesis);
    node.handle_message(announcer, Message::BlockAnnounce(child), NOW);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn pending_blocks_are_forgotten_after_n_intervals() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let missing = valid_batch(1, 1, 10, 10);
    let block = block_on(node.tip().hash, &[&missing]);
    node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    node.drain_actions();
    node.tick(NOW + 30);
    assert_eq!(node.pending().len(), 1);
    node.tick(NOW + 31);
    assert!(node.pending().is_empty());
    assert_eq!(node.metrics().invalid_blocks, 0);
    // Comes back as new.
    node.handle_message(announcer, Message::BlockAnnounce(block), NOW + 40);
    assert_eq!(node.pending().len(), 1);
}

#[test]
fn per_peer_pending_cap_ignores_further_blocks() {
    let mut config = config();
    config.max_pending_blocks_per_peer = 1;
    let mut node = node_with(config);
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    let first = block_on(genesis, &[&valid_batch(1, 1, 10, 10)]);
    let second = block_on(genesis, &[&valid_batch(2, 1, 10, 10)]);
    node.handle_message(announcer, Message::BlockAnnounce(first), NOW);
    node.handle_message(announcer, Message::BlockAnnounce(second.clone()), NOW);
    assert_eq!(node.pending().len(), 1);
    assert!(!node.pending().contains(second.hash()));
    assert_eq!(node.num_peers(), 1);
}

// -------------------------------------------------------------------------------------------
// Lagged roots (original design §4.1 rule 6; design §5.3 E8)
// -------------------------------------------------------------------------------------------

#[test]
fn block_waits_for_the_executor_root_then_validates_or_fails() {
    let mut config = config();
    config.lag = 1;
    let mut node = node_with(config);
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    // Height 1 commits to the genesis state (height <= lag); height 2 to the root after 1.
    let block_1 = empty_block(genesis, 0);
    node.handle_message(announcer, Message::BlockAnnounce(block_1.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, block_1.hash());

    let mut block_2 = empty_block(block_1.hash(), 0);
    block_2.header.lagged_state_root = root(1);
    node.handle_message(announcer, Message::BlockAnnounce(block_2.clone()), NOW);
    node.drain_actions();
    assert!(node.pending().contains(block_2.hash()));

    node.block_executed(
        block_1.hash(),
        ExecutionResult {
            state_root: root(1),
            paid_gas: 0,
        },
        NOW,
    );
    node.drain_actions();
    assert_eq!(node.tip().hash, block_2.hash());

    // Right root, wrong paid gas: the Lag rule covers both.
    let mut block_3 = empty_block(block_2.hash(), 0);
    block_3.header.lagged_state_root = root(2);
    block_3.header.lagged_paid_gas = 7;
    node.handle_message(announcer, Message::BlockAnnounce(block_3.clone()), NOW);
    node.block_executed(
        block_2.hash(),
        ExecutionResult {
            state_root: root(2),
            paid_gas: 0,
        },
        NOW,
    );
    node.drain_actions();
    assert!(node.pending().is_empty());
    assert_eq!(node.metrics().invalid_blocks, 1);
    assert_eq!(node.tip().hash, block_2.hash());
    assert_eq!(node.num_peers(), 1);
}

// -------------------------------------------------------------------------------------------
// Header sync (design §3)
// -------------------------------------------------------------------------------------------

/// `count` empty blocks on `parent`, each the previous one's child.
fn chain_from(parent: BlockHash, count: usize) -> Vec<RelayedBlock> {
    let mut blocks = Vec::new();
    let mut parent = parent;
    for nonce in 0..count {
        let block = empty_block(parent, nonce as u64);
        parent = block.hash();
        blocks.push(block);
    }
    blocks
}

#[test]
fn unknown_parent_requests_headers_and_the_gap_is_filled_in_pages() {
    let mut node = new_node();
    let syncer = connect(&mut node, 1, Role::BatchNode);
    let observer = connect(&mut node, 2, Role::BatchNode);
    let genesis = node.tip().hash;
    let blocks = chain_from(genesis, 4);

    node.handle_message(syncer, Message::BlockAnnounce(blocks[3].clone()), NOW);
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, syncer),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![genesis],
            stop_hash: None
        })]
    );
    assert_eq!(messages_to(&actions, observer), vec![]);
    assert!(node.pending().is_empty());

    // A full page (max 3): the blocks validate in order, nothing is announced, the next page
    // is requested from the last header received.
    node.handle_message(syncer, Message::Headers(blocks[..3].to_vec()), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(messages_to(&actions, observer), vec![]);
    let mut expected_locator = vec![blocks[2].hash()];
    expected_locator.extend([blocks[1].hash(), blocks[0].hash(), genesis]);
    assert_eq!(
        messages_to(&actions, syncer),
        vec![Message::GetHeaders(GetHeaders {
            locator: expected_locator,
            stop_hash: None
        })]
    );
    assert!(!node.is_synced());

    // The short last page: caught up, so the new tip is announced to peers.
    node.handle_message(syncer, Message::Headers(blocks[3..].to_vec()), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, blocks[3].hash());
    assert_eq!(node.tip().height, Height(4));
    assert_eq!(
        messages_to(&actions, observer),
        vec![Message::BlockAnnounce(blocks[3].clone())]
    );
    assert_eq!(messages_to(&actions, syncer), vec![]);
    assert!(node.is_synced());
    assert!(node.peer(syncer).unwrap().headers_synced);

    // The peer's chain is now ours: a repeated announcement is known.
    node.handle_message(syncer, Message::BlockAnnounce(blocks[3].clone()), NOW);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn sync_downloads_batches_block_by_block_within_the_window() {
    let mut node = new_node();
    let syncer = connect_with_work(&mut node, 1, Role::BatchNode, Work(4));
    let genesis = node.tip().hash;
    let batches: Vec<Batch> = (1..=3).map(|seed| valid_batch(seed, 1, 10, 10)).collect();
    let block_1 = block_on(genesis, &[&batches[0]]);
    let block_2 = block_on(block_1.hash(), &[&batches[1]]);
    let block_3 = block_on(block_2.hash(), &[&batches[2]]);
    node.handle_message(
        syncer,
        Message::Headers(vec![block_1.clone(), block_2.clone(), block_3.clone()]),
        NOW,
    );
    let actions = node.drain_actions();
    // Two blocks in flight at once (the configured window), the third waits.
    // The next page is requested first (design §3.5 step 3), then batches for two blocks (the
    // configured window); the third block waits.
    assert_eq!(
        messages_to(&actions, syncer),
        vec![
            Message::GetHeaders(GetHeaders {
                locator: node.chain().locator_from(block_3.hash()),
                stop_hash: None
            }),
            Message::GetBatches(vec![batches[0].hash()]),
            Message::GetBatches(vec![batches[1].hash()]),
        ]
    );
    assert_eq!(node.pending().len(), 3);

    node.handle_message(
        syncer,
        Message::Batches(BatchesReply {
            batches: vec![batches[0].clone()],
            not_found: vec![],
        }),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, block_1.hash());
    assert_eq!(
        messages_to(&actions, syncer),
        vec![Message::GetBatches(vec![batches[2].hash()])]
    );

    node.handle_message(syncer, Message::Headers(vec![]), NOW);
    node.handle_message(
        syncer,
        Message::Batches(BatchesReply {
            batches: vec![batches[2].clone()],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    // Block 3 holds everything but waits for its parent.
    assert_eq!(node.tip().hash, block_1.hash());
    assert!(node.pending().contains(block_3.hash()));
    node.handle_message(
        syncer,
        Message::Batches(BatchesReply {
            batches: vec![batches[1].clone()],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    assert_eq!(node.tip().hash, block_3.hash());
    assert!(node.pending().is_empty());
    assert!(node.is_synced());
}

#[test]
fn header_sync_pauses_at_the_pending_cap_and_resumes_as_blocks_validate() {
    let mut config = config();
    config.max_headers_per_reply = 2;
    config.max_pending_headers_per_peer = 2;
    config.max_blocks_in_flight_per_peer = 1;
    let mut node = node_with(config);
    let syncer = connect_with_work(&mut node, 1, Role::BatchNode, Work(9));
    let genesis = node.tip().hash;
    let batches: Vec<Batch> = (1..=2).map(|seed| valid_batch(seed, 1, 10, 10)).collect();
    let block_1 = block_on(genesis, &[&batches[0]]);
    let block_2 = block_on(block_1.hash(), &[&batches[1]]);
    node.handle_message(
        syncer,
        Message::Headers(vec![block_1.clone(), block_2.clone()]),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, syncer),
        vec![Message::GetBatches(vec![batches[0].hash()])]
    );
    assert!(node.peer(syncer).unwrap().headers_paused);

    node.handle_message(
        syncer,
        Message::Batches(BatchesReply {
            batches: vec![batches[0].clone()],
            not_found: vec![],
        }),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, syncer),
        vec![
            Message::GetBatches(vec![batches[1].hash()]),
            Message::GetHeaders(GetHeaders {
                locator: node.chain().locator_from(block_2.hash()),
                stop_hash: None
            }),
        ]
    );
    assert!(!node.peer(syncer).unwrap().headers_paused);
}

#[test]
fn header_sync_is_capped_by_the_headers_cap_and_pauses_mid_page() {
    // The announce cap is below the headers cap: sync must not be cut by it, and a page cut
    // by the headers cap pauses instead of looping or counting the peer as synced.
    let mut config = config();
    config.max_headers_per_reply = 3;
    config.max_pending_headers_per_peer = 2;
    config.max_pending_blocks_per_peer = 1;
    config.max_blocks_in_flight_per_peer = 1;
    let mut node = node_with(config);
    let syncer = connect_with_work(&mut node, 1, Role::BatchNode, Work(9));
    let genesis = node.tip().hash;
    let batches: Vec<Batch> = (1..=3).map(|seed| valid_batch(seed, 1, 10, 10)).collect();
    let block_1 = block_on(genesis, &[&batches[0]]);
    let block_2 = block_on(block_1.hash(), &[&batches[1]]);
    let block_3 = block_on(block_2.hash(), &[&batches[2]]);
    node.handle_message(
        syncer,
        Message::Headers(vec![block_1.clone(), block_2.clone(), block_3.clone()]),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, syncer),
        vec![Message::GetBatches(vec![batches[0].hash()])]
    );
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(node.pending().len(), 2);
    assert!(node.pending().contains(block_2.hash()));
    assert!(!node.pending().contains(block_3.hash()));
    let state = node.peer(syncer).unwrap();
    assert!(state.headers_paused);
    assert!(!state.headers_synced);
    assert_eq!(state.last_header, Some(block_2.hash()));

    // The first block validates: room for one more, so the page resumes after block 2.
    node.handle_message(
        syncer,
        Message::Batches(BatchesReply {
            batches: vec![batches[0].clone()],
            not_found: vec![],
        }),
        NOW,
    );
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, block_1.hash());
    assert_eq!(
        messages_to(&actions, syncer),
        vec![
            Message::GetBatches(vec![batches[1].hash()]),
            Message::GetHeaders(GetHeaders {
                locator: node.chain().locator_from(block_2.hash()),
                stop_hash: None
            }),
        ]
    );
    assert!(!node.peer(syncer).unwrap().headers_paused);
}

#[test]
fn unlinked_headers_and_unmet_work_claims_disconnect() {
    let mut node = new_node();
    let genesis = node.tip().hash;

    let peer = connect_with_work(&mut node, 1, Role::BatchNode, Work(9));
    let orphan = empty_block(BlockHash::from([9; 32]), 0);
    node.handle_message(peer, Message::Headers(vec![orphan]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::HeadersNotLinked)]
    );

    let peer = connect_with_work(&mut node, 2, Role::BatchNode, Work(9));
    let block_1 = empty_block(genesis, 0);
    let not_a_child = empty_block(genesis, 1);
    node.handle_message(peer, Message::Headers(vec![block_1, not_a_child]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::HeadersNotLinked)]
    );

    let peer = connect_with_work(&mut node, 3, Role::BatchNode, Work(9));
    node.handle_message(peer, Message::Headers(vec![]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            peer,
            DisconnectReason::WorkClaimUnmet {
                claimed: Work(9),
                best: Work(2)
            }
        )]
    );

    // Unsolicited headers are ignored.
    let peer = connect(&mut node, 4, Role::BatchNode);
    node.handle_message(peer, Message::Headers(vec![empty_block(genesis, 5)]), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert!(node.pending().is_empty());
}

#[test]
fn get_headers_is_served_from_the_fork_point() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let asker = connect(&mut node, 2, Role::FullNode);
    let genesis = node.tip().hash;
    let blocks = chain_from(genesis, 5);
    for block in &blocks {
        node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    }
    node.drain_actions();
    assert_eq!(node.tip().height, Height(5));

    let unknown = BlockHash::from([9; 32]);
    node.handle_message(
        asker,
        Message::GetHeaders(GetHeaders {
            locator: vec![unknown, blocks[1].hash(), genesis],
            stop_hash: None,
        }),
        NOW,
    );
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: asker,
            message: Message::Headers(blocks[2..5].to_vec())
        }]
    );
    node.handle_message(
        asker,
        Message::GetHeaders(GetHeaders {
            locator: vec![genesis],
            stop_hash: Some(blocks[1].hash()),
        }),
        NOW,
    );
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: asker,
            message: Message::Headers(blocks[..2].to_vec())
        }]
    );
    node.handle_message(
        asker,
        Message::GetHeaders(GetHeaders {
            locator: vec![unknown],
            stop_hash: None,
        }),
        NOW,
    );
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(asker, DisconnectReason::UnknownLocator)]
    );
}

// -------------------------------------------------------------------------------------------
// Fork choice and reorg (design §2.8, §4.3 step 10, §5.3 E4–E6)
// -------------------------------------------------------------------------------------------

#[test]
fn reorg_returns_batches_to_the_pool_and_announces_the_switched_to_blocks() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let other = connect(&mut node, 2, Role::BatchNode);
    let genesis = node.tip().hash;
    let batch = valid_batch(1, 1, 10, 10);
    assert!(node.submit_batch(batch.clone(), NOW));
    node.drain_actions();

    let block_a = block_on(genesis, &[&batch]);
    node.handle_message(announcer, Message::BlockAnnounce(block_a.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, block_a.hash());
    assert!(!node.pool().contains(batch.hash()));

    // A competitor at height 1 (not forwarded), then its child: more work, so a switch.
    let block_b = empty_block(genesis, 1);
    let block_c = empty_block(block_b.hash(), 0);
    node.handle_message(other, Message::BlockAnnounce(block_b.clone()), NOW);
    assert_eq!(messages_to(&node.drain_actions(), announcer), vec![]);
    node.handle_message(other, Message::BlockAnnounce(block_c.clone()), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, block_c.hash());
    assert_eq!(node.tip().total_work, Work(3));
    assert_eq!(
        messages_to(&actions, announcer),
        vec![
            Message::BlockAnnounce(block_c.clone()),
            Message::BlockAnnounce(block_b.clone())
        ]
    );
    assert_eq!(messages_to(&actions, other), vec![]);
    assert!(node.pool().contains(batch.hash()));
    assert_eq!(node.store().pool_members().len(), 1);
    assert!(node.store().has_batch(batch.hash()));
    assert_eq!(node.store().main_chain_at(Height(1)), Some(block_b.hash()));
    assert_eq!(node.store().main_chain_at(Height(2)), Some(block_c.hash()));
    assert!(node.chain().contains(block_a.hash()));
    assert!(!node.chain().is_on_main_chain(block_a.hash()));
    assert_eq!(node.store().tip(), Some(node.tip()));
}

#[test]
fn a_batch_included_twice_violates_uniqueness() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    let batch = valid_batch(1, 1, 10, 10);
    assert!(node.submit_batch(batch.clone(), NOW));
    let block_1 = block_on(genesis, &[&batch]);
    node.handle_message(announcer, Message::BlockAnnounce(block_1.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, block_1.hash());

    // Twice within one block: the commitment matches the list, Uniqueness fails.
    let twice = block_on(block_1.hash(), &[&batch, &batch]);
    node.handle_message(announcer, Message::BlockAnnounce(twice), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(announcer, DisconnectReason::DuplicateBatch)]
    );

    // Included by an ancestor within the preceding d_max - d_min blocks (a pending one too).
    let announcer = connect(&mut node, 2, Role::BatchNode);
    let other = valid_batch(2, 1, 10, 10);
    let pending_parent = block_on(block_1.hash(), &[&other]);
    node.handle_message(
        announcer,
        Message::BlockAnnounce(pending_parent.clone()),
        NOW,
    );
    node.drain_actions();
    assert!(node.pending().contains(pending_parent.hash()));
    let again = block_on(pending_parent.hash(), &[&batch]);
    node.handle_message(announcer, Message::BlockAnnounce(again), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(announcer, DisconnectReason::DuplicateBatch)]
    );
    let announcer = connect(&mut node, 3, Role::BatchNode);
    let other_again = block_on(pending_parent.hash(), &[&other]);
    node.handle_message(announcer, Message::BlockAnnounce(other_again), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(announcer, DisconnectReason::DuplicateBatch)]
    );
    assert_eq!(node.tip().hash, block_1.hash());
}

#[test]
fn expired_batches_leave_the_pool_and_the_store() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let batch = valid_batch(1, 1, 10, 10); // anchored at genesis: expires at height 10
    assert!(node.submit_batch(batch.clone(), NOW));
    let blocks = chain_from(node.tip().hash, 10);
    for block in &blocks[..9] {
        node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    }
    node.drain_actions();
    assert!(node.pool().contains(batch.hash()));
    node.handle_message(announcer, Message::BlockAnnounce(blocks[9].clone()), NOW);
    node.drain_actions();
    assert_eq!(node.tip().height, Height(10));
    assert!(!node.pool().contains(batch.hash()));
    assert!(!node.store().has_batch(batch.hash()));
    assert_eq!(node.store().pool_members(), vec![]);
}

// -------------------------------------------------------------------------------------------
// Batches held for pending blocks (design §4.2 step 6, §5.1)
// -------------------------------------------------------------------------------------------

#[test]
fn batch_a_competing_block_needs_is_held_though_expired_on_the_current_chain() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    // The current chain reaches height 10, where a batch anchored at genesis is expired for
    // the pool; its last includable height is 9.
    let main_blocks = chain_from(genesis, 10);
    for block in &main_blocks {
        node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    }
    node.drain_actions();
    assert_eq!(node.tip().height, Height(10));

    // A competing block at height 9 includes that batch, validly on its own branch.
    let batch = valid_batch(1, 1, 10, 10);
    let side = block_on(main_blocks[7].hash(), &[&batch]);
    node.handle_message(announcer, Message::BlockAnnounce(side.clone()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), announcer),
        vec![Message::GetBatches(vec![batch.hash()])]
    );
    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![batch.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    // Held for the block, refused by the pool, not announced: the block validates.
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, announcer), vec![]);
    assert!(node.store().has_batch(batch.hash()));
    assert!(!node.pool().contains(batch.hash()));
    assert_eq!(node.store().pool_members(), vec![]);
    assert_eq!(node.metrics().batches_refused, 1);
    assert_eq!(node.metrics().batches_admitted, 0);
    assert!(node.pending().is_empty());
    assert!(node.chain().contains(side.hash()));
    assert_eq!(node.tip().height, Height(10));

    // The branch grows heavier and the node switches to it.
    let side_10 = empty_block(side.hash(), 100);
    let side_11 = empty_block(side_10.hash(), 101);
    node.handle_message(announcer, Message::BlockAnnounce(side_10.clone()), NOW);
    node.handle_message(announcer, Message::BlockAnnounce(side_11.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, side_11.hash());
    assert_eq!(node.tip().height, Height(11));
    assert!(node.store().has_batch(batch.hash()));
    assert_eq!(
        node.store().blocks_including(batch.hash()),
        vec![side.hash()]
    );
}

#[test]
fn batches_a_pending_block_lists_survive_expiry_until_the_block_is_dropped() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    let held = valid_batch(1, 1, 10, 10);
    let never_delivered = valid_batch(2, 1, 10, 10);
    assert!(node.submit_batch(held.clone(), NOW));
    // A block missing a batch stays pending; its child lists the held batch.
    let parent = block_on(genesis, &[&never_delivered]);
    let child = block_on(parent.hash(), &[&held]);
    node.handle_message(announcer, Message::BlockAnnounce(parent.clone()), NOW);
    node.handle_message(announcer, Message::BlockAnnounce(child.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.pending().len(), 2);

    // The current chain passes the batch's expiry: it leaves the pool but not the store.
    for block in chain_from(genesis, 10) {
        node.handle_message(announcer, Message::BlockAnnounce(block), NOW);
    }
    node.drain_actions();
    assert_eq!(node.tip().height, Height(10));
    assert!(!node.pool().contains(held.hash()));
    assert_eq!(node.store().pool_members(), vec![]);
    assert!(node.store().has_batch(held.hash()));

    // Forgetting the pending blocks releases the batch only they held.
    node.tick(NOW + 40);
    node.drain_actions();
    assert!(node.pending().is_empty());
    assert!(!node.store().has_batch(held.hash()));
    assert!(!node.store().has_batch(never_delivered.hash()));
    assert_eq!(node.store().batch_hashes(), vec![]);
}

#[test]
fn restart_deletes_batches_held_only_for_forgotten_pending_blocks() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    let pooled = valid_batch(1, 1, 10, 10);
    let held_only = valid_batch(2, 1, 10, 10);
    let never_delivered = valid_batch(3, 1, 10, 10);
    assert!(node.submit_batch(pooled.clone(), NOW));
    for block in chain_from(genesis, 11) {
        node.handle_message(announcer, Message::BlockAnnounce(block), NOW);
    }
    node.drain_actions();
    // `pooled` expired with the chain at 11; the pending block keeps `held_only` on disk.
    let side = block_on(genesis, &[&held_only, &never_delivered]);
    node.handle_message(announcer, Message::BlockAnnounce(side.clone()), NOW);
    node.drain_actions();
    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![held_only.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    assert!(!node.store().has_batch(pooled.hash()));
    assert!(node.store().has_batch(held_only.hash()));
    assert_eq!(node.pending().len(), 1);

    let restarted = Node::new(config(), node.into_store(), MockProofVerifier, rules(), NOW);
    assert!(restarted.pending().is_empty());
    assert!(!restarted.store().has_batch(held_only.hash()));
    assert_eq!(restarted.store().batch_hashes(), vec![]);
    assert_eq!(restarted.tip().height, Height(11));
}

/// A node whose one-batch pool holds `dear` with an eviction floor of 30, and a pending block
/// listing `cheap` (price 20, held for the block, refused by the pool) and a batch never
/// delivered. Returns the node, the announcer, `dear` and `cheap`.
fn node_with_a_held_only_batch() -> (TestNode, PeerId, Batch, Batch) {
    let mut config = config();
    config.pool_limits.max_batches = 1;
    let mut node = node_with(config);
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    let mid = valid_batch(1, 1, 10, 30);
    let dear = valid_batch(2, 1, 10, 40);
    assert!(node.submit_batch(mid, NOW));
    assert!(node.submit_batch(dear.clone(), NOW));
    assert_eq!(node.pool().last_evicted_price(), Some(30));
    let cheap = valid_batch(3, 1, 10, 20);
    let never_delivered = valid_batch(4, 1, 10, 10);
    let side = block_on(genesis, &[&cheap, &never_delivered]);
    node.handle_message(announcer, Message::BlockAnnounce(side.clone()), NOW);
    node.drain_actions();
    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![cheap.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    assert!(node.store().has_batch(cheap.hash()));
    assert!(!node.pool().contains(cheap.hash()));
    assert_eq!(node.metrics().batches_refused, 1);
    assert!(node.pending().contains(side.hash()));
    (node, announcer, dear, cheap)
}

#[test]
fn a_held_only_batch_is_offered_to_the_pool_again_when_announced_or_submitted() {
    let (mut node, announcer, dear, cheap) = node_with_a_held_only_batch();
    let other = connect(&mut node, 2, Role::BatchNode);

    // Still priced out: refused again, nothing fetched, nothing forwarded.
    node.handle_message(other, Message::BatchAnnounce(cheap.hash()), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert!(!node.pool().contains(cheap.hash()));
    assert_eq!(node.metrics().batches_refused, 2);

    // A block takes `dear` out of the pool: room, and the eviction floor is released.
    let block = block_on(node.tip().hash, &[&dear]);
    node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(node.pool().len(), 0);
    assert_eq!(node.pool().last_evicted_price(), None);

    // The next announce admits the stored copy without verifying it again, and forwards it
    // to the peers not known to hold it: neither the announcers nor the peer that served it.
    let third = connect(&mut node, 3, Role::BatchNode);
    node.drain_actions();
    node.handle_message(other, Message::BatchAnnounce(cheap.hash()), NOW);
    let actions = node.drain_actions();
    assert!(node.pool().contains(cheap.hash()));
    assert_eq!(
        messages_to(&actions, third),
        vec![Message::BatchAnnounce(cheap.hash())]
    );
    assert_eq!(messages_to(&actions, announcer), vec![]);
    assert_eq!(messages_to(&actions, other), vec![]);
    assert_eq!(node.metrics().proofs_verified, 3);
    assert_eq!(node.metrics().batches_admitted, 3);
    assert_eq!(node.store().pool_members().len(), 1);

    // A local submission does the same for a held-only batch.
    let (mut node, _announcer, dear, cheap) = node_with_a_held_only_batch();
    assert!(node.submit_batch(cheap.clone(), NOW));
    assert!(!node.pool().contains(cheap.hash()));
    let block = block_on(node.tip().hash, &[&dear]);
    node.handle_message(_announcer, Message::BlockAnnounce(block), NOW);
    node.drain_actions();
    assert!(node.submit_batch(cheap.clone(), NOW));
    assert!(node.pool().contains(cheap.hash()));
    assert_eq!(node.metrics().proofs_verified, 3);
}

#[test]
fn dropping_a_pending_block_offers_its_held_batches_to_the_pool_before_deleting() {
    // Refused: the pool is still full and the batch under the eviction floor, so it goes.
    let (mut node, _announcer, dear, cheap) = node_with_a_held_only_batch();
    node.tick(NOW + 40);
    node.drain_actions();
    assert!(node.pending().is_empty());
    assert!(!node.store().has_batch(cheap.hash()));
    assert!(node.pool().contains(dear.hash()));
    assert_eq!(node.metrics().batches_refused, 2);

    // Admitted: the pool had room by then, so the batch stays as a pool member.
    let (mut node, announcer, dear, cheap) = node_with_a_held_only_batch();
    let block = block_on(node.tip().hash, &[&dear]);
    node.handle_message(announcer, Message::BlockAnnounce(block), NOW);
    let third = connect(&mut node, 3, Role::BatchNode);
    node.drain_actions();
    node.tick(NOW + 40);
    let actions = node.drain_actions();
    assert!(node.pending().is_empty());
    assert!(node.store().has_batch(cheap.hash()));
    assert!(node.pool().contains(cheap.hash()));
    assert_eq!(node.store().pool_members().len(), 1);
    // Forwarded to the peer not known to hold it; the one that served it is skipped.
    assert_eq!(
        messages_to(&actions, third),
        vec![Message::BatchAnnounce(cheap.hash())]
    );
    assert_eq!(messages_to(&actions, announcer), vec![]);
}

// -------------------------------------------------------------------------------------------
// Restart (design §5.3 E9)
// -------------------------------------------------------------------------------------------

#[test]
fn restart_rebuilds_chain_pool_and_bans_from_the_store() {
    let mut node = new_node();
    let announcer = connect(&mut node, 1, Role::BatchNode);
    let genesis = node.tip().hash;
    let included = valid_batch(1, 1, 10, 10);
    let pooled = valid_batch(2, 1, 10, 10);
    assert!(node.submit_batch(included.clone(), NOW));
    assert!(node.submit_batch(pooled.clone(), NOW));
    let block = block_on(genesis, &[&included]);
    node.handle_message(announcer, Message::BlockAnnounce(block.clone()), NOW);
    let bad = Batch::new(valid_batch(3, 1, 10, 10).output().clone(), vec![0]).unwrap();
    node.handle_message(announcer, Message::BatchAnnounce(bad.hash()), NOW);
    node.handle_message(
        announcer,
        Message::Batches(BatchesReply {
            batches: vec![bad],
            not_found: vec![],
        }),
        NOW,
    );
    node.drain_actions();
    let tip_before = node.tip();

    let store = node.into_store();
    let restarted: TestNode = Node::new(config(), store, MockProofVerifier, rules(), NOW + 100);
    assert_eq!(restarted.tip(), tip_before);
    assert!(restarted.chain().is_on_main_chain(block.hash()));
    assert!(restarted.pool().contains(pooled.hash()));
    assert!(!restarted.pool().contains(included.hash()));
    assert_eq!(restarted.pool().get(pooled.hash()).unwrap().first_seen, NOW);
    assert!(restarted.store().has_batch(included.hash()));
    assert!(restarted.is_banned(ip(1), NOW + 100));
    assert_eq!(restarted.num_peers(), 0);
    assert_eq!(restarted.metrics().proofs_verified, 0);
}

// -------------------------------------------------------------------------------------------
// Block production (design §6)
// -------------------------------------------------------------------------------------------

#[test]
fn producer_builds_templates_from_mature_eligible_batches() {
    let mut node = node_with(producer_config());
    let template = node
        .template()
        .cloned()
        .expect("a producer has a template at genesis");
    assert_eq!(template.height, Height(1));
    assert_eq!(template.batch_ids, vec![]);
    assert_eq!(template.header.parent_hash, node.tip().hash);
    assert_eq!(template.header.lagged_state_root, root(0));
    assert_eq!(template.header.lagged_paid_gas, 0);
    assert_eq!(template.header.reward_address, Digest([7; 32]));
    assert_eq!(template.header.base_price, 1);
    assert_eq!(template.header.difficulty_target, Target::EASIEST);

    let batch = valid_batch(1, 2, 100, 100);
    assert!(node.submit_batch(batch.clone(), NOW + 1));
    let emitted = templates(&node.drain_actions());
    assert_eq!(emitted.len(), 1);
    let template = emitted[0].clone().unwrap();
    assert_eq!(template.batch_ids, vec![batch.hash()]);
    assert_eq!(template.header.gas, 200);
    assert_eq!(
        template.header.batch_list_commitment,
        batch_list_root(&[batch.hash()])
    );

    // A second batch joins the template (same price and expiry, so ordered by hash); one over
    // the block gas limit (1_000) is never includable and changes nothing.
    let second = valid_batch(2, 3, 100, 100);
    assert!(node.submit_batch(second.clone(), NOW + 2));
    let emitted = templates(&node.drain_actions());
    assert_eq!(emitted.len(), 1);
    let template = emitted[0].clone().unwrap();
    let mut expected = vec![batch.hash(), second.hash()];
    expected.sort();
    assert_eq!(template.batch_ids, expected);
    assert_eq!(template.header.gas, 500);
    let too_big = valid_batch(3, 11, 100, 100);
    assert!(!node.submit_batch(too_big, NOW + 3));
    assert_eq!(templates(&node.drain_actions()), vec![]);

    // A tick refreshes the timestamp.
    node.tick(NOW + 5);
    let refreshed = templates(&node.drain_actions());
    assert_eq!(refreshed.len(), 1);
    assert_eq!(refreshed[0].as_ref().unwrap().header.timestamp, NOW + 5);
}

#[test]
fn own_block_is_announced_to_every_peer_and_extends_the_chain() {
    let mut node = node_with(producer_config());
    let batch_peer = connect(&mut node, 1, Role::BatchNode);
    let full = connect(&mut node, 2, Role::FullNode);
    let batch = valid_batch(1, 1, 10, 10);
    assert!(node.submit_batch(batch.clone(), NOW + 1));
    node.drain_actions();
    let template = node.template().cloned().unwrap();
    assert_eq!(template.batch_ids, vec![batch.hash()]);
    let mined = BlockHeader {
        nonce: 42,
        ..template.header
    };

    assert_eq!(
        node.own_block_found(BlockHeader { gas: 1, ..mined }, NOW + 1),
        Err(OwnBlockError::NotTheTemplate)
    );
    let block_hash = node.own_block_found(mined, NOW + 1).unwrap();
    let actions = node.drain_actions();
    let expected = Message::BlockAnnounce(RelayedBlock {
        header: mined,
        batch_ids: vec![batch.hash()],
    });
    assert_eq!(messages_to(&actions, batch_peer), vec![expected.clone()]);
    assert_eq!(messages_to(&actions, full), vec![expected]);
    assert_eq!(node.tip().hash, block_hash);
    assert_eq!(node.tip().height, Height(1));
    assert!(!node.pool().contains(batch.hash()));
    let next = templates(&actions).last().cloned().flatten().unwrap();
    assert_eq!(next.height, Height(2));
    assert_eq!(next.header.parent_hash, block_hash);
    assert_eq!(next.header.reward_address, Digest([7; 32]));
    assert_eq!(next.batch_ids, vec![]);

    // A competitor at the same height is not forwarded: our own block was first there.
    let competitor = empty_block(template.header.parent_hash, 7);
    node.handle_message(batch_peer, Message::BlockAnnounce(competitor), NOW);
    assert_eq!(messages_to(&node.drain_actions(), full), vec![]);
}

#[test]
fn producer_mines_only_with_a_lagged_root_and_when_synced() {
    let mut config = producer_config();
    config.lag = 1;
    let mut node = node_with(config);
    let template = node.template().cloned().unwrap();
    let block_hash = node.own_block_found(template.header, NOW).unwrap();
    let emitted = templates(&node.drain_actions());
    assert_eq!(emitted, vec![None]);
    assert!(node.template().is_none());
    assert_eq!(
        node.own_block_found(template.header, NOW),
        Err(OwnBlockError::NoTemplate)
    );

    node.block_executed(
        block_hash,
        ExecutionResult {
            state_root: root(5),
            paid_gas: 3,
        },
        NOW + 1,
    );
    let emitted = templates(&node.drain_actions());
    assert_eq!(emitted.len(), 1);
    let next = emitted[0].clone().unwrap();
    assert_eq!(next.height, Height(2));
    assert_eq!(next.header.lagged_state_root, root(5));
    assert_eq!(next.header.lagged_paid_gas, 3);

    // A peer with a better chain starts a sync: mining stops until it ends.
    node.peer_connected(PeerId(1), ip(1), Direction::Inbound, NOW + 2);
    node.handle_message(
        PeerId(1),
        handshake(&node, Role::BatchNode, Work(50)),
        NOW + 2,
    );
    assert_eq!(templates(&node.drain_actions()), vec![None]);
    node.handle_message(PeerId(1), Message::Headers(vec![]), NOW + 3);
    let actions = node.drain_actions();
    assert_eq!(
        disconnects(&actions),
        vec![(
            PeerId(1),
            DisconnectReason::WorkClaimUnmet {
                claimed: Work(50),
                best: Work(2)
            }
        )]
    );
    assert!(node.template().is_some());
}

#[test]
fn own_block_found_rejects_a_header_missing_the_target() {
    let mut config = producer_config();
    config.genesis.difficulty_target = Target(0);
    let mut node = Node::new(
        config,
        MemoryStore::new(),
        MockProofVerifier,
        FixedTargetRules {
            target: Target(0),
            ..rules()
        },
        NOW,
    );
    let template = node.template().cloned().unwrap();
    assert_eq!(
        node.own_block_found(template.header, NOW),
        Err(OwnBlockError::ProofOfWorkNotMet)
    );
}
