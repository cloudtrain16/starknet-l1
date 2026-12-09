//! Scenario tests for the node state machine, one per flow of the design.

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::authorization_record::AuthorizationRecord;
use crate::bitcoin_job::BitcoinJob;
use crate::block::test_support::{header, relayed, seal, seal_with_extra_nonce, sealed};
use crate::candidate_book::{CandidateCap, CandidateRefreshSecs};
use crate::chain_proof::ChainProof;
use crate::config::ProducerConfig;
use crate::config::test_support::config;
use crate::proven_range::ProvenRange;
use crate::rules::FixedTargetRules;
use crate::rules::test_support::rules;
use crate::storage::{
    AccountConfig, BlockUndo, DelayedTransfer, DelayedTransferKey, MemoryStorage, StateStorage,
};
use crate::transaction::TxBody;
use crate::transaction::test_support::{
    address, body, forged, one_transfer_gas, one_transfer_gas_creating, signed_by, transaction,
};
use crate::units::Target;

pub(super) type TestNode = Node<MemoryStorage, FixedTargetRules>;

pub(super) const NOW: u64 = 1_700_000_000;
/// The account test blocks pay their reward to.
pub(super) const PRODUCER: u8 = 200;
/// The constant block reward of the test rules.
pub(super) const REWARD: u128 = 1_000_000;
/// What the genesis state gives a funded test account.
pub(super) const FUNDS: u128 = 10_000_000;

/// The gas of a test transaction (one transfer) whose recipient has a record, as a `u128`.
/// The test rules hold the base price at 1, so a transaction at priority `t` costs its sender
/// `(1 + t) × gas()` on top of the amount it sends, of which `t × gas()` goes to the block's
/// producer.
pub(super) fn gas() -> u128 {
    u128::from(one_transfer_gas())
}

/// The gas of a test transaction whose transfer creates the recipient's record, as a `u128`.
fn gas_creating() -> u128 {
    u128::from(one_transfer_gas_creating())
}

/// A config whose genesis state funds account `seed` with `balance`, for each pair.
pub(super) fn funded(accounts: &[(u8, u128)]) -> NodeConfig {
    let mut config = config();
    config.genesis_accounts = accounts
        .iter()
        .map(|(seed, balance)| (address(*seed), *balance))
        .collect();
    config
}

pub(super) fn node_with(config: NodeConfig) -> TestNode {
    let mut node = Node::new(config, MemoryStorage::new(), rules(), NOW);
    node.drain_actions();
    node
}

/// A node where accounts 1, 2 and 3 hold [`FUNDS`] each.
fn new_node() -> TestNode {
    node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]))
}

fn with_producer(mut config: NodeConfig) -> NodeConfig {
    config.producer = Some(ProducerConfig {
        reward_address: address(PRODUCER),
        maturity_secs: 0,
        rebuild_interval_secs: 1,
        candidate_refresh: CandidateRefreshSecs::new(30).unwrap(),
        candidate_cap: CandidateCap::DEFAULT,
    });
    config
}

fn ip(id: u64) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, u8::try_from(id).unwrap()))
}

fn handshake<S: Storage>(node: &Node<S, FixedTargetRules>, relay_txs: bool, work: Work) -> Message {
    Message::Handshake(Handshake {
        version: ProtocolVersion::V9,
        network: node.config().network,
        relay_txs,
        seals_candidates: false,
        tip: node.tip().hash,
        work,
    })
}

/// Connects peer `id` claiming `work`, returning the resulting actions.
pub(super) fn connect_with_work<S: Storage>(
    node: &mut Node<S, FixedTargetRules>,
    id: u64,
    relay_txs: bool,
    work: Work,
) -> Vec<Action> {
    let peer = PeerId(id);
    node.peer_connected(peer, ip(id), Direction::Outbound, NOW);
    node.handle_message(peer, handshake(node, relay_txs, work), NOW);
    node.drain_actions()
}

/// Connects a pool peer claiming genesis work.
pub(super) fn pool_peer<S: Storage>(node: &mut Node<S, FixedTargetRules>, id: u64) -> PeerId {
    connect_with_work(node, id, true, Work(1));
    PeerId(id)
}

/// Connects a peer without a pool (a wallet, an observer) claiming genesis work.
fn plain_peer(node: &mut TestNode, id: u64) -> PeerId {
    connect_with_work(node, id, false, Work(1));
    PeerId(id)
}

pub(super) fn messages_to(actions: &[Action], peer: PeerId) -> Vec<Message> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Send { peer: to, message } if *to == peer => Some(message.clone()),
            _ => None,
        })
        .collect()
}

pub(super) fn disconnects(actions: &[Action]) -> Vec<(PeerId, DisconnectReason)> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Disconnect { peer, reason } => Some((*peer, *reason)),
            _ => None,
        })
        .collect()
}

fn bans(actions: &[Action]) -> Vec<PeerId> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Ban { peer, .. } => Some(*peer),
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

pub(super) fn txs_reply(txs: &[&Transaction]) -> Message {
    Message::Txs(TxsReply {
        txs: txs.iter().map(|tx| (*tx).clone()).collect(),
        not_found: vec![],
    })
}

/// `peer` announces `tx` and serves it when asked. Returns the actions of the delivery.
pub(super) fn deliver<S: Storage>(
    node: &mut Node<S, FixedTargetRules>,
    peer: PeerId,
    tx: &Transaction,
) -> Vec<Action> {
    node.handle_message(peer, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    let asked = node.drain_actions();
    assert_eq!(
        messages_to(&asked, peer),
        vec![Message::GetTxs(vec![tx.tx_hash()])],
        "the node asks the announcer"
    );
    node.handle_message(peer, txs_reply(&[tx]), NOW);
    node.drain_actions()
}

/// A block on `parent` holding `txs`, valid by the stateless rules, whose header carries the
/// gas of transactions that create no record: every recipient has one already. `salt` tells
/// siblings apart.
pub(super) fn block_on(parent: BlockHash, txs: &[&Transaction], salt: u64) -> RelayedBlock {
    block_with_gas(parent, txs, salt, gas() * txs.len() as u128)
}

/// A block on `parent` holding `txs` whose header carries `gas`, sealed. `salt` tells siblings
/// apart, through the timestamp.
fn block_with_gas(parent: BlockHash, txs: &[&Transaction], salt: u64, gas: u128) -> RelayedBlock {
    let tx_ids: Vec<TxHash> = txs.iter().map(|tx| tx.tx_hash()).collect();
    relayed(
        BlockHeader {
            tx_list_commitment: tx_list_root(&tx_ids),
            release_commitment: crate::release_outcome::release_commitment(&[]),
            gas: u64::try_from(gas).unwrap(),
            reward_address: address(PRODUCER),
            timestamp: NOW + salt,
            ..header(parent, salt)
        },
        tx_ids,
    )
}

/// `block` with a seal of its header as it now stands: for a block whose header a test changed
/// after it was sealed.
fn resealed(mut block: RelayedBlock) -> RelayedBlock {
    block.seal = Box::new(seal(&block.header));
    block
}

pub(super) fn announce<S: Storage>(
    node: &mut Node<S, FixedTargetRules>,
    peer: PeerId,
    block: &RelayedBlock,
) -> Vec<Action> {
    node.handle_message(peer, Message::BlockAnnounce(block.clone()), NOW);
    node.drain_actions()
}

/// A transaction of account `from` to account `to` whose `price` is 0, below the test rules'
/// base price of 1.
fn below_base_price(from: u8, to: u8) -> Transaction {
    signed_by(
        from,
        TxBody {
            price: Amount(0),
            ..body(from, 0, 0, to, 100)
        },
    )
}

pub(super) fn balance(node: &TestNode, seed: u8) -> u128 {
    *node.account(address(seed)).balance
}

fn nonce(node: &TestNode, seed: u8) -> u64 {
    *node.account(address(seed)).nonce
}

// -------------------------------------------------------------------------------------------
// Handshake (design §2.1)
// -------------------------------------------------------------------------------------------

#[test]
fn handshake_is_sent_first_and_mismatches_disconnect() {
    let mut node = new_node();
    node.peer_connected(PeerId(1), ip(1), Direction::Inbound, NOW);
    let sent = messages_to(&node.drain_actions(), PeerId(1));
    // The node says the one version it speaks.
    let Message::Handshake(mut expected) = handshake(&node, true, Work(1)) else {
        unreachable!("a handshake");
    };
    expected.version = ProtocolVersion::V9;
    assert_eq!(sent, vec![Message::Handshake(expected)]);

    // A message before the handshake.
    node.handle_message(PeerId(1), Message::GetTxs(vec![]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(1), DisconnectReason::MessageBeforeHandshake)]
    );

    node.peer_connected(PeerId(2), ip(2), Direction::Inbound, NOW);
    let wrong_network = Message::Handshake(Handshake {
        version: ProtocolVersion::V9,
        network: NetworkId(99),
        relay_txs: true,
        seals_candidates: false,
        tip: node.tip().hash,
        work: Work(1),
    });
    node.handle_message(PeerId(2), wrong_network, NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            PeerId(2),
            DisconnectReason::WrongNetwork {
                theirs: NetworkId(99)
            }
        )]
    );

    let peer = pool_peer(&mut node, 3);
    node.handle_message(peer, handshake(&node, true, Work(1)), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::DuplicateHandshake)]
    );
    assert_eq!(node.num_peers(), 0);
}

#[test]
fn a_peer_of_an_earlier_version_is_refused_and_a_later_one_speaks_this_one() {
    let mut node = new_node();
    let says = |node: &TestNode, version: u16| {
        Message::Handshake(Handshake {
            version: ProtocolVersion(version),
            network: node.config().network,
            relay_txs: true,
            seals_candidates: false,
            tip: node.tip().hash,
            work: Work(1),
        })
    };
    let earlier = PeerId(1);
    node.peer_connected(earlier, ip(1), Direction::Inbound, NOW);
    node.drain_actions();
    node.handle_message(earlier, says(&node, 8), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            earlier,
            DisconnectReason::NoCommonVersion {
                theirs: ProtocolVersion(8)
            }
        )]
    );
    assert_eq!(node.num_peers(), 0);

    let later = PeerId(2);
    node.peer_connected(later, ip(2), Direction::Inbound, NOW);
    node.drain_actions();
    node.handle_message(later, says(&node, 10), NOW);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.num_peers(), 1);
}

// -------------------------------------------------------------------------------------------
// Transactions (design §2.2, §4.3, §4.4)
// -------------------------------------------------------------------------------------------

#[test]
fn a_transaction_is_fetched_verified_pooled_and_announced_to_pool_peers() {
    let mut node = new_node();
    let (first, second, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    let tx = transaction(1, 0, 2, 2, 100);
    let actions = deliver(&mut node, first, &tx);
    assert!(node.pool().contains(tx.tx_hash()));
    assert!(node.storage().has_tx(tx.tx_hash()));
    assert_eq!(node.pool().of_sender(address(1)), Some(tx.tx_hash()));
    // Announced to the other pool peer; not back to the announcer, not to the peer without a
    // pool.
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::TxAnnounce(vec![tx.tx_hash()])]
    );
    assert!(messages_to(&actions, first).is_empty());
    assert!(messages_to(&actions, observer).is_empty());
    assert_eq!(node.metrics().signatures_verified, 1);

    // A second announcement of a held transaction asks for nothing.
    node.handle_message(second, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    assert!(node.drain_actions().is_empty());
}

#[test]
fn any_node_serves_the_bodies_it_holds_and_ignores_a_bodies_reply() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let held = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &held);
    let unknown = transaction(2, 0, 3, 2, 100);

    // The body of what it holds, in the order asked, and the rest as not found.
    node.handle_message(
        peer,
        Message::GetBodies(vec![unknown.tx_hash(), held.tx_hash()]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![Message::Bodies(BodiesReply {
            bodies: vec![held.body.clone()],
            not_found: vec![unknown.tx_hash()],
        })]
    );

    // The node asks nobody for bodies, so a reply is one it did not ask for: nothing is
    // taken from it, and its sender is not penalized.
    let before = node.metrics();
    node.handle_message(
        peer,
        Message::Bodies(BodiesReply {
            bodies: vec![unknown.body.clone()],
            not_found: vec![held.tx_hash()],
        }),
        NOW,
    );
    assert!(node.drain_actions().is_empty());
    assert!(!node.storage().has_tx(unknown.tx_hash()));
    assert!(node.pool().contains(held.tx_hash()));
    assert_eq!(node.metrics(), before);
}

#[test]
fn a_row_held_as_its_body_alone_is_served_as_a_body_until_a_verified_copy_replaces_it() {
    let tx = transaction(1, 0, 2, 2, 100);
    let tx_id = tx.tx_hash();
    let mut storage = MemoryStorage::new();
    storage.write(vec![WriteOp::PutProvenBody {
        body: tx.body.clone(),
        after: BlockHash::from([9; 32]),
    }]);
    let mut node = Node::new(funded(&[(1, FUNDS), (2, FUNDS)]), storage, rules(), NOW);
    node.drain_actions();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));

    // No signature of it was verified: it is not served as a transaction, and is as a body.
    node.handle_message(first, Message::GetTxs(vec![tx_id]), NOW);
    node.handle_message(first, Message::GetBodies(vec![tx_id]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), first),
        vec![
            Message::Txs(TxsReply {
                txs: vec![],
                not_found: vec![tx_id],
            }),
            Message::Bodies(BodiesReply {
                bodies: vec![tx.body.clone()],
                not_found: vec![],
            }),
        ]
    );
    assert!(!node.pool().contains(tx_id));

    // In no block and listed by no pending block, it counts as not held: an announced copy
    // is fetched, and once its signature verifies it replaces the row and is pooled.
    let actions = deliver(&mut node, first, &tx);
    assert_eq!(node.storage().proven_by(tx_id), None);
    assert_eq!(node.storage().tx(tx_id), Some(tx.clone()));
    assert!(node.pool().contains(tx_id));
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::TxAnnounce(vec![tx_id])]
    );
    node.handle_message(second, Message::GetTxs(vec![tx_id]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), second),
        vec![Message::Txs(TxsReply {
            txs: vec![tx],
            not_found: vec![],
        })]
    );
}

#[test]
fn anyone_can_send_a_transaction() {
    let mut node = new_node();
    let wallet = plain_peer(&mut node, 1);
    let relay = pool_peer(&mut node, 2);
    let tx = transaction(1, 0, 2, 2, 100);
    let actions = deliver(&mut node, wallet, &tx);
    assert!(node.pool().contains(tx.tx_hash()));
    assert_eq!(
        messages_to(&actions, relay),
        vec![Message::TxAnnounce(vec![tx.tx_hash()])]
    );
}

#[test]
fn an_unrequested_transaction_is_ignored() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let tx = transaction(1, 0, 2, 2, 100);
    node.handle_message(peer, txs_reply(&[&tx]), NOW);
    assert!(node.drain_actions().is_empty());
    assert!(!node.pool().contains(tx.tx_hash()));
    assert_eq!(node.metrics().signatures_verified, 0);
}

#[test]
fn an_invalid_authorization_bans_the_peer_and_the_next_announcer_is_asked() {
    let mut node = new_node();
    let (liar, honest) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    let forged = forged(1, tx.body.clone());
    node.handle_message(liar, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    node.handle_message(honest, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    node.drain_actions();
    node.handle_message(liar, txs_reply(&[&forged]), NOW);
    let actions = node.drain_actions();
    assert_eq!(bans(&actions), vec![liar]);
    assert!(node.is_banned(ip(1), NOW));
    assert!(!node.is_banned(ip(1), NOW + node.config().ban_duration_secs));
    assert_eq!(node.metrics().invalid_signatures, 1);
    // The fallback announcer is asked, and its valid authorization of the same body is accepted.
    assert_eq!(
        messages_to(&actions, honest),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
    node.handle_message(honest, txs_reply(&[&tx]), NOW);
    assert!(node.pool().contains(tx.tx_hash()));

    // A banned address is refused at connection.
    node.peer_connected(PeerId(9), ip(1), Direction::Inbound, NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(9), DisconnectReason::Banned)]
    );
}

#[test]
fn an_invalid_authorization_is_counted_whoever_offers_the_transaction() {
    let mut node = new_node();
    // The node's own user submits a transaction with a forged authorization.
    let tx = transaction(1, 0, 2, 2, 100);
    let forged_tx = forged(1, tx.body.clone());
    assert_eq!(
        node.submit_transaction(forged_tx, NOW),
        SubmitOutcome::InvalidSignature
    );
    assert_eq!(node.metrics().invalid_signatures, 1);
    assert_eq!(node.metrics().signatures_verified, 1);
    // A peer sends another one: counted the same way.
    let liar = pool_peer(&mut node, 1);
    let other_tx = transaction(2, 0, 2, 3, 100);
    node.handle_message(liar, Message::TxAnnounce(vec![other_tx.tx_hash()]), NOW);
    let other_forged_tx = forged(2, other_tx.body.clone());
    node.handle_message(liar, txs_reply(&[&other_forged_tx]), NOW);
    assert_eq!(node.metrics().invalid_signatures, 2);
    assert_eq!(node.metrics().signatures_verified, 2);
}

#[test]
fn a_restarted_node_reports_the_bans_that_still_last_with_the_time_each_ends_at() {
    let mut node = new_node();
    let ban_duration_secs = node.config().ban_duration_secs;
    // Two bans, the second one hundred seconds after the first.
    for (id, sender, banned_at) in [(1, 1, NOW), (2, 2, NOW + 100)] {
        let liar = pool_peer(&mut node, id);
        let tx = transaction(sender, 0, 2, 3, 100);
        node.handle_message(liar, Message::TxAnnounce(vec![tx.tx_hash()]), banned_at);
        let forged = forged(sender, tx.body.clone());
        node.handle_message(liar, txs_reply(&[&forged]), banned_at);
        assert_eq!(bans(&node.drain_actions()), vec![liar]);
    }
    let (first_ban_end, second_ban_end) = (NOW + ban_duration_secs, NOW + 100 + ban_duration_secs);
    assert_eq!(
        node.active_bans(NOW + 100),
        vec![(ip(1), first_ban_end), (ip(2), second_ban_end)]
    );

    // A restart at the second the first ban ends: the node made no ban since it started, so
    // it emitted no `Action::Ban`, and the ban that still lasts is known only from here.
    let restarted = Node::new(
        node.config().clone(),
        node.into_storage(),
        rules(),
        first_ban_end,
    );
    assert_eq!(
        restarted.active_bans(first_ban_end),
        vec![(ip(2), second_ban_end)]
    );
    assert!(!restarted.is_banned(ip(1), first_ban_end));
    assert!(restarted.is_banned(ip(2), second_ban_end - 1));
    assert!(!restarted.is_banned(ip(2), second_ban_end));
    assert_eq!(
        restarted.active_bans(second_ban_end - 1),
        vec![(ip(2), second_ban_end)]
    );
    assert_eq!(restarted.active_bans(second_ban_end), vec![]);
}

#[test]
fn the_rest_of_a_reply_from_a_banned_peer_is_ignored() {
    let mut node = new_node();
    let (liar, honest) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let (first, second) = (transaction(1, 0, 2, 2, 100), transaction(2, 0, 2, 3, 100));
    let forged = forged(1, first.body.clone());
    node.handle_message(
        liar,
        Message::TxAnnounce(vec![first.tx_hash(), second.tx_hash()]),
        NOW,
    );
    node.handle_message(honest, Message::TxAnnounce(vec![second.tx_hash()]), NOW);
    node.drain_actions();
    // The forged authorization bans the peer; the valid transaction after it in the same reply is
    // not taken from it, and is asked for from the other announcer.
    node.handle_message(liar, txs_reply(&[&forged, &second]), NOW);
    let actions = node.drain_actions();
    assert_eq!(bans(&actions), vec![liar]);
    assert!(node.pool().is_empty());
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(
        messages_to(&actions, honest),
        vec![Message::GetTxs(vec![second.tx_hash()])]
    );
}

#[test]
fn the_same_failed_authorization_is_not_verified_twice() {
    let mut node = new_node();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    let forged = forged(1, tx.body.clone());
    node.handle_message(first, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    node.handle_message(second, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    node.handle_message(first, txs_reply(&[&forged]), NOW);
    node.handle_message(second, txs_reply(&[&forged]), NOW);
    assert_eq!(bans(&node.drain_actions()), vec![first, second]);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(node.metrics().invalid_signatures, 2);
}

#[test]
fn a_transaction_over_gas_max_disconnects_its_sender() {
    let mut config = funded(&[(1, FUNDS)]);
    config.gas_max = one_transfer_gas() - 1;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    let actions = deliver(&mut node, peer, &transaction(1, 0, 2, 2, 100));
    assert_eq!(
        disconnects(&actions),
        vec![(peer, DisconnectReason::NeverIncludableTx)]
    );
    assert!(node.pool().is_empty());
}

#[test]
fn a_transaction_outside_the_networks_limits_disconnects_its_sender() {
    use ledger_core::{Definition, SigningKey};

    // Signed under a scheme that is not the network's.
    let key = SigningKey::slh_dsa_sha2_128s(&[5; 48]);
    let other_scheme_body = TxBody {
        sender: key.address(),
        ..body(1, 0, 2, 2, 100)
    };
    let authorization = key.authorize_tx(&other_scheme_body.tx_hash()).unwrap();
    let other_scheme = Transaction {
        body: other_scheme_body,
        authorization,
    };
    assert!(
        other_scheme.verify().is_ok(),
        "a valid signature all the same"
    );
    // Changing the account's definition: not supported in the first version.
    let with_definition = signed_by(
        1,
        TxBody {
            definition: Some(Definition::new(vec![1]).unwrap()),
            ..body(1, 0, 2, 2, 100)
        },
    );
    for tx in [other_scheme, with_definition] {
        let mut config = funded(&[(1, FUNDS)]);
        config.genesis_accounts.push((tx.body.sender, FUNDS));
        config.gas_max = 2 * one_transfer_gas();
        let mut node = node_with(config);
        let peer = pool_peer(&mut node, 1);
        let actions = deliver(&mut node, peer, &tx);
        assert_eq!(
            disconnects(&actions),
            vec![(peer, DisconnectReason::NeverIncludableTx)]
        );
        assert!(node.pool().is_empty());
        assert_eq!(node.metrics().signatures_verified, 0);
        assert_eq!(
            node.submit_transaction(tx, NOW),
            SubmitOutcome::NeverIncludable
        );
    }
}

#[test]
fn transactions_not_valid_on_the_state_are_refused_without_penalty() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    // Balance not covered: 10,000 does not pay 10,000 plus the fee. Not kept at all.
    let unfunded = transaction(1, 0, 2, 2, FUNDS);
    // An account that does not exist.
    let nobody = transaction(50, 0, 2, 2, 1);
    // A nonce ahead of the account's.
    let hole = transaction(2, 2, 2, 3, 1);
    // Refused by the state before its authorization is looked at: a forged signature on a
    // transaction that cannot execute costs no verification and brings no ban.
    let forged_hole = forged(3, body(3, 5, 2, 2, 1));
    for tx in [&unfunded, &nobody, &hole, &forged_hole] {
        let actions = deliver(&mut node, peer, tx);
        assert!(actions.is_empty(), "no penalty, nothing forwarded");
        assert!(!node.pool().contains(tx.tx_hash()));
        assert!(!node.waiting().contains(tx.tx_hash()));
        assert!(!node.storage().has_tx(tx.tx_hash()));
    }
    assert_eq!(node.metrics().txs_refused, 4);
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.num_peers(), 1);
}

#[test]
fn a_payload_under_a_key_that_is_not_the_senders_is_an_invalid_authorization() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    // A valid signature under a key that is not account 3's: the default definition does not
    // accept it. The state checks pass, so the authorization is verified, and fails.
    let wrong_key = signed_by(77, body(3, 0, 2, 2, 1));
    let actions = deliver(&mut node, peer, &wrong_key);
    assert_eq!(bans(&actions), vec![peer]);
    assert!(!node.pool().contains(wrong_key.tx_hash()));
    assert!(!node.storage().has_tx(wrong_key.tx_hash()));
    assert_eq!(node.metrics().invalid_signatures, 1);
    assert_eq!(node.metrics().signatures_verified, 1);
}

#[test]
fn an_account_has_a_single_live_transaction() {
    let mut node = new_node();
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let (first, second) = (transaction(1, 0, 2, 2, 100), transaction(1, 1, 2, 2, 100));
    deliver(&mut node, peer, &first);
    // The following nonce is not valid on the state yet: refused, not kept, no penalty.
    let actions = deliver(&mut node, peer, &second);
    assert!(actions.is_empty());
    assert!(!node.pool().contains(second.tx_hash()));
    assert!(!node.waiting().contains(second.tx_hash()));
    assert!(!node.storage().has_tx(second.tx_hash()));
    assert_eq!(node.num_peers(), 2);

    // Once a block includes the first one, the wallet sends the second, which is now the
    // account's live transaction.
    let block = block_on(node.tip().hash, &[&first], 1);
    announce(&mut node, peer, &block);
    assert!(node.pool().is_empty());
    let actions = deliver(&mut node, peer, &second);
    assert!(node.pool().contains(second.tx_hash()));
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::TxAnnounce(vec![second.tx_hash()])]
    );
}

#[test]
fn a_waiting_transaction_is_served_and_not_fetched_again() {
    let mut node = new_node();
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let (cheap, dear) = (transaction(1, 0, 2, 2, 100), transaction(1, 0, 5, 2, 100));
    deliver(&mut node, peer, &cheap);
    // The dearer one replaces it in the pool, and it waits.
    deliver(&mut node, peer, &dear);
    assert!(node.waiting().contains(cheap.tx_hash()));
    node.handle_message(other, Message::GetTxs(vec![cheap.tx_hash()]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), other),
        vec![txs_reply(&[&cheap])]
    );
    node.handle_message(other, Message::TxAnnounce(vec![cheap.tx_hash()]), NOW);
    assert!(node.drain_actions().is_empty());
}

#[test]
fn a_same_nonce_transaction_that_misses_the_margin_is_refused_before_its_authorization() {
    let mut node = new_node();
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let pooled = transaction(1, 0, 10, 2, 100);
    deliver(&mut node, peer, &pooled);
    let signatures_verified = node.metrics().signatures_verified;
    let txs_refused = node.metrics().txs_refused;

    // The same price and priority to another recipient: it would not replace the pool's, so
    // it goes no further. Nothing of it is kept, nothing is verified and nobody is told.
    let rival = transaction(1, 0, 10, 3, 100);
    let actions = deliver(&mut node, peer, &rival);
    assert_eq!(node.metrics().signatures_verified, signatures_verified);
    assert_eq!(node.metrics().txs_refused, txs_refused + 1);
    assert!(!node.waiting().contains(rival.tx_hash()));
    assert!(!node.storage().has_tx(rival.tx_hash()));
    assert_eq!(messages_to(&actions, other), vec![]);
    // It is not held, so the node answers a request for it with "not found".
    node.handle_message(other, Message::GetTxs(vec![rival.tx_hash()]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), other),
        vec![not_found(&rival)]
    );
    // The same for one whose signature does not verify: it is refused before anyone looks at
    // the signature, so its sender is not banned.
    let unverifiable = forged(1, body(1, 0, 10, 3, 1_001));
    let actions = deliver(&mut node, peer, &unverifiable);
    assert_eq!(node.metrics().signatures_verified, signatures_verified);
    assert_eq!(node.metrics().invalid_signatures, 0);
    assert_eq!(node.metrics().txs_refused, txs_refused + 2);
    assert_eq!(bans(&actions), vec![]);
    assert_eq!(disconnects(&actions), vec![]);
    // A local submission is refused the same way.
    assert_eq!(
        node.submit_transaction(transaction(1, 0, 10, 3, 1_002), NOW),
        SubmitOutcome::Placed(Placement::Refused(Refusal::MarginNotMet))
    );
    assert_eq!(node.metrics().signatures_verified, signatures_verified);
    assert_eq!(node.metrics().txs_refused, txs_refused + 3);
    assert!(node.waiting().is_empty());

    // One that meets the margin is verified and takes the pool slot.
    let dear = transaction(1, 0, 12, 2, 100);
    deliver(&mut node, peer, &dear);
    assert_eq!(node.metrics().signatures_verified, signatures_verified + 1);
    assert_eq!(node.pool().of_sender(address(1)), Some(dear.tx_hash()));
}

#[test]
fn a_verified_transaction_that_does_not_replace_is_refused_when_waiting_is_full() {
    let mut config = funded(&[(1, FUNDS), (3, FUNDS)]);
    config.waiting_limits.max_txs = 2;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    // Two replacements in the pool: the two replaced transactions fill `waiting`.
    let (first, second, third) = (
        transaction(1, 0, 10, 2, 100),
        transaction(1, 0, 12, 2, 100),
        transaction(1, 0, 14, 2, 100),
    );
    for tx in [&first, &second, &third] {
        deliver(&mut node, peer, tx);
    }
    assert_eq!(node.pool().of_sender(address(1)), Some(third.tx_hash()));
    assert!(node.waiting().contains(first.tx_hash()));
    assert!(node.waiting().contains(second.tx_hash()));

    // A pending block lists another transaction with that nonce, so it is verified whatever
    // the margin says. It does not replace the pool's, and `waiting` has no room for it.
    let rival = transaction(1, 0, 14, 3, 100);
    let never_arrives = transaction(3, 0, 2, 2, 1);
    let pending = block_on(node.tip().hash, &[&rival, &never_arrives], 1);
    announce(&mut node, peer, &pending);
    assert_eq!(
        node.submit_transaction(rival.clone(), NOW),
        SubmitOutcome::Placed(Placement::Refused(Refusal::WaitingFull))
    );
    assert_eq!(node.pool().of_sender(address(1)), Some(third.tx_hash()));
    assert!(!node.waiting().contains(rival.tx_hash()));
    assert_eq!(node.waiting().len(), 2);
    // It is still held for the block that lists it, in memory.
    assert!(node.pending().holds(rival.tx_hash()));
    assert!(!node.storage().has_tx(rival.tx_hash()));
    assert!(node.pending().contains(pending.hash()));

    // A full `waiting` does not stand in the way of a replacement: a transaction that meets
    // the margin goes to the pool, not to `waiting`.
    let replacement = transaction(1, 0, 17, 2, 100);
    let signatures_verified = node.metrics().signatures_verified;
    deliver(&mut node, peer, &replacement);
    assert_eq!(node.metrics().signatures_verified, signatures_verified + 1);
    assert_eq!(
        node.pool().of_sender(address(1)),
        Some(replacement.tx_hash())
    );
    assert!(!node.waiting().contains(replacement.tx_hash()));
    assert!(node.waiting().contains(first.tx_hash()));
    assert!(node.waiting().contains(second.tx_hash()));
    assert_eq!(node.waiting().len(), 2);
}

#[test]
fn a_block_that_lists_a_refused_transaction_is_fetched_and_applied() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let pooled = transaction(1, 0, 10, 2, 100);
    deliver(&mut node, peer, &pooled);
    let rival = transaction(1, 0, 10, 3, 100);
    deliver(&mut node, peer, &rival);
    assert!(!node.storage().has_tx(rival.tx_hash()));

    // Another producer put the rival in a block. The node does not hold it, so it asks the
    // announcer; with the transaction the block is applied, and the pool's transaction with
    // that nonce is expired.
    let block = block_on(node.tip().hash, &[&rival], 1);
    let actions = announce(&mut node, peer, &block);
    assert_eq!(
        messages_to(&actions, peer),
        vec![Message::GetTxs(vec![rival.tx_hash()])]
    );
    node.handle_message(peer, txs_reply(&[&rival]), NOW);
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.storage().has_tx(rival.tx_hash()));
    assert!(node.pool().is_empty());
    assert!(!node.storage().has_tx(pooled.tx_hash()));
}

#[test]
fn the_replacement_margin_is_exact_up_to_the_largest_values() {
    // Strictly higher, and by at least the margin.
    assert!(!is_bumped(100, 100, 10));
    assert!(!is_bumped(99, 100, 10));
    assert!(!is_bumped(109, 100, 10));
    assert!(is_bumped(110, 100, 10));
    // The required increase is rounded up: 10% of 101 is 10.1.
    assert!(!is_bumped(111, 101, 10));
    assert!(is_bumped(112, 101, 10));
    // From zero, and at a margin of zero, any increase.
    assert!(is_bumped(1, 0, 10));
    assert!(!is_bumped(0, 0, 10));
    assert!(is_bumped(101, 100, 0));
    assert!(!is_bumped(100, 100, 0));

    // Where `old × 100` no longer fits a `u128`, the margin still holds.
    let old = u128::MAX / 100 + 1;
    let required_increase = old.div_ceil(10);
    assert!(!is_bumped(old + 1, old, 10));
    assert!(!is_bumped(old + required_increase - 1, old, 10));
    assert!(is_bumped(old + required_increase, old, 10));
    let old = u128::MAX / 2;
    assert!(!is_bumped(old + 1, old, 10));
    assert!(!is_bumped(old + old / 10, old, 10));
    assert!(is_bumped(old + old / 10 + 1, old, 10));
    // An increase no `u128` reaches.
    assert!(!is_bumped(u128::MAX, u128::MAX / 2, 200));
    assert!(!is_bumped(u128::MAX, u128::MAX - 1, 10));
    assert!(!is_bumped(u128::MAX, 1 << 100, u64::MAX));
    assert!(is_bumped(u128::MAX, u128::MAX / 2, 100));
}

#[test]
fn test_a_state_row_touches_the_account_it_is_under_and_a_row_of_the_queue_touches_none() {
    let account = address(1);
    assert_eq!(
        touched_address(&StateRow::Account(account, AccountRecord::default())),
        Some(account)
    );
    assert_eq!(
        touched_address(&StateRow::AccountConfig(account, None)),
        Some(account)
    );
    let key = DelayedTransferKey {
        release_time: 5,
        sequence_number: 0,
    };
    assert_eq!(touched_address(&StateRow::DelayedTransfer(key, None)), None);
    assert_eq!(touched_address(&StateRow::DelayedSequence(1)), None);
}

#[test]
fn the_next_block_is_stamped_now_or_a_second_after_a_tip_that_is_not_before_now() {
    let node = new_node();
    let tip_timestamp = node.config().genesis.timestamp;
    assert_eq!(node.next_block_timestamp(NOW), NOW);
    assert_eq!(
        node.next_block_timestamp(tip_timestamp + 1),
        tip_timestamp + 1
    );
    assert_eq!(node.next_block_timestamp(tip_timestamp), tip_timestamp + 1);
    assert_eq!(
        node.next_block_timestamp(tip_timestamp - 60),
        tip_timestamp + 1
    );
}

#[test]
fn a_huge_priority_is_not_replaced_without_the_margin() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    // The priority is capped by the price when it is paid, so the balance does not bound it:
    // it can be so large that a hundred times it does not fit a `u128`.
    let huge = u128::MAX / 50;
    let priced = |price: u128, priority: u128| {
        signed_by(
            1,
            TxBody {
                price: Amount(price),
                priority: Amount(priority),
                ..body(1, 0, 0, 2, 100)
            },
        )
    };
    let first = priced(10, huge);
    deliver(&mut node, peer, &first);
    assert!(node.pool().contains(first.tx_hash()));
    // The price is up by the margin of 10%; the priority is up by one, far from it.
    let barely = priced(11, huge + 1);
    deliver(&mut node, peer, &barely);
    assert_eq!(node.pool().of_sender(address(1)), Some(first.tx_hash()));
    // Both up by the margin: it takes the pool slot.
    let bumped = priced(11, huge + huge.div_ceil(10));
    deliver(&mut node, peer, &bumped);
    assert_eq!(node.pool().of_sender(address(1)), Some(bumped.tx_hash()));
}

#[test]
fn a_higher_price_replaces_the_pool_transaction_and_the_other_waits() {
    let mut node = new_node();
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let cheap = transaction(1, 0, 10, 2, 100);
    deliver(&mut node, peer, &cheap);
    // Not enough of a bump (10% is required): refused, with nothing of it kept.
    let barely = transaction(1, 0, 10, 3, 100);
    // A lower priority.
    let lower = transaction(1, 0, 5, 2, 100);
    // A higher priority under the same price: both fields must rise by the margin.
    let priority_only = signed_by(
        1,
        TxBody {
            priority: Amount(20),
            ..cheap.body.clone()
        },
    );
    // A priority up by the margin under a price that is not: 13 to 14 is under 10%.
    let price_short = transaction(1, 0, 11, 2, 100);
    for refused in [&barely, &lower, &priority_only, &price_short] {
        deliver(&mut node, peer, refused);
        assert_eq!(node.pool().of_sender(address(1)), Some(cheap.tx_hash()));
        assert!(!node.waiting().contains(refused.tx_hash()));
        assert!(!node.storage().has_tx(refused.tx_hash()));
    }
    assert_eq!(node.metrics().txs_refused, 4);
    // Both up by the margin (the price 13 to 15, the priority 10 to 12): it takes the pool
    // slot; the replaced one waits and leaves the tables.
    let dear = transaction(1, 0, 12, 2, 100);
    let actions = deliver(&mut node, peer, &dear);
    assert_eq!(node.pool().of_sender(address(1)), Some(dear.tx_hash()));
    assert!(node.waiting().contains(cheap.tx_hash()));
    assert!(!node.storage().has_tx(cheap.tx_hash()));
    assert_eq!(node.storage().pool_members().len(), 1);
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::TxAnnounce(vec![dear.tx_hash()])]
    );
    assert_eq!(node.pool().len(), 1);
    assert_eq!(node.waiting().len(), 1);
}

#[test]
fn a_tip_change_keeps_the_pool_transaction_over_a_waiting_one_that_does_not_meet_the_margin() {
    let mut node = new_node();
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let pooled = transaction(1, 0, 10, 2, 100);
    deliver(&mut node, peer, &pooled);
    // A higher priority under the same price does not replace the pool's. On its own it would
    // be refused; a pending block lists it, so it is fetched for the block, verified, and
    // waits beside the pool's transaction.
    let rival = signed_by(
        1,
        TxBody {
            priority: Amount(20),
            ..pooled.body.clone()
        },
    );
    let never_arrives = transaction(3, 0, 2, 2, 1);
    let pending = block_on(node.tip().hash, &[&rival, &never_arrives], 9);
    announce(&mut node, peer, &pending);
    node.handle_message(
        peer,
        Message::Txs(TxsReply {
            txs: vec![rival.clone()],
            not_found: vec![never_arrives.tx_hash()],
        }),
        NOW,
    );
    node.drain_actions();
    assert!(node.pending().contains(pending.hash()));
    assert_eq!(node.pool().of_sender(address(1)), Some(pooled.tx_hash()));
    assert!(node.waiting().contains(rival.tx_hash()));
    // A block pays account 1, so its transactions are placed again; nothing else about the
    // account changes, and the rival is no closer to the margin than it was.
    let payment = transaction(2, 0, 2, 1, 5);
    deliver(&mut node, peer, &payment);
    let block = block_on(node.tip().hash, &[&payment], 1);
    let actions = announce(&mut node, peer, &block);
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(balance(&node, 1), FUNDS + 5);
    assert_eq!(node.pool().of_sender(address(1)), Some(pooled.tx_hash()));
    assert!(node.waiting().contains(rival.tx_hash()));
    assert!(!node.waiting().contains(pooled.tx_hash()));
    assert_eq!(node.storage().pool_members(), vec![(pooled.tx_hash(), NOW)]);
    // The rival did not enter the pool, so it is not announced: the block is all that is sent.
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::BlockAnnounce(block)]
    );
}

#[test]
fn a_full_pool_admits_only_a_price_above_its_lowest() {
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS), (4, FUNDS)]);
    config.pool_limits.max_txs = 2;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    let (low, mid) = (transaction(1, 0, 5, 9, 1), transaction(2, 0, 7, 9, 1));
    deliver(&mut node, peer, &low);
    deliver(&mut node, peer, &mid);
    // Not above the lowest: refused, and nothing is evicted.
    let equal = transaction(3, 0, 5, 9, 1);
    deliver(&mut node, peer, &equal);
    assert!(!node.pool().contains(equal.tx_hash()));
    assert!(node.pool().contains(low.tx_hash()));
    // Above the lowest: the lowest is evicted and dropped, not moved to `waiting`.
    let high = transaction(3, 0, 6, 9, 1);
    deliver(&mut node, peer, &high);
    assert!(node.pool().contains(high.tx_hash()));
    assert!(!node.pool().contains(low.tx_hash()));
    assert!(!node.waiting().contains(low.tx_hash()));
    assert!(!node.storage().has_tx(low.tx_hash()));
    // Below the last evicted priority fee: refused.
    let cheap = transaction(4, 0, 4, 9, 1);
    deliver(&mut node, peer, &cheap);
    assert!(!node.pool().contains(cheap.tx_hash()));
    assert_eq!(node.pool().len(), 2);
}

#[test]
fn requests_fall_back_on_not_found_timeout_and_disconnect() {
    let mut node = new_node();
    let (first, second, third) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        pool_peer(&mut node, 3),
    );
    let tx = transaction(1, 0, 2, 2, 100);
    for peer in [first, second, third] {
        node.handle_message(peer, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    }
    node.drain_actions();
    // NotFound: the next announcer is asked.
    node.handle_message(
        first,
        Message::Txs(TxsReply {
            txs: vec![],
            not_found: vec![tx.tx_hash()],
        }),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), second),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
    // Timeout: the next one.
    node.tick(NOW + node.config().request_timeout_secs);
    assert_eq!(
        messages_to(&node.drain_actions(), third),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
    // The last source disconnects: the request is dropped, and a new announcement starts over.
    node.peer_disconnected(third, NOW);
    node.drain_actions();
    node.handle_message(first, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), first),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
}

/// A node where accounts 1 to `count` hold [`FUNDS`] each, whose blocks and pool have room for
/// a transaction from each of them.
fn node_with_senders(count: u8) -> TestNode {
    let accounts: Vec<(u8, u128)> = (1..=count).map(|seed| (seed, FUNDS)).collect();
    let mut config = funded(&accounts);
    config.block_gas_limit = u64::from(count) * one_transfer_gas_creating();
    config.max_txs_per_block = usize::from(count);
    config.pool_limits.max_txs = usize::from(count);
    node_with(config)
}

/// A payment from each of accounts 1 to `count` to the next account, the last paying account 1.
fn payment_from_each(count: u8) -> Vec<Transaction> {
    (1..=count)
        .map(|from| transaction(from, 0, 2, from % count + 1, 100))
        .collect()
}

/// The ID lists of the `GetTxs` among `messages`, in order; panics on any other message.
fn requested_ids(messages: Vec<Message>) -> Vec<Vec<TxHash>> {
    messages
        .into_iter()
        .map(|message| match message {
            Message::GetTxs(tx_ids) => tx_ids,
            other => panic!("expected GetTxs, got {other:?}"),
        })
        .collect()
}

/// The transactions of `txs` with the IDs `tx_ids`, in the order of `tx_ids`.
fn with_ids<'a>(txs: &'a [Transaction], tx_ids: &[TxHash]) -> Vec<&'a Transaction> {
    tx_ids
        .iter()
        .map(|tx_id| {
            txs.iter()
                .find(|tx| tx.tx_hash() == *tx_id)
                .expect("an ID of one of the transactions")
        })
        .collect()
}

/// A synthetic transaction ID, distinct for each `index`.
fn synthetic_tx_id(index: u16) -> TxHash {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&index.to_be_bytes());
    TxHash(Digest(bytes))
}

#[test]
fn a_reply_that_pools_many_transactions_announces_them_to_a_peer_in_one_message() {
    // A block's transactions that arrive before the rest of the block enter the pool, and are
    // announced. When a node catches up, every reply of its sync is such a batch: announced
    // one message per transaction, they filled the other peers' send queues on the devnet and
    // the node was dropped by all of them.
    // 35 transactions, each signed and verified: the fewest that fill one request of 32 and
    // leave a second whose reply holds two that pool together and one that completes the block.
    let mut node = node_with_senders(35);
    let (source, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let txs = payment_from_each(35);
    let block = block_on(node.tip().hash, &txs.iter().collect::<Vec<_>>(), 1);
    let requests = requested_ids(messages_to(&announce(&mut node, source, &block), source));
    assert_eq!(
        requests.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![32, 3],
        "asked of the announcer in requests of up to 32"
    );

    // The first reply's 32 transactions enter the pool while the block waits for the rest,
    // and go to the other pool peer in one announcement, in the order they arrived.
    node.handle_message(source, txs_reply(&with_ids(&txs, &requests[0])), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.pool().len(), 32);
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::TxAnnounce(requests[0].clone())]
    );

    // The second reply's first 2 enter the pool the same way and go in one announcement; its
    // last completes the block, which joins the chain with every transaction it lists.
    node.handle_message(source, txs_reply(&with_ids(&txs, &requests[1])), NOW);
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::TxAnnounce(requests[1][..2].to_vec())]
    );
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.pool().is_empty());
}

#[test]
fn requests_handed_to_a_fallback_together_go_in_full_messages() {
    let mut node = new_node();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    // IDs alone: no transaction is delivered here, so none is built or signed.
    let tx_ids: Vec<TxHash> = (0..40).map(synthetic_tx_id).collect();
    node.handle_message(first, Message::TxAnnounce(tx_ids.clone()), NOW);
    assert_eq!(
        requested_ids(messages_to(&node.drain_actions(), first)),
        vec![tx_ids[..32].to_vec(), tx_ids[32..].to_vec()]
    );
    node.handle_message(second, Message::TxAnnounce(tx_ids.clone()), NOW);
    assert!(
        node.drain_actions().is_empty(),
        "the second announcer is a fallback"
    );

    // The first announcer goes away: its 40 requests move to the fallback one by one, and go
    // out in a request of 32 and one of 8.
    node.peer_disconnected(first, NOW);
    let requests = requested_ids(messages_to(&node.drain_actions(), second));
    assert_eq!(
        requests.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![32, 8]
    );
    let requested: HashSet<TxHash> = requests.into_iter().flatten().collect();
    assert_eq!(requested, tx_ids.into_iter().collect::<HashSet<_>>());
}

/// Connects a pool peer that opened the connection itself.
fn inbound_pool_peer(node: &mut TestNode, id: u64) -> PeerId {
    let peer = PeerId(id);
    node.peer_connected(peer, ip(id), Direction::Inbound, NOW);
    node.handle_message(peer, handshake(node, true, Work(1)), NOW);
    node.drain_actions();
    peer
}

fn delay_of(batch: u64) -> Action {
    Action::DelayTxRequests {
        batch,
        delay_millis: 300,
    }
}

#[test]
fn an_inbound_announcer_is_asked_only_once_its_delay_ended() {
    let mut node = new_node();
    let inbound = inbound_pool_peer(&mut node, 1);
    let tx_ids = vec![synthetic_tx_id(0), synthetic_tx_id(1)];
    node.handle_message(inbound, Message::TxAnnounce(tx_ids.clone()), NOW);
    assert_eq!(node.drain_actions(), vec![delay_of(0)]);
    // Repeating the announcement neither asks nor starts another delay.
    node.handle_message(inbound, Message::TxAnnounce(tx_ids.clone()), NOW);
    assert_eq!(node.drain_actions(), vec![]);

    node.delayed_tx_requests_due(0, NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: inbound,
            message: Message::GetTxs(tx_ids)
        }]
    );
    node.delayed_tx_requests_due(0, NOW);
    assert_eq!(node.drain_actions(), vec![], "a batch is due once");
}

#[test]
fn an_outbound_announcer_is_asked_while_an_inbound_one_waits() {
    let mut node = new_node();
    let (inbound, outbound) = (inbound_pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    node.handle_message(inbound, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    assert_eq!(node.drain_actions(), vec![delay_of(0)]);
    node.handle_message(outbound, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: outbound,
            message: Message::GetTxs(vec![tx.tx_hash()])
        }]
    );

    // Its delay over, the inbound announcer is the fallback of the request in flight.
    node.delayed_tx_requests_due(0, NOW);
    assert_eq!(node.drain_actions(), vec![]);
    node.handle_message(outbound, not_found(&tx), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), inbound),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
}

#[test]
fn a_delayed_transaction_that_arrived_meanwhile_is_not_asked_for() {
    let mut node = new_node();
    let (inbound, outbound) = (inbound_pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    node.handle_message(inbound, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    node.drain_actions();
    deliver(&mut node, outbound, &tx);
    assert!(node.pool().contains(tx.tx_hash()));

    node.delayed_tx_requests_due(0, NOW);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn inbound_announcers_of_one_transaction_are_asked_in_the_order_they_announced() {
    let mut node = new_node();
    let peers: Vec<PeerId> = (1..=3).map(|id| inbound_pool_peer(&mut node, id)).collect();
    let (early, late) = (synthetic_tx_id(0), synthetic_tx_id(1));
    node.handle_message(peers[0], Message::TxAnnounce(vec![early]), NOW);
    assert_eq!(node.drain_actions(), vec![delay_of(0)]);
    // A later announcer of the same transaction does not get a delay of its own for it: only
    // the transaction that is new waits in the second batch.
    node.handle_message(peers[1], Message::TxAnnounce(vec![early, late]), NOW);
    assert_eq!(node.drain_actions(), vec![delay_of(1)]);
    node.handle_message(peers[2], Message::TxAnnounce(vec![early]), NOW);
    assert_eq!(node.drain_actions(), vec![]);

    // The first announcer left: the second is asked, and the third is its fallback.
    node.peer_disconnected(peers[0], NOW);
    node.delayed_tx_requests_due(0, NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: peers[1],
            message: Message::GetTxs(vec![early])
        }]
    );
    node.peer_disconnected(peers[1], NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: peers[2],
            message: Message::GetTxs(vec![early])
        }]
    );
    // The second batch is due with its only announcer gone.
    node.delayed_tx_requests_due(1, NOW);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn with_no_delay_an_inbound_announcer_is_asked_at_once() {
    let mut config = funded(&[(1, FUNDS)]);
    config.inbound_tx_request_delay_millis = 0;
    let mut node = node_with(config);
    let inbound = inbound_pool_peer(&mut node, 1);
    let tx_id = synthetic_tx_id(0);
    node.handle_message(inbound, Message::TxAnnounce(vec![tx_id]), NOW);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: inbound,
            message: Message::GetTxs(vec![tx_id])
        }]
    );
}

#[test]
fn consecutive_announcements_and_requests_to_a_peer_join_up_to_their_limits_in_order() {
    let mut node = new_node();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx_ids: Vec<TxHash> = (0..1_030).map(synthetic_tx_id).collect();

    // 1,030 announcements to one peer, one at a time: a message of 1,024 IDs and one of the
    // other 6. An announcement to another peer in between goes in that peer's own message.
    for (index, tx_id) in tx_ids.iter().enumerate() {
        node.send(first, Message::TxAnnounce(vec![*tx_id]));
        if index == 0 {
            node.send(second, Message::TxAnnounce(vec![*tx_id]));
        }
    }
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, first),
        vec![
            Message::TxAnnounce(tx_ids[..MAX_TX_IDS_PER_ANNOUNCE].to_vec()),
            Message::TxAnnounce(tx_ids[MAX_TX_IDS_PER_ANNOUNCE..].to_vec()),
        ]
    );
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::TxAnnounce(vec![tx_ids[0]])]
    );

    // Requests join up to 32 IDs. A bulk message in between does not end the join; a
    // control message of another kind does, so the order of the control messages stays as sent.
    for tx_id in &tx_ids[..33] {
        node.send(first, Message::GetTxs(vec![*tx_id]));
    }
    let reply = Message::Txs(TxsReply {
        txs: vec![],
        not_found: vec![tx_ids[40]],
    });
    node.send(first, reply.clone());
    node.send(first, Message::GetTxs(vec![tx_ids[33]]));
    let get_headers = Message::GetHeaders(GetHeaders {
        locator: vec![node.tip().hash],
        stop_hash: None,
    });
    node.send(first, get_headers.clone());
    node.send(first, Message::GetTxs(vec![tx_ids[34]]));
    node.send(first, Message::TxAnnounce(vec![tx_ids[35]]));
    assert_eq!(
        messages_to(&node.drain_actions(), first),
        vec![
            Message::GetTxs(tx_ids[..MAX_TX_IDS_PER_REQUEST].to_vec()),
            Message::GetTxs(tx_ids[32..34].to_vec()),
            reply,
            get_headers,
            Message::GetTxs(vec![tx_ids[34]]),
            Message::TxAnnounce(vec![tx_ids[35]]),
        ]
    );

    // Draining ends every join: an announcement after it starts a message of its own, even
    // where the drained one stood first.
    node.send(first, Message::TxAnnounce(vec![tx_ids[36]]));
    node.drain_actions();
    node.send(second, Message::TxAnnounce(vec![tx_ids[37]]));
    node.send(first, Message::TxAnnounce(vec![tx_ids[38]]));
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::TxAnnounce(vec![tx_ids[37]])]
    );
    assert_eq!(
        messages_to(&actions, first),
        vec![Message::TxAnnounce(vec![tx_ids[38]])]
    );
}

#[test]
fn a_local_submission_is_placed_and_announced() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let tx = transaction(1, 0, 2, 2, 100);
    assert_eq!(
        node.submit_transaction(tx.clone(), NOW),
        SubmitOutcome::Placed(Placement::Pool)
    );
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![Message::TxAnnounce(vec![tx.tx_hash()])]
    );
    assert_eq!(
        node.submit_transaction(tx, NOW),
        SubmitOutcome::Placed(Placement::Pool)
    );
    assert_eq!(
        node.submit_transaction(transaction(1, 0, 1, 2, 100), NOW),
        SubmitOutcome::Placed(Placement::Refused(Refusal::MarginNotMet))
    );
    assert_eq!(
        node.submit_transaction(transaction(1, 1, 2, 2, 100), NOW),
        SubmitOutcome::Placed(Placement::Refused(Refusal::NonceAhead))
    );
    assert_eq!(
        node.submit_transaction(transaction(1, 0, 2, 2, FUNDS), NOW),
        SubmitOutcome::Placed(Placement::Refused(Refusal::BalanceNotCovered))
    );
    let forged = forged(3, body(3, 0, 2, 2, 100));
    assert_eq!(
        node.submit_transaction(forged, NOW),
        SubmitOutcome::InvalidSignature
    );
}

#[test]
fn an_originator_can_announce_its_transaction_to_one_peer_only() {
    let mut node = new_node();
    let (first, second, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    assert_eq!(node.pool_peer_ids(), vec![first, second]);
    let tx = transaction(1, 0, 2, 2, 100);
    let announce = Message::TxAnnounce(vec![tx.tx_hash()]);
    for _ in 0..2 {
        // The second call finds it in the pool and repeats the announcement.
        assert_eq!(
            node.submit_transaction_to(tx.clone(), second, NOW),
            SubmitOutcome::Placed(Placement::Pool)
        );
        let actions = node.drain_actions();
        assert_eq!(messages_to(&actions, second), vec![announce.clone()]);
        assert!(messages_to(&actions, first).is_empty());
    }
    // A peer without a pool is not announced to, and a refused transaction to nobody.
    node.submit_transaction_to(tx, observer, NOW);
    let unfunded = transaction(1, 0, 2, 2, FUNDS);
    node.submit_transaction_to(unfunded, first, NOW);
    let actions = node.drain_actions();
    assert!(messages_to(&actions, observer).is_empty());
    assert!(messages_to(&actions, first).is_empty());
}

#[test]
fn the_originator_can_announce_its_pool_transaction_again() {
    let mut node = new_node();
    let (first, second, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    let tx = transaction(1, 0, 2, 2, 100);
    node.submit_transaction(tx.clone(), NOW);
    node.drain_actions();
    // Both pool peers were told already; a rebroadcast tells them again, and nobody else.
    assert!(node.rebroadcast_transaction(tx.tx_hash()));
    let actions = node.drain_actions();
    let announce = Message::TxAnnounce(vec![tx.tx_hash()]);
    assert_eq!(messages_to(&actions, first), vec![announce.clone()]);
    assert_eq!(messages_to(&actions, second), vec![announce]);
    assert!(messages_to(&actions, observer).is_empty());
    // A transaction that is not in the pool is not announced.
    assert!(!node.rebroadcast_transaction(transaction(2, 0, 2, 3, 1).tx_hash()));
    assert!(node.drain_actions().is_empty());
}

#[test]
fn the_time_limits_drop_waiting_and_pool_transactions() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let (waiting, pooled) = (transaction(1, 0, 1, 2, 100), transaction(1, 0, 2, 2, 100));
    // The second replaces the first in the pool, and the first waits.
    deliver(&mut node, peer, &waiting);
    deliver(&mut node, peer, &pooled);
    let waiting_ttl = node.config().waiting_limits.ttl_secs;
    node.tick(NOW + waiting_ttl);
    assert!(
        node.waiting().contains(waiting.tx_hash()),
        "not older than the limit yet"
    );
    node.tick(NOW + waiting_ttl + 1);
    assert!(!node.waiting().contains(waiting.tx_hash()));
    assert!(node.pool().contains(pooled.tx_hash()));
    node.tick(NOW + node.config().pool_tx_ttl_secs + 1);
    assert!(!node.pool().contains(pooled.tx_hash()));
    assert!(!node.storage().has_tx(pooled.tx_hash()));
    assert!(node.storage().pool_members().is_empty());
}

// -------------------------------------------------------------------------------------------
// Blocks (design §2.5, §4.5)
// -------------------------------------------------------------------------------------------

#[test]
fn a_block_whose_transactions_are_held_is_forwarded_validated_and_applied() {
    let mut node = new_node();
    let (first, second, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    let tx = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, first, &tx);
    let block = block_on(node.tip().hash, &[&tx], 1);
    let actions = announce(&mut node, second, &block);

    // To the other pool peer on arrival, to the peer without a pool after validation, and
    // not back to the announcer. No transaction traffic at all.
    let relayed = Message::BlockAnnounce(block.clone());
    assert_eq!(messages_to(&actions, first), vec![relayed.clone()]);
    assert_eq!(messages_to(&actions, observer), vec![relayed]);
    assert!(messages_to(&actions, second).is_empty());
    assert_eq!(tip_changes(&actions).len(), 1);
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(node.tip().height, Height(1));

    // The state: the amount moved; the base fee (the gas at the base price of 1) burned; the
    // priority fee (the gas at 2) and the reward credited to the producer.
    assert_eq!(balance(&node, 1), FUNDS - 100 - 3 * gas());
    assert_eq!(nonce(&node, 1), 1);
    assert_eq!(balance(&node, 2), FUNDS + 100);
    assert_eq!(balance(&node, PRODUCER), REWARD + 2 * gas());
    // The pool: the transaction left it; its data stays with the block.
    assert!(node.pool().is_empty());
    assert!(node.storage().pool_members().is_empty());
    assert!(node.storage().has_tx(tx.tx_hash()));
}

#[test]
fn a_block_with_a_missing_transaction_is_pending_until_it_arrives() {
    let mut node = new_node();
    let (announcer, other, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    let actions = announce(&mut node, announcer, &block);
    // Fetched from the announcer; forwarded to pool peers before validation.
    assert_eq!(
        messages_to(&actions, announcer),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
    assert_eq!(
        messages_to(&actions, other),
        vec![Message::BlockAnnounce(block.clone())]
    );
    assert!(messages_to(&actions, observer).is_empty());
    assert!(node.pending().contains(block.hash()));
    assert_eq!(node.tip().height, Height::GENESIS);

    // Another announcer becomes a fallback source; the ID list is served while pending.
    node.handle_message(other, Message::BlockAnnounce(block.clone()), NOW);
    node.handle_message(other, Message::GetBlockTxIds(vec![block.hash()]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), other),
        vec![Message::BlockTxIds(BlockTxIdsReply {
            blocks: vec![BlockTxIds {
                block_hash: block.hash(),
                tx_ids: block.tx_ids.clone()
            }],
            not_found: vec![]
        })]
    );
    node.handle_message(
        announcer,
        Message::Txs(TxsReply {
            txs: vec![],
            not_found: vec![tx.tx_hash()],
        }),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), other),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );

    node.handle_message(other, txs_reply(&[&tx]), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.pending().is_empty());
    assert_eq!(
        messages_to(&actions, observer),
        vec![Message::BlockAnnounce(block)]
    );
    assert!(node.pool().is_empty(), "included, so not in the pool");
    assert_eq!(balance(&node, 2), FUNDS + 100);
}

/// The reply of a peer that does not hold `tx`.
fn not_found(tx: &Transaction) -> Message {
    Message::Txs(TxsReply {
        txs: vec![],
        not_found: vec![tx.tx_hash()],
    })
}

#[test]
fn a_later_announcer_of_a_pending_block_is_asked_once_the_first_request_was_given_up() {
    let mut node = new_node();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    let actions = announce(&mut node, first, &block);
    assert_eq!(
        messages_to(&actions, first),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
    // The first peer forwarded the block before it held the transaction, as peers do. No
    // other peer has announced the block yet, so the request is given up.
    node.handle_message(first, not_found(&tx), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert!(node.pending().contains(block.hash()));

    // The second peer announces the same block: it is asked for what is still missing.
    let actions = announce(&mut node, second, &block);
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
    node.handle_message(second, txs_reply(&[&tx]), NOW);
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.pending().is_empty());
}

#[test]
fn the_only_announcer_of_a_pending_block_is_asked_again_every_request_timeout() {
    let mut node = new_node();
    let only = pool_peer(&mut node, 1);
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    let request = Message::GetTxs(vec![tx.tx_hash()]);
    let actions = announce(&mut node, only, &block);
    assert_eq!(messages_to(&actions, only), vec![request.clone()]);
    // The peer forwarded the block before it held the transaction, and no other peer will
    // announce the block: the request is given up.
    node.handle_message(only, not_found(&tx), NOW);
    assert_eq!(node.drain_actions(), vec![]);

    // The announcer may have fetched the transaction since. It is asked again once a
    // request's time has passed since the block's transactions were last asked for, and not
    // before.
    let timeout = node.config().request_timeout_secs;
    node.tick(NOW + timeout - 1);
    assert_eq!(node.drain_actions(), vec![]);
    node.tick(NOW + timeout);
    assert_eq!(
        messages_to(&node.drain_actions(), only),
        vec![request.clone()]
    );

    // Still not held there: the same wait again, counted from the last request.
    node.handle_message(only, not_found(&tx), NOW + timeout);
    node.tick(NOW + 2 * timeout - 1);
    assert_eq!(node.drain_actions(), vec![]);
    node.tick(NOW + 2 * timeout);
    assert_eq!(messages_to(&node.drain_actions(), only), vec![request]);

    node.handle_message(only, txs_reply(&[&tx]), NOW + 2 * timeout);
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.pending().is_empty());
    // Nothing is left to ask for.
    node.drain_actions();
    node.tick(NOW + 3 * timeout);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn every_connected_announcer_of_a_pending_block_is_asked_again_in_turn() {
    let mut node = new_node();
    let (first, second, third) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        pool_peer(&mut node, 3),
    );
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    let request = Message::GetTxs(vec![tx.tx_hash()]);
    for peer in [first, second, third] {
        announce(&mut node, peer, &block);
    }
    // None of the three holds the transaction yet, and the first one leaves.
    node.handle_message(first, not_found(&tx), NOW);
    node.handle_message(second, not_found(&tx), NOW);
    node.handle_message(third, not_found(&tx), NOW);
    node.peer_disconnected(first, NOW);
    assert!(node.pending().contains(block.hash()));
    node.drain_actions();

    // One request, to the earliest announcer still connected; the next is its fallback.
    let timeout = node.config().request_timeout_secs;
    node.tick(NOW + timeout);
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, first), vec![]);
    assert_eq!(messages_to(&actions, second), vec![request.clone()]);
    assert_eq!(messages_to(&actions, third), vec![]);
    node.handle_message(second, not_found(&tx), NOW + timeout);
    assert_eq!(messages_to(&node.drain_actions(), third), vec![request]);
    node.handle_message(third, txs_reply(&[&tx]), NOW + timeout);
    assert_eq!(node.tip().hash, block.hash());
}

#[test]
fn a_pending_block_with_a_request_in_flight_is_not_asked_for_twice() {
    let mut node = new_node();
    let (announcer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let (held_back, announced_alone) = (transaction(1, 0, 2, 2, 100), transaction(2, 0, 2, 3, 100));
    let block = block_on(node.tip().hash, &[&held_back, &announced_alone], 1);
    announce(&mut node, announcer, &block);
    node.handle_message(
        announcer,
        Message::Txs(TxsReply {
            txs: vec![],
            not_found: vec![held_back.tx_hash(), announced_alone.tx_hash()],
        }),
        NOW,
    );
    node.drain_actions();
    // Another peer announces one of the two transactions shortly before the announcer is due
    // to be asked again: that request is still in flight then.
    let timeout = node.config().request_timeout_secs;
    node.handle_message(
        other,
        Message::TxAnnounce(vec![announced_alone.tx_hash()]),
        NOW + timeout - 1,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), other),
        vec![Message::GetTxs(vec![announced_alone.tx_hash()])]
    );

    // The announcer is asked for the other one alone.
    node.tick(NOW + timeout);
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, announcer),
        vec![Message::GetTxs(vec![held_back.tx_hash()])]
    );
    assert_eq!(messages_to(&actions, other), vec![]);
}

#[test]
fn a_peer_that_repeats_its_announcement_does_not_put_off_asking_the_others_again() {
    let mut node = new_node();
    let (honest, repeating) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    let request = Message::GetTxs(vec![tx.tx_hash()]);
    announce(&mut node, honest, &block);
    announce(&mut node, repeating, &block);
    // The honest peer forwarded the block before it held the transaction; the other never
    // holds it.
    node.handle_message(honest, not_found(&tx), NOW);
    node.handle_message(repeating, not_found(&tx), NOW);
    node.drain_actions();

    // The second peer announces the block again just before the node is due to ask again,
    // and is asked at once.
    let timeout = node.config().request_timeout_secs;
    node.handle_message(
        repeating,
        Message::BlockAnnounce(block.clone()),
        NOW + timeout - 1,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), repeating),
        vec![request.clone()]
    );
    // The node is still due then: the honest peer is next in line for that request.
    node.tick(NOW + timeout);
    assert_eq!(node.drain_actions(), vec![]);
    node.handle_message(repeating, not_found(&tx), NOW + timeout);
    assert_eq!(messages_to(&node.drain_actions(), honest), vec![request]);
    node.handle_message(honest, txs_reply(&[&tx]), NOW + timeout);
    assert_eq!(node.tip().hash, block.hash());
}

#[test]
fn one_tick_asks_again_for_at_most_a_sync_pass_of_transactions_lowest_block_first() {
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_sync_txs_per_pass = 2;
    let mut node = node_with(config);
    let only = pool_peer(&mut node, 1);
    let txs = [
        transaction(1, 0, 2, 2, 100),
        transaction(2, 0, 2, 3, 100),
        transaction(3, 0, 2, 1, 100),
    ];
    // Three pending blocks in a chain, each lacking one transaction.
    let first = block_on(node.tip().hash, &[&txs[0]], 1);
    let second = block_on(first.hash(), &[&txs[1]], 2);
    let third = block_on(second.hash(), &[&txs[2]], 3);
    for (block, tx) in [&first, &second, &third].into_iter().zip(&txs) {
        announce(&mut node, only, block);
        node.handle_message(only, not_found(tx), NOW);
    }
    assert_eq!(node.pending().len(), 3);
    node.drain_actions();

    // Two transactions at the first tick, of the two lowest blocks, joined in one request;
    // the third block's at the next tick, though no more time has passed.
    let due = NOW + node.config().request_timeout_secs;
    node.tick(due);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: only,
            message: Message::GetTxs(vec![txs[0].tx_hash(), txs[1].tx_hash()])
        }]
    );
    node.tick(due);
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: only,
            message: Message::GetTxs(vec![txs[2].tx_hash()])
        }]
    );
    node.tick(due);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn a_block_that_came_by_a_header_sync_is_left_to_its_sync() {
    let mut node = new_node();
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    connect_with_work(&mut node, 1, true, Work(2));
    let source = PeerId(1);
    node.handle_message(source, Message::Headers(vec![sealed(block.header)]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(std::slice::from_ref(&block)), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source).last(),
        Some(&Message::GetTxs(vec![tx.tx_hash()]))
    );
    // The peer listed the header and does not hold the transaction: the request is given up.
    node.handle_message(source, not_found(&tx), NOW);
    node.drain_actions();
    let pending = node.pending().get(block.hash()).unwrap();
    assert_eq!(pending.origin, BlockOrigin::Sync);
    assert_eq!(pending.announcers, vec![source]);

    // The block lacks a transaction and its announcer is connected, as an announced block's
    // would be, yet the peer is not asked again here: the sync asks, within its window, when
    // the peer lists the block again.
    node.tick(NOW + node.config().request_timeout_secs);
    assert_eq!(node.drain_actions(), vec![]);
    assert!(node.pending().contains(block.hash()));
}

/// Three nodes in a line, as on the devnet: a producer, a node without a pool that follows it
/// (the prover), and a node with a pool whose only peer is that one (a node that syncs from
/// the prover). `route` passes the messages they send each other until none is left.
struct Line {
    producer: TestNode,
    relay: TestNode,
    follower: TestNode,
}

impl Line {
    const PRODUCER_ID: u64 = 1;
    const RELAY_ID: u64 = 2;
    const FOLLOWER_ID: u64 = 3;

    fn new() -> Self {
        let accounts = [(1, FUNDS), (2, FUNDS), (3, FUNDS)];
        let mut relay_config = funded(&accounts);
        relay_config.relay_txs = false;
        let mut line = Self {
            producer: node_with(funded(&accounts)),
            relay: node_with(relay_config),
            follower: node_with(funded(&accounts)),
        };
        connect_with_work(&mut line.producer, Self::RELAY_ID, false, Work(1));
        connect_with_work(&mut line.relay, Self::PRODUCER_ID, true, Work(1));
        connect_with_work(&mut line.relay, Self::FOLLOWER_ID, true, Work(1));
        connect_with_work(&mut line.follower, Self::RELAY_ID, false, Work(1));
        line
    }

    fn node(&mut self, id: u64) -> &mut TestNode {
        match id {
            Self::PRODUCER_ID => &mut self.producer,
            Self::RELAY_ID => &mut self.relay,
            Self::FOLLOWER_ID => &mut self.follower,
            other => panic!("no node {other} in the line"),
        }
    }

    /// Delivers what the three nodes have to send, and what they send in answer, in the order
    /// sent, at time `now`.
    fn route(&mut self, now: u64) {
        let mut in_transit: VecDeque<(u64, PeerId, Message)> = VecDeque::new();
        loop {
            for from in [Self::PRODUCER_ID, Self::RELAY_ID, Self::FOLLOWER_ID] {
                for action in self.node(from).drain_actions() {
                    if let Action::Send { peer, message } = action {
                        in_transit.push_back((from, peer, message));
                    }
                }
            }
            let Some((from, to, message)) = in_transit.pop_front() else {
                return;
            };
            self.node(to.0).handle_message(PeerId(from), message, now);
        }
    }
}

#[test]
fn a_node_behind_a_peer_without_a_pool_follows_the_blocks_that_peer_forwards() {
    let mut line = Line::new();
    let (first, last) = (transaction(1, 0, 2, 2, 100), transaction(2, 0, 2, 3, 100));
    let block = block_on(line.producer.tip().hash, &[&first, &last], 1);
    // The producer holds the block's transactions and the block: it announces the block to the
    // node without a pool once it has validated it.
    for tx in [&first, &last] {
        assert_eq!(
            line.producer.submit_transaction(tx.clone(), NOW),
            SubmitOutcome::Placed(Placement::Pool)
        );
    }
    let miner = pool_peer(&mut line.producer, 9);
    line.producer
        .handle_message(miner, Message::BlockAnnounce(block.clone()), NOW);
    assert_eq!(line.producer.tip().hash, block.hash());
    line.route(NOW);

    // The node without a pool forwarded the block before it held a transaction of it, so it
    // could serve none to the follower's first request. It then fetched them and joined the
    // block, announcing the first as it pooled it, and never the last: that one completed the
    // block, and a transaction that joins the chain is not announced on its own.
    assert_eq!(line.relay.tip().hash, block.hash());
    let pending = line.follower.pending().get(block.hash()).unwrap();
    assert_eq!(
        pending.missing.iter().copied().collect::<Vec<_>>(),
        vec![last.tx_hash()]
    );
    assert_eq!(line.follower.tip().height, Height::GENESIS);

    // Its only peer never announces the block again. The follower asks it again by itself.
    let asked_again_at = NOW + line.follower.config().request_timeout_secs;
    line.follower.tick(asked_again_at);
    line.route(asked_again_at);
    assert_eq!(line.follower.tip().hash, block.hash());
    assert!(line.follower.pending().is_empty());
}

#[test]
#[should_panic(expected = "disconnect: a block of the current chain has an undo record")]
fn leaving_a_block_whose_undo_record_is_gone_panics() {
    /// [`MemoryStorage`] that keeps no undo record: it drops each one it is given.
    struct NoUndoStorage(MemoryStorage);
    impl StateStorage for NoUndoStorage {
        fn account(&self, address: Address) -> AccountRecord {
            self.0.account(address)
        }
        fn account_config(&self, address: Address) -> Option<AccountConfig> {
            self.0.account_config(address)
        }
        fn first_delayed_transfer(
            &self,
            from: DelayedTransferKey,
        ) -> Option<(DelayedTransferKey, DelayedTransfer)> {
            self.0.first_delayed_transfer(from)
        }
        fn next_delayed_sequence_number(&self) -> u64 {
            self.0.next_delayed_sequence_number()
        }
    }
    impl Storage for NoUndoStorage {
        fn write(&mut self, ops: Vec<WriteOp>) {
            self.0.write(
                ops.into_iter()
                    .filter(|op| !matches!(op, WriteOp::PutBlockUndo { .. }))
                    .collect(),
            );
        }
        fn tx(&self, tx_id: TxHash) -> Option<Transaction> {
            self.0.tx(tx_id)
        }
        fn tx_body(&self, tx_id: TxHash) -> Option<TxBody> {
            self.0.tx_body(tx_id)
        }
        fn has_tx(&self, tx_id: TxHash) -> bool {
            self.0.has_tx(tx_id)
        }
        fn proven_by(&self, tx_id: TxHash) -> Option<BlockHash> {
            self.0.proven_by(tx_id)
        }
        fn pool_members(&self) -> Vec<(TxHash, u64)> {
            self.0.pool_members()
        }
        fn tx_ids(&self) -> Vec<TxHash> {
            self.0.tx_ids()
        }
        fn header(&self, block_hash: BlockHash) -> Option<StoredHeader> {
            self.0.header(block_hash)
        }
        fn seal(&self, block_hash: BlockHash) -> Option<Seal> {
            self.0.seal(block_hash)
        }
        fn headers(&self) -> Vec<(BlockHash, StoredHeader)> {
            self.0.headers()
        }
        fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>> {
            self.0.block_txs(block_hash)
        }
        fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash> {
            self.0.blocks_including(tx_id)
        }
        fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
            self.0.main_chain_at(height)
        }
        fn tip(&self) -> Option<ChainTip> {
            self.0.tip()
        }
        fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo> {
            self.0.block_undo(block_hash)
        }
        fn bans(&self) -> Vec<(IpAddr, u64)> {
            self.0.bans()
        }
        fn proven_range(&self, after: BlockHash) -> Option<ProvenRange> {
            self.0.proven_range(after)
        }
        fn block_records(&self, block_hash: BlockHash) -> Option<Vec<AuthorizationRecord>> {
            self.0.block_records(block_hash)
        }
        fn checkpoint(&self, last_height: Height) -> Option<ChainProof> {
            self.0.checkpoint(last_height)
        }
        fn checkpoint_heights(&self) -> Vec<Height> {
            self.0.checkpoint_heights()
        }
        fn chain_proof(&self) -> Option<ChainProof> {
            self.0.chain_proof()
        }
    }

    let mut node = Node::new(
        funded(&[(1, FUNDS)]),
        NoUndoStorage(MemoryStorage::new()),
        rules(),
        NOW,
    );
    node.drain_actions();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    announce(&mut node, peer, &block_on(genesis, &[], 1));
    // A heavier branch off genesis: the node must revert its tip, which it cannot do from
    // the transactions alone.
    let side_a = block_on(genesis, &[], 11);
    let side_b = block_on(side_a.hash(), &[], 12);
    announce(&mut node, peer, &side_a);
    announce(&mut node, peer, &side_b);
}

/// [`MemoryStorage`] that counts two kinds of reads: those keyed by a transaction (its data,
/// whether it is stored, and the blocks that include it) in `num_tx_reads`, and those of an
/// account's record in `num_account_reads`.
#[derive(Default)]
struct CountingStorage {
    inner: MemoryStorage,
    num_tx_reads: std::cell::Cell<usize>,
    num_account_reads: std::cell::Cell<usize>,
}

impl CountingStorage {
    fn count_tx_read(&self) {
        self.num_tx_reads.set(self.num_tx_reads.get() + 1);
    }
}

impl StateStorage for CountingStorage {
    fn account(&self, address: Address) -> AccountRecord {
        self.num_account_reads.set(self.num_account_reads.get() + 1);
        self.inner.account(address)
    }
    fn account_config(&self, address: Address) -> Option<AccountConfig> {
        self.inner.account_config(address)
    }
    fn first_delayed_transfer(
        &self,
        from: DelayedTransferKey,
    ) -> Option<(DelayedTransferKey, DelayedTransfer)> {
        self.inner.first_delayed_transfer(from)
    }
    fn next_delayed_sequence_number(&self) -> u64 {
        self.inner.next_delayed_sequence_number()
    }
}

impl Storage for CountingStorage {
    fn write(&mut self, ops: Vec<WriteOp>) {
        self.inner.write(ops);
    }
    fn tx(&self, tx_id: TxHash) -> Option<Transaction> {
        self.count_tx_read();
        self.inner.tx(tx_id)
    }
    fn tx_body(&self, tx_id: TxHash) -> Option<TxBody> {
        self.count_tx_read();
        self.inner.tx_body(tx_id)
    }
    fn has_tx(&self, tx_id: TxHash) -> bool {
        self.count_tx_read();
        self.inner.has_tx(tx_id)
    }
    fn proven_by(&self, tx_id: TxHash) -> Option<BlockHash> {
        self.count_tx_read();
        self.inner.proven_by(tx_id)
    }
    fn seal(&self, block_hash: BlockHash) -> Option<Seal> {
        self.inner.seal(block_hash)
    }
    fn pool_members(&self) -> Vec<(TxHash, u64)> {
        self.inner.pool_members()
    }
    fn tx_ids(&self) -> Vec<TxHash> {
        self.inner.tx_ids()
    }
    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader> {
        self.inner.header(block_hash)
    }
    fn headers(&self) -> Vec<(BlockHash, StoredHeader)> {
        self.inner.headers()
    }
    fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>> {
        self.inner.block_txs(block_hash)
    }
    fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash> {
        self.count_tx_read();
        self.inner.blocks_including(tx_id)
    }
    fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
        self.inner.main_chain_at(height)
    }
    fn tip(&self) -> Option<ChainTip> {
        self.inner.tip()
    }
    fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo> {
        self.inner.block_undo(block_hash)
    }
    fn bans(&self) -> Vec<(IpAddr, u64)> {
        self.inner.bans()
    }
    fn proven_range(&self, after: BlockHash) -> Option<ProvenRange> {
        self.inner.proven_range(after)
    }
    fn block_records(&self, block_hash: BlockHash) -> Option<Vec<AuthorizationRecord>> {
        self.inner.block_records(block_hash)
    }
    fn checkpoint(&self, last_height: Height) -> Option<ChainProof> {
        self.inner.checkpoint(last_height)
    }
    fn checkpoint_heights(&self) -> Vec<Height> {
        self.inner.checkpoint_heights()
    }
    fn chain_proof(&self) -> Option<ChainProof> {
        self.inner.chain_proof()
    }
}

/// The storage reads an announcement of `tx` by `peer` costs, and what the node sends to
/// `peer` in answer.
fn reads_and_reply_on_announcement(
    node: &mut Node<CountingStorage, FixedTargetRules>,
    peer: PeerId,
    tx: &Transaction,
) -> (usize, Vec<Message>) {
    let num_tx_reads = node.storage().num_tx_reads.get();
    node.handle_message(peer, Message::TxAnnounce(vec![tx.tx_hash()]), NOW);
    let reply = messages_to(&node.drain_actions(), peer);
    (node.storage().num_tx_reads.get() - num_tx_reads, reply)
}

#[test]
fn an_announcement_reads_storage_only_for_what_memory_does_not_account_for() {
    let mut node = Node::new(
        funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]),
        CountingStorage::default(),
        rules(),
        NOW,
    );
    node.drain_actions();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));

    // Unknown to the node: one read says it is not stored, and it is asked for.
    let pooled = transaction(1, 0, 10, 2, 100);
    assert_eq!(
        reads_and_reply_on_announcement(&mut node, first, &pooled),
        (1, vec![Message::GetTxs(vec![pooled.tx_hash()])])
    );
    // In flight: the second announcer is a fallback, with no read and no second request.
    assert_eq!(
        reads_and_reply_on_announcement(&mut node, second, &pooled),
        (0, vec![])
    );
    // In the pool.
    node.handle_message(first, txs_reply(&[&pooled]), NOW);
    node.drain_actions();
    assert!(node.pool().contains(pooled.tx_hash()));
    assert_eq!(
        reads_and_reply_on_announcement(&mut node, second, &pooled),
        (0, vec![])
    );
    // In `waiting`: a dearer transaction with the same nonce replaces it in the pool.
    deliver(&mut node, first, &transaction(1, 0, 12, 2, 100));
    assert!(node.waiting().contains(pooled.tx_hash()));
    assert_eq!(
        reads_and_reply_on_announcement(&mut node, second, &pooled),
        (0, vec![])
    );

    // In a block of the current chain: one read says it is stored, one finds its block.
    let included = transaction(2, 0, 2, 3, 5);
    deliver(&mut node, first, &included);
    let block = block_on(node.tip().hash, &[&included], 1);
    announce(&mut node, first, &block);
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(
        reads_and_reply_on_announcement(&mut node, second, &included),
        (2, vec![])
    );

    // Held only for a pending block, and ahead of its account's nonce so the pool refused
    // it: held in memory, so offering it again reads no storage.
    let (ahead, missing) = (transaction(3, 1, 2, 2, 5), transaction(3, 0, 2, 2, 5));
    let pending = block_on(node.tip().hash, &[&ahead, &missing], 2);
    announce(&mut node, first, &pending);
    node.handle_message(
        first,
        Message::Txs(TxsReply {
            txs: vec![ahead.clone()],
            not_found: vec![missing.tx_hash()],
        }),
        NOW,
    );
    node.drain_actions();
    assert!(node.pending().contains(pending.hash()));
    assert!(node.pending().holds(ahead.tx_hash()));
    assert!(!node.storage().has_tx(ahead.tx_hash()));
    assert!(!node.pool().contains(ahead.tx_hash()));
    assert_eq!(
        reads_and_reply_on_announcement(&mut node, second, &ahead),
        (0, vec![])
    );
    assert!(!node.pool().contains(ahead.tx_hash()));
}

#[test]
fn applying_a_block_reads_each_account_it_touches_once() {
    let mut node = Node::new(
        funded(&[(1, FUNDS), (2, FUNDS)]),
        CountingStorage::default(),
        rules(),
        NOW,
    );
    node.drain_actions();
    let peer = pool_peer(&mut node, 1);
    // Two payments: one to an account that has a record, one that creates a record.
    let (to_known, to_new) = (transaction(1, 0, 2, 2, 100), transaction(2, 0, 2, 7, 5));
    deliver(&mut node, peer, &to_known);
    deliver(&mut node, peer, &to_new);
    let block = block_with_gas(
        node.tip().hash,
        &[&to_known, &to_new],
        1,
        gas() + gas_creating(),
    );
    let num_account_reads = node.storage().num_account_reads.get();
    announce(&mut node, peer, &block);
    assert_eq!(node.tip().hash, block.hash());
    // Accounts 1, 2 and 7 and the producer's: four records, none of them in the executor's
    // cache before the block, each read from storage once.
    assert_eq!(
        node.storage().num_account_reads.get(),
        num_account_reads + 4
    );
    // The block did what it says: the payments, and the fee of the second at the base price
    // of 1 and its priority of 2.
    assert_eq!(*node.account(address(7)).balance, 5);
    assert_eq!(
        *node.account(address(2)).balance,
        FUNDS + 100 - 5 - 3 * gas_creating()
    );
}

#[test]
fn a_template_for_the_same_block_is_not_built_from_storage_again() {
    let mut node = Node::new(
        with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)])),
        CountingStorage::default(),
        rules(),
        NOW,
    );
    node.tick(NOW);
    node.drain_actions();
    let peer = pool_peer(&mut node, 1);
    deliver(&mut node, peer, &transaction(1, 0, 2, 2, 100));
    deliver(&mut node, peer, &transaction(2, 0, 3, 1, 100));
    node.tick(NOW + 1);
    let built = templates(&node.drain_actions())
        .pop()
        .flatten()
        .expect("a template with the two transactions");
    assert_eq!(built.tx_ids.len(), 2);
    let num_tx_reads = node.storage().num_tx_reads.get();
    let at = |timestamp: u64| {
        Some(Template {
            header: BlockHeader {
                timestamp,
                ..built.header
            },
            ..built.clone()
        })
    };

    // The clock alone: the same tip and the same transactions, so only the timestamp moves.
    node.tick(NOW + 2);
    assert_eq!(templates(&node.drain_actions()), vec![at(NOW + 2)]);
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads);

    // Mining stops for a peer's sync and resumes on the same tip: the same block again.
    let timeout = node.config().request_timeout_secs;
    let actions = connect_with_work(&mut node, 9, true, Work(u128::MAX));
    assert_eq!(templates(&actions), vec![None]);
    node.tick(NOW + 2 + timeout);
    assert_eq!(
        templates(&node.drain_actions()),
        vec![at(NOW + 2 + timeout)]
    );
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads);

    // Another transaction changes the selection: the block is built anew, from storage.
    let third = transaction(3, 0, 4, 1, 100);
    deliver(&mut node, peer, &third);
    let num_tx_reads = node.storage().num_tx_reads.get();
    node.tick(NOW + 3 + timeout);
    let rebuilt = templates(&node.drain_actions())
        .pop()
        .flatten()
        .expect("a template with the three transactions");
    assert_eq!(rebuilt.tx_ids.len(), 3);
    assert_eq!(rebuilt.tx_ids[0], third.tx_hash());
    assert_eq!(
        rebuilt.header.tx_list_commitment,
        tx_list_root(&rebuilt.tx_ids)
    );
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads + 3);
}

#[test]
fn an_announced_block_reads_each_listed_transaction_from_storage_once() {
    let mut node = Node::new(
        funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]),
        CountingStorage::default(),
        rules(),
        NOW,
    );
    node.drain_actions();
    let peer = pool_peer(&mut node, 1);
    // One transaction the node holds, in its pool, and two it does not.
    let held = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &held);
    let (missing, other_missing) = (transaction(2, 0, 2, 1, 100), transaction(3, 0, 2, 1, 100));
    let block = block_on(node.tip().hash, &[&held, &missing, &other_missing], 1);
    let num_tx_reads = node.storage().num_tx_reads.get();

    let actions = announce(&mut node, peer, &block);
    assert_eq!(
        messages_to(&actions, peer),
        vec![Message::GetTxs(vec![
            missing.tx_hash(),
            other_missing.tx_hash()
        ])]
    );
    assert!(node.pending().contains(block.hash()));
    // One read for each of the three: it gives the data of the one held, for the rules that
    // read it, and shows the other two to be missing.
    assert_eq!(node.storage().num_tx_reads.get() - num_tx_reads, 3);
}

#[test]
fn a_repeated_announcement_of_a_pending_block_reads_no_storage() {
    let mut node = Node::new(
        funded(&[(1, FUNDS), (2, FUNDS)]),
        CountingStorage::default(),
        rules(),
        NOW,
    );
    node.drain_actions();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let (tx, other_tx) = (transaction(1, 0, 2, 2, 100), transaction(2, 0, 2, 1, 100));
    let block = block_on(node.tip().hash, &[&tx, &other_tx], 1);
    let actions = announce(&mut node, first, &block);
    assert_eq!(
        messages_to(&actions, first),
        vec![Message::GetTxs(vec![tx.tx_hash(), other_tx.tx_hash()])]
    );
    let num_tx_reads = node.storage().num_tx_reads.get();

    // The same peer again, and another one: the requests are in flight, so the second peer
    // becomes a fallback. Neither message makes the node look a missing transaction up.
    assert_eq!(announce(&mut node, first, &block), vec![]);
    assert_eq!(announce(&mut node, second, &block), vec![]);
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads);

    // With the requests given up, an announcement asks again, still without a lookup.
    let neither_found = Message::Txs(TxsReply {
        txs: vec![],
        not_found: vec![tx.tx_hash(), other_tx.tx_hash()],
    });
    node.handle_message(first, neither_found.clone(), NOW);
    node.handle_message(second, neither_found.clone(), NOW);
    node.drain_actions();
    let num_tx_reads = node.storage().num_tx_reads.get();
    let mut missing_tx_ids = vec![tx.tx_hash(), other_tx.tx_hash()];
    missing_tx_ids.sort();
    let asked_of_first = |node: &mut Node<CountingStorage, FixedTargetRules>| {
        let mut asked = messages_to(&node.drain_actions(), first);
        assert_eq!(asked.len(), 1);
        let Some(Message::GetTxs(mut asked_tx_ids)) = asked.pop() else {
            panic!("the node asks the announcer for the missing transactions");
        };
        asked_tx_ids.sort();
        asked_tx_ids
    };
    node.handle_message(first, Message::BlockAnnounce(block.clone()), NOW);
    assert_eq!(asked_of_first(&mut node), missing_tx_ids);
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads);

    // So does the node when it asks the announcers again by itself.
    node.handle_message(first, neither_found.clone(), NOW);
    node.handle_message(second, neither_found, NOW);
    node.drain_actions();
    node.tick(NOW + node.config().request_timeout_secs);
    assert_eq!(asked_of_first(&mut node), missing_tx_ids);
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads);
}

#[test]
fn a_later_announcer_of_a_pending_block_is_asked_once_the_first_request_timed_out() {
    let mut node = new_node();
    let timeout = node.config().request_timeout_secs;
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    announce(&mut node, first, &block);
    let request = Message::GetTxs(vec![tx.tx_hash()]);
    // The first peer never answers. The request is given up with nobody else to ask, and the
    // block's only announcer is asked again.
    node.tick(NOW + timeout);
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, first), vec![request.clone()]);
    assert_eq!(actions.len(), 1);

    // The second peer announces the block while that request is in flight: it is the
    // fallback, asked when the first peer has not answered this time either.
    node.handle_message(second, Message::BlockAnnounce(block.clone()), NOW + timeout);
    assert_eq!(node.drain_actions(), vec![]);
    node.tick(NOW + 2 * timeout);
    let actions = node.drain_actions();
    assert_eq!(messages_to(&actions, second), vec![request]);
    assert_eq!(actions.len(), 1);
    node.handle_message(second, txs_reply(&[&tx]), NOW + 2 * timeout);
    assert_eq!(node.tip().hash, block.hash());
}

#[test]
fn a_header_sync_asks_for_the_missing_transactions_of_a_block_that_is_already_pending() {
    let mut node = new_node();
    let first = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(genesis, &[&tx], 1);
    let child = block_on(block.hash(), &[], 2);
    announce(&mut node, first, &block);
    node.handle_message(first, not_found(&tx), NOW);
    node.drain_actions();

    // A peer with the longer chain connects. Its headers cover the pending block, which is
    // known, and its child, which is not.
    connect_with_work(&mut node, 2, true, Work(3));
    let second = PeerId(2);
    node.handle_message(
        second,
        Message::Headers(vec![sealed(block.header), sealed(child.header)]),
        NOW,
    );
    // The pending block joins the sync: the ID list of the new header is asked for, then the
    // transaction the pending block lacks.
    assert_eq!(
        messages_to(&node.drain_actions(), second),
        vec![
            Message::GetBlockTxIds(vec![child.hash()]),
            Message::GetTxs(vec![tx.tx_hash()]),
        ]
    );
    node.handle_message(second, tx_ids_reply(std::slice::from_ref(&child)), NOW);
    node.handle_message(second, txs_reply(&[&tx]), NOW);
    assert_eq!(node.tip().hash, child.hash());
    assert!(node.pending().is_empty());
    assert!(node.is_synced());
}

#[test]
fn a_sync_pass_asks_for_no_more_transactions_than_its_cap_and_never_splits_a_block() {
    // Three blocks of 2, 2 and 1 transactions, a window wide enough for all, and a cap of 3
    // transactions a pass: the second block would pass the cap, so it waits for the next
    // pass, where it goes with the third.
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS), (4, FUNDS), (5, FUNDS)]);
    config.max_blocks_in_flight_per_peer = 8;
    config.max_sync_txs_per_pass = 3;
    let mut node = node_with(config);
    let txs: Vec<Transaction> = (1..=5)
        .map(|from| transaction(from, 0, 2, 1, 100))
        .collect();
    let mut blocks = Vec::new();
    let mut parent = node.tip().hash;
    for (nonce, block_txs) in (1..).zip([&txs[..2], &txs[2..4], &txs[4..]]) {
        let block = block_on(parent, &block_txs.iter().collect::<Vec<_>>(), nonce);
        parent = block.hash();
        blocks.push(block);
    }
    connect_with_work(&mut node, 1, true, Work(4));
    let source = PeerId(1);
    let headers: Vec<_> = blocks.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(source, Message::Headers(headers), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.drain_actions();
    // The IDs each `GetTxs` of a pass asks for; within a request they come in no set order.
    let tx_ids = |range: std::ops::Range<usize>| -> HashSet<TxHash> {
        txs[range].iter().map(Transaction::tx_hash).collect()
    };
    let tx_requests = |node: &mut TestNode| -> Vec<HashSet<TxHash>> {
        messages_to(&node.drain_actions(), source)
            .into_iter()
            .filter_map(|message| match message {
                Message::GetTxs(tx_ids) => Some(tx_ids.into_iter().collect()),
                _ => None,
            })
            .collect()
    };

    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    assert_eq!(tx_requests(&mut node), vec![tx_ids(0..2)]);
    // The first block is stored: the next pass takes the other two, 3 transactions.
    node.handle_message(source, txs_reply(&[&txs[0], &txs[1]]), NOW);
    assert_eq!(node.tip().hash, blocks[0].hash());
    assert_eq!(tx_requests(&mut node), vec![tx_ids(2..5)]);
    node.handle_message(source, txs_reply(&[&txs[2], &txs[3], &txs[4]]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());

    // A block that alone lacks more than the cap is still asked for whole.
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_sync_txs_per_pass = 1;
    let mut node = node_with(config);
    let block = block_on(node.tip().hash, &[&txs[0], &txs[1]], 1);
    connect_with_work(&mut node, 1, true, Work(2));
    node.handle_message(source, Message::Headers(vec![sealed(block.header)]), NOW);
    node.drain_actions();
    node.handle_message(source, tx_ids_reply(std::slice::from_ref(&block)), NOW);
    assert_eq!(tx_requests(&mut node), vec![tx_ids(0..2)]);
}

#[test]
fn a_header_sync_asks_for_what_pending_blocks_lack_within_its_window_of_blocks_in_flight() {
    // Three pending blocks in a row, each lacking its transaction, and a window of two blocks
    // (`max_blocks_in_flight_per_peer` of the test config). A node that catches up on the
    // devnet held a thousand such blocks, and asked a peer whose headers covered them for all
    // they lacked at once: more requests than the peer's send queue holds, so the peer was
    // dropped at every redial.
    let mut node = new_node();
    assert_eq!(node.config().max_blocks_in_flight_per_peer, 2);
    let first = pool_peer(&mut node, 1);
    let txs = [
        transaction(1, 0, 2, 2, 100),
        transaction(2, 0, 2, 3, 100),
        transaction(3, 0, 2, 1, 100),
    ];
    let mut blocks = Vec::new();
    let mut parent = node.tip().hash;
    for (nonce, tx) in (1..).zip(&txs) {
        let block = block_on(parent, &[tx], nonce);
        parent = block.hash();
        announce(&mut node, first, &block);
        node.handle_message(first, not_found(tx), NOW);
        blocks.push(block);
    }
    node.drain_actions();
    assert_eq!(node.pending().len(), 3);

    // A peer with the longer chain connects, and its headers cover all three. The page is
    // full (three headers), so the next page is asked for too; only the transaction requests
    // are looked at here.
    connect_with_work(&mut node, 2, true, Work(4));
    let second = PeerId(2);
    let tx_requests = |node: &mut TestNode| -> Vec<Message> {
        messages_to(&node.drain_actions(), second)
            .into_iter()
            .filter(|message| matches!(message, Message::GetTxs(_)))
            .collect()
    };
    let headers: Vec<_> = blocks.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(second, Message::Headers(headers.clone()), NOW);
    assert_eq!(
        tx_requests(&mut node),
        vec![Message::GetTxs(vec![txs[0].tx_hash(), txs[1].tx_hash()])],
        "two blocks in flight, and the third waits"
    );
    // The same headers again queue nothing twice: the third block waits once, and the two in
    // flight, whose requests are out, stay in the window.
    let waiting = |node: &TestNode| -> Vec<BlockHash> {
        node.peers[&second].sync_queue.iter().copied().collect()
    };
    assert_eq!(waiting(&node), vec![blocks[2].hash()]);
    node.handle_message(second, Message::Headers(headers.clone()), NOW);
    assert_eq!(tx_requests(&mut node), vec![]);
    assert_eq!(waiting(&node), vec![blocks[2].hash()]);
    assert_eq!(
        node.peers[&second].sync_in_flight,
        BTreeSet::from([blocks[0].hash(), blocks[1].hash()])
    );

    // The peer does not hold the first two blocks' transactions after all, and no other peer
    // is a source of them: the requests are given up. When the peer lists the blocks again,
    // they are asked for again, in chain order and ahead of the third, which still waits: they
    // are not left in the window with nothing asked.
    node.handle_message(second, not_found(&txs[1]), NOW);
    node.handle_message(second, not_found(&txs[0]), NOW);
    assert_eq!(tx_requests(&mut node), vec![]);
    node.handle_message(second, Message::Headers(headers), NOW);
    assert_eq!(
        tx_requests(&mut node),
        vec![Message::GetTxs(vec![txs[0].tx_hash(), txs[1].tx_hash()])]
    );
    assert_eq!(waiting(&node), vec![blocks[2].hash()]);

    // The first block is stored: its place in the window goes to the third.
    node.handle_message(second, txs_reply(&[&txs[0]]), NOW);
    assert_eq!(node.tip().hash, blocks[0].hash());
    assert_eq!(
        tx_requests(&mut node),
        vec![Message::GetTxs(vec![txs[2].tx_hash()])]
    );
    node.handle_message(second, txs_reply(&[&txs[1], &txs[2]]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert!(node.pending().is_empty());
    // The peer has no more headers: the sync is over.
    node.handle_message(second, Message::Headers(vec![]), NOW);
    assert!(node.is_synced());
}

#[test]
fn an_announcer_of_a_pending_block_becomes_a_fallback_while_a_request_is_in_flight() {
    let mut node = new_node();
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&tx], 1);
    announce(&mut node, first, &block);
    // The request to the first peer is still in flight: the second is not asked as well.
    let actions = announce(&mut node, second, &block);
    assert_eq!(messages_to(&actions, second), vec![]);
    // The same peer announcing twice changes nothing either.
    let actions = announce(&mut node, first, &block);
    assert_eq!(messages_to(&actions, first), vec![]);
    node.handle_message(first, not_found(&tx), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), second),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );
}

#[test]
fn a_waiting_transaction_counts_as_held_for_a_block() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let (cheap, dear) = (transaction(1, 0, 5, 2, 100), transaction(1, 0, 11, 2, 100));
    // The dearer one replaces the cheaper in the pool, and the cheaper waits.
    deliver(&mut node, peer, &cheap);
    deliver(&mut node, peer, &dear);
    assert!(node.waiting().contains(cheap.tx_hash()));
    assert!(!node.storage().has_tx(cheap.tx_hash()));
    // Another producer included the cheaper one: nothing is fetched, the block is applied,
    // and the pool's transaction with the same nonce is expired.
    let block = block_on(node.tip().hash, &[&cheap], 1);
    let actions = announce(&mut node, peer, &block);
    assert!(messages_to(&actions, peer).is_empty());
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.storage().has_tx(cheap.tx_hash()));
    assert!(node.pool().is_empty());
    assert!(node.waiting().is_empty());
    assert!(!node.storage().has_tx(dear.tx_hash()));
}

#[test]
fn a_block_failing_state_validation_is_marked_invalid_without_penalty() {
    let mut node = new_node();
    let (announcer, observer) = (pool_peer(&mut node, 1), plain_peer(&mut node, 2));
    // Nonce 5 on an account at nonce 0.
    let bad = transaction(1, 5, 2, 2, 100);
    let block = block_on(node.tip().hash, &[&bad], 1);
    announce(&mut node, announcer, &block);
    node.handle_message(announcer, txs_reply(&[&bad]), NOW);
    let actions = node.drain_actions();
    assert!(disconnects(&actions).is_empty() && bans(&actions).is_empty());
    assert!(messages_to(&actions, observer).is_empty());
    assert!(tip_changes(&actions).is_empty());
    assert_eq!(node.tip().height, Height::GENESIS);
    assert_eq!(balance(&node, 1), FUNDS);
    assert_eq!(balance(&node, PRODUCER), 0);
    assert_eq!(node.metrics().state_invalid_blocks, 1);
    assert!(node.chain().is_invalid(block.hash()));
    assert_eq!(
        node.storage().header(block.hash()).unwrap().status,
        BlockStatus::StateInvalid
    );

    // A child of the invalid block is invalid too, again without penalty.
    let child = block_on(block.hash(), &[], 2);
    let actions = announce(&mut node, announcer, &child);
    assert!(actions.is_empty());
    assert!(!node.pending().contains(child.hash()));
    assert!(!node.chain().contains(child.hash()));
    assert_eq!(node.metrics().invalid_blocks, 1);
    assert_eq!(node.num_peers(), 2);
}

#[test]
fn a_wrong_key_payload_is_not_held_for_a_block_and_the_real_transaction_validates_it() {
    let mut node = new_node();
    let (liar, honest) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let tx = transaction(1, 0, 2, 2, 100);
    // A valid signature under a key that is not account 1's, on the same body: the same
    // transaction ID, so the block lists it either way.
    let wrong_key = signed_by(77, tx.body.clone());
    assert_eq!(wrong_key.tx_hash(), tx.tx_hash());
    let block = block_on(node.tip().hash, &[&tx], 1);
    announce(&mut node, liar, &block);
    announce(&mut node, honest, &block);
    node.drain_actions();

    node.handle_message(liar, txs_reply(&[&wrong_key]), NOW);
    let actions = node.drain_actions();
    // An invalid authorization: the sender is banned (this node's policy), nothing is kept,
    // the block still waits, and the other announcer is asked.
    assert_eq!(bans(&actions), vec![liar]);
    assert!(!node.storage().has_tx(tx.tx_hash()));
    assert!(node.pending().contains(block.hash()));
    assert_eq!(node.metrics().state_invalid_blocks, 0);
    assert_eq!(
        messages_to(&actions, honest),
        vec![Message::GetTxs(vec![tx.tx_hash()])]
    );

    node.handle_message(honest, txs_reply(&[&tx]), NOW);
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(nonce(&node, 1), 1);
    assert_eq!(
        node.storage().header(block.hash()).unwrap().status,
        BlockStatus::Stored
    );
}

#[test]
fn a_wrong_key_local_submission_is_refused_and_not_held() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let tx = transaction(1, 0, 2, 2, 100);
    let wrong_key = signed_by(77, tx.body.clone());
    let block = block_on(node.tip().hash, &[&tx], 1);
    announce(&mut node, peer, &block);
    assert_eq!(
        node.submit_transaction(wrong_key, NOW),
        SubmitOutcome::InvalidSignature
    );
    assert!(!node.storage().has_tx(tx.tx_hash()));
}

#[test]
fn header_violations_disconnect_the_relayer() {
    let genesis = new_node().tip().hash;
    let tx = transaction(1, 0, 2, 2, 100);
    let good = block_on(genesis, &[&tx], 1);
    let rebuilt = |header: BlockHeader, tx_ids: Vec<TxHash>| {
        relayed(
            BlockHeader {
                tx_list_commitment: tx_list_root(&tx_ids),
                release_commitment: crate::release_outcome::release_commitment(&[]),
                ..header
            },
            tx_ids,
        )
    };
    let cases = [
        (
            RelayedBlock {
                tx_ids: vec![],
                ..good.clone()
            },
            DisconnectReason::CommitmentMismatch,
        ),
        (
            rebuilt(good.header, vec![tx.tx_hash(), tx.tx_hash()]),
            DisconnectReason::DuplicateTxId,
        ),
        (
            rebuilt(
                good.header,
                (0..9u8).map(|byte| TxHash::from([byte; 32])).collect(),
            ),
            DisconnectReason::TooManyTxs { count: 9 },
        ),
        (
            resealed(RelayedBlock {
                header: BlockHeader {
                    base_price: 2,
                    ..good.header
                },
                ..good.clone()
            }),
            DisconnectReason::WrongBasePrice,
        ),
        (
            resealed(RelayedBlock {
                header: BlockHeader {
                    difficulty_target: Target(5),
                    ..good.header
                },
                ..good.clone()
            }),
            DisconnectReason::WrongTarget,
        ),
        (
            resealed(RelayedBlock {
                header: BlockHeader {
                    timestamp: config().genesis.timestamp,
                    ..good.header
                },
                ..good.clone()
            }),
            DisconnectReason::TimestampNotAfterParent,
        ),
    ];
    for (block, reason) in cases {
        let mut node = new_node();
        let peer = pool_peer(&mut node, 1);
        let actions = announce(&mut node, peer, &block);
        assert_eq!(disconnects(&actions), vec![(peer, reason)]);
        assert!(node.pending().is_empty());
    }
}

#[test]
fn a_header_missing_its_target_disconnects_the_relayer() {
    let mut node = Node::new(
        funded(&[(1, FUNDS)]),
        MemoryStorage::new(),
        FixedTargetRules {
            target: Target(0),
            ..rules()
        },
        NOW,
    );
    let peer = pool_peer(&mut node, 1);
    let mut block = block_on(node.tip().hash, &[], 1);
    block.header.difficulty_target = Target(0);
    // The seal is the header's: all it lacks is the work.
    let block = resealed(block);
    let actions = announce(&mut node, peer, &block);
    assert_eq!(
        disconnects(&actions),
        vec![(peer, DisconnectReason::InvalidProofOfWork)]
    );
}

#[test]
fn a_header_that_fails_is_refused_before_the_id_list_is_looked_at() {
    // The ID list of each block neither matches the header's commitment nor is free of
    // repeats. The header's own failure is the one reported: hashing a list of up to the
    // largest block is work a peer could otherwise have for a header that cost it nothing.
    let unmet_target = FixedTargetRules {
        target: Target(0),
        ..rules()
    };
    let repeated_id = TxHash::from([7; 32]);
    let cases = [
        (
            unmet_target,
            BlockHeader {
                difficulty_target: Target(0),
                ..block_on(BlockHash::default(), &[], 1).header
            },
            DisconnectReason::InvalidProofOfWork,
        ),
        (
            rules(),
            BlockHeader {
                difficulty_target: Target(5),
                ..block_on(BlockHash::default(), &[], 1).header
            },
            DisconnectReason::WrongTarget,
        ),
        (
            rules(),
            BlockHeader {
                base_price: 2,
                ..block_on(BlockHash::default(), &[], 1).header
            },
            DisconnectReason::WrongBasePrice,
        ),
    ];
    for (consensus_rules, header, reason) in cases {
        let mut node = Node::new(
            funded(&[(1, FUNDS)]),
            MemoryStorage::new(),
            consensus_rules,
            NOW,
        );
        node.drain_actions();
        let peer = pool_peer(&mut node, 1);
        let header = BlockHeader {
            parent_hash: node.tip().hash,
            ..header
        };
        let block = RelayedBlock {
            header,
            seal: Box::new(seal(&header)),
            tx_ids: vec![repeated_id, repeated_id],
        };
        let actions = announce(&mut node, peer, &block);
        assert_eq!(disconnects(&actions), vec![(peer, reason)]);
        assert!(node.pending().is_empty());
    }
}

#[test]
fn blocks_breaking_a_rule_on_their_transactions_are_invalid_without_penalty() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let first = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &first);

    // The header's gas is above the block gas limit.
    let mut over_limit = block_on(node.tip().hash, &[&first], 1);
    over_limit.header.gas = node.config().block_gas_limit + 1;
    let over_limit = resealed(over_limit);
    assert!(announce(&mut node, peer, &over_limit).is_empty());
    assert_eq!(node.metrics().invalid_blocks, 1);

    // A transaction whose price is below the block's base price.
    let free = below_base_price(2, 3);
    deliver(&mut node, peer, &free);
    let block = block_on(node.tip().hash, &[&free], 3);
    assert!(announce(&mut node, peer, &block).is_empty());
    assert_eq!(node.metrics().invalid_blocks, 2);
    assert_eq!(node.tip().height, Height::GENESIS);

    // A child of a block that failed stateless validation is invalid too, without a header
    // request: the parent is not unknown, it is known to be invalid.
    let child = block_on(block.hash(), &[], 9);
    assert!(announce(&mut node, peer, &child).is_empty());
    assert_eq!(node.metrics().invalid_blocks, 3);

    // A rule that fails only once the missing transaction arrives: its price is below the
    // block's base price.
    let late_free = below_base_price(3, 2);
    let late = block_on(node.tip().hash, &[&late_free], 4);
    announce(&mut node, peer, &late);
    assert!(node.pending().contains(late.hash()));
    node.handle_message(peer, txs_reply(&[&late_free]), NOW);
    assert!(node.pending().is_empty());
    assert_eq!(node.metrics().invalid_blocks, 4);
    assert_eq!(node.num_peers(), 1);
    assert_eq!(node.metrics().state_invalid_blocks, 0);
    // The transaction itself is fine: it went to the pool.
    assert!(node.pool().contains(late_free.tx_hash()));
}

#[test]
fn the_gas_rule_is_a_state_rule_and_a_block_failing_it_is_marked_invalid() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let tx = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &tx);
    // The header's gas is not the sum of its transactions' gas in the state they execute
    // against. Stateless validation cannot tell: the block is stored, and fails when applied.
    let wrong_gas = block_with_gas(genesis, &[&tx], 1, gas() + 1);
    let actions = announce(&mut node, peer, &wrong_gas);
    assert!(disconnects(&actions).is_empty() && bans(&actions).is_empty());
    assert_eq!(node.metrics().invalid_blocks, 0);
    assert_eq!(node.metrics().state_invalid_blocks, 1);
    assert_eq!(
        node.storage().header(wrong_gas.hash()).unwrap().status,
        BlockStatus::StateInvalid
    );
    assert_eq!(node.tip().hash, genesis);
    assert_eq!(node.storage().num_block_undos(), 0);

    // The gas of a transfer depends on whether it creates the recipient's record: the same
    // transfer to a new address needs the higher gas in the header.
    let to_new = transaction(2, 0, 2, 9, 100);
    deliver(&mut node, peer, &to_new);
    let as_if_existing = block_on(genesis, &[&to_new], 2);
    announce(&mut node, peer, &as_if_existing);
    assert_eq!(node.metrics().state_invalid_blocks, 2);
    let exact = block_with_gas(genesis, &[&to_new], 3, gas_creating());
    announce(&mut node, peer, &exact);
    assert_eq!(node.tip().hash, exact.hash());
    assert_eq!(balance(&node, 9), 100);
    assert_eq!(node.storage().num_block_undos(), 1);
}

#[test]
fn a_block_may_hold_two_transactions_of_one_account() {
    // One transaction per account is a rule of the pool, not of a block.
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let (first, second) = (transaction(1, 0, 2, 2, 100), transaction(1, 1, 2, 2, 100));
    deliver(&mut node, peer, &first);
    // The pool refuses the second while the first is live: its nonce is ahead.
    let block = block_on(node.tip().hash, &[&first, &second], 1);
    announce(&mut node, peer, &block);
    assert!(node.pending().contains(block.hash()));
    node.handle_message(peer, txs_reply(&[&second]), NOW);
    assert!(disconnects(&node.drain_actions()).is_empty());
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(nonce(&node, 1), 2);
    assert_eq!(balance(&node, 2), FUNDS + 200);
    assert_eq!(node.metrics().invalid_blocks, 0);
    assert!(node.pool().is_empty());
}

#[test]
fn an_announced_block_with_an_unknown_parent_starts_a_header_request() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let orphan = block_on(BlockHash::from([9; 32]), &[], 1);
    let actions = announce(&mut node, peer, &orphan);
    assert_eq!(
        messages_to(&actions, peer),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![node.tip().hash],
            stop_hash: None
        })]
    );
    assert!(node.pending().is_empty());
}

#[test]
fn a_peer_that_never_answers_a_header_request_is_dropped_and_mining_resumes() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS)])));
    let timeout = node.config().request_timeout_secs;
    node.tick(NOW);
    node.drain_actions();
    assert!(node.template().is_some());

    // A handshake claiming more work than we have starts a header sync, and mining stops.
    let actions = connect_with_work(&mut node, 1, true, Work(u128::MAX));
    assert_eq!(templates(&actions), vec![None]);
    assert!(!node.is_synced());

    // The peer says nothing. Until the request times out, the node waits for it.
    node.tick(NOW + timeout - 1);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert!(!node.is_synced());
    assert_eq!(node.num_peers(), 1);

    node.tick(NOW + timeout);
    let actions = node.drain_actions();
    assert_eq!(
        disconnects(&actions),
        vec![(PeerId(1), DisconnectReason::SyncRequestTimedOut)]
    );
    assert_eq!(node.num_peers(), 0);
    assert!(node.is_synced());
    // Exactly one template is handed to the miner again.
    assert_eq!(
        templates(&actions)
            .iter()
            .map(Option::is_some)
            .collect::<Vec<_>>(),
        vec![true]
    );
}

#[test]
fn a_silent_peer_after_a_block_with_an_unknown_parent_is_dropped_and_mining_resumes() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS)])));
    let timeout = node.config().request_timeout_secs;
    let peer = pool_peer(&mut node, 1);
    node.tick(NOW);
    node.drain_actions();
    assert!(node.template().is_some());

    // The parent is unknown, so no proof of work was checked: any peer can send this.
    let orphan = block_on(BlockHash::from([9; 32]), &[], 1);
    let actions = announce(&mut node, peer, &orphan);
    assert_eq!(
        messages_to(&actions, peer),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![node.tip().hash],
            stop_hash: None
        })]
    );
    assert!(!node.is_synced());

    node.tick(NOW + timeout - 1);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    node.tick(NOW + timeout);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(peer, DisconnectReason::SyncRequestTimedOut)]
    );
    assert!(node.is_synced());
    assert!(node.template().is_some());
}

#[test]
fn a_peer_that_answers_headers_but_never_the_id_lists_is_dropped() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)])));
    let timeout = node.config().request_timeout_secs;
    let genesis = node.tip().hash;
    let (blocks, _, _) = three_blocks(genesis);
    let headers: Vec<SealedHeader> = blocks.iter().map(|block| sealed(block.header)).collect();
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    connect_with_work(&mut node, 1, true, Work(4));
    let source = PeerId(1);

    // The headers come two seconds later, in time: a full page, so the node asks for the next
    // one and for the ID lists of this one. The next page comes at once, and is empty.
    let headers_at = NOW + 2;
    node.handle_message(source, Message::Headers(headers), headers_at);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::GetHeaders(GetHeaders {
                locator: vec![hashes[2], genesis],
                stop_hash: None
            }),
            Message::GetBlockTxIds(hashes),
        ]
    );
    node.handle_message(source, Message::Headers(vec![]), headers_at);
    assert_eq!(node.drain_actions(), vec![]);

    // The deadline of the first header request passes: it was answered, so nothing happens.
    // The ID lists have their own deadline, counted from their request.
    node.tick(NOW + timeout);
    node.tick(headers_at + timeout - 1);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.num_peers(), 1);
    assert!(!node.is_synced());

    node.tick(headers_at + timeout);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(source, DisconnectReason::SyncRequestTimedOut)]
    );
    assert!(node.is_synced());
    assert!(node.template().is_some());
}

#[test]
fn silent_peers_are_dropped_in_the_order_of_their_ids_and_a_peer_that_owes_nothing_is_kept() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS)])));
    let timeout = node.config().request_timeout_secs;
    connect_with_work(&mut node, 3, true, Work(4));
    connect_with_work(&mut node, 1, true, Work(4));
    // Peer 2 claims no more work than ours, so nothing was asked of it.
    pool_peer(&mut node, 2);

    node.tick(NOW + timeout);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![
            (PeerId(1), DisconnectReason::SyncRequestTimedOut),
            (PeerId(3), DisconnectReason::SyncRequestTimedOut)
        ]
    );
    assert_eq!(node.num_peers(), 1);
    assert!(node.is_synced());
}

#[test]
fn a_pending_block_is_forgotten_and_its_held_transactions_released() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    // One transaction that the pool refuses (a hole), one that never arrives.
    let (unplaceable, missing) = (transaction(1, 3, 2, 2, 100), transaction(2, 0, 2, 2, 100));
    let block = block_on(node.tip().hash, &[&unplaceable, &missing], 1);
    announce(&mut node, peer, &block);
    node.handle_message(peer, txs_reply(&[&unplaceable]), NOW);
    node.drain_actions();
    assert!(
        node.pending().holds(unplaceable.tx_hash()),
        "held for the pending block"
    );
    assert!(
        !node.storage().has_tx(unplaceable.tx_hash()),
        "in memory only"
    );
    assert_eq!(node.metrics().held_bytes, size_bytes(&unplaceable) as u64);
    assert!(node.pending().contains(block.hash()));

    let forget = node.config().pending_forget_intervals * node.config().block_interval_secs;
    node.tick(NOW + forget);
    assert!(node.pending().contains(block.hash()));
    node.tick(NOW + forget + 1);
    assert!(node.pending().is_empty());
    assert!(!node.pending().holds(unplaceable.tx_hash()));
    assert_eq!(node.metrics().held_bytes, 0);
    assert!(!node.storage().has_tx(unplaceable.tx_hash()));
    // The block is handled as new if it comes back.
    announce(&mut node, peer, &block);
    assert!(node.pending().contains(block.hash()));
}

#[test]
fn a_header_sync_paused_behind_blocks_the_peer_announced_resumes_and_then_times_out() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS)])));
    let config = node.config().clone();
    node.tick(NOW);
    node.drain_actions();
    let genesis = node.tip().hash;
    connect_with_work(&mut node, 1, true, Work(u128::MAX));
    let peer = PeerId(1);

    // The peer announces as many blocks as its header backlog may hold and withholds a
    // transaction of the first, so all of them are pending.
    let withheld = transaction(1, 0, 2, 2, 100);
    let mut blocks = vec![block_on(genesis, &[&withheld], 1)];
    for nonce in 2..=config.max_pending_headers_per_peer as u64 {
        let parent = blocks.last().expect("one block above").hash();
        blocks.push(block_on(parent, &[], nonce));
    }
    for block in &blocks {
        announce(&mut node, peer, block);
    }
    // It answers the header request with a full page of headers the node already holds.
    // Nothing is queued and the backlog is at its cap, so the header sync is paused with no
    // request in flight.
    let page: Vec<SealedHeader> = blocks[..config.max_headers_per_reply]
        .iter()
        .map(|block| sealed(block.header))
        .collect();
    let last_of_page = blocks[config.max_headers_per_reply - 1].hash();
    node.handle_message(peer, Message::Headers(page), NOW);
    assert_eq!(messages_to(&node.drain_actions(), peer), vec![]);
    assert!(node.peer(peer).unwrap().headers_paused);
    assert!(!node.is_synced());

    // The peer says nothing more. Its pending blocks are forgotten, the backlog is empty, and
    // the header sync resumes from the last header it sent.
    let forgotten_at = NOW + config.pending_forget_intervals * config.block_interval_secs + 1;
    node.tick(forgotten_at);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(
        messages_to(&actions, peer),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![last_of_page, genesis],
            stop_hash: None
        })]
    );
    assert!(!node.peer(peer).unwrap().headers_paused);

    // That request has a deadline like any other: the silent peer is dropped and the node
    // mines again.
    node.tick(forgotten_at + config.request_timeout_secs);
    let actions = node.drain_actions();
    assert_eq!(
        disconnects(&actions),
        vec![(peer, DisconnectReason::SyncRequestTimedOut)]
    );
    assert!(node.is_synced());
    assert_eq!(
        templates(&actions)
            .iter()
            .map(Option::is_some)
            .collect::<Vec<_>>(),
        vec![true]
    );
}

// -------------------------------------------------------------------------------------------
// Fork choice and state validation (design §4.5 step 10, §4.6, §5.4)
// -------------------------------------------------------------------------------------------

#[test]
fn a_competing_block_is_stored_unvalidated_and_adopted_when_its_branch_is_heavier() {
    let mut node = new_node();
    let (first, second, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    let genesis = node.tip().hash;
    let tx = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, first, &tx);
    let block_a = block_on(genesis, &[&tx], 1);
    announce(&mut node, first, &block_a);
    assert_eq!(node.tip().hash, block_a.hash());
    assert_eq!(
        (
            node.metrics().blocks_connected,
            node.metrics().txs_connected
        ),
        (1, 1)
    );

    // A competitor at the same height spends the same nonce differently.
    let rival_tx = transaction(1, 0, 2, 3, 500);
    let rival = block_on(genesis, &[&rival_tx], 2);
    announce(&mut node, second, &rival);
    node.handle_message(second, txs_reply(&[&rival_tx]), NOW);
    let actions = node.drain_actions();
    // Stored, not forwarded, and its state not looked at: the tip and the state stay.
    assert!(node.chain().contains(rival.hash()));
    assert!(messages_to(&actions, first).is_empty());
    assert!(messages_to(&actions, observer).is_empty());
    assert_eq!(node.tip().hash, block_a.hash());
    assert_eq!(balance(&node, 3), FUNDS);
    assert!(
        node.storage().has_tx(rival_tx.tx_hash()),
        "kept with its block"
    );
    assert!(
        !node.pool().contains(rival_tx.tx_hash()),
        "expired on our chain"
    );

    // A block on the competitor makes its branch heavier: revert, apply, validate.
    let child = block_on(rival.hash(), &[], 3);
    let actions = announce(&mut node, second, &child);
    assert_eq!(node.tip().hash, child.hash());
    assert_eq!(tip_changes(&actions).len(), 1);
    assert_eq!(node.metrics().reorgs, 1);
    // Our block and its transaction left the chain; the competitor, with its transaction,
    // and its empty child joined.
    assert_eq!(
        (
            node.metrics().blocks_disconnected,
            node.metrics().txs_disconnected
        ),
        (1, 1)
    );
    assert_eq!(
        (
            node.metrics().blocks_connected,
            node.metrics().txs_connected
        ),
        (3, 2)
    );
    assert_eq!(balance(&node, 1), FUNDS - 500 - 3 * gas());
    assert_eq!(balance(&node, 2), FUNDS, "the reverted payment is gone");
    assert_eq!(balance(&node, 3), FUNDS + 500);
    assert_eq!(balance(&node, PRODUCER), 2 * REWARD + 2 * gas());
    // The competitor, never forwarded, now goes to every peer that lacks it; the child was
    // forwarded to pool peers on arrival and reaches the observer after the switch.
    assert_eq!(
        messages_to(&actions, first),
        vec![
            Message::BlockAnnounce(child.clone()),
            Message::BlockAnnounce(rival.clone())
        ]
    );
    assert_eq!(
        messages_to(&actions, observer),
        vec![Message::BlockAnnounce(rival), Message::BlockAnnounce(child)]
    );
    // The reverted block's transaction is expired on the new chain: not in the pool, but
    // kept with its block, so a switch back needs nothing.
    assert!(node.pool().is_empty());
    assert!(node.storage().has_tx(tx.tx_hash()));
}

#[test]
fn a_fork_that_fails_state_validation_is_abandoned_for_the_old_chain() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let tx = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &tx);
    let block_a = block_on(genesis, &[&tx], 1);
    let block_b = block_on(block_a.hash(), &[], 2);
    announce(&mut node, peer, &block_a);
    announce(&mut node, peer, &block_b);
    let state_before = (
        balance(&node, 1),
        balance(&node, 2),
        balance(&node, PRODUCER),
    );

    // A side branch of three blocks whose second holds a transaction with a wrong nonce.
    let bad = transaction(3, 7, 2, 2, 100);
    let side_a = block_on(genesis, &[], 11);
    let side_b = block_on(side_a.hash(), &[&bad], 12);
    let side_c = block_on(side_b.hash(), &[], 13);
    announce(&mut node, peer, &side_a);
    announce(&mut node, peer, &side_b);
    node.handle_message(peer, txs_reply(&[&bad]), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, block_b.hash(), "a tie stays");
    assert!(!node.chain().is_invalid(side_b.hash()), "not validated yet");

    let actions = announce(&mut node, peer, &side_c);
    // Reverted to genesis, applied the first side block, failed on the second, came back.
    assert_eq!(node.tip().hash, block_b.hash());
    assert_eq!(
        (
            balance(&node, 1),
            balance(&node, 2),
            balance(&node, PRODUCER)
        ),
        state_before
    );
    assert!(node.chain().is_invalid(side_b.hash()));
    assert!(node.chain().is_invalid(side_c.hash()));
    assert!(!node.chain().is_invalid(side_a.hash()));
    assert_eq!(node.metrics().state_invalid_blocks, 1);
    assert_eq!(node.metrics().reorgs, 0);
    assert!(disconnects(&actions).is_empty() && bans(&actions).is_empty());
    assert!(node.chain().is_on_main_chain(block_a.hash()));
    assert!(
        node.pool().is_empty(),
        "the old chain's transaction is included again"
    );

    // The invalid branch is never tried again: a fourth block on it is refused.
    let side_d = block_on(side_c.hash(), &[], 14);
    assert!(announce(&mut node, peer, &side_d).is_empty());
    assert_eq!(node.tip().hash, block_b.hash());
}

#[test]
fn a_failed_switch_returns_to_the_first_seen_block_when_the_rest_of_the_branch_ties_with_it() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let first_seen = block_on(genesis, &[], 1);
    announce(&mut node, peer, &first_seen);
    let competitor = block_on(genesis, &[], 11);
    announce(&mut node, peer, &competitor);
    assert_eq!(node.tip().hash, first_seen.hash(), "a tie stays");

    // A block on the competitor gives its branch more work, so the node switches: it applies
    // the competitor, and the block on it fails (a nonce the account does not have).
    let bad = transaction(1, 9, 2, 2, 100);
    let invalid = block_on(competitor.hash(), &[&bad], 12);
    announce(&mut node, peer, &invalid);
    node.handle_message(peer, txs_reply(&[&bad]), NOW);
    node.drain_actions();
    assert!(node.chain().is_invalid(invalid.hash()));
    assert!(!node.chain().is_invalid(competitor.hash()));
    // What is left of the branch ties with the block the node stood on: it goes back to it,
    // since only strictly more work moves it.
    assert_eq!(node.tip().hash, first_seen.hash());
    assert!(node.chain().is_on_main_chain(first_seen.hash()));
    assert!(!node.chain().is_on_main_chain(competitor.hash()));
    assert_eq!(node.metrics().state_invalid_blocks, 1);
    assert_eq!(node.metrics().reorgs, 0);
}

#[test]
fn fork_choice_searches_the_stored_blocks_only_in_the_first_fork_choice_after_a_start() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    // Extensions of the tip, a block that ties with it, and a branch that becomes heavier:
    // each time, the block just stored is the only one that can beat the tip.
    let first = block_on(genesis, &[], 1);
    let second = block_on(first.hash(), &[], 2);
    let tie = block_on(first.hash(), &[], 3);
    let heavier = block_on(tie.hash(), &[], 4);
    for (block, tip_after) in [
        (&first, first.hash()),
        (&second, second.hash()),
        (&tie, second.hash()),
        (&heavier, heavier.hash()),
    ] {
        announce(&mut node, peer, block);
        assert_eq!(node.tip().hash, tip_after);
    }
    assert_eq!(node.metrics().reorgs, 1);
    // The one search is the first fork choice after the start.
    assert_eq!(node.metrics().stored_block_scans, 1);

    // A branch from genesis that ties with the chain at three blocks, then a fourth block
    // that fails state validation (a nonce its account does not have). The switch fails
    // part of the way and the node is back where it stood, with no search: nothing stored
    // had more work than the block it stood on, and a tie goes to that block.
    let side_a = block_on(genesis, &[], 11);
    let side_b = block_on(side_a.hash(), &[], 12);
    let side_c = block_on(side_b.hash(), &[], 13);
    let bad = transaction(1, 9, 2, 2, 100);
    let invalid = block_on(side_c.hash(), &[&bad], 14);
    for block in [&side_a, &side_b, &side_c, &invalid] {
        announce(&mut node, peer, block);
    }
    node.handle_message(peer, txs_reply(&[&bad]), NOW);
    node.drain_actions();
    assert!(node.chain().is_invalid(invalid.hash()));
    assert_eq!(node.tip().hash, heavier.hash());
    assert_eq!(node.metrics().state_invalid_blocks, 1);
    assert_eq!(node.metrics().stored_block_scans, 1);

    // After a restart the tip is not known to be the best stored block: a stop between
    // storing a block and connecting it would have left a better one behind. So the first
    // fork choice searches, and here it searches again when the switch it starts fails.
    let mut node: TestNode = Node::new(node.config().clone(), node.into_storage(), rules(), NOW);
    node.drain_actions();
    let peer = pool_peer(&mut node, 1);
    let bad_again = transaction(1, 8, 2, 2, 100);
    let invalid_again = block_on(side_c.hash(), &[&bad_again], 15);
    announce(&mut node, peer, &invalid_again);
    node.handle_message(peer, txs_reply(&[&bad_again]), NOW);
    node.drain_actions();
    assert!(node.chain().is_invalid(invalid_again.hash()));
    assert_eq!(node.tip().hash, heavier.hash());
    assert_eq!(node.metrics().stored_block_scans, 2);

    // From then on the tip is known to be the best, and nothing searches.
    let next = block_on(heavier.hash(), &[], 5);
    let after = block_on(next.hash(), &[], 6);
    announce(&mut node, peer, &next);
    announce(&mut node, peer, &after);
    assert_eq!(node.tip().hash, after.hash());
    assert_eq!(node.metrics().stored_block_scans, 2);
}

#[test]
fn a_valid_block_reaches_pool_peers_even_if_an_invalid_one_was_first_at_its_height() {
    let mut node = new_node();
    let (first, second, observer) = (
        pool_peer(&mut node, 1),
        pool_peer(&mut node, 2),
        plain_peer(&mut node, 3),
    );
    let bad = transaction(1, 9, 2, 2, 100);
    let invalid = block_on(node.tip().hash, &[&bad], 1);
    let actions = announce(&mut node, first, &invalid);
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::BlockAnnounce(invalid.clone())],
        "first at its height: forwarded before validation"
    );
    node.handle_message(first, txs_reply(&[&bad]), NOW);
    node.drain_actions();
    assert!(node.chain().is_invalid(invalid.hash()));

    // The valid competitor was not first at its height, so it was not forwarded on arrival;
    // once it joins the chain it goes to every peer.
    let valid = block_on(node.tip().hash, &[], 2);
    let actions = announce(&mut node, second, &valid);
    assert_eq!(node.tip().hash, valid.hash());
    assert_eq!(
        messages_to(&actions, first),
        vec![Message::BlockAnnounce(valid.clone())]
    );
    assert_eq!(
        messages_to(&actions, observer),
        vec![Message::BlockAnnounce(valid)]
    );
}

#[test]
fn after_a_restart_a_competitor_of_a_block_on_the_chain_is_not_forwarded() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let on_chain = block_on(genesis, &[], 1);
    announce(&mut node, peer, &on_chain);
    assert_eq!(node.tip().hash, on_chain.hash());

    // The restart forgets which block arrived first at each height; the chain still has one.
    let mut node: TestNode = Node::new(node.config().clone(), node.into_storage(), rules(), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, on_chain.hash());
    let (first, second) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let competitor = block_on(genesis, &[], 2);
    let actions = announce(&mut node, first, &competitor);
    assert_eq!(node.tip().hash, on_chain.hash(), "a tie stays");
    assert_eq!(messages_to(&actions, second), vec![]);

    // A block at a height the chain has not reached is the first there: forwarded.
    let next = block_on(on_chain.hash(), &[], 3);
    let actions = announce(&mut node, first, &next);
    assert_eq!(node.tip().hash, next.hash());
    assert_eq!(
        messages_to(&actions, second),
        vec![Message::BlockAnnounce(next)]
    );
}

#[test]
fn a_competitor_of_a_block_that_arrived_by_header_sync_is_not_forwarded() {
    let mut node = new_node();
    let genesis = node.tip().hash;
    let synced = block_on(genesis, &[], 1);
    connect_with_work(&mut node, 1, true, Work(2));
    let source = PeerId(1);
    node.handle_message(source, Message::Headers(vec![sealed(synced.header)]), NOW);
    node.drain_actions();
    node.handle_message(source, tx_ids_reply(std::slice::from_ref(&synced)), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, synced.hash());

    let (second, third) = (pool_peer(&mut node, 2), pool_peer(&mut node, 3));
    let competitor = block_on(genesis, &[], 2);
    let actions = announce(&mut node, second, &competitor);
    assert_eq!(node.tip().hash, synced.hash(), "a tie stays");
    assert_eq!(messages_to(&actions, third), vec![]);
}

#[test]
fn a_pool_transaction_expires_when_a_block_uses_its_nonce() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let (ours, theirs) = (transaction(1, 0, 2, 2, 100), transaction(1, 0, 2, 3, 100));
    deliver(&mut node, peer, &ours);
    let block = block_on(node.tip().hash, &[&theirs], 1);
    announce(&mut node, peer, &block);
    node.handle_message(peer, txs_reply(&[&theirs]), NOW);
    assert_eq!(node.tip().hash, block.hash());
    assert!(node.pool().is_empty());
    assert!(
        !node.storage().has_tx(ours.tx_hash()),
        "deleted when it expired"
    );
    assert!(node.storage().pool_members().is_empty());
}

#[test]
fn after_a_reorg_returning_transactions_are_placed_again_against_the_new_state() {
    let mut node = node_with(funded(&[(1, FUNDS)]));
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let genesis = node.tip().hash;
    // Account 1 funds account 4 in block A; account 4 then spends, which is valid only there.
    let funding = transaction(1, 0, 2, 4, FUNDS / 2);
    deliver(&mut node, peer, &funding);
    let block_a = block_with_gas(genesis, &[&funding], 1, gas_creating());
    announce(&mut node, peer, &block_a);
    let spend = transaction(4, 0, 2, 1, 100);
    deliver(&mut node, peer, &spend);
    assert!(node.pool().contains(spend.tx_hash()));
    let next = transaction(1, 1, 2, 4, 1);
    deliver(&mut node, peer, &next);
    assert!(node.pool().contains(next.tx_hash()));

    // A heavier empty branch replaces block A.
    let side_a = block_on(genesis, &[], 11);
    let side_b = block_on(side_a.hash(), &[], 12);
    announce(&mut node, peer, &side_a);
    let actions = announce(&mut node, peer, &side_b);
    assert_eq!(node.tip().hash, side_b.hash());
    assert_eq!(balance(&node, 4), 0);
    // The funding transaction is live again and returns to the pool, without a second
    // announcement; its successor is ahead of the account's nonce again and is dropped, as is
    // the spend, which has no funds.
    assert_eq!(node.pool().of_sender(address(1)), Some(funding.tx_hash()));
    assert!(!node.waiting().contains(next.tx_hash()));
    assert!(!node.storage().has_tx(next.tx_hash()));
    assert!(!node.pool().contains(spend.tx_hash()));
    assert!(!node.waiting().contains(spend.tx_hash()));
    assert!(!node.storage().has_tx(spend.tx_hash()));
    assert!(
        !messages_to(&actions, other).contains(&Message::TxAnnounce(vec![funding.tx_hash()])),
        "propagation is one-shot"
    );
}

#[test]
fn a_transaction_held_with_a_reverted_block_enters_the_pool_when_it_is_announced_again() {
    let mut node = node_with(funded(&[(1, FUNDS), (2, FUNDS)]));
    let (peer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let genesis = node.tip().hash;
    // Two transactions of account 1, in two blocks.
    let first = transaction(1, 0, 2, 2, 100);
    let second = transaction(1, 1, 2, 2, 100);
    deliver(&mut node, peer, &first);
    let block_a = block_on(genesis, &[&first], 1);
    announce(&mut node, peer, &block_a);
    deliver(&mut node, peer, &second);
    let block_b = block_on(block_a.hash(), &[&second], 2);
    announce(&mut node, peer, &block_b);
    assert_eq!(node.tip().hash, block_b.hash());
    let num_verified = node.metrics().signatures_verified;

    // A heavier empty branch replaces both blocks. The first transaction returns to the pool.
    // The second is ahead of the account's nonce and is not placed; its data stays with the
    // reverted block.
    let mut tip = genesis;
    for block_nonce in 11..=13 {
        let block = block_on(tip, &[], block_nonce);
        announce(&mut node, peer, &block);
        tip = block.hash();
    }
    assert_eq!(node.tip().hash, tip);
    assert_eq!(node.pool().of_sender(address(1)), Some(first.tx_hash()));
    assert!(node.storage().has_tx(second.tx_hash()));

    // Announced now, it is still a nonce ahead: nothing is fetched, placed or sent.
    node.handle_message(other, Message::TxAnnounce(vec![second.tx_hash()]), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.pool().of_sender(address(1)), Some(first.tx_hash()));

    // The new chain includes the first transaction, so the second is the account's next one.
    let including_first = block_on(tip, &[&first], 14);
    announce(&mut node, peer, &including_first);
    assert_eq!(node.tip().hash, including_first.hash());
    assert_eq!(nonce(&node, 1), 1);
    assert!(node.pool().is_empty());

    // A peer announces it again. The node holds its data and verified it already, so it
    // goes to the pool without a fetch or a second verification, and on to a pool peer that
    // has not heard of it. The first peer delivered it once, so it is not told again.
    let newcomer = pool_peer(&mut node, 3);
    node.handle_message(other, Message::TxAnnounce(vec![second.tx_hash()]), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.pool().of_sender(address(1)), Some(second.tx_hash()));
    assert_eq!(messages_to(&actions, other), vec![]);
    assert_eq!(messages_to(&actions, peer), vec![]);
    assert_eq!(
        messages_to(&actions, newcomer),
        vec![Message::TxAnnounce(vec![second.tx_hash()])]
    );
    assert_eq!(node.metrics().signatures_verified, num_verified);

    // An included transaction that is announced again stays where it is.
    node.handle_message(other, Message::TxAnnounce(vec![first.tx_hash()]), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.pool().of_sender(address(1)), Some(second.tx_hash()));
}

#[test]
fn after_a_revert_a_pool_transaction_whose_recipient_lost_its_record_is_checked_again() {
    // Account 2 can pay a transfer to an existing record, to the unit: not one that creates
    // the record. The body's price is 5 per unit of gas.
    let amount = 100;
    let to_nine = transaction(2, 0, 2, 9, amount);
    let covers_existing = amount + gas() * *to_nine.body.price;
    assert!(covers_existing < amount + gas_creating() * *to_nine.body.price);
    let mut node = node_with(funded(&[(1, FUNDS), (2, covers_existing)]));
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;

    // Account 9 has no record: the transaction's gas is more than account 2 can pay.
    deliver(&mut node, peer, &to_nine);
    assert!(!node.pool().contains(to_nine.tx_hash()));

    // Block A creates account 9, and the transaction is admitted at the lower gas.
    let creating = transaction(1, 0, 2, 9, 1);
    deliver(&mut node, peer, &creating);
    let block_a = block_with_gas(genesis, &[&creating], 1, gas_creating());
    announce(&mut node, peer, &block_a);
    assert_eq!(node.tip().hash, block_a.hash());
    deliver(&mut node, peer, &to_nine);
    assert_eq!(
        node.pool().get(to_nine.tx_hash()).map(|entry| entry.gas),
        Some(one_transfer_gas())
    );

    // A heavier empty branch replaces block A: account 9's record is gone, the gas of the
    // transaction is up again, and account 2, which the reorg did not touch, cannot pay it.
    let side_a = block_on(genesis, &[], 11);
    let side_b = block_on(side_a.hash(), &[], 12);
    announce(&mut node, peer, &side_a);
    announce(&mut node, peer, &side_b);
    assert_eq!(node.tip().hash, side_b.hash());
    assert_eq!(node.account(address(9)), AccountRecord::default());
    assert!(!node.pool().contains(to_nine.tx_hash()));
    assert!(!node.storage().has_tx(to_nine.tx_hash()));
    // The transaction of the reverted block is live again.
    assert_eq!(node.pool().of_sender(address(1)), Some(creating.tx_hash()));
    assert_eq!(
        node.storage().num_block_undos(),
        2,
        "one per block of the current chain; block A's is gone"
    );
}

// -------------------------------------------------------------------------------------------
// Header sync (design §3) and serving
// -------------------------------------------------------------------------------------------

/// Three blocks on genesis: the first and the third hold one transaction each.
pub(super) fn three_blocks(genesis: BlockHash) -> (Vec<RelayedBlock>, Transaction, Transaction) {
    let (first_tx, third_tx) = (transaction(1, 0, 2, 2, 100), transaction(2, 0, 2, 3, 50));
    let first = block_on(genesis, &[&first_tx], 1);
    let second = block_on(first.hash(), &[], 2);
    let third = block_on(second.hash(), &[&third_tx], 3);
    (vec![first, second, third], first_tx, third_tx)
}

pub(super) fn tx_ids_reply(blocks: &[RelayedBlock]) -> Message {
    Message::BlockTxIds(BlockTxIdsReply {
        blocks: blocks
            .iter()
            .map(|block| BlockTxIds {
                block_hash: block.hash(),
                tx_ids: block.tx_ids.clone(),
            })
            .collect(),
        not_found: vec![],
    })
}

#[test]
fn a_new_node_syncs_headers_then_id_lists_then_transactions() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)])));
    let bystander = pool_peer(&mut node, 2);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let headers: Vec<SealedHeader> = blocks.iter().map(|block| sealed(block.header)).collect();
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();

    // A peer with more work: ask for its headers, and stop mining.
    let actions = connect_with_work(&mut node, 1, true, Work(4));
    let source = PeerId(1);
    assert_eq!(
        messages_to(&actions, source)[1..],
        [Message::GetHeaders(GetHeaders {
            locator: vec![genesis],
            stop_hash: None
        })]
    );
    assert_eq!(templates(&actions), vec![None]);
    assert!(!node.is_synced());

    // A full page (three headers): the next page is asked for, and the ID lists of this one.
    node.handle_message(source, Message::Headers(headers), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::GetHeaders(GetHeaders {
                locator: vec![hashes[2], genesis],
                stop_hash: None
            }),
            Message::GetBlockTxIds(hashes.clone()),
        ]
    );
    node.handle_message(source, Message::Headers(vec![]), NOW);
    assert!(node.drain_actions().is_empty());

    // The ID lists: every block is pending, and the transactions are asked for block by block,
    // in chain order, in one request while they fit in one.
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetTxs(vec![
            first_tx.tx_hash(),
            third_tx.tx_hash()
        ])]
    );
    assert_eq!(node.pending().len(), 3);

    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    assert_eq!(
        node.tip().hash,
        hashes[1],
        "the second block needed nothing"
    );
    assert!(!node.is_synced());
    node.handle_message(source, txs_reply(&[&third_tx]), NOW);
    let actions = node.drain_actions();
    assert_eq!(node.tip().hash, hashes[2]);
    assert!(node.is_synced());
    assert_eq!(balance(&node, 3), FUNDS + 50);
    assert_eq!(balance(&node, PRODUCER), 3 * REWARD + 4 * gas());
    // Historical blocks are not announced one by one: only the tip, once caught up.
    assert_eq!(
        messages_to(&actions, bystander),
        vec![Message::BlockAnnounce(blocks[2].clone())]
    );
    // Mining resumes on the synced tip.
    let last = templates(&actions).pop().unwrap().unwrap();
    assert_eq!(last.header.parent_hash, hashes[2]);
}

#[test]
fn a_peer_that_claimed_more_work_than_its_headers_hold_is_disconnected() {
    let mut node = new_node();
    let genesis = node.tip().hash;
    let block = block_on(genesis, &[], 1);
    connect_with_work(&mut node, 1, true, Work(10));
    let source = PeerId(1);
    // A short page ends the header sync: the chain it showed has work 2, not 10.
    node.handle_message(source, Message::Headers(vec![sealed(block.header)]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            source,
            DisconnectReason::WorkClaimUnmet {
                claimed: Work(10),
                best: Work(2)
            }
        )]
    );
    assert_eq!(node.tip().hash, genesis);
}

#[test]
fn synced_headers_are_checked_for_their_target_before_anything_is_fetched() {
    let mut node = new_node();
    connect_with_work(&mut node, 1, true, Work(4));
    let mut block = block_on(node.tip().hash, &[], 1);
    block.header.difficulty_target = Target(5);
    node.handle_message(PeerId(1), Message::Headers(vec![sealed(block.header)]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(1), DisconnectReason::WrongTarget)]
    );
}

#[test]
fn synced_headers_are_checked_for_their_base_price_before_anything_is_fetched() {
    let mut node = new_node();
    // The peer claims exactly the work of the one block it then shows.
    connect_with_work(&mut node, 1, true, Work(2));
    let mut block = block_on(node.tip().hash, &[], 1);
    block.header.base_price += 1;
    node.handle_message(PeerId(1), Message::Headers(vec![sealed(block.header)]), NOW);
    let actions = node.drain_actions();
    assert_eq!(
        disconnects(&actions),
        vec![(PeerId(1), DisconnectReason::WrongBasePrice)]
    );
    // The ID list of a block whose header fails is never asked for.
    assert_eq!(messages_to(&actions, PeerId(1)), vec![]);
}

#[test]
fn synced_headers_are_checked_for_a_timestamp_after_their_parents() {
    // One second after the parent passes; the parent's own second does not.
    for (salt, expected) in [
        (6, vec![]),
        (
            5,
            vec![(PeerId(1), DisconnectReason::TimestampNotAfterParent)],
        ),
    ] {
        let mut node = new_node();
        connect_with_work(&mut node, 1, true, Work(3));
        let first = block_on(node.tip().hash, &[], 5);
        let second = block_on(first.hash(), &[], salt);
        let headers = vec![sealed(first.header), sealed(second.header)];
        node.handle_message(PeerId(1), Message::Headers(headers), NOW);
        assert_eq!(disconnects(&node.drain_actions()), expected);
    }
}

#[test]
fn a_block_stamped_too_far_ahead_is_dropped_unpenalized_and_accepted_later() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let max_future = node.config().max_future_timestamp_secs;

    // One second past the bound: nothing is kept of the block and nobody pays for it.
    let block = block_on(genesis, &[], max_future + 1);
    let actions = announce(&mut node, peer, &block);
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(bans(&actions), vec![]);
    assert!(node.pending().is_empty());
    assert_eq!(node.tip().hash, genesis);

    // The same block a second later is at the bound, and is taken.
    node.handle_message(peer, Message::BlockAnnounce(block.clone()), NOW + 1);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.tip().hash, block.hash());
}

#[test]
fn a_block_stamped_too_far_ahead_is_still_held_to_the_commitment_rule() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let max_future = node.config().max_future_timestamp_secs;
    let mut block = block_on(node.tip().hash, &[], max_future + 1);
    block.tx_ids = vec![TxHash::from([7; 32])];
    let actions = announce(&mut node, peer, &block);
    assert_eq!(
        disconnects(&actions),
        vec![(peer, DisconnectReason::CommitmentMismatch)]
    );
}

#[test]
fn a_sync_stops_unpenalized_at_a_header_stamped_too_far_ahead() {
    let mut node = new_node();
    // The peer claims the work of both blocks; the node takes one of them for now.
    connect_with_work(&mut node, 1, true, Work(3));
    let max_future = node.config().max_future_timestamp_secs;
    let first = block_on(node.tip().hash, &[], 1);
    let too_new = block_on(first.hash(), &[], max_future + 1);
    let headers = vec![sealed(first.header), sealed(too_new.header)];
    node.handle_message(PeerId(1), Message::Headers(headers), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    let sent = messages_to(&actions, PeerId(1));
    assert!(sent.contains(&Message::GetBlockTxIds(vec![first.hash()])));
    assert!(!sent.iter().any(|message| matches!(
        message,
        Message::GetBlockTxIds(hashes) if hashes.contains(&too_new.hash())
    )));
}

#[test]
fn a_template_on_a_tip_stamped_ahead_of_the_clock_is_stamped_after_the_tip() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS)])));
    let peer = pool_peer(&mut node, 1);
    let max_future = node.config().max_future_timestamp_secs;
    // A tip as far ahead of this node's clock as the bound allows.
    let tip = block_on(node.tip().hash, &[], max_future);
    let actions = announce(&mut node, peer, &tip);
    assert_eq!(node.tip().hash, tip.hash());
    // A block on it would be stamped past the bound: none is built yet.
    assert_eq!(templates(&actions).last(), Some(&None));

    let stamped = |node: &mut TestNode, now: u64| {
        node.tick(now);
        let template = templates(&node.drain_actions()).pop().flatten();
        template.map(|template| template.header.timestamp)
    };
    // Until the clock passes the tip the block is stamped a second after the tip; from then on
    // it carries the clock.
    assert_eq!(stamped(&mut node, NOW + 1), Some(NOW + max_future + 1));
    assert_eq!(
        stamped(&mut node, NOW + max_future),
        Some(NOW + max_future + 1)
    );
    assert_eq!(
        stamped(&mut node, NOW + max_future + 5),
        Some(NOW + max_future + 5)
    );
}

#[test]
fn headers_that_do_not_chain_disconnect_the_peer() {
    let mut node = new_node();
    connect_with_work(&mut node, 1, true, Work(4));
    let stray = block_on(BlockHash::from([9; 32]), &[], 1);
    node.handle_message(PeerId(1), Message::Headers(vec![sealed(stray.header)]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(1), DisconnectReason::HeadersNotLinked)]
    );
}

#[test]
fn the_header_backlog_of_a_peer_is_capped_and_resumes() {
    let mut config = funded(&[(1, FUNDS)]);
    config.max_headers_per_reply = 4;
    config.max_pending_headers_per_peer = 2;
    let mut node = node_with(config);
    let genesis = node.tip().hash;
    let mut blocks = Vec::new();
    let mut parent = genesis;
    for nonce in 1..=3u64 {
        let block = block_on(parent, &[], nonce);
        parent = block.hash();
        blocks.push(block);
    }
    connect_with_work(&mut node, 1, true, Work(4));
    let source = PeerId(1);
    let headers: Vec<SealedHeader> = blocks.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(source, Message::Headers(headers), NOW);
    // Only two headers fit: their ID lists are asked for, the page is paused.
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBlockTxIds(vec![
            blocks[0].hash(),
            blocks[1].hash()
        ])]
    );
    assert!(node.peer(source).unwrap().headers_paused);
    // Once they are stored, the header sync resumes from the last accepted header.
    node.handle_message(source, tx_ids_reply(&blocks[..2]), NOW);
    assert_eq!(node.tip().hash, blocks[1].hash());
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![blocks[1].hash(), blocks[0].hash(), genesis],
            stop_hash: None
        })]
    );
    node.handle_message(
        source,
        Message::Headers(vec![sealed(blocks[2].header)]),
        NOW,
    );
    node.handle_message(source, tx_ids_reply(&blocks[2..]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert!(node.is_synced());
}

#[test]
fn a_missing_id_list_restarts_the_header_sync() {
    let mut node = new_node();
    let genesis = node.tip().hash;
    let block = block_on(genesis, &[], 1);
    connect_with_work(&mut node, 1, true, Work(2));
    let source = PeerId(1);
    node.handle_message(source, Message::Headers(vec![sealed(block.header)]), NOW);
    node.drain_actions();
    node.handle_message(
        source,
        Message::BlockTxIds(BlockTxIdsReply {
            blocks: vec![],
            not_found: vec![block.hash()],
        }),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![genesis],
            stop_hash: None
        })]
    );
}

#[test]
fn headers_id_lists_and_transactions_are_served_from_the_chain() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    for block in &blocks {
        announce(&mut node, peer, block);
    }
    node.handle_message(peer, txs_reply(&[&first_tx]), NOW);
    node.handle_message(peer, txs_reply(&[&third_tx]), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, blocks[2].hash());

    let asker = pool_peer(&mut node, 2);
    node.handle_message(
        asker,
        Message::GetHeaders(GetHeaders {
            locator: vec![blocks[0].hash(), genesis],
            stop_hash: None,
        }),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![Message::Headers(vec![
            sealed(blocks[1].header),
            sealed(blocks[2].header)
        ])]
    );
    let unknown = BlockHash::from([9; 32]);
    node.handle_message(
        asker,
        Message::GetBlockTxIds(vec![blocks[2].hash(), unknown]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![Message::BlockTxIds(BlockTxIdsReply {
            blocks: vec![BlockTxIds {
                block_hash: blocks[2].hash(),
                tx_ids: vec![third_tx.tx_hash()]
            }],
            not_found: vec![unknown]
        })]
    );
    let missing = TxHash::from([8; 32]);
    node.handle_message(
        asker,
        Message::GetTxs(vec![third_tx.tx_hash(), missing]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![Message::Txs(TxsReply {
            txs: vec![third_tx],
            not_found: vec![missing]
        })]
    );
    // A locator with nothing on our chain is another network.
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
// Block production (design §6)
// -------------------------------------------------------------------------------------------

#[test]
fn the_first_block_is_empty_and_its_reward_is_the_first_balance() {
    // An empty genesis state: nobody can pay, so block 1 holds no transaction.
    let mut node = Node::new(with_producer(config()), MemoryStorage::new(), rules(), NOW);
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    assert_eq!(template.height, Height(1));
    assert!(template.tx_ids.is_empty());
    assert_eq!(template.header.gas, 0);
    assert_eq!(template.header.reward_address, address(PRODUCER));
    assert_eq!(balance(&node, PRODUCER), 0);

    let found = node
        .own_block_found(template.header, seal(&template.header), NOW + 1)
        .unwrap();
    assert_eq!(node.tip().hash, found);
    assert_eq!(balance(&node, PRODUCER), REWARD);

    // The producer can spend its reward from the next block on: no waiting period.
    let spend = transaction(PRODUCER, 0, 2, 1, 400);
    assert_eq!(
        node.submit_transaction(spend.clone(), NOW + 2),
        SubmitOutcome::Placed(Placement::Pool)
    );
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    assert_eq!(template.tx_ids, vec![spend.tx_hash()]);
    // The genesis state is empty: the transfer creates account 1's record.
    assert_eq!(template.header.gas, one_transfer_gas_creating());
    node.own_block_found(template.header, seal(&template.header), NOW + 3)
        .unwrap();
    assert_eq!(balance(&node, 1), 400);
    assert_eq!(
        balance(&node, PRODUCER),
        REWARD - 400 - 3 * gas_creating() + REWARD + 2 * gas_creating()
    );
    assert!(node.pool().is_empty());
}

#[test]
fn a_template_takes_pool_transactions_by_price_and_an_own_block_goes_to_all_peers() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)])));
    let (pool, observer) = (pool_peer(&mut node, 1), plain_peer(&mut node, 2));
    let (low, high, free, cheaper) = (
        transaction(1, 0, 2, 9, 1),
        transaction(2, 0, 5, 9, 1),
        below_base_price(3, 9),
        transaction(2, 0, 4, 9, 2),
    );
    for tx in [&low, &high, &free, &cheaper] {
        node.submit_transaction((*tx).clone(), NOW);
    }
    node.tick(NOW + 1);
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    // Highest priority fee first; the free one's price is below the base price; the waiting one is never a
    // candidate, whatever it pays.
    assert_eq!(template.tx_ids, vec![high.tx_hash(), low.tx_hash()]);
    // Both pay account 9, which has no record: the first one in the block creates it, the
    // second one finds it. The header's gas is the selection executed in order.
    assert_eq!(
        template.header.gas,
        one_transfer_gas_creating() + one_transfer_gas()
    );
    assert_eq!(
        template.header.tx_list_commitment,
        tx_list_root(&template.tx_ids)
    );

    // A header that is not the template is refused.
    let mut other = template.header;
    other.gas += 1;
    assert_eq!(
        node.own_block_found(other, seal(&other), NOW + 1),
        Err(OwnBlockError::NotTheTemplate)
    );

    // So is the template at another time: a candidate's timestamp is fixed when it is announced.
    let later = BlockHeader {
        timestamp: NOW + 2,
        ..template.header
    };
    assert_eq!(
        node.own_block_found(later, seal(&later), NOW + 2),
        Err(OwnBlockError::NotTheTemplate)
    );

    let mined = template.header;
    let block_hash = node.own_block_found(mined, seal(&mined), NOW + 2).unwrap();
    let actions = node.drain_actions();
    let announced = Message::BlockAnnounce(relayed(mined, template.tx_ids.clone()));
    assert!(messages_to(&actions, pool).contains(&announced));
    assert!(messages_to(&actions, observer).contains(&announced));
    assert_eq!(node.tip().hash, block_hash);
    assert_eq!(balance(&node, 9), 2);
    assert_eq!(
        balance(&node, PRODUCER),
        REWARD + 5 * gas_creating() + 2 * gas()
    );
    // The next template is on the new tip. The waiting transaction's nonce was used by the
    // block, so it is gone; the free one stays in the pool, not accepting the base price.
    let next_template = templates(&actions).pop().unwrap().unwrap();
    assert_eq!(next_template.header.parent_hash, block_hash);
    assert!(next_template.tx_ids.is_empty());
    assert!(node.pool().contains(free.tx_hash()));
    assert!(node.waiting().is_empty());
}

#[test]
fn a_transaction_enters_a_template_only_once_mature() {
    let mut config = with_producer(funded(&[(1, FUNDS)]));
    config.producer.as_mut().unwrap().maturity_secs = 5;
    let mut node = node_with(config);
    let tx = transaction(1, 0, 2, 2, 100);
    node.submit_transaction(tx.clone(), NOW);
    node.tick(NOW + 4);
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    assert!(template.tx_ids.is_empty());
    node.tick(NOW + 5);
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    assert_eq!(template.tx_ids, vec![tx.tx_hash()]);
}

#[test]
fn a_node_that_is_not_a_producer_has_no_template() {
    let mut node = new_node();
    assert!(node.template().is_none());
    let found = header(node.tip().hash, 1);
    assert_eq!(
        node.own_block_found(found, seal(&found), NOW),
        Err(OwnBlockError::NoTemplate)
    );
}

// -------------------------------------------------------------------------------------------
// Restart (design §5.3 E9)
// -------------------------------------------------------------------------------------------

#[test]
fn a_restart_loads_the_state_the_chain_and_the_pool_from_storage() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let included = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &included);
    let block = block_on(genesis, &[&included], 1);
    announce(&mut node, peer, &block);
    // A block that failed state validation, a pool transaction and a waiting one.
    let bad = transaction(3, 5, 2, 2, 100);
    let invalid = block_on(block.hash(), &[&bad], 2);
    announce(&mut node, peer, &invalid);
    node.handle_message(peer, txs_reply(&[&bad]), NOW);
    let (pooled, waiting) = (transaction(2, 0, 2, 3, 10), transaction(2, 0, 1, 3, 10));
    deliver(&mut node, peer, &pooled);
    deliver(&mut node, peer, &waiting);
    let tip = node.tip();
    let accounts: Vec<AccountRecord> = (1..=3).map(|seed| node.account(address(seed))).collect();

    let mut restarted = Node::new(
        node.config().clone(),
        node.into_storage(),
        rules(),
        NOW + 60,
    );
    let actions = restarted.drain_actions();
    assert_eq!(tip_changes(&actions), vec![tip]);
    assert_eq!(restarted.tip(), tip);
    // The state is read from the tables, not replayed.
    let reloaded: Vec<AccountRecord> = (1..=3)
        .map(|seed| restarted.account(address(seed)))
        .collect();
    assert_eq!(reloaded, accounts);
    assert_eq!(restarted.metrics().signatures_verified, 0);
    // The pool is back; the waiting cache was memory only; the invalid mark is permanent.
    assert!(restarted.pool().contains(pooled.tx_hash()));
    assert_eq!(
        restarted.pool().get(pooled.tx_hash()).unwrap().first_seen,
        NOW
    );
    assert!(restarted.waiting().is_empty());
    assert!(restarted.chain().is_invalid(invalid.hash()));
    assert!(restarted.chain().is_on_main_chain(block.hash()));
    assert!(restarted.storage().has_tx(included.tx_hash()));
    assert!(
        restarted.storage().has_tx(bad.tx_hash()),
        "kept with its stored block"
    );
}

#[test]
fn genesis_accounts_are_written_once() {
    let node = node_with(funded(&[(1, 500)]));
    assert_eq!(balance(&node, 1), 500);
    assert_eq!(*node.storage().account(address(1)).balance, 500);
    // A restart with another genesis list keeps the stored state.
    let restarted: TestNode =
        Node::new(funded(&[(1, 9), (2, 9)]), node.into_storage(), rules(), NOW);
    assert_eq!(balance(&restarted, 1), 500);
    assert_eq!(balance(&restarted, 2), 0);
}

/// Sorted, for comparing sets of transaction IDs.
fn sorted_tx_ids(tx_ids: impl IntoIterator<Item = TxHash>) -> Vec<TxHash> {
    let mut tx_ids: Vec<TxHash> = tx_ids.into_iter().collect();
    tx_ids.sort();
    tx_ids
}

#[test]
fn a_transaction_held_from_waiting_reaches_txs_only_with_its_block() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    // `replaced` waits: `replacing` took its place in the pool, and its row went.
    let (replaced, replacing) = (transaction(1, 0, 10, 2, 100), transaction(1, 0, 12, 2, 100));
    deliver(&mut node, peer, &replaced);
    deliver(&mut node, peer, &replacing);
    assert!(node.waiting().contains(replaced.tx_hash()));
    assert!(!node.storage().has_tx(replaced.tx_hash()));

    // A block lists it and a transaction the node lacks: step 5 holds it for the block, in
    // memory, and writes nothing.
    let other = transaction(2, 0, 2, 3, 5);
    let block = block_on(node.tip().hash, &[&replaced, &other], 1);
    let asked = announce(&mut node, peer, &block);
    assert_eq!(
        messages_to(&asked, peer),
        vec![Message::GetTxs(vec![other.tx_hash()])]
    );
    assert!(node.pending().holds(replaced.tx_hash()));
    assert!(!node.storage().has_tx(replaced.tx_hash()));
    assert_eq!(node.metrics().held_bytes, size_bytes(&replaced) as u64);

    // The other arrives: the block is stored, and the held transaction with it.
    node.handle_message(peer, txs_reply(&[&other]), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, block.hash());
    assert!(!node.pending().holds(replaced.tx_hash()));
    assert_eq!(node.metrics().held_bytes, 0);
    assert_eq!(
        node.storage().tx(replaced.tx_hash()),
        Some(replaced.clone())
    );
    assert_eq!(
        node.storage().blocks_including(replaced.tx_hash()),
        vec![block.hash()]
    );
    // `replacing` spent no nonce on this chain and left the pool as expired, so `txs` holds
    // exactly the block's two transactions.
    assert_eq!(
        sorted_tx_ids(node.storage().tx_ids()),
        sorted_tx_ids([replaced.tx_hash(), other.tx_hash()])
    );
}

#[test]
fn a_pool_transaction_a_pending_block_lists_moves_to_memory_when_it_leaves_the_pool() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let pooled = transaction(1, 0, 10, 2, 100);
    deliver(&mut node, peer, &pooled);
    let never_arrives = transaction(2, 0, 2, 3, 5);
    let block = block_on(node.tip().hash, &[&pooled, &never_arrives], 1);
    announce(&mut node, peer, &block);
    // In the pool, so the table holds it, and memory does not.
    assert!(node.storage().has_tx(pooled.tx_hash()));
    assert!(!node.pending().holds(pooled.tx_hash()));

    // Replaced: it leaves the pool and its row, and is held for the block in memory.
    let replacing = transaction(1, 0, 12, 2, 100);
    deliver(&mut node, peer, &replacing);
    assert_eq!(node.pool().of_sender(address(1)), Some(replacing.tx_hash()));
    assert!(!node.storage().has_tx(pooled.tx_hash()));
    assert!(node.pending().holds(pooled.tx_hash()));
    assert_eq!(node.metrics().held_bytes, size_bytes(&pooled) as u64);
    // Peers are still served it.
    node.handle_message(peer, Message::GetTxs(vec![pooled.tx_hash()]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![txs_reply(&[&pooled])]
    );

    // The block is forgotten: offered to the pool, where `replacing` stays, it is not
    // pooled; it is no longer held, and was never written again.
    let forget = node.config().pending_forget_intervals * node.config().block_interval_secs;
    node.tick(NOW + forget + 1);
    assert!(node.pending().is_empty());
    assert!(!node.pending().holds(pooled.tx_hash()));
    assert!(!node.pool().contains(pooled.tx_hash()));
    assert!(!node.storage().has_tx(pooled.tx_hash()));
    assert_eq!(
        sorted_tx_ids(node.storage().tx_ids()),
        vec![replacing.tx_hash()]
    );
}

#[test]
fn past_the_held_bytes_cap_the_oldest_of_equally_deep_pending_blocks_is_forgotten_first() {
    // Ahead of their accounts' nonces, so the pool refuses them: only the blocks hold them.
    let (older_tx, newer_tx) = (transaction(1, 3, 2, 2, 100), transaction(2, 3, 2, 3, 100));
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_held_bytes = size_bytes(&older_tx).max(size_bytes(&newer_tx));
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let older = block_on(genesis, &[&older_tx, &transaction(3, 0, 2, 1, 5)], 1);
    let newer = block_on(genesis, &[&newer_tx, &transaction(3, 1, 2, 1, 5)], 2);

    node.handle_message(peer, Message::BlockAnnounce(older.clone()), NOW);
    node.handle_message(peer, txs_reply(&[&older_tx]), NOW);
    assert!(node.pending().holds(older_tx.tx_hash()));
    node.handle_message(peer, Message::BlockAnnounce(newer.clone()), NOW + 1);
    node.handle_message(peer, txs_reply(&[&newer_tx]), NOW + 1);
    node.drain_actions();

    // Both held would pass the cap. Both parents are stored, so the one that waited longer
    // goes, and its transaction with it.
    assert!(!node.pending().contains(older.hash()));
    assert!(node.pending().contains(newer.hash()));
    assert!(!node.pending().holds(older_tx.tx_hash()));
    assert!(node.pending().holds(newer_tx.tx_hash()));
    assert_eq!(node.metrics().held_bytes, size_bytes(&newer_tx) as u64);
    assert_eq!(node.storage().tx_ids(), vec![]);
}

#[test]
fn a_restart_finds_in_txs_only_the_pool_and_the_stored_blocks() {
    let config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    let mut node = node_with(config.clone());
    let peer = pool_peer(&mut node, 1);
    let included = transaction(2, 0, 2, 3, 5);
    deliver(&mut node, peer, &included);
    let block = block_on(node.tip().hash, &[&included], 1);
    announce(&mut node, peer, &block);
    assert_eq!(node.tip().hash, block.hash());
    let pooled = transaction(3, 0, 2, 1, 5);
    deliver(&mut node, peer, &pooled);
    // Held for a pending block that never completes.
    let (ahead, missing) = (transaction(1, 3, 2, 2, 100), transaction(1, 0, 2, 2, 100));
    let pending = block_on(block.hash(), &[&ahead, &missing], 2);
    announce(&mut node, peer, &pending);
    node.handle_message(peer, txs_reply(&[&ahead]), NOW);
    node.drain_actions();
    assert!(node.pending().holds(ahead.tx_hash()));

    let expected = sorted_tx_ids([included.tx_hash(), pooled.tx_hash()]);
    assert_eq!(sorted_tx_ids(node.storage().tx_ids()), expected);
    let restarted: TestNode = Node::new(config, node.into_storage(), rules(), NOW);
    assert_eq!(sorted_tx_ids(restarted.storage().tx_ids()), expected);
    assert!(restarted.pool().contains(pooled.tx_hash()));
    assert!(restarted.pending().is_empty());
    assert_eq!(restarted.metrics().held_bytes, 0);
}

mod held_for_pending_property {
    use proptest::prelude::*;

    use super::*;

    /// Three accounts, each with a transaction at nonce 0, a replacement of it, and one at
    /// nonce 1: enough for the pool to replace, refuse and wait.
    fn universe() -> Vec<Transaction> {
        let mut txs = Vec::new();
        for from in 1..=3_u8 {
            let to = from % 3 + 1;
            txs.push(transaction(from, 0, 10, to, 5));
            txs.push(transaction(from, 0, 12, to, 5));
            txs.push(transaction(from, 1, 10, to, 5));
        }
        txs
    }

    #[derive(Clone, Debug)]
    enum Step {
        /// The peer announces the block at this index.
        AnnounceBlock(usize),
        /// The peer announces the transaction at this index and serves it if asked.
        OfferTx(usize),
        /// The clock moves on this many seconds.
        Tick(u64),
        Restart,
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0..4_usize).prop_map(Step::AnnounceBlock),
            (0..9_usize).prop_map(Step::OfferTx),
            (1..40_u64).prop_map(Step::Tick),
            Just(Step::Restart),
        ]
    }

    /// Every transaction of `universe` is held in at most one place, and `txs` has a reason
    /// for each of its rows.
    fn check(node: &TestNode, universe: &[Transaction]) {
        let mut held_bytes = 0;
        for transaction in universe {
            let tx_id = transaction.tx_hash();
            if node.pending().holds(tx_id) {
                assert!(node.pending().lists(tx_id), "held but listed by no block");
                assert!(!node.storage().has_tx(tx_id), "held and stored");
                assert!(!node.pool().contains(tx_id), "held and pooled");
                held_bytes += size_bytes(transaction);
            }
            if node.storage().has_tx(tx_id) {
                assert!(
                    node.pool().contains(tx_id)
                        || !node.storage().blocks_including(tx_id).is_empty(),
                    "a row in neither the pool nor a stored block"
                );
            }
        }
        assert_eq!(node.pending().held_bytes(), held_bytes);
        assert!(held_bytes <= node.config().max_held_bytes);
        assert_eq!(
            node.storage().tx_ids().len(),
            universe
                .iter()
                .filter(|transaction| node.storage().has_tx(transaction.tx_hash()))
                .count(),
            "a row outside the universe"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn txs_holds_the_pool_and_the_stored_blocks_and_memory_the_rest(
            listings in proptest::collection::vec(proptest::collection::btree_set(0..9_usize, 1..4), 4),
            steps in proptest::collection::vec(step(), 1..40),
        ) {
            let universe = universe();
            let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
            config.max_held_bytes = 2 * size_bytes(&universe[0]);
            let mut node = node_with(config.clone());
            let peer = pool_peer(&mut node, 1);
            let genesis = node.tip().hash;
            let blocks: Vec<RelayedBlock> = listings
                .iter()
                .zip(1_u64..)
                .map(|(listing, nonce)| {
                    let txs: Vec<&Transaction> = listing.iter().map(|index| &universe[*index]).collect();
                    block_on(genesis, &txs, nonce)
                })
                .collect();
            let mut now = NOW;
            for step in steps {
                match step {
                    Step::AnnounceBlock(index) => {
                        node.handle_message(peer, Message::BlockAnnounce(blocks[index].clone()), now);
                    }
                    Step::OfferTx(index) => {
                        let transaction = &universe[index];
                        node.handle_message(peer, Message::TxAnnounce(vec![transaction.tx_hash()]), now);
                        node.handle_message(peer, txs_reply(&[transaction]), now);
                    }
                    Step::Tick(secs) => {
                        now += secs;
                        node.tick(now);
                    }
                    Step::Restart => {
                        node = Node::new(config.clone(), node.into_storage(), rules(), now);
                        pool_peer(&mut node, 1);
                    }
                }
                node.drain_actions();
                check(&node, &universe);
            }
        }
    }
}

#[test]
fn a_pool_transaction_aged_into_held_past_the_cap_is_forgotten_in_the_same_tick() {
    let pooled = transaction(1, 0, 10, 2, 100);
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    // Below one transaction, so holding any passes the cap; the pool drops a transaction
    // before the pending block's own timeout.
    config.max_held_bytes = size_bytes(&pooled) - 1;
    config.pool_tx_ttl_secs = 5;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    deliver(&mut node, peer, &pooled);
    let block = block_on(node.tip().hash, &[&pooled, &transaction(2, 0, 2, 3, 5)], 1);
    announce(&mut node, peer, &block);
    assert!(node.pending().contains(block.hash()));
    assert_eq!(node.metrics().held_bytes, 0, "pooled, so in `txs`");

    // Aging drops it from the pool into `held`, past the cap: the same tick forgets the block.
    node.tick(NOW + 6);
    assert!(!node.pending().contains(block.hash()));
    assert_eq!(node.metrics().held_bytes, 0);
}

#[test]
fn a_restart_deletes_the_row_of_a_pool_transaction_it_does_not_place_back_in_the_pool() {
    let config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    let mut node = node_with(config.clone());
    let peer = pool_peer(&mut node, 1);
    let (cheaper, dearer) = (transaction(1, 0, 2, 2, 5), transaction(2, 0, 9, 3, 5));
    deliver(&mut node, peer, &cheaper);
    deliver(&mut node, peer, &dearer);
    assert_eq!(
        sorted_tx_ids(node.storage().tx_ids()),
        sorted_tx_ids([cheaper.tx_hash(), dearer.tx_hash()])
    );

    // Restarted with room for one: the dearer stays, and the cheaper has no row left.
    let mut smaller = config;
    smaller.pool_limits.max_txs = 1;
    let restarted: TestNode = Node::new(smaller, node.into_storage(), rules(), NOW);
    assert!(restarted.pool().contains(dearer.tx_hash()));
    assert!(!restarted.pool().contains(cheaper.tx_hash()));
    assert_eq!(restarted.storage().tx_ids(), vec![dearer.tx_hash()]);
    assert_eq!(
        restarted.storage().pool_members(),
        vec![(dearer.tx_hash(), NOW)]
    );
}

#[test]
fn a_crash_at_any_write_of_a_restart_leaves_every_row_of_txs_in_the_pool_or_a_stored_block() {
    /// Applies the first `writes_left` writes and drops the rest, as a crash would.
    struct CrashingStorage {
        inner: MemoryStorage,
        writes_left: usize,
        num_writes: usize,
    }
    impl StateStorage for CrashingStorage {
        fn account(&self, address: Address) -> AccountRecord {
            self.inner.account(address)
        }
        fn account_config(&self, address: Address) -> Option<AccountConfig> {
            self.inner.account_config(address)
        }
        fn first_delayed_transfer(
            &self,
            from: DelayedTransferKey,
        ) -> Option<(DelayedTransferKey, DelayedTransfer)> {
            self.inner.first_delayed_transfer(from)
        }
        fn next_delayed_sequence_number(&self) -> u64 {
            self.inner.next_delayed_sequence_number()
        }
    }
    impl Storage for CrashingStorage {
        fn write(&mut self, ops: Vec<WriteOp>) {
            self.num_writes += 1;
            if self.writes_left > 0 {
                self.writes_left -= 1;
                self.inner.write(ops);
            }
        }
        fn tx(&self, tx_id: TxHash) -> Option<Transaction> {
            self.inner.tx(tx_id)
        }
        fn tx_body(&self, tx_id: TxHash) -> Option<TxBody> {
            self.inner.tx_body(tx_id)
        }
        fn has_tx(&self, tx_id: TxHash) -> bool {
            self.inner.has_tx(tx_id)
        }
        fn pool_members(&self) -> Vec<(TxHash, u64)> {
            self.inner.pool_members()
        }
        fn tx_ids(&self) -> Vec<TxHash> {
            self.inner.tx_ids()
        }
        fn header(&self, block_hash: BlockHash) -> Option<StoredHeader> {
            self.inner.header(block_hash)
        }
        fn headers(&self) -> Vec<(BlockHash, StoredHeader)> {
            self.inner.headers()
        }
        fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>> {
            self.inner.block_txs(block_hash)
        }
        fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash> {
            self.inner.blocks_including(tx_id)
        }
        fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
            self.inner.main_chain_at(height)
        }
        fn tip(&self) -> Option<ChainTip> {
            self.inner.tip()
        }
        fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo> {
            self.inner.block_undo(block_hash)
        }
        fn bans(&self) -> Vec<(IpAddr, u64)> {
            self.inner.bans()
        }
        fn proven_range(&self, after: BlockHash) -> Option<ProvenRange> {
            self.inner.proven_range(after)
        }
        fn block_records(&self, block_hash: BlockHash) -> Option<Vec<AuthorizationRecord>> {
            self.inner.block_records(block_hash)
        }
        fn checkpoint(&self, last_height: Height) -> Option<ChainProof> {
            self.inner.checkpoint(last_height)
        }
        fn checkpoint_heights(&self) -> Vec<Height> {
            self.inner.checkpoint_heights()
        }
        fn chain_proof(&self) -> Option<ChainProof> {
            self.inner.chain_proof()
        }
        fn proven_by(&self, tx_id: TxHash) -> Option<BlockHash> {
            self.inner.proven_by(tx_id)
        }
        fn seal(&self, block_hash: BlockHash) -> Option<Seal> {
            self.inner.seal(block_hash)
        }
    }

    let config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    // Three pool transactions and one included: the restart has room for one in the pool,
    // so it refuses or evicts the others.
    let before_restart = || {
        let mut node = node_with(config.clone());
        let peer = pool_peer(&mut node, 1);
        let included = transaction(3, 0, 2, 1, 5);
        deliver(&mut node, peer, &included);
        let block = block_on(node.tip().hash, &[&included], 1);
        announce(&mut node, peer, &block);
        for tx in [
            transaction(1, 0, 2, 2, 5),
            transaction(2, 0, 9, 3, 5),
            transaction(3, 1, 5, 1, 5),
        ] {
            deliver(&mut node, peer, &tx);
        }
        assert_eq!(node.pool().len(), 3);
        node.into_storage()
    };
    let mut smaller = config.clone();
    smaller.pool_limits.max_txs = 1;
    let restart = |writes_left: usize| {
        let storage = CrashingStorage {
            inner: before_restart(),
            writes_left,
            num_writes: 0,
        };
        Node::new(smaller.clone(), storage, rules(), NOW).into_storage()
    };

    let num_writes = restart(usize::MAX).num_writes;
    assert!(num_writes >= 3, "the restart writes for each member");
    for writes_left in 0..=num_writes {
        let storage = restart(writes_left).inner;
        let members: Vec<TxHash> = storage
            .pool_members()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        for tx_id in storage.tx_ids() {
            assert!(
                members.contains(&tx_id) || !storage.blocks_including(tx_id).is_empty(),
                "after {writes_left} of {num_writes} writes, {tx_id:?} is in neither"
            );
        }
    }
}

#[test]
fn blocks_that_share_their_held_transaction_are_forgotten_until_the_cap_holds() {
    // Ahead of its account's nonce, so only the blocks hold it; each block also waits for a
    // transaction of its own that never arrives, so neither completes.
    let shared = transaction(1, 3, 2, 2, 100);
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_held_bytes = size_bytes(&shared) - 1;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let first = block_on(genesis, &[&shared, &transaction(2, 0, 2, 3, 5)], 1);
    let second = block_on(genesis, &[&shared, &transaction(3, 0, 2, 1, 5)], 2);
    node.handle_message(peer, Message::BlockAnnounce(first.clone()), NOW);
    node.handle_message(peer, Message::BlockAnnounce(second.clone()), NOW + 1);
    node.handle_message(peer, txs_reply(&[&shared]), NOW + 1);
    node.drain_actions();

    // Forgetting the first frees nothing while the second lists it too: both go.
    assert!(node.pending().is_empty());
    assert_eq!(node.metrics().held_bytes, 0);
}

#[test]
fn a_header_sync_whose_queued_headers_lost_their_parent_ends_and_keeps_the_peer() {
    // Ahead of its account's nonce, so only the block holds it; the other never arrives.
    let (ahead, never_arrives) = (transaction(1, 3, 2, 2, 5), transaction(2, 0, 2, 3, 5));
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_held_bytes = size_bytes(&ahead) - 1;
    let mut node = node_with(config);
    let genesis = node.tip().hash;
    let parent = block_on(genesis, &[&ahead, &never_arrives], 1);
    let child = block_on(parent.hash(), &[], 2);

    // The parent is announced and pending; a header sync queues the child on top of it.
    let announcer = pool_peer(&mut node, 2);
    announce(&mut node, announcer, &parent);
    connect_with_work(&mut node, 1, true, Work(3));
    let source = PeerId(1);
    node.handle_message(
        source,
        Message::Headers(vec![sealed(parent.header), sealed(child.header)]),
        NOW,
    );
    let asked = messages_to(&node.drain_actions(), source);
    let Some(Message::GetBlockTxIds(requested)) = asked
        .iter()
        .find(|message| matches!(message, Message::GetBlockTxIds(_)))
    else {
        panic!("no ID lists asked for: {asked:?}");
    };
    let lists: Vec<RelayedBlock> = [&parent, &child]
        .into_iter()
        .filter(|block| requested.contains(&block.hash()))
        .cloned()
        .collect();

    // The parent's transaction passes the cap, and the parent is forgotten: an announced
    // block, which no sync is fetching.
    node.handle_message(announcer, txs_reply(&[&ahead]), NOW);
    node.drain_actions();
    assert!(!node.pending().contains(parent.hash()));
    assert_eq!(node.metrics().held_bytes, 0);

    // The child's ID list finds no parent: no fault of the peer's, which stays. The sync ends
    // there, and the node mines again.
    node.handle_message(source, tx_ids_reply(&lists), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert!(!node.pending().contains(child.hash()));
    assert!(!node.peer(source).unwrap().is_syncing());
    assert!(node.is_synced());
}

#[test]
fn forgetting_a_subtree_asks_for_no_transaction_of_a_block_in_it() {
    let (first_tx, second_tx, third_tx) = (
        transaction(1, 0, 2, 2, 5),
        transaction(2, 0, 2, 3, 5),
        transaction(3, 0, 2, 1, 5),
    );
    let mut node = new_node();
    let genesis = node.tip().hash;
    let first = block_on(genesis, &[&first_tx], 1);
    let second = block_on(first.hash(), &[&second_tx], 2);
    let third = block_on(second.hash(), &[&third_tx], 3);
    connect_with_work(&mut node, 1, true, Work(4));
    let source = PeerId(1);
    node.handle_message(
        source,
        Message::Headers(vec![
            sealed(first.header),
            sealed(second.header),
            sealed(third.header),
        ]),
        NOW,
    );
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.drain_actions();
    // A window of two: the first two blocks' transactions are asked for, the third waits.
    node.handle_message(
        source,
        tx_ids_reply(&[first.clone(), second.clone(), third.clone()]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetTxs(vec![
            first_tx.tx_hash(),
            second_tx.tx_hash()
        ])]
    );

    // Forgetting the first with its descendants frees the window, but the third is gone too:
    // nothing is asked for it.
    node.drop_pending_subtree(first.hash(), false, NOW);
    assert!(node.pending().is_empty());
    assert_eq!(
        messages_to(&node.drain_actions(), source)
            .into_iter()
            .filter(|message| matches!(message, Message::GetTxs(_)))
            .collect::<Vec<_>>(),
        vec![]
    );
    assert!(!node.in_flight.contains_key(&third_tx.tx_hash()));
}

#[test]
fn past_the_held_bytes_cap_a_deeper_pending_block_goes_before_an_older_shallow_one() {
    // Ahead of their accounts' nonces, so the pool refuses them: only the blocks hold them.
    let (shallow_tx, deep_tx) = (transaction(1, 3, 2, 2, 100), transaction(2, 3, 2, 3, 100));
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_held_bytes = size_bytes(&shallow_tx).max(size_bytes(&deep_tx));
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    // The oldest block, on a stored parent, holds a transaction.
    let shallow = block_on(genesis, &[&shallow_tx, &transaction(3, 0, 2, 1, 5)], 1);
    // A pending parent that holds nothing, and its child, which holds a transaction.
    let parent = block_on(genesis, &[&transaction(3, 1, 2, 1, 5)], 2);
    let deep = block_on(parent.hash(), &[&deep_tx], 3);

    node.handle_message(peer, Message::BlockAnnounce(shallow.clone()), NOW);
    node.handle_message(peer, txs_reply(&[&shallow_tx]), NOW);
    node.handle_message(peer, Message::BlockAnnounce(parent.clone()), NOW + 1);
    node.handle_message(peer, Message::BlockAnnounce(deep.clone()), NOW + 2);
    node.handle_message(peer, txs_reply(&[&deep_tx]), NOW + 2);
    node.drain_actions();

    // The child waits on a pending parent, so it goes first, though the shallow block is
    // older: that brings the map within the cap, and the rest stay.
    assert!(!node.pending().contains(deep.hash()));
    assert!(node.pending().contains(shallow.hash()));
    assert!(node.pending().contains(parent.hash()));
    assert_eq!(node.metrics().held_bytes, size_bytes(&shallow_tx) as u64);
}

#[test]
fn a_transaction_held_from_waiting_outlives_waiting_ttl_while_its_block_is_pending() {
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    // `waiting` forgets before the pending block is forgotten.
    config.waiting_limits.ttl_secs = 5;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    // `replaced` waits: `replacing` took its place in the pool.
    let (replaced, replacing) = (transaction(1, 0, 10, 2, 100), transaction(1, 0, 12, 2, 100));
    deliver(&mut node, peer, &replaced);
    deliver(&mut node, peer, &replacing);
    assert!(node.waiting().contains(replaced.tx_hash()));
    let other = transaction(2, 0, 2, 3, 5);
    let block = block_on(node.tip().hash, &[&replaced, &other], 1);
    announce(&mut node, peer, &block);
    assert!(node.pending().holds(replaced.tx_hash()));

    // Past `waiting_ttl`: `waiting` drops it, the block still holds it.
    node.tick(NOW + 10);
    node.drain_actions();
    assert!(!node.waiting().contains(replaced.tx_hash()));
    assert!(node.pending().contains(block.hash()));
    assert!(node.pending().holds(replaced.tx_hash()));

    // The other arrives (asked for again: the first request timed out): the block is stored
    // with the held transaction.
    node.handle_message(peer, Message::TxAnnounce(vec![other.tx_hash()]), NOW + 10);
    node.handle_message(peer, txs_reply(&[&other]), NOW + 10);
    node.drain_actions();
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(
        node.storage().tx(replaced.tx_hash()),
        Some(replaced.clone())
    );
    assert_eq!(node.metrics().held_bytes, 0);
}

#[test]
fn a_header_sync_whose_blocks_age_out_ends_and_the_node_mines_again() {
    let mut config = with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    config.max_headers_per_reply = 4;
    let mut node = node_with(config.clone());
    let genesis = node.tip().hash;
    let mut chain = Vec::new();
    for nonce in 0..4 {
        let tx = transaction(1, nonce, 2, 2, 5);
        let parent = chain.last().map_or(genesis, RelayedBlock::hash);
        chain.push(block_on(parent, &[&tx], nonce + 1));
    }
    connect_with_work(&mut node, 1, true, Work(5));
    let source = PeerId(1);
    node.handle_message(
        source,
        Message::Headers(chain.iter().map(|block| sealed(block.header)).collect()),
        NOW,
    );
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&chain), NOW);
    node.drain_actions();
    // Every ID list is in: nothing is queued or asked for but the transactions.
    let state = node.peer(source).unwrap();
    assert!(state.header_queue.is_empty() && state.tx_ids_in_flight.is_empty());

    // The transactions never come and the blocks are forgotten by age, as an announced block
    // would be. Nothing of the sync is left: it ends, with no disconnect and no new request,
    // and the producer builds on its tip again.
    let forgotten_at = NOW + config.pending_forget_intervals * config.block_interval_secs + 1;
    node.tick(forgotten_at);
    let actions = node.drain_actions();
    assert!(node.pending().is_empty());
    assert_eq!(disconnects(&actions), vec![]);
    assert!(node.is_synced());
    assert!(templates(&actions).iter().any(Option::is_some));
    assert!(
        !messages_to(&actions, source)
            .iter()
            .any(|message| matches!(message, Message::GetHeaders(_)))
    );
}

#[test]
fn past_the_held_bytes_cap_blocks_holding_nothing_are_kept_while_others_release_bytes() {
    // Ahead of its account's nonce, so only the announced block holds it.
    let ahead = transaction(3, 3, 2, 1, 5);
    let mut config = with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    config.max_held_bytes = size_bytes(&ahead) - 1;
    config.max_headers_per_reply = 4;
    let mut node = node_with(config);
    let genesis = node.tip().hash;
    let mut chain = Vec::new();
    for nonce in 0..4 {
        let tx = transaction(1, nonce, 2, 2, 5);
        let parent = chain.last().map_or(genesis, RelayedBlock::hash);
        chain.push(block_on(parent, &[&tx], nonce + 1));
    }
    connect_with_work(&mut node, 1, true, Work(5));
    let source = PeerId(1);
    node.handle_message(
        source,
        Message::Headers(chain.iter().map(|block| sealed(block.header)).collect()),
        NOW,
    );
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&chain), NOW);
    node.drain_actions();

    // Another peer's block on genesis holds a transaction past the cap. The sync's blocks are
    // deeper but hold nothing: the announced block goes, and they stay.
    let other = pool_peer(&mut node, 2);
    let held = block_on(genesis, &[&ahead, &transaction(2, 0, 2, 3, 5)], 9);
    node.handle_message(other, Message::BlockAnnounce(held.clone()), NOW);
    node.handle_message(other, txs_reply(&[&ahead]), NOW);
    node.drain_actions();
    assert!(!node.pending().contains(held.hash()));
    for block in &chain {
        assert!(node.pending().contains(block.hash()));
    }
    assert_eq!(node.metrics().held_bytes, 0);
    assert!(!node.is_synced());
}

// -------------------------------------------------------------------------------------------
// Seals (design §6.1)
// -------------------------------------------------------------------------------------------

/// Seals that do not seal `block`: one of another block, and one whose Bitcoin header no
/// longer holds its coinbase.
fn bad_seals(block: &RelayedBlock) -> Vec<Seal> {
    let of_another_block = seal(&header(block.header.parent_hash, 99));
    let mut with_another_merkle_root = (*block.seal).clone();
    with_another_merkle_root.bitcoin_header[40] ^= 1;
    vec![of_another_block, with_another_merkle_root]
}

#[test]
fn an_announced_block_with_a_bad_seal_disconnects_its_relayer_and_is_accepted_with_a_good_one() {
    let genesis = new_node().tip().hash;
    let good = block_on(genesis, &[], 1);
    for bad_seal in bad_seals(&good) {
        let mut node = new_node();
        let liar = pool_peer(&mut node, 1);
        let bad = RelayedBlock {
            seal: Box::new(bad_seal),
            ..good.clone()
        };
        let actions = announce(&mut node, liar, &bad);
        assert_eq!(
            disconnects(&actions),
            vec![(liar, DisconnectReason::InvalidProofOfWork)]
        );
        // The block hash does not cover the seal: nothing is held against the block.
        assert!(node.pending().is_empty());
        assert_eq!(node.metrics().invalid_blocks, 0);
        assert_eq!(node.tip().hash, genesis);

        let honest = pool_peer(&mut node, 2);
        assert_eq!(disconnects(&announce(&mut node, honest, &good)), vec![]);
        assert_eq!(node.tip().hash, good.hash());
        assert_eq!(node.storage().seal(good.hash()), Some((*good.seal).clone()));
    }
}

#[test]
fn a_synced_header_with_a_bad_seal_disconnects_its_peer_and_is_accepted_with_a_good_one() {
    let genesis = new_node().tip().hash;
    let good = block_on(genesis, &[], 1);
    for bad_seal in bad_seals(&good) {
        let mut node = new_node();
        connect_with_work(&mut node, 1, true, Work(2));
        let liar = PeerId(1);
        node.drain_actions();
        node.handle_message(
            liar,
            Message::Headers(vec![SealedHeader {
                header: good.header,
                seal: bad_seal,
            }]),
            NOW,
        );
        let actions = node.drain_actions();
        assert_eq!(
            disconnects(&actions),
            vec![(liar, DisconnectReason::InvalidProofOfWork)]
        );
        // The ID list of a header whose seal fails is never asked for.
        assert_eq!(messages_to(&actions, liar), vec![]);
        assert_eq!(node.metrics().invalid_blocks, 0);

        connect_with_work(&mut node, 2, true, Work(2));
        let honest = PeerId(2);
        node.drain_actions();
        node.handle_message(honest, Message::Headers(vec![sealed(good.header)]), NOW);
        let actions = node.drain_actions();
        assert_eq!(disconnects(&actions), vec![]);
        assert_eq!(
            messages_to(&actions, honest),
            vec![Message::GetBlockTxIds(vec![good.hash()])]
        );
        node.handle_message(
            honest,
            Message::BlockTxIds(BlockTxIdsReply {
                blocks: vec![BlockTxIds {
                    block_hash: good.hash(),
                    tx_ids: vec![],
                }],
                not_found: vec![],
            }),
            NOW,
        );
        assert_eq!(disconnects(&node.drain_actions()), vec![]);
        assert_eq!(node.tip().hash, good.hash());
        // The block is stored with the seal its header came with.
        assert_eq!(node.storage().seal(good.hash()), Some((*good.seal).clone()));
        assert!(node.peer(honest).unwrap().queued_seals.is_empty());
    }
}

#[test]
fn another_valid_seal_of_a_held_block_changes_nothing() {
    let mut node = new_node();
    let (first_peer, second_peer) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));

    // A pending block: its transaction is not held.
    let missing = transaction(1, 0, 2, 2, 100);
    let pending = block_on(node.tip().hash, &[&missing], 1);
    announce(&mut node, first_peer, &pending);
    assert_eq!(
        node.pending().get(pending.hash()).map(|block| &block.seal),
        Some(&pending.seal)
    );
    let other_seal = seal_with_extra_nonce(&pending.header, 1);
    assert_ne!(other_seal, *pending.seal);
    let actions = announce(
        &mut node,
        second_peer,
        &RelayedBlock {
            seal: Box::new(other_seal.clone()),
            ..pending.clone()
        },
    );
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(node.pending().len(), 1);
    assert_eq!(
        node.pending().get(pending.hash()).map(|block| &block.seal),
        Some(&pending.seal)
    );

    // A stored block.
    let stored = block_on(node.tip().hash, &[], 2);
    announce(&mut node, first_peer, &stored);
    assert_eq!(node.tip().hash, stored.hash());
    let actions = announce(
        &mut node,
        second_peer,
        &RelayedBlock {
            seal: Box::new(seal_with_extra_nonce(&stored.header, 1)),
            ..stored.clone()
        },
    );
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(node.storage().seal(stored.hash()), Some(*stored.seal));
    assert_eq!(node.metrics().invalid_blocks, 0);
}

#[test]
fn an_own_block_needs_a_seal_of_its_header_with_the_work() {
    let mut node = Node::new(with_producer(config()), MemoryStorage::new(), rules(), NOW);
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    let genesis = node.tip().hash;

    let of_another_block = seal(&header(genesis, 99));
    assert_eq!(
        node.own_block_found(template.header, of_another_block, NOW + 1),
        Err(OwnBlockError::ProofOfWorkNotMet)
    );
    assert_eq!(node.tip().hash, genesis);

    let found = node
        .own_block_found(template.header, seal(&template.header), NOW + 1)
        .unwrap();
    assert_eq!(node.tip().hash, found);
    assert_eq!(node.storage().seal(found), Some(seal(&template.header)));
    // Genesis has no seal.
    assert_eq!(node.storage().seal(genesis), None);
}

#[test]
fn an_own_block_whose_seal_lacks_the_work_is_refused() {
    let mut node = Node::new(
        with_producer(config()),
        MemoryStorage::new(),
        FixedTargetRules {
            target: Target(0),
            ..rules()
        },
        NOW,
    );
    let template = templates(&node.drain_actions()).pop().unwrap().unwrap();
    assert_eq!(template.header.difficulty_target, Target(0));
    assert_eq!(
        node.own_block_found(template.header, seal(&template.header), NOW + 1),
        Err(OwnBlockError::ProofOfWorkNotMet)
    );
}

#[test]
fn a_stored_block_is_relayed_and_served_with_its_seal() {
    let mut node = new_node();
    let source = pool_peer(&mut node, 1);
    let block = block_on(node.tip().hash, &[], 1);
    let genesis = node.tip().hash;
    announce(&mut node, source, &block);

    // A peer that connects later is told of the tip with the seal the block came with.
    let asker = pool_peer(&mut node, 2);
    node.drain_actions();
    node.handle_message(
        asker,
        Message::GetHeaders(GetHeaders {
            locator: vec![genesis],
            stop_hash: None,
        }),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![Message::Headers(vec![SealedHeader {
            header: block.header,
            seal: *block.seal,
        }])]
    );
}

// -------------------------------------------------------------------------------------------
// Block candidates and miner peers (design §6.5)
// -------------------------------------------------------------------------------------------

fn with_miner(mut config: NodeConfig) -> NodeConfig {
    config.seals_candidates = true;
    config
}

/// Connects a miner peer claiming genesis work, returning the actions that followed.
fn connect_miner_peer(node: &mut TestNode, id: u64) -> Vec<Action> {
    let peer = PeerId(id);
    node.peer_connected(peer, ip(id), Direction::Inbound, NOW);
    let Message::Handshake(handshake) = handshake(node, false, Work(1)) else {
        unreachable!("a handshake");
    };
    node.handle_message(
        peer,
        Message::Handshake(Handshake {
            seals_candidates: true,
            ..handshake
        }),
        NOW,
    );
    node.drain_actions()
}

fn candidates_to(actions: &[Action], peer: PeerId) -> Vec<BlockHeader> {
    messages_to(actions, peer)
        .into_iter()
        .filter_map(|message| match message {
            Message::Candidate(header) => Some(header),
            _ => None,
        })
        .collect()
}

fn candidate_lists(actions: &[Action]) -> Vec<Vec<(PeerId, BlockHeader)>> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::BlockCandidates(candidates) => Some(candidates.clone()),
            _ => None,
        })
        .collect()
}

fn candidate_seal(header: &BlockHeader) -> Message {
    Message::CandidateSeal(CandidateSeal {
        block_hash: header.hash(),
        seal: Box::new(seal(header)),
    })
}

#[test]
fn a_handshake_says_whether_the_node_is_a_miner() {
    for (config, is_miner) in [(config(), false), (with_miner(config()), true)] {
        let mut node = node_with(config);
        node.peer_connected(PeerId(1), ip(1), Direction::Outbound, NOW);
        let sent = messages_to(&node.drain_actions(), PeerId(1));
        let [Message::Handshake(handshake)] = sent.as_slice() else {
            panic!("a handshake, got {sent:?}");
        };
        assert_eq!(handshake.seals_candidates, is_miner);
    }
}

#[test]
fn a_producer_sends_each_candidate_to_its_miner_peers_and_to_nobody_else() {
    let mut node = node_with(with_producer(config()));
    let (pool, observer) = (pool_peer(&mut node, 1), plain_peer(&mut node, 2));
    let first = templates(&node.drain_actions());
    assert_eq!(first, vec![]);
    let template = node.template().unwrap().clone();

    // A miner peer is sent the current candidate when its handshake arrives.
    let miner = PeerId(3);
    let actions = connect_miner_peer(&mut node, 3);
    assert_eq!(candidates_to(&actions, miner), vec![template.header]);

    // A rebuild that refreshes the timestamp makes a new candidate.
    node.tick(NOW + 1);
    let actions = node.drain_actions();
    let refreshed = templates(&actions).pop().unwrap().unwrap();
    assert_eq!(refreshed.header.timestamp, NOW + 1);
    assert_eq!(candidates_to(&actions, miner), vec![refreshed.header]);
    assert_eq!(candidates_to(&actions, pool), vec![]);
    assert_eq!(candidates_to(&actions, observer), vec![]);

    // The same template again is not a new candidate.
    node.tick(NOW + 1);
    assert_eq!(candidates_to(&node.drain_actions(), miner), vec![]);
}

#[test]
fn a_node_that_is_not_a_producer_sends_no_candidate() {
    let mut node = new_node();
    let actions = connect_miner_peer(&mut node, 1);
    assert_eq!(candidates_to(&actions, PeerId(1)), vec![]);
}

#[test]
fn a_candidate_seal_makes_the_block_which_goes_to_all_peers() {
    let mut node = node_with(with_producer(config()));
    let observer = plain_peer(&mut node, 1);
    connect_miner_peer(&mut node, 2);
    let template = node.template().unwrap().clone();
    let genesis = node.tip().hash;

    node.handle_message(PeerId(2), candidate_seal(&template.header), NOW + 1);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(node.tip().hash, template.header.hash());
    let announced = Message::BlockAnnounce(relayed(template.header, vec![]));
    assert!(messages_to(&actions, observer).contains(&announced));
    assert!(messages_to(&actions, PeerId(2)).contains(&announced));
    assert_eq!(
        node.storage().seal(template.header.hash()),
        Some(seal(&template.header))
    );
    // The miner peer is sent the candidate on the new tip.
    let next = candidates_to(&actions, PeerId(2));
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].parent_hash, template.header.hash());

    // A second seal of the block, and a seal of a block on the tip before, are late: ignored.
    node.handle_message(PeerId(2), candidate_seal(&template.header), NOW + 1);
    let stale = header(genesis, 7);
    node.handle_message(PeerId(2), candidate_seal(&stale), NOW + 1);
    let actions = node.drain_actions();
    assert_eq!(actions, vec![]);
    assert_eq!(node.tip().hash, template.header.hash());
    assert_eq!(node.metrics().invalid_blocks, 0);
}

#[test]
fn an_earlier_candidate_on_the_tip_can_still_be_sealed() {
    let mut node = node_with(with_producer(config()));
    connect_miner_peer(&mut node, 1);
    let earlier = node.template().unwrap().clone();
    node.tick(NOW + 1);
    let later = node.template().unwrap().clone();
    assert_eq!(later.header.timestamp, NOW + 1);
    node.drain_actions();

    node.handle_message(PeerId(1), candidate_seal(&earlier.header), NOW + 2);
    assert_eq!(node.tip().hash, earlier.header.hash());
    // The other candidate on the tip before is forgotten with it.
    assert_eq!(
        node.own_block_found(later.header, seal(&later.header), NOW + 2),
        Err(OwnBlockError::NotTheTemplate)
    );
}

#[test]
fn a_seal_that_fails_disconnects_its_sender_and_leaves_the_candidate_sealable() {
    let mut node = node_with(with_producer(config()));
    connect_miner_peer(&mut node, 1);
    let honest = pool_peer(&mut node, 2);
    let template = node.template().unwrap().clone();
    let genesis = node.tip().hash;
    node.drain_actions();

    // A seal of another block, named as this candidate's.
    node.handle_message(
        PeerId(1),
        Message::CandidateSeal(CandidateSeal {
            block_hash: template.header.hash(),
            seal: Box::new(seal(&header(genesis, 99))),
        }),
        NOW + 1,
    );
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(PeerId(1), DisconnectReason::InvalidProofOfWork)]
    );
    assert_eq!(node.tip().hash, genesis);
    assert_eq!(node.metrics().invalid_blocks, 0);

    // The seal verifies itself: it is taken from a peer that is not a miner peer.
    node.handle_message(honest, candidate_seal(&template.header), NOW + 1);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.tip().hash, template.header.hash());
}

#[test]
fn a_producer_remembers_a_bounded_number_of_candidates_on_a_tip() {
    let mut node = node_with(with_producer(config()));
    let mut candidates = vec![node.template().unwrap().header];
    for second in 1..=MAX_REMEMBERED_CANDIDATES as u64 {
        node.tick(NOW + second);
        candidates.push(node.template().unwrap().header);
    }
    assert_eq!(candidates.len(), MAX_REMEMBERED_CANDIDATES + 1);
    let genesis = node.tip().hash;

    // The oldest was forgotten; the second oldest is still there.
    assert_eq!(
        node.own_block_found(candidates[0], seal(&candidates[0]), NOW + 20),
        Err(OwnBlockError::NotTheTemplate)
    );
    assert_eq!(node.tip().hash, genesis);
    assert_eq!(
        node.own_block_found(candidates[1], seal(&candidates[1]), NOW + 20),
        Ok(candidates[1].hash())
    );
}

#[test]
fn a_producer_that_stops_for_a_sync_forgets_its_candidates() {
    let mut node = node_with(with_producer(config()));
    let template = node.template().unwrap().clone();
    // A peer with more work: the node syncs and has no template.
    connect_with_work(&mut node, 1, true, Work(100));
    assert!(node.template().is_none());
    node.handle_message(PeerId(1), candidate_seal(&template.header), NOW + 1);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.tip().height, Height::GENESIS);
}

#[test]
fn a_miner_keeps_the_newest_candidate_of_each_peer_on_its_tip() {
    let mut node = node_with(with_miner(config()));
    let (first_producer, second_producer) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let genesis = node.tip().hash;
    assert_eq!(node.block_candidates(), vec![]);

    let first = block_on(genesis, &[], 1).header;
    node.handle_message(first_producer, Message::Candidate(first), NOW);
    assert_eq!(
        candidate_lists(&node.drain_actions()),
        vec![vec![(first_producer, first)]]
    );

    let second = block_on(genesis, &[], 2).header;
    node.handle_message(second_producer, Message::Candidate(second), NOW);
    assert_eq!(
        candidate_lists(&node.drain_actions()),
        vec![vec![(first_producer, first), (second_producer, second)]]
    );

    // A newer candidate of a peer replaces its previous one; the same one again changes nothing.
    let newer = BlockHeader {
        timestamp: first.timestamp + 1,
        ..first
    };
    node.handle_message(first_producer, Message::Candidate(newer), NOW);
    node.handle_message(first_producer, Message::Candidate(newer), NOW);
    assert_eq!(
        candidate_lists(&node.drain_actions()),
        vec![vec![(first_producer, newer), (second_producer, second)]]
    );
    assert_eq!(
        node.block_candidates(),
        vec![(first_producer, newer), (second_producer, second)]
    );

    // A candidate on another parent is a race, not a fault: ignored.
    let elsewhere = header(BlockHash::from([9; 32]), 1);
    node.handle_message(second_producer, Message::Candidate(elsewhere), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(
        candidate_lists(&actions),
        Vec::<Vec<(PeerId, BlockHeader)>>::new()
    );
}

#[test]
fn a_node_that_is_not_a_miner_ignores_candidates() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let candidate = block_on(node.tip().hash, &[], 1).header;
    node.handle_message(peer, Message::Candidate(candidate), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.block_candidates(), vec![]);
    assert!(!node.submit_seal(peer, candidate.hash(), seal(&candidate)));
}

#[test]
fn a_candidate_that_breaks_a_header_rule_disconnects_its_sender() {
    for reason in [
        DisconnectReason::WrongTarget,
        DisconnectReason::WrongBasePrice,
        DisconnectReason::TimestampNotAfterParent,
    ] {
        let mut node = node_with(with_miner(config()));
        let peer = pool_peer(&mut node, 1);
        let valid = block_on(node.tip().hash, &[], 1).header;
        let candidate = match reason {
            DisconnectReason::WrongTarget => BlockHeader {
                difficulty_target: Target(5),
                ..valid
            },
            DisconnectReason::WrongBasePrice => BlockHeader {
                base_price: valid.base_price + 1,
                ..valid
            },
            _ => BlockHeader {
                timestamp: config().genesis.timestamp,
                ..valid
            },
        };
        node.handle_message(peer, Message::Candidate(candidate), NOW);
        let actions = node.drain_actions();
        assert_eq!(disconnects(&actions), vec![(peer, reason)]);
        assert_eq!(
            candidate_lists(&actions),
            Vec::<Vec<(PeerId, BlockHeader)>>::new()
        );
        assert_eq!(node.block_candidates(), vec![]);
    }
}

#[test]
fn a_miner_sends_a_seal_only_to_the_peer_that_holds_the_candidate() {
    let mut node = node_with(with_miner(config()));
    let (producer, other) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let candidate = block_on(node.tip().hash, &[], 1).header;
    node.handle_message(producer, Message::Candidate(candidate), NOW);
    node.drain_actions();

    // Not to a peer that did not send it, and not for another block.
    assert!(!node.submit_seal(other, candidate.hash(), seal(&candidate)));
    assert!(!node.submit_seal(producer, BlockHash::from([7; 32]), seal(&candidate)));
    assert_eq!(node.drain_actions(), vec![]);

    assert!(node.submit_seal(producer, candidate.hash(), seal(&candidate)));
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: producer,
            message: candidate_seal(&candidate),
        }]
    );
}

#[test]
fn a_tip_change_drops_a_miners_candidates() {
    let mut node = node_with(with_miner(config()));
    let producer = pool_peer(&mut node, 1);
    let genesis = node.tip().hash;
    let candidate = block_on(genesis, &[], 1).header;
    node.handle_message(producer, Message::Candidate(candidate), NOW);
    node.drain_actions();

    let block = block_on(genesis, &[], 2);
    let actions = announce(&mut node, producer, &block);
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(candidate_lists(&actions), vec![vec![]]);
    assert_eq!(node.block_candidates(), vec![]);
    assert!(!node.submit_seal(producer, candidate.hash(), seal(&candidate)));
}

#[test]
fn a_peers_candidate_goes_with_the_peer() {
    let mut node = node_with(with_miner(config()));
    let (first_producer, second_producer) = (pool_peer(&mut node, 1), pool_peer(&mut node, 2));
    let genesis = node.tip().hash;
    let (first, second) = (
        block_on(genesis, &[], 1).header,
        block_on(genesis, &[], 2).header,
    );
    node.handle_message(first_producer, Message::Candidate(first), NOW);
    node.handle_message(second_producer, Message::Candidate(second), NOW);
    node.drain_actions();

    node.peer_disconnected(first_producer, NOW);
    assert_eq!(
        candidate_lists(&node.drain_actions()),
        vec![vec![(second_producer, second)]]
    );
    // A peer without a candidate leaves the list as it is.
    let idle = pool_peer(&mut node, 3);
    node.peer_disconnected(idle, NOW);
    assert_eq!(
        candidate_lists(&node.drain_actions()),
        Vec::<Vec<(PeerId, BlockHeader)>>::new()
    );
}

#[test]
fn a_syncing_miner_keeps_no_candidate() {
    let mut node = node_with(with_miner(config()));
    // A peer with more work: the node syncs.
    connect_with_work(&mut node, 1, true, Work(100));
    assert!(!node.is_synced());
    let candidate = block_on(node.tip().hash, &[], 1).header;
    node.handle_message(PeerId(1), Message::Candidate(candidate), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(node.block_candidates(), vec![]);
}

#[test]
fn a_producer_and_a_miner_make_a_block_between_them() {
    let mut producer = node_with(with_producer(config()));
    let mut miner = node_with(with_miner(config()));
    let (miner_id, producer_id) = (PeerId(1), PeerId(2));

    // The two connect: each handles the other's handshake.
    producer.peer_connected(miner_id, ip(1), Direction::Inbound, NOW);
    miner.peer_connected(producer_id, ip(2), Direction::Outbound, NOW);
    let mut to_miner = messages_to(&producer.drain_actions(), miner_id);
    let mut to_producer = messages_to(&miner.drain_actions(), producer_id);
    // Messages go back and forth until both are quiet.
    let mut sealed_by_miner = false;
    for _ in 0..10 {
        for message in std::mem::take(&mut to_miner) {
            miner.handle_message(producer_id, message, NOW);
        }
        if !sealed_by_miner && let Some((peer, candidate)) = miner.block_candidates().pop() {
            let job_seal = BitcoinJob::new(&candidate.hash(), 0).unwrap().seal(0);
            assert!(miner.submit_seal(peer, candidate.hash(), job_seal));
            sealed_by_miner = true;
        }
        to_producer.extend(messages_to(&miner.drain_actions(), producer_id));
        for message in std::mem::take(&mut to_producer) {
            producer.handle_message(miner_id, message, NOW);
        }
        to_miner.extend(messages_to(&producer.drain_actions(), miner_id));
    }

    assert!(sealed_by_miner);
    assert_eq!(producer.tip().height, Height(1));
    assert_eq!(miner.tip(), producer.tip());
    let block_hash = producer.tip().hash;
    // Both hold the block with its seal, and the reward went to the producer.
    for node in [&producer, &miner] {
        assert!(node.storage().seal(block_hash).is_some());
        assert_eq!(balance(node, PRODUCER), REWARD);
    }
}

#[test]
fn blocks_that_share_their_held_bytes_get_no_shelter_from_the_sweep() {
    // Ahead of their accounts' nonces, so the pool refuses them: only the blocks hold them.
    let (shared, own) = (transaction(1, 3, 2, 2, 5), transaction(2, 3, 2, 3, 5));
    let never = transaction(3, 0, 2, 1, 5);
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_held_bytes = size_bytes(&shared).max(size_bytes(&own));
    let mut node = node_with(config);
    let genesis = node.tip().hash;
    // One peer's two older blocks share their transaction; another's newer block holds its
    // own. Each also waits for one that never comes.
    let first_sharing = block_on(genesis, &[&shared, &never], 1);
    let second_sharing = block_on(genesis, &[&shared, &never], 2);
    let alone = block_on(genesis, &[&own, &never], 3);
    let sharer = pool_peer(&mut node, 1);
    let honest = pool_peer(&mut node, 2);
    announce(&mut node, sharer, &first_sharing);
    node.handle_message(sharer, txs_reply(&[&shared]), NOW);
    announce(&mut node, sharer, &second_sharing);
    node.handle_message(honest, Message::BlockAnnounce(alone.clone()), NOW + 1);
    node.handle_message(honest, txs_reply(&[&own]), NOW + 1);
    node.drain_actions();

    // Past the cap, the oldest go first, the sharing ones though they release nothing alone:
    // with both gone, the shared bytes go, and the newer block stays.
    assert!(!node.pending().contains(first_sharing.hash()));
    assert!(!node.pending().contains(second_sharing.hash()));
    assert!(node.pending().contains(alone.hash()));
    assert_eq!(node.metrics().held_bytes, size_bytes(&own) as u64);
}

#[test]
fn a_page_in_flight_when_queued_headers_lose_their_parent_is_dropped_and_the_peer_stays() {
    // Ahead of its account's nonce, so only the block holds it; the other never arrives.
    let (ahead, never_arrives) = (transaction(1, 3, 2, 2, 5), transaction(2, 0, 2, 3, 5));
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.max_held_bytes = size_bytes(&ahead) - 1;
    let mut node = node_with(config);
    let genesis = node.tip().hash;
    let parent = block_on(genesis, &[&ahead, &never_arrives], 1);
    let child = block_on(parent.hash(), &[], 2);
    let grandchild = block_on(child.hash(), &[], 3);
    let next = block_on(grandchild.hash(), &[], 4);
    let announcer = pool_peer(&mut node, 2);
    announce(&mut node, announcer, &parent);
    connect_with_work(&mut node, 1, true, Work(5));
    let source = PeerId(1);
    // A full page: the next one is asked for at once.
    node.handle_message(
        source,
        Message::Headers(vec![
            sealed(parent.header),
            sealed(child.header),
            sealed(grandchild.header),
        ]),
        NOW,
    );
    node.drain_actions();
    assert!(node.peer(source).unwrap().headers_in_flight);

    // The cap forgets the announced parent; the ID lists then find no parent, and the sync
    // ends. The page asked for before continues from the old position: it is dropped, and
    // the peer stays.
    node.handle_message(announcer, txs_reply(&[&ahead]), NOW);
    node.drain_actions();
    assert!(!node.pending().contains(parent.hash()));
    node.handle_message(source, tx_ids_reply(&[child, grandchild]), NOW);
    node.handle_message(source, Message::Headers(vec![sealed(next.header)]), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert!(!node.pending().contains(next.hash()));
    assert!(!node.peer(source).unwrap().is_syncing());
}

#[test]
fn an_earlier_candidate_whose_transaction_was_replaced_is_stored_with_it() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)])));
    node.drain_actions();
    let (cheap, dear) = (transaction(1, 0, 10, 2, 5), transaction(1, 0, 12, 2, 5));
    node.submit_transaction(cheap.clone(), NOW);
    node.tick(NOW + 1);
    let first = node.template().unwrap().clone();
    assert_eq!(first.tx_ids, vec![cheap.tx_hash()]);

    // A dearer transaction of the same nonce replaces it in the pool: it waits, and its row
    // goes. The miner then seals the earlier candidate.
    node.submit_transaction(dear, NOW + 1);
    node.drain_actions();
    assert!(node.waiting().contains(cheap.tx_hash()));
    assert!(!node.storage().has_tx(cheap.tx_hash()));
    let block_hash = node
        .own_block_found(first.header, seal(&first.header), NOW + 2)
        .unwrap();

    // The block is stored with its transaction, written again from `waiting`.
    assert_eq!(node.tip().hash, block_hash);
    assert_eq!(node.storage().tx(cheap.tx_hash()), Some(cheap));
}

#[test]
fn an_earlier_candidate_whose_transaction_is_held_nowhere_is_refused() {
    let mut config = with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    config.waiting_limits.ttl_secs = 5;
    let mut node = node_with(config);
    node.drain_actions();
    let (cheap, dear) = (transaction(1, 0, 10, 2, 5), transaction(1, 0, 12, 2, 5));
    node.submit_transaction(cheap.clone(), NOW);
    node.tick(NOW + 1);
    let first = node.template().unwrap().clone();
    node.submit_transaction(dear, NOW + 1);
    // `waiting` drops the replaced one too: it is held nowhere.
    node.tick(NOW + 10);
    node.drain_actions();
    assert!(!node.waiting().contains(cheap.tx_hash()));
    let tip = node.tip().hash;

    // A seal of the earlier candidate cannot be stored: the block would lack a transaction.
    assert_eq!(
        node.own_block_found(first.header, seal(&first.header), NOW + 10),
        Err(OwnBlockError::TransactionGone)
    );
    assert_eq!(node.tip().hash, tip);
}

#[test]
fn a_sweep_that_evicts_a_pool_transaction_into_held_goes_over_the_order_again() {
    let (pooled, ahead, first_nonce) = (
        transaction(2, 0, 2, 3, 5),
        transaction(1, 1, 20, 2, 5),
        transaction(1, 0, 2, 2, 5),
    );
    let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    config.pool_limits.max_txs = 1;
    config.max_held_bytes = size_bytes(&ahead) - 1;
    let mut node = node_with(config);
    let genesis = node.tip().hash;
    let peer = pool_peer(&mut node, 1);
    deliver(&mut node, peer, &pooled);
    assert!(node.pool().contains(pooled.tx_hash()));
    // The oldest block lists the pooled transaction, so it holds nothing; the next lists one
    // ahead of its account's nonce, which only it holds; the newest lists that account's
    // first nonce. The first two also wait for transactions that never come.
    let lists_pooled = block_on(genesis, &[&pooled, &transaction(3, 5, 2, 1, 5)], 1);
    let lists_ahead = block_on(genesis, &[&ahead, &transaction(3, 6, 2, 1, 5)], 2);
    let tip_candidate = block_on(genesis, &[&first_nonce], 3);
    for block in [&lists_pooled, &lists_ahead, &tip_candidate] {
        announce(&mut node, peer, block);
    }

    // One reply brings both: the newest block is stored, and holding the other passes the
    // cap. Forgetting its block offers it to the pool, which now takes it and evicts the
    // pooled one into `held` for the oldest block, which the first pass went by. The sweep
    // reads the order again and ends within the cap.
    node.handle_message(peer, txs_reply(&[&ahead, &first_nonce]), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, tip_candidate.hash());
    assert!(node.pending().held_bytes() <= node.config().max_held_bytes);
    assert!(!node.pending().contains(lists_pooled.hash()));
}

/// A long chain of pending blocks behind one that waits for a transaction is stored in one go
/// when the transaction arrives, on a stack that does not grow with the chain. When each block
/// was validated from within its parent's validation, a chain of 2,000 overflowed the 2 MiB
/// stack the service runs on; the thread here has an eighth of that, so a shorter chain shows it.
#[test]
fn a_long_chain_of_pending_blocks_is_stored_when_its_first_block_completes() {
    const NUM_BLOCKS_BEHIND: usize = 300;
    const STACK_BYTES: usize = 256 * 1024;
    let mut config = funded(&[(1, FUNDS), (2, FUNDS)]);
    config.max_pending_blocks_per_peer = NUM_BLOCKS_BEHIND + 1;
    // The blocks are stamped a second apart, all at one time of the node's clock.
    config.max_future_timestamp_secs = NUM_BLOCKS_BEHIND as u64 + 1;
    let mut node = node_with(config);
    let peer = pool_peer(&mut node, 1);
    let withheld = transaction(1, 0, 2, 2, 100);
    let first = block_on(node.tip().hash, &[&withheld], 1);
    announce(&mut node, peer, &first);
    let mut tip_hash = first.hash();
    for block_nonce in (2..).take(NUM_BLOCKS_BEHIND) {
        let block = block_on(tip_hash, &[], block_nonce);
        announce(&mut node, peer, &block);
        tip_hash = block.hash();
    }
    assert_eq!(node.pending().len(), NUM_BLOCKS_BEHIND + 1);

    let reply = txs_reply(&[&withheld]);
    let node = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || {
            node.handle_message(peer, reply, NOW);
            node
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(node.tip().hash, tip_hash);
    assert_eq!(node.tip().height, Height(NUM_BLOCKS_BEHIND as u64 + 1));
    assert!(node.pending().is_empty());
}

/// A difficulty rule that, like the devnet's at the end of a period, reads a header before the
/// parent: the target is the easiest when it knows the parent's parent, and unknown otherwise.
struct ReadsTheParentsParent(FixedTargetRules);

impl ConsensusRules for ReadsTheParentsParent {
    fn chain_id(&self) -> crate::seal::ChainId {
        self.0.chain_id()
    }

    fn next_target(
        &self,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Option<Target> {
        (parent.height == Height::GENESIS || ancestor(parent.header.parent_hash).is_some())
            .then_some(Target::EASIEST)
    }

    fn next_base_price(&self, parent: &BlockHeader) -> u64 {
        self.0.next_base_price(parent)
    }

    fn block_reward(&self, header: &BlockHeader) -> u128 {
        self.0.block_reward(header)
    }
}

/// The headers of `blocks`, each with its seal.
fn sealed_headers(blocks: &[RelayedBlock]) -> Vec<SealedHeader> {
    blocks.iter().map(|block| sealed(block.header)).collect()
}

/// A node under [`ReadsTheParentsParent`] whose header sync with a peer resumes from the last
/// header the peer sent, after the pending blocks under it were forgotten (the test above).
/// Returns the node, the peer, the blocks of the peer's chain, the number of them whose headers
/// the node was sent, and the time the node forgot them at. The peer's next page hangs from
/// the last header, which the node kept; the header before that one is forgotten, so the rule
/// cannot say which target the page's first header must carry.
fn node_resuming_a_sync_past_forgotten_headers() -> (
    Node<MemoryStorage, ReadsTheParentsParent>,
    PeerId,
    Vec<RelayedBlock>,
    usize,
    u64,
) {
    let config = funded(&[(1, FUNDS)]);
    let mut node = Node::new(
        config.clone(),
        MemoryStorage::new(),
        ReadsTheParentsParent(rules()),
        NOW,
    );
    node.drain_actions();
    let genesis = node.tip().hash;
    let peer = PeerId(1);
    node.peer_connected(peer, ip(1), Direction::Outbound, NOW);
    node.handle_message(
        peer,
        Message::Handshake(Handshake {
            version: config.max_version,
            network: config.network,
            relay_txs: true,
            seals_candidates: false,
            tip: genesis,
            work: Work(u128::MAX),
        }),
        NOW,
    );
    node.drain_actions();

    // The peer announces as many blocks as its header backlog may hold and withholds a
    // transaction of the first, so all of them are pending. Its chain goes on beyond them.
    let num_pending = config.max_pending_headers_per_peer;
    let page_len = config.max_headers_per_reply;
    let withheld = transaction(1, 0, 2, 2, 100);
    let mut blocks = vec![block_on(genesis, &[&withheld], 1)];
    for block_nonce in 2..=(num_pending as u64 + 2) {
        let parent_hash = blocks.last().expect("one block above").hash();
        blocks.push(block_on(parent_hash, &[], block_nonce));
    }
    for block in &blocks[..num_pending] {
        node.handle_message(peer, Message::BlockAnnounce(block.clone()), NOW);
    }
    assert_eq!(node.pending().len(), num_pending);
    // A full page of headers the node holds as pending blocks pauses the header sync.
    node.handle_message(
        peer,
        Message::Headers(sealed_headers(&blocks[..page_len])),
        NOW,
    );
    assert!(node.peer(peer).unwrap().headers_paused);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);

    // The pending blocks are forgotten, and the header sync resumes from the last header.
    let forgotten_at = NOW + config.pending_forget_intervals * config.block_interval_secs + 1;
    node.tick(forgotten_at);
    let actions = node.drain_actions();
    assert!(node.pending().is_empty());
    assert_eq!(
        messages_to(&actions, peer),
        vec![Message::GetHeaders(GetHeaders {
            locator: vec![blocks[page_len - 1].hash(), genesis],
            stop_hash: None
        })]
    );

    (node, peer, blocks, page_len, forgotten_at)
}

/// The peer's honest next page of a sync resumed past forgotten headers: the difficulty rule
/// cannot say which target it must carry, so the sync ends with no fault of the peer's. The
/// node used to take the parent's target for the unknown one and disconnect the peer for
/// `WrongTarget`.
#[test]
fn a_page_whose_target_needs_a_forgotten_header_ends_the_sync_without_a_fault() {
    let (mut node, peer, blocks, page_len, forgotten_at) =
        node_resuming_a_sync_past_forgotten_headers();
    node.handle_message(
        peer,
        Message::Headers(sealed_headers(&blocks[page_len..page_len + 2])),
        forgotten_at,
    );
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(messages_to(&actions, peer), vec![]);
    assert_eq!(node.num_peers(), 1);
    let state = node.peer(peer).unwrap();
    assert!(!state.is_syncing());
    assert_eq!(state.last_header, None);
    assert!(state.header_queue.is_empty());
}

/// A header whose target is unknown is still held to the checks that do not need the missing
/// ancestor: the seal, against the target the header carries, and the base price. A peer does
/// not get junk past them by sending it where the node cannot judge the target.
#[test]
fn a_header_whose_target_is_unknown_is_still_refused_for_its_seal_or_base_price() {
    let (_, _, blocks, page_len, _) = node_resuming_a_sync_past_forgotten_headers();
    let honest = blocks[page_len].header;
    let cases = [
        (
            // The seal of another header.
            SealedHeader {
                header: honest,
                seal: sealed(blocks[0].header).seal,
            },
            DisconnectReason::InvalidProofOfWork,
        ),
        (
            sealed(BlockHeader {
                base_price: honest.base_price + 1,
                ..honest
            }),
            DisconnectReason::WrongBasePrice,
        ),
    ];
    for (sealed_header, reason) in cases {
        let (mut node, peer, _, _, forgotten_at) = node_resuming_a_sync_past_forgotten_headers();
        node.handle_message(peer, Message::Headers(vec![sealed_header]), forgotten_at);
        assert_eq!(
            disconnects(&node.drain_actions()),
            vec![(peer, reason)],
            "{reason:?}"
        );
    }
}

/// A difficulty rule that knows no target at all, as one that reads further back than genesis
/// would for the first blocks.
struct KnowsNoTarget(FixedTargetRules);

impl ConsensusRules for KnowsNoTarget {
    fn chain_id(&self) -> crate::seal::ChainId {
        self.0.chain_id()
    }

    fn next_target(
        &self,
        _parent: &StoredHeader,
        _ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Option<Target> {
        None
    }

    fn next_base_price(&self, parent: &BlockHeader) -> u64 {
        self.0.next_base_price(parent)
    }

    fn block_reward(&self, header: &BlockHeader) -> u128 {
        self.0.block_reward(header)
    }
}

/// A producer whose rule cannot say the target of the tip's child has no block to build: it
/// offers no template. It used to panic.
#[test]
fn a_producer_whose_rule_knows_no_target_offers_no_template() {
    let mut node = Node::new(
        with_producer(funded(&[(1, FUNDS)])),
        MemoryStorage::new(),
        KnowsNoTarget(rules()),
        NOW,
    );
    node.tick(NOW);
    node.tick(NOW + 1);
    assert!(node.is_synced());
    assert_eq!(node.template(), None);
    let offered: Vec<Template> = templates(&node.drain_actions())
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(offered, vec![]);
}

// -------------------------------------------------------------------------------------------
// Where the node holds a transaction (the RPC API's status query)
// -------------------------------------------------------------------------------------------

#[test]
fn a_transaction_is_found_in_a_block_the_pool_or_the_waiting_cache() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let cheap = transaction(1, 0, 10, 2, 100);
    let dear = transaction(1, 0, 12, 2, 100);
    let unpriced = below_base_price(2, 3);
    let other = transaction(3, 0, 2, 2, 100);
    assert_eq!(node.tx_placement(cheap.tx_hash()), TxPlacement::Unknown);

    deliver(&mut node, peer, &cheap);
    assert_eq!(
        node.tx_placement(cheap.tx_hash()),
        TxPlacement::Pool {
            price_below_base: false
        }
    );
    // A dearer transaction of the same nonce takes the pool's place; the first one waits.
    deliver(&mut node, peer, &dear);
    assert_eq!(node.tx_placement(cheap.tx_hash()), TxPlacement::Waiting);
    // A price below the base price is pooled, and said to be below it.
    assert_eq!(
        node.submit_transaction(unpriced.clone(), NOW),
        SubmitOutcome::Placed(Placement::Pool)
    );
    // Its announcement to the peer, which the next delivery does not expect.
    node.drain_actions();
    assert_eq!(
        node.tx_placement(unpriced.tx_hash()),
        TxPlacement::Pool {
            price_below_base: true
        }
    );

    deliver(&mut node, peer, &other);
    let block = block_on(node.tip().hash, &[&other, &dear], 1);
    announce(&mut node, peer, &block);
    assert_eq!(node.tip().hash, block.hash());
    assert_eq!(
        node.tx_placement(other.tx_hash()),
        TxPlacement::Included {
            block_hash: block.hash(),
            height: Height(1),
            position: 0
        }
    );
    assert_eq!(
        node.tx_placement(dear.tx_hash()),
        TxPlacement::Included {
            block_hash: block.hash(),
            height: Height(1),
            position: 1
        }
    );
    assert_eq!(
        node.tx_placement(unpriced.tx_hash()),
        TxPlacement::Pool {
            price_below_base: true
        }
    );
}

#[test]
fn a_transaction_listed_only_off_the_current_chain_is_not_included() {
    let mut node = new_node();
    let peer = pool_peer(&mut node, 1);
    let tx = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &tx);
    let genesis = node.tip().hash;
    let with_tx = block_on(genesis, &[&tx], 1);
    announce(&mut node, peer, &with_tx);
    assert_eq!(node.tip().hash, with_tx.hash());

    // A heavier branch without it takes the tip: two empty blocks on genesis.
    let empty = block_on(genesis, &[], 2);
    let heavier = block_on(empty.hash(), &[], 3);
    announce(&mut node, peer, &empty);
    announce(&mut node, peer, &heavier);
    assert_eq!(node.tip().hash, heavier.hash());

    // The block that lists it is still stored, off the current chain: the transaction is back
    // in the pool, not included.
    assert_eq!(
        node.storage().blocks_including(tx.tx_hash()),
        vec![with_tx.hash()]
    );
    assert_eq!(
        node.tx_placement(tx.tx_hash()),
        TxPlacement::Pool {
            price_below_base: false
        }
    );
}

#[test]
fn a_start_that_finds_an_unconnected_stored_block_says_its_tip_is_not_the_best() {
    // A node at genesis, and one that connected a block: each tip is its best stored block,
    // at once after a start and before any fork choice has run.
    let mut node = new_node();
    assert!(node.tip_is_best_stored_block());
    let peer = pool_peer(&mut node, 1);
    let first = block_on(node.tip().hash, &[], 1);
    announce(&mut node, peer, &first);
    assert!(node.tip_is_best_stored_block());
    let config = node.config().clone();
    let node: TestNode = Node::new(config.clone(), node.into_storage(), rules(), NOW);
    assert_eq!(node.tip().hash, first.hash());
    assert!(node.tip_is_best_stored_block());

    // A stop between storing a block and connecting it: the block is in the tables, and the
    // tip is still its parent.
    let second = block_on(first.hash(), &[], 2);
    let first_stored = *node.chain().get(first.hash()).unwrap();
    let mut storage = node.into_storage();
    storage.write(vec![WriteOp::PutBlock {
        block_hash: second.hash(),
        stored: StoredHeader {
            header: second.header,
            height: Height(2),
            total_work: first_stored
                .total_work
                .plus(second.header.difficulty_target.work()),
            status: BlockStatus::Stored,
        },
        seal: Some(second.seal.clone()),
        tx_ids: vec![],
    }]);
    let mut node: TestNode = Node::new(config, storage, rules(), NOW);
    node.drain_actions();
    assert_eq!(node.tip().hash, first.hash());
    assert!(!node.tip_is_best_stored_block());
    // The search at the start is not one of fork choice's.
    assert_eq!(node.metrics().stored_block_scans, 0);

    // The next stored block makes fork choice run, which connects what was left behind.
    let peer = pool_peer(&mut node, 1);
    let third = block_on(second.hash(), &[], 3);
    announce(&mut node, peer, &third);
    assert_eq!(node.tip().hash, third.hash());
    assert!(node.tip_is_best_stored_block());
    assert_eq!(node.metrics().stored_block_scans, 1);
}

// ---------------------------------------------------------------------------------------
// Candidates for a reward address (design §6.8)
// ---------------------------------------------------------------------------------------

/// The refresh time of [`with_producer`]'s candidates, in seconds.
const REFRESH_SECS: u64 = 30;

/// A producer's config whose book of candidates holds at most `max_candidates`.
fn with_candidate_cap(max_candidates: usize) -> NodeConfig {
    let mut config = with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    let producer = config.producer.as_mut().expect("a producer's config");
    producer.candidate_cap = CandidateCap::new(max_candidates).unwrap();
    config
}

#[test]
fn an_address_is_answered_with_the_same_candidate_while_the_tip_and_the_transactions_stand() {
    let mut node = node_with(with_producer(config()));
    let genesis = node.tip().hash;
    let first = node.candidate_for(address(50), NOW).unwrap();
    assert_eq!(
        first,
        AddressCandidate {
            block_hash: first.header.hash(),
            header: BlockHeader {
                reward_address: address(50),
                ..node.template().unwrap().header
            },
            height: Height(1),
            credit: REWARD,
            forgotten: None,
        }
    );
    assert_eq!(first.header.parent_hash, genesis);
    assert_eq!(first.header.timestamp, NOW);
    // Asking makes no action: nothing is sent to a miner peer, and the template stands.
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.candidate_for(address(50), NOW), Ok(first));

    // The clock alone makes no new candidate, however long: the template the miner peers
    // get is stamped anew at every tick, the address's candidate is not.
    for seconds in [1, REFRESH_SECS - 1, REFRESH_SECS, 10 * REFRESH_SECS] {
        node.tick(NOW + seconds);
        assert_eq!(node.template().unwrap().header.timestamp, NOW + seconds);
        assert_eq!(node.candidate_for(address(50), NOW + seconds), Ok(first));
    }
    assert_eq!(
        node.address_candidate(first.block_hash)
            .map(Candidate::header),
        Some(&first.header)
    );
}

#[test]
fn two_addresses_get_two_candidates_of_one_template_that_differ_in_the_address_alone() {
    let mut node = Node::new(
        with_producer(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)])),
        CountingStorage::default(),
        rules(),
        NOW,
    );
    let peer = pool_peer(&mut node, 1);
    // Both pay one new address: the first in the block creates its record, the second does
    // not, so the gas in the block is not the sum of the gas at the tip.
    deliver(&mut node, peer, &transaction(1, 0, 2, 7, 5));
    deliver(&mut node, peer, &transaction(2, 0, 3, 7, 5));
    node.tick(NOW + 1);
    let template = node.template().unwrap().clone();
    assert_eq!(template.tx_ids.len(), 2);
    node.drain_actions();
    let num_tx_reads = node.storage().num_tx_reads.get();

    let first = node.candidate_for(address(50), NOW + 1).unwrap();
    let second = node.candidate_for(address(51), NOW + 1).unwrap();
    let of_the_config = node.candidate_for(address(PRODUCER), NOW + 1).unwrap();
    // One template: no transaction was read to choose or to execute it again.
    assert_eq!(node.storage().num_tx_reads.get(), num_tx_reads);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(
        first.header,
        BlockHeader {
            reward_address: address(50),
            ..template.header
        }
    );
    assert_eq!(
        second,
        AddressCandidate {
            block_hash: second.header.hash(),
            header: BlockHeader {
                reward_address: address(51),
                ..first.header
            },
            ..first
        }
    );
    assert_ne!(second.block_hash, first.block_hash);
    // The candidate of the configured address is the block the miner peers were sent.
    assert_eq!(of_the_config.header, template.header);

    // The credit is the reward and the priority fees: the transaction at priority 3 goes
    // first and creates the record, the one at priority 2 finds it.
    let credit = REWARD + 3 * gas_creating() + 2 * gas();
    assert_eq!(first.credit, credit);
    assert_eq!(of_the_config.credit, credit);
    // It is what applying the block credits: sealed through the miner-peer path, the block
    // of the same template pays the configured address exactly that.
    assert_eq!(
        node.own_block_found(template.header, seal(&template.header), NOW + 1),
        Ok(of_the_config.block_hash)
    );
    assert_eq!(*node.account(address(PRODUCER)).balance, credit);
}

#[test]
fn a_new_tip_forgets_every_candidate_and_gives_each_address_a_new_one() {
    let mut node = node_with(with_producer(config()));
    let template = node.template().unwrap().clone();
    let first = node.candidate_for(address(50), NOW).unwrap();
    let other = node.candidate_for(address(51), NOW).unwrap();
    // A candidate made for an address is not one the miner peers were sent: the miner-peer
    // path does not take a seal for it.
    assert_eq!(
        node.own_block_found(first.header, seal(&first.header), NOW),
        Err(OwnBlockError::NotTheTemplate)
    );
    assert_eq!(
        node.own_block_found(template.header, seal(&template.header), NOW),
        Ok(template.header.hash())
    );
    assert_eq!(node.tip().hash, template.header.hash());
    assert!(node.address_candidate(first.block_hash).is_none());
    assert!(node.address_candidate(other.block_hash).is_none());

    let on_the_new_tip = node.candidate_for(address(50), NOW).unwrap();
    assert_eq!(on_the_new_tip.header.parent_hash, template.header.hash());
    assert_eq!(on_the_new_tip.height, Height(2));
    // One second after its parent, which was stamped at the clock's time.
    assert_eq!(on_the_new_tip.header.timestamp, NOW + 1);
    assert_eq!(on_the_new_tip.forgotten, None);
    assert_eq!(
        node.address_candidate(on_the_new_tip.block_hash)
            .map(Candidate::block_hash),
        Some(on_the_new_tip.block_hash)
    );
}

#[test]
fn new_transactions_give_an_address_a_new_candidate_only_once_the_refresh_time_passed() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS), (2, FUNDS)])));
    let peer = pool_peer(&mut node, 1);
    let first = node.candidate_for(address(50), NOW).unwrap();
    assert_eq!(first.header.tx_list_commitment, tx_list_root(&[]));

    // The template takes a transaction a second later.
    let tx = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &tx);
    node.tick(NOW + 1);
    let with_tx = node.template().unwrap().clone();
    assert_eq!(with_tx.tx_ids, vec![tx.tx_hash()]);
    // An address that asks for the first time gets the template as it is now.
    let newcomer = node.candidate_for(address(51), NOW + 1).unwrap();
    assert_eq!(
        newcomer.header.tx_list_commitment,
        with_tx.header.tx_list_commitment
    );

    // The last second before the refresh time: the address's candidate stands.
    node.tick(NOW + REFRESH_SECS - 1);
    assert_eq!(
        node.candidate_for(address(50), NOW + REFRESH_SECS - 1),
        Ok(first)
    );
    // The first second at it: a new candidate, of the template as it is now, stamped now.
    node.tick(NOW + REFRESH_SECS);
    let refreshed = node.candidate_for(address(50), NOW + REFRESH_SECS).unwrap();
    assert_eq!(
        refreshed,
        AddressCandidate {
            block_hash: refreshed.header.hash(),
            header: BlockHeader {
                reward_address: address(50),
                timestamp: NOW + REFRESH_SECS,
                ..with_tx.header
            },
            height: Height(1),
            credit: REWARD + 2 * gas(),
            forgotten: None,
        }
    );
    assert_ne!(refreshed.block_hash, first.block_hash);
    // The earlier candidate is still remembered: a proof may still come for it.
    assert_eq!(
        node.address_candidate(first.block_hash)
            .map(Candidate::header),
        Some(&first.header)
    );
    // The new one stands in its turn, and the newcomer's, whose transactions did not change,
    // stands past its own refresh time.
    assert_eq!(
        node.candidate_for(address(50), NOW + 10 * REFRESH_SECS),
        Ok(refreshed)
    );
    assert_eq!(
        node.candidate_for(address(51), NOW + 10 * REFRESH_SECS),
        Ok(newcomer)
    );
}

#[test]
fn a_candidate_whose_transaction_left_the_pool_is_replaced_at_once() {
    let mut node = node_with(with_producer(funded(&[(1, FUNDS), (2, FUNDS)])));
    let peer = pool_peer(&mut node, 1);
    let replaced = transaction(1, 0, 2, 2, 100);
    deliver(&mut node, peer, &replaced);
    node.tick(NOW + 1);
    let first = node.candidate_for(address(50), NOW + 1).unwrap();
    assert_eq!(
        first.header.tx_list_commitment,
        tx_list_root(&[replaced.tx_hash()])
    );
    let other_first = node.candidate_for(address(51), NOW + 1).unwrap();
    node.drain_actions();

    // The sender replaces the transaction within the second: the template is not rebuilt
    // yet, and the refresh time is far.
    let replacement = transaction(1, 0, 5, 2, 100);
    deliver(&mut node, peer, &replacement);
    assert_eq!(templates(&node.drain_actions()), vec![]);
    assert_eq!(node.template().unwrap().tx_ids, vec![replaced.tx_hash()]);

    // The next call rebuilds the template and answers with a candidate of it.
    let second = node.candidate_for(address(50), NOW + 1).unwrap();
    assert_eq!(
        second,
        AddressCandidate {
            block_hash: second.header.hash(),
            header: BlockHeader {
                tx_list_commitment: tx_list_root(&[replacement.tx_hash()]),
                ..first.header
            },
            height: Height(1),
            credit: REWARD + 5 * gas(),
            forgotten: None,
        }
    );
    assert_ne!(second.block_hash, first.block_hash);
    // The rebuilt template went to the miner-peer path as any other.
    let rebuilt = templates(&node.drain_actions());
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(
        rebuilt[0].as_ref().map(|template| template.tx_ids.clone()),
        Some(vec![replacement.tx_hash()])
    );
    // The earlier candidate is still remembered, and the new one stands.
    assert_eq!(
        node.address_candidate(first.block_hash)
            .map(Candidate::header),
        Some(&first.header)
    );
    assert_eq!(node.candidate_for(address(50), NOW + 1), Ok(second));
    assert_eq!(templates(&node.drain_actions()), vec![]);

    // Another address's candidate holds the lost transaction too. The template is rebuilt
    // already, and the address still gets a new candidate at its next call.
    let other = node.candidate_for(address(51), NOW + 1).unwrap();
    assert_eq!(
        other.header,
        BlockHeader {
            reward_address: address(51),
            ..second.header
        }
    );
    assert_ne!(other.block_hash, other_first.block_hash);
    assert!(node.address_candidate(other_first.block_hash).is_some());
}

#[test]
fn a_full_book_of_candidates_forgets_the_oldest_says_so_and_still_answers() {
    let mut node = node_with(with_candidate_cap(2));
    let first = node.candidate_for(address(50), NOW).unwrap();
    let second = node.candidate_for(address(51), NOW).unwrap();
    // The last within the cap forgot nothing.
    assert_eq!((first.forgotten, second.forgotten), (None, None));
    // The first past it forgets the oldest, and is answered all the same.
    let third = node.candidate_for(address(52), NOW).unwrap();
    assert_eq!(third.forgotten, Some(first.block_hash));
    assert_eq!(third.header.reward_address, address(52));
    assert!(node.address_candidate(first.block_hash).is_none());
    assert!(node.address_candidate(second.block_hash).is_some());
    assert!(node.address_candidate(third.block_hash).is_some());
    // A standing candidate is answered again without forgetting anything.
    assert_eq!(
        node.candidate_for(address(51), NOW),
        Ok(AddressCandidate {
            forgotten: None,
            ..second
        })
    );
    // The address whose candidate was forgotten gets one made now, which forgets the next
    // oldest.
    node.tick(NOW + 5);
    let again = node.candidate_for(address(50), NOW + 5).unwrap();
    assert_eq!(again.forgotten, Some(second.block_hash));
    assert_eq!(again.header.timestamp, NOW + 5);
}

#[test]
fn a_node_with_no_template_refuses_a_candidate() {
    // Not a producer.
    let mut node = new_node();
    assert_eq!(
        node.candidate_for(address(50), NOW),
        Err(CandidateRefusal::NoTemplate)
    );
    assert!(node.address_candidate(BlockHash::from([1; 32])).is_none());

    // A producer that syncs: a peer has more work, so block production stops, and the
    // candidates made before are forgotten with those of the miner peers.
    let mut node = node_with(with_producer(config()));
    let before = node.candidate_for(address(50), NOW).unwrap();
    connect_with_work(&mut node, 1, true, Work(100));
    assert!(node.template().is_none());
    assert_eq!(
        node.candidate_for(address(50), NOW + 1),
        Err(CandidateRefusal::NoTemplate)
    );
    assert!(node.address_candidate(before.block_hash).is_none());
}

#[test]
fn a_candidate_whose_income_passes_the_largest_amount_is_refused() {
    let rules = FixedTargetRules {
        reward: u128::MAX,
        ..rules()
    };
    let mut node = Node::new(
        with_producer(funded(&[(1, FUNDS)])),
        MemoryStorage::new(),
        rules,
        NOW,
    );
    // The largest credit: the reward alone.
    assert_eq!(
        node.candidate_for(address(50), NOW)
            .map(|candidate| candidate.credit),
        Ok(u128::MAX)
    );
    // One transaction's priority fee more passes it. The address has no candidate of the
    // template with the transaction yet, so it is another address that asks.
    let peer = pool_peer(&mut node, 1);
    deliver(&mut node, peer, &transaction(1, 0, 2, 2, 100));
    node.tick(NOW + 1);
    assert_eq!(node.template().unwrap().tx_ids.len(), 1);
    assert_eq!(
        node.candidate_for(address(51), NOW + 1),
        Err(CandidateRefusal::IncomeOverflows)
    );
    // The refusal remembered nothing: the address has no candidate, and the book holds the
    // one of the first address alone.
    let refused = Candidate::new(
        Arc::clone(node.producer_template().unwrap()),
        address(51),
        NOW + 1,
        NOW + 1,
    );
    assert!(node.address_candidate(refused.block_hash()).is_none());
    assert_eq!(node.producer.as_ref().unwrap().candidates.len(), 1);
}

#[test]
fn a_candidate_is_refused_while_its_block_would_be_stamped_too_far_ahead_of_the_clock() {
    let mut node = node_with(with_producer(config()));
    let template = node.template().unwrap().clone();
    assert_eq!(
        node.own_block_found(template.header, seal(&template.header), NOW),
        Ok(template.header.hash())
    );
    // The tip is stamped NOW, so its child is stamped NOW + 1 at the earliest. A clock that
    // went back by the bound less a second still takes it; a second further back does not.
    let bound = node.config().max_future_timestamp_secs;
    let accepted = node.candidate_for(address(50), NOW + 1 - bound).unwrap();
    assert_eq!(accepted.header.timestamp, NOW + 1);
    assert_eq!(
        node.candidate_for(address(51), NOW - bound),
        Err(CandidateRefusal::NoTemplate)
    );
    assert_eq!(node.producer.as_ref().unwrap().candidates.len(), 1);
    // A candidate that stands is answered whatever the clock says.
    assert_eq!(node.candidate_for(address(50), NOW - bound), Ok(accepted));
}

#[test]
fn a_candidate_is_refused_from_the_moment_a_sync_starts() {
    let mut node = node_with(with_producer(config()));
    let peer = pool_peer(&mut node, 1);
    let before = node.candidate_for(address(50), NOW).unwrap();
    // A block on a parent the node does not hold starts a header sync with its announcer.
    // The template is rebuilt only at the next tick, and the call is refused before it.
    let orphan = block_on(BlockHash::from([9; 32]), &[], 1);
    announce(&mut node, peer, &orphan);
    assert!(!node.is_synced());
    assert!(node.template().is_some());
    assert_eq!(
        node.candidate_for(address(50), NOW),
        Err(CandidateRefusal::NoTemplate)
    );
    assert_eq!(
        node.candidate_for(address(51), NOW),
        Err(CandidateRefusal::NoTemplate)
    );
    assert!(node.address_candidate(before.block_hash).is_some());
}
