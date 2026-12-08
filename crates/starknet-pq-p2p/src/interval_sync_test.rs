//! Syncing an interval from proofs (design §8.5), between two nodes in memory: one holds a
//! chain with transactions and a proven chain over it, and the other, new, syncs from it.
//! Every message one sends is handed to the other until neither has any left.

use crate::authorization_proof::{ProofBytes, ProofOutput};
use crate::authorization_record::{
    AuthorizationRecord, DefaultRecordError, KeyBitOutOfRange, KeyBits, RecordError,
};
use crate::block::RelayedBlock;
use crate::chain_proof::ChainProof;
use crate::hash::BlockHash;
use crate::message::{BodiesReply, Message};
use crate::node::fast_sync::fast_sync_test::{
    HashingVerifier, SIGNED, digest, extend_by_one_range, fold, four_digests, full, listing,
    node_on_blocks_with_transactions, stored_range,
};
use crate::node::interval_sync::IntervalState;
use crate::node::tests::{
    FUNDS, NOW, TestNode, announce, balance, block_on, connect_with_work, deliver, disconnects,
    funded, messages_to, node_with, pool_peer,
};
use crate::node::{Action, DisconnectReason, ExtendProvenChainError, PROOF_REQUEST_TIMEOUT_SECS};
use crate::proven_ranges_reply::ProvenRangesReply;
use crate::storage::{
    DelayedTransfer, DelayedTransferKey, MemoryStorage, StateRow, StateStorage, Storage, WriteOp,
};
use crate::transaction::Transaction;
use crate::transaction::test_support::transaction;
use crate::units::{Height, PeerId};

/// The lister as the syncing node numbers it, and the syncing node as the lister does.
const LISTER: PeerId = PeerId(1);
const SYNCER: PeerId = PeerId(7);

/// A node that holds six blocks with transactions in blocks 1, 3, 4 and 6, and the hashes by
/// height, with the peer the syncing node is to it.
fn lister() -> (TestNode, Vec<BlockHash>, Vec<Transaction>) {
    let (mut lister, hashes, txs) = node_on_blocks_with_transactions();
    pool_peer(&mut lister, SYNCER.0);
    lister.drain_actions();
    (lister, hashes, txs)
}

/// A new node with the verifier, on the lister's genesis, that has just met the lister: its
/// first messages to it are not yet delivered.
fn syncer_meeting(lister: &TestNode) -> (TestNode, Vec<Action>) {
    let mut syncer = node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    syncer.set_proof_verifier(Box::new(HashingVerifier));
    let actions = connect_with_work(&mut syncer, LISTER.0, true, lister.tip().total_work);
    (syncer, actions)
}

/// What `actions` send the lister after the handshake, which the two nodes exchanged when
/// each was connected to its peer.
fn sent_to_lister(actions: &[Action]) -> Vec<Message> {
    messages_to(actions, LISTER)
        .into_iter()
        .filter(|message| !matches!(message, Message::Handshake(_)))
        .collect()
}

/// What passed between the two nodes.
#[derive(Default)]
struct Exchange {
    /// The kinds of message the syncing node sent, in order.
    asked: Vec<&'static str>,
    /// The peers the syncing node disconnected, each with the reason.
    disconnected: Vec<(PeerId, DisconnectReason)>,
}

/// Hands each node the other's messages, starting with `first`, the syncing node's actions,
/// until neither sends any.
fn exchange(syncer: &mut TestNode, lister: &mut TestNode, first: Vec<Action>) -> Exchange {
    let mut exchange = Exchange::default();
    let mut actions = first;
    loop {
        exchange.disconnected.extend(disconnects(&actions));
        let to_lister = sent_to_lister(&actions);
        if to_lister.is_empty() {
            return exchange;
        }
        actions = Vec::new();
        for message in to_lister {
            exchange.asked.push(message.name());
            lister.handle_message(SYNCER, message, NOW);
            for reply in messages_to(&lister.drain_actions(), SYNCER) {
                syncer.handle_message(LISTER, reply, NOW);
                actions.extend(syncer.drain_actions());
            }
        }
    }
}

/// Asserts that the syncing node holds `tx` as its body alone, marked with `range_start`.
fn assert_held_as_body(syncer: &TestNode, tx: &Transaction, range_start: BlockHash) {
    let tx_id = tx.tx_hash();
    assert_eq!(syncer.storage.tx(tx_id), None);
    assert_eq!(syncer.storage.tx_body(tx_id), Some(tx.body.clone()));
    assert_eq!(syncer.storage.proven_by(tx_id), Some(range_start));
}

fn count(asked: &[&str], kind: &str) -> usize {
    asked.iter().filter(|asked| **asked == kind).count()
}

#[test]
fn a_new_node_syncs_a_proven_interval_without_a_signature_and_ends_in_the_same_state() {
    let (mut lister, hashes, txs) = lister();
    let digests = four_digests(&txs);
    let at_3 = fold(digests[0], digests[1]);
    let at_6 = fold(fold(at_3, digests[2]), digests[3]);
    let ranges: [(u64, &[AuthorizationRecord]); 4] = [
        (1, &[SIGNED]),
        (3, &[SIGNED; 2]),
        (4, &[SIGNED]),
        (6, &[SIGNED]),
    ];
    let listed = listing(&hashes, &ranges, at_6);
    assert_eq!(lister.extend_proven_chain(hashes[0], &listed), Ok(()));

    let (mut syncer, first) = syncer_meeting(&lister);
    // Its first word after the handshake: the ranges after its tip, not the headers.
    assert_eq!(
        sent_to_lister(&first),
        vec![Message::GetProvenRanges(hashes[0])]
    );
    assert!(!syncer.is_synced());
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);

    // The listing, the headers up to its end (in as many pages as they take), the
    // transaction IDs and the bodies. No transaction was asked for whole, and with the
    // lister's tip reached there is nothing more to ask.
    assert_eq!(exchange.asked[0], "GetProvenRanges");
    assert_eq!(count(&exchange.asked, "GetProvenRanges"), 1);
    assert_eq!(count(&exchange.asked, "GetBlockTxIds"), 1);
    assert_eq!(count(&exchange.asked, "GetBodies"), 1);
    assert_eq!(count(&exchange.asked, "GetTxs"), 0);
    assert_eq!(
        exchange.asked.len(),
        3 + count(&exchange.asked, "GetHeaders")
    );
    assert_eq!(syncer.tip(), lister.tip());
    assert!(syncer.is_synced());
    for seed in [1, 2, 3] {
        assert_eq!(
            balance(&syncer, seed),
            balance(&lister, seed),
            "account {seed}"
        );
    }
    // It holds every transaction as its body alone, marked with the block its range starts
    // after, and verified no signature.
    assert_held_as_body(&syncer, &txs[0], hashes[0]);
    assert_held_as_body(&syncer, &txs[1], hashes[1]);
    assert_held_as_body(&syncer, &txs[2], hashes[1]);
    assert_held_as_body(&syncer, &txs[3], hashes[3]);
    assert_held_as_body(&syncer, &txs[4], hashes[4]);
    assert_eq!(syncer.metrics().signatures_verified, 0);
    assert_eq!(syncer.metrics().blocks_connected, 6);
    assert_eq!(syncer.metrics().txs_connected, 5);
    // Its proven chain is the lister's, row for row, so it can serve the same sync.
    assert_eq!(syncer.proven_tip(), lister.proven_tip());
    assert_eq!(syncer.storage.chain_proof(), lister.storage.chain_proof());
    for after_height in [0, 1, 3, 4] {
        assert_eq!(
            stored_range(&syncer, &hashes, after_height),
            stored_range(&lister, &hashes, after_height)
        );
    }
    for block_hash in &hashes[1..] {
        assert_eq!(
            syncer.storage.block_records(*block_hash),
            lister.storage.block_records(*block_hash)
        );
        assert_eq!(
            syncer.storage.block_txs(*block_hash),
            lister.storage.block_txs(*block_hash)
        );
        assert_eq!(
            syncer.storage.block_undo(*block_hash),
            lister.storage.block_undo(*block_hash)
        );
    }
}

#[test]
fn past_the_proven_chain_a_node_syncs_by_signatures() {
    let (mut lister, hashes, txs) = lister();
    let digests = four_digests(&txs);
    let at_3 = fold(digests[0], digests[1]);
    let listed = listing(&hashes, &[(1, &[SIGNED]), (3, &[SIGNED; 2])], at_3);
    assert_eq!(lister.extend_proven_chain(hashes[0], &listed), Ok(()));

    let (mut syncer, first) = syncer_meeting(&lister);
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);
    assert_eq!(syncer.tip(), lister.tip());
    // Blocks 1 to 3 on the proof; then the lister lists nothing more, and blocks 4 to 6 come
    // as any synced block does, their two transactions whole.
    assert_eq!(count(&exchange.asked, "GetProvenRanges"), 2);
    assert_eq!(count(&exchange.asked, "GetBodies"), 1);
    assert_held_as_body(&syncer, &txs[2], hashes[1]);
    assert_eq!(syncer.storage.tx(txs[3].tx_hash()), Some(txs[3].clone()));
    assert_eq!(syncer.storage.tx(txs[4].tx_hash()), Some(txs[4].clone()));
    assert_eq!(syncer.metrics().signatures_verified, 2);
    assert_eq!(syncer.proven_tip().end, hashes[3]);
    for seed in [1, 2, 3] {
        assert_eq!(
            balance(&syncer, seed),
            balance(&lister, seed),
            "account {seed}"
        );
    }
}

#[test]
fn a_node_syncs_one_interval_after_another_and_keeps_the_checkpoint_between_them() {
    let (mut lister, hashes, txs) = lister();
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    let at_6 = fold(at_4, digests[3]);
    // A checkpoint at height 3, and the latest chain proof at height 6.
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, at_1);
    extend_by_one_range(&mut lister, &hashes, 1, 3, 2, at_3);
    lister.proven_tip.since_checkpoint = full(2);
    extend_by_one_range(&mut lister, &hashes, 3, 4, 1, at_4);
    extend_by_one_range(&mut lister, &hashes, 4, 6, 1, at_6);
    assert_eq!(lister.storage.checkpoint_heights(), vec![Height(3)]);

    let (mut syncer, first) = syncer_meeting(&lister);
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);
    assert_eq!(syncer.tip(), lister.tip());
    // Two intervals; the second ends at the lister's tip.
    assert_eq!(count(&exchange.asked, "GetProvenRanges"), 2);
    assert_eq!(count(&exchange.asked, "GetTxs"), 0);
    assert_eq!(syncer.metrics().signatures_verified, 0);
    assert_eq!(syncer.proven_tip().end, hashes[6]);
    assert_eq!(
        syncer.storage.chain_proof().map(|proof| proof.output),
        Some(at_6)
    );
    // The second listing was checked from the output of the first, which the node held as
    // its latest chain proof and replaced; its intervals are small, so it kept no checkpoint.
    assert_eq!(syncer.storage.checkpoint_heights(), vec![]);
}

#[test]
fn a_transaction_the_proof_does_not_cover_is_fetched_whole_and_its_signature_verified() {
    let (mut lister, hashes, txs) = lister();
    // Of block 3's two transactions the proof covers the second alone.
    let records = [SIGNED, AuthorizationRecord::NotCovered, SIGNED];
    let output = digest(&[&txs[0], &txs[2]]);
    let listed = listing(&hashes, &[(3, &records)], output);
    assert_eq!(lister.extend_proven_chain(hashes[0], &listed), Ok(()));

    let (mut syncer, first) = syncer_meeting(&lister);
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);
    assert_eq!(syncer.tip(), lister.tip());
    assert_held_as_body(&syncer, &txs[0], hashes[0]);
    assert_held_as_body(&syncer, &txs[2], hashes[0]);
    assert_eq!(syncer.storage.tx(txs[1].tx_hash()), Some(txs[1].clone()));
    assert_eq!(syncer.storage.proven_by(txs[1].tx_hash()), None);
    // That one, and the two of the blocks past the proven chain.
    assert_eq!(syncer.metrics().signatures_verified, 3);
}

/// A change to one row of a lister's proven chain, given the lister and its hashes.
type Tamper = Box<dyn Fn(&TestNode, &[BlockHash]) -> WriteOp>;

/// The lister with ranges to heights 1 and 3 under a chain proof at height 3, after
/// `tamper` changed a row of it. Returns what the syncing node did.
fn sync_from_a_lister_with(tamper: Tamper) -> (TestNode, Exchange) {
    let (mut lister, hashes, txs) = lister();
    let digests = four_digests(&txs);
    let listed = listing(
        &hashes,
        &[(1, &[SIGNED]), (3, &[SIGNED; 2])],
        fold(digests[0], digests[1]),
    );
    assert_eq!(lister.extend_proven_chain(hashes[0], &listed), Ok(()));
    let write = tamper(&lister, &hashes);
    lister.storage.write(vec![write]);
    let (mut syncer, first) = syncer_meeting(&lister);
    let exchange = exchange(&mut syncer, &mut lister, first);
    (syncer, exchange)
}

#[test]
fn an_interval_whose_proof_or_records_do_not_hold_is_discarded_whole_and_its_peer_disconnected() {
    let other_output = ProofOutput([7; 32]);
    let cases: Vec<(&str, Tamper, ExtendProvenChainError)> = vec![
        (
            "a proof of other entries",
            Box::new(move |lister, _| WriteOp::PutChainProof {
                chain_proof: ChainProof {
                    proof: ProofBytes::new(other_output.0.to_vec()).unwrap(),
                    ..lister.storage.chain_proof().unwrap()
                },
            }),
            ExtendProvenChainError::ProofRejected,
        ),
        (
            "a proof of another format",
            Box::new(|lister, _| WriteOp::PutChainProof {
                chain_proof: ChainProof {
                    format: 0,
                    ..lister.storage.chain_proof().unwrap()
                },
            }),
            ExtendProvenChainError::WrongFormat { found: 0 },
        ),
        (
            "a record missing: the blocks hold more transactions than the listing has records",
            Box::new(|_, hashes| WriteOp::PutBlockRecords {
                block_hash: hashes[3],
                records: vec![SIGNED],
            }),
            ExtendProvenChainError::RecordCount { index: 1 },
        ),
        (
            "a record too many",
            Box::new(|_, hashes| WriteOp::PutBlockRecords {
                block_hash: hashes[2],
                records: vec![SIGNED],
            }),
            ExtendProvenChainError::RecordCount { index: 1 },
        ),
    ];
    for (name, tamper, error) in cases {
        let (syncer, exchange) = sync_from_a_lister_with(tamper);
        assert_eq!(
            exchange.disconnected,
            vec![(LISTER, DisconnectReason::InvalidProvenRanges(error))],
            "{name}"
        );
        // Nothing of the interval was written: no block, no transaction, no state.
        assert_eq!(syncer.tip().height, Height(0), "{name}");
        assert_eq!(syncer.storage.num_txs(), 0, "{name}");
        assert_eq!(syncer.storage.num_block_undos(), 0, "{name}");
        assert_eq!(balance(&syncer, 1), FUNDS, "{name}");
        assert_eq!(syncer.storage.chain_proof(), None, "{name}");
        assert_eq!(syncer.proven_tip().end_height, Height(0), "{name}");
        assert!(syncer.is_synced(), "{name}");
    }
}

#[test]
fn a_record_no_account_can_have_fails_the_interval_once_its_blocks_are_executed() {
    let (syncer, exchange) =
        sync_from_a_lister_with(Box::new(|_, hashes| WriteOp::PutBlockRecords {
            block_hash: hashes[1],
            records: vec![AuthorizationRecord::Covered {
                owner_keys: KeyBits::from_byte(0b10),
                custody_keys: KeyBits::NONE,
            }],
        }));
    let [
        (peer, DisconnectReason::InvalidProvenRanges(ExtendProvenChainError::Record { error, .. })),
    ] = exchange.disconnected.as_slice()
    else {
        panic!(
            "one disconnect for a record, got {:?}",
            exchange.disconnected
        );
    };
    assert_eq!(*peer, LISTER);
    assert_eq!(
        *error,
        DefaultRecordError::Record(RecordError::Owner(KeyBitOutOfRange {
            index: 1,
            num_keys: 1
        }))
    );
    // The bodies were fetched and the blocks executed, in memory: nothing was written.
    assert_eq!(count(&exchange.asked, "GetBodies"), 1);
    assert_eq!(syncer.tip().height, Height(0));
    assert_eq!(syncer.storage.num_txs(), 0);
    assert_eq!(balance(&syncer, 1), FUNDS);
}

#[test]
fn a_peer_that_lists_nothing_in_time_is_synced_from_by_signatures() {
    let (lister, hashes, _) = lister();
    let (mut syncer, first) = syncer_meeting(&lister);
    assert_eq!(
        sent_to_lister(&first),
        vec![Message::GetProvenRanges(hashes[0])]
    );
    // No answer. Just before the deadline the node still waits.
    syncer.tick(NOW + PROOF_REQUEST_TIMEOUT_SECS - 1);
    assert!(sent_to_lister(&syncer.drain_actions()).is_empty());
    // At the deadline it gives the proofs up, with no penalty, and asks for headers.
    syncer.tick(NOW + PROOF_REQUEST_TIMEOUT_SECS);
    let actions = syncer.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    let asked: Vec<&str> = sent_to_lister(&actions).iter().map(Message::name).collect();
    assert_eq!(asked, vec!["GetHeaders"]);
    assert!(!syncer.is_synced());
}

#[test]
fn a_peer_that_lists_an_interval_and_stops_serving_it_is_disconnected_and_nothing_is_written() {
    let (mut lister, hashes, txs) = lister();
    let digests = four_digests(&txs);
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, digests[0]);
    let (mut syncer, first) = syncer_meeting(&lister);
    // The listing arrives; the headers the node then asks for never do.
    for message in sent_to_lister(&first) {
        lister.handle_message(SYNCER, message, NOW);
    }
    for reply in messages_to(&lister.drain_actions(), SYNCER) {
        syncer.handle_message(LISTER, reply, NOW);
    }
    let asked: Vec<&str> = sent_to_lister(&syncer.drain_actions())
        .iter()
        .map(Message::name)
        .collect();
    assert_eq!(asked, vec!["GetHeaders"]);
    syncer.tick(NOW + syncer.config().request_timeout_secs);
    assert_eq!(
        disconnects(&syncer.drain_actions()),
        vec![(LISTER, DisconnectReason::SyncRequestTimedOut)]
    );
    assert_eq!(syncer.tip().height, Height(0));
    assert_eq!(syncer.storage.num_txs(), 0);
    assert!(syncer.is_synced());
}

#[test]
fn a_node_without_a_verifier_syncs_by_signatures_from_the_start() {
    let (mut lister, hashes, txs) = lister();
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, digest(&[&txs[0]]));
    let mut syncer = node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    let first = connect_with_work(&mut syncer, LISTER.0, true, lister.tip().total_work);
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);
    assert_eq!(syncer.tip(), lister.tip());
    assert_eq!(count(&exchange.asked, "GetProvenRanges"), 0);
    assert_eq!(count(&exchange.asked, "GetBodies"), 0);
    assert_eq!(syncer.metrics().signatures_verified, 5);
    assert_eq!(syncer.storage.tx(txs[0].tx_hash()), Some(txs[0].clone()));
}

#[test]
fn the_blocks_of_a_synced_interval_are_undone_like_any_other() {
    let (mut lister, hashes, txs) = lister();
    let digests = four_digests(&txs);
    let listed = listing(
        &hashes,
        &[(1, &[SIGNED]), (3, &[SIGNED; 2])],
        fold(digests[0], digests[1]),
    );
    assert_eq!(lister.extend_proven_chain(hashes[0], &listed), Ok(()));
    let (mut syncer, first) = syncer_meeting(&lister);
    exchange(&mut syncer, &mut lister, first);
    assert_eq!(syncer.tip(), lister.tip());
    assert_eq!(balance(&syncer, 1), balance(&lister, 1));

    // A branch from genesis with more work and no transaction: every block of the interval
    // is reverted from the undo record it was written with, and the proven chain goes with
    // them.
    let peer = pool_peer(&mut syncer, 9);
    let mut parent = hashes[0];
    for salt in 50..57 {
        let block: RelayedBlock = block_on(parent, &[], salt);
        announce(&mut syncer, peer, &block);
        parent = block.hash();
    }
    assert_eq!(syncer.tip().hash, parent);
    for seed in [1, 2, 3] {
        assert_eq!(balance(&syncer, seed), FUNDS, "account {seed}");
    }
    assert_eq!(syncer.proven_tip().end, hashes[0]);
    assert_eq!(syncer.storage.chain_proof(), None);
    assert_eq!(stored_range(&syncer, &hashes, 0), None);
}

/// The kinds of message `actions` send the lister, in order.
fn kinds_sent_to_lister(actions: &[Action]) -> Vec<&'static str> {
    sent_to_lister(actions).iter().map(Message::name).collect()
}

#[test]
fn an_interval_whose_transactions_the_node_holds_is_committed_at_once_and_keeps_their_signatures() {
    let (mut lister, hashes, txs) = lister();
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, digest(&[&txs[0]]));
    // The syncing node has the interval's one transaction in its pool, signature verified.
    let mut syncer = node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    syncer.set_proof_verifier(Box::new(HashingVerifier));
    let source = pool_peer(&mut syncer, 5);
    deliver(&mut syncer, source, &txs[0]);
    assert_eq!(syncer.metrics().signatures_verified, 1);
    let first = connect_with_work(&mut syncer, LISTER.0, true, lister.tip().total_work);
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);

    // No body was asked for: with the transaction lists in, the interval was complete.
    assert_eq!(count(&exchange.asked, "GetBodies"), 0);
    assert_eq!(syncer.tip(), lister.tip());
    assert_eq!(syncer.proven_tip().end, hashes[1]);
    // The row keeps the signature the node verified, and the pool lets the transaction go.
    assert_eq!(syncer.storage.tx(txs[0].tx_hash()), Some(txs[0].clone()));
    assert_eq!(syncer.storage.proven_by(txs[0].tx_hash()), None);
    assert!(syncer.pool().is_empty());
}

/// A syncing node that has the listing of one range to height 1, the headers and the
/// transaction lists, and now waits for the bodies it asked the lister for.
fn syncer_waiting_for_bodies() -> (TestNode, Vec<BlockHash>) {
    let (mut lister, hashes, txs) = lister();
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, digest(&[&txs[0]]));
    let (mut syncer, first) = syncer_meeting(&lister);
    let mut to_lister = sent_to_lister(&first);
    while !matches!(to_lister.as_slice(), [Message::GetBodies(_)]) {
        assert!(
            !to_lister.is_empty(),
            "the sync stopped before it asked for bodies"
        );
        let mut next = Vec::new();
        for message in to_lister {
            lister.handle_message(SYNCER, message, NOW);
            for reply in messages_to(&lister.drain_actions(), SYNCER) {
                syncer.handle_message(LISTER, reply, NOW);
                next.extend(sent_to_lister(&syncer.drain_actions()));
            }
        }
        to_lister = next;
    }
    (syncer, hashes)
}

#[test]
fn replies_that_bring_nothing_the_node_waits_for_do_not_hold_the_sync_open() {
    let (mut syncer, _) = syncer_waiting_for_bodies();
    let deadline = NOW + syncer.config().request_timeout_secs;
    // The peer answers, again and again, with no body and with a body nobody asked for.
    let unasked = transaction(3, 7, 1, 2, 10).body;
    for reply in [
        BodiesReply::default(),
        BodiesReply {
            bodies: vec![unasked],
            not_found: vec![],
        },
    ] {
        syncer.handle_message(LISTER, Message::Bodies(reply), deadline - 1);
        assert!(syncer.drain_actions().is_empty());
    }
    // The deadline stands where the request set it.
    syncer.tick(deadline);
    assert_eq!(
        disconnects(&syncer.drain_actions()),
        vec![(LISTER, DisconnectReason::SyncRequestTimedOut)]
    );
    assert_eq!(syncer.tip().height, Height(0));
}

#[test]
fn a_block_the_interval_s_peer_announces_meanwhile_asks_it_for_no_other_headers() {
    let (mut lister, hashes, txs) = lister();
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, digest(&[&txs[0]]));
    let (mut syncer, first) = syncer_meeting(&lister);
    for message in sent_to_lister(&first) {
        lister.handle_message(SYNCER, message, NOW);
    }
    for reply in messages_to(&lister.drain_actions(), SYNCER) {
        syncer.handle_message(LISTER, reply, NOW);
    }
    assert_eq!(
        kinds_sent_to_lister(&syncer.drain_actions()),
        vec!["GetHeaders"]
    );
    // A block on a parent the node does not hold would start a sync of headers with its
    // announcer. This announcer is serving the interval's headers: a second request would
    // be answered on the same connection, and its page taken for the interval's.
    let tip_block: RelayedBlock = block_on(hashes[6], &[], 60);
    let actions = announce(&mut syncer, LISTER, &tip_block);
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(kinds_sent_to_lister(&actions), Vec::<&str>::new());
}

#[test]
fn while_an_interval_syncs_no_other_sync_starts_and_those_that_waited_go_by_signatures() {
    let (lister, hashes, _) = lister();
    let (mut syncer, first) = syncer_meeting(&lister);
    assert_eq!(kinds_sent_to_lister(&first), vec!["GetProvenRanges"]);
    // A second peer with as much work connects while the first is asked for its ranges.
    let second = PeerId(2);
    let actions = connect_with_work(&mut syncer, second.0, true, lister.tip().total_work);
    let to_second: Vec<&str> = messages_to(&actions, second)
        .iter()
        .map(Message::name)
        .collect();
    assert_eq!(to_second, vec!["Handshake"]);

    // The first lists nothing: it is synced from by signatures, and so is the second, since
    // an interval would start at a tip that the sync under way is about to move.
    syncer.handle_message(
        LISTER,
        Message::ProvenRanges(ProvenRangesReply::Nothing),
        NOW,
    );
    let actions = syncer.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(kinds_sent_to_lister(&actions), vec!["GetHeaders"]);
    let to_second: Vec<&str> = messages_to(&actions, second)
        .iter()
        .map(Message::name)
        .collect();
    assert_eq!(to_second, vec!["GetHeaders"]);
    assert_eq!(syncer.tip().hash, hashes[0]);
}

#[test]
fn a_covered_transaction_the_node_holds_in_memory_with_its_signature_is_written_with_it() {
    let (mut lister, hashes, txs) = lister();
    extend_by_one_range(&mut lister, &hashes, 0, 1, 1, digest(&[&txs[0]]));
    // The syncing node took the interval's transaction into its pool, and then a dearer one
    // of the same account and nonce, which replaced it: the first waits, in memory, with its
    // signature and no row of its own.
    let mut syncer = node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    syncer.set_proof_verifier(Box::new(HashingVerifier));
    let source = pool_peer(&mut syncer, 5);
    deliver(&mut syncer, source, &txs[0]);
    let dearer = transaction(1, 0, 5, 2, 10);
    deliver(&mut syncer, source, &dearer);
    assert!(syncer.waiting().contains(txs[0].tx_hash()));
    assert_eq!(syncer.storage.tx(txs[0].tx_hash()), None);
    let first = connect_with_work(&mut syncer, LISTER.0, true, lister.tip().total_work);
    let exchange = exchange(&mut syncer, &mut lister, first);
    assert_eq!(exchange.disconnected, vec![]);
    assert_eq!(syncer.tip(), lister.tip());

    // Nothing of the interval was asked for, and the transaction is written with the
    // signature the node verified, not as a body alone.
    assert_eq!(count(&exchange.asked, "GetBodies"), 0);
    assert_eq!(syncer.storage.tx(txs[0].tx_hash()), Some(txs[0].clone()));
    assert_eq!(syncer.storage.proven_by(txs[0].tx_hash()), None);
    assert!(!syncer.waiting().contains(txs[0].tx_hash()));
    assert_eq!(syncer.proven_tip().end, hashes[1]);
}

fn queue_key(release_time: u64, sequence_number: u64) -> DelayedTransferKey {
    DelayedTransferKey {
        release_time,
        sequence_number,
    }
}

/// A transfer of 500 that waits, told from the others by `tx_byte`.
fn queued_transfer(tx_byte: u8) -> DelayedTransfer {
    DelayedTransfer::new(
        crate::hash::TxHash::from([tx_byte; 32]),
        crate::hash::Address::from([1; 32]),
        1_000,
        0,
        1,
        ledger_core::Transfers::new(vec![ledger_core::Transfer {
            recipient: crate::hash::Address::from([0xee; 32]),
            amount: ledger_core::Amount(500),
        }])
        .expect("one transfer is a list of transfers"),
    )
    .expect("one record for one transfer")
}

#[test]
fn test_the_interval_state_reads_the_queue_through_the_rows_its_blocks_wrote() {
    // The node's state holds four rows of the queue and a counter of 4.
    let mut storage = MemoryStorage::new();
    storage.write(
        [(10, 0, 1), (10, 1, 2), (20, 2, 3), (30, 3, 4)]
            .into_iter()
            .map(|(release_time, sequence_number, tx_byte)| {
                StateRow::DelayedTransfer(
                    queue_key(release_time, sequence_number),
                    Some(queued_transfer(tx_byte)),
                )
            })
            .chain([StateRow::DelayedSequence(4)])
            .map(WriteOp::PutStateRow)
            .collect(),
    );
    // With no row written, the interval's state reads the node's.
    let mut state = IntervalState {
        base: &storage,
        rows: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        state.first_delayed_transfer(queue_key(0, 0)),
        Some((queue_key(10, 0), queued_transfer(1)))
    );
    assert_eq!(state.next_delayed_sequence_number(), 4);

    // The interval's blocks delete the first two rows, write over the third, and add one
    // before it, one between the node's last two and one after them.
    for row in [
        StateRow::DelayedTransfer(queue_key(10, 0), None),
        StateRow::DelayedTransfer(queue_key(10, 1), None),
        StateRow::DelayedTransfer(queue_key(20, 2), Some(queued_transfer(13))),
        StateRow::DelayedTransfer(queue_key(15, 4), Some(queued_transfer(5))),
        StateRow::DelayedTransfer(queue_key(25, 5), Some(queued_transfer(6))),
        StateRow::DelayedTransfer(queue_key(40, 6), Some(queued_transfer(7))),
        StateRow::DelayedSequence(7),
    ] {
        state.rows.insert(row.key(), row);
    }
    assert_eq!(state.next_delayed_sequence_number(), 7);
    let queue = [
        (queue_key(15, 4), queued_transfer(5)),
        (queue_key(20, 2), queued_transfer(13)),
        (queue_key(25, 5), queued_transfer(6)),
        (queue_key(30, 3), queued_transfer(4)),
        (queue_key(40, 6), queued_transfer(7)),
    ];
    // From every key around the rows, the read is the first row of the merged queue there.
    for release_time in 0..=41 {
        for sequence_number in 0..=7 {
            let from = queue_key(release_time, sequence_number);
            assert_eq!(
                state.first_delayed_transfer(from),
                queue.iter().find(|(key, _)| *key >= from).cloned(),
                "from {from:?}"
            );
        }
    }
    assert_eq!(
        state.first_delayed_transfer(queue_key(u64::MAX, u64::MAX)),
        None
    );
}
