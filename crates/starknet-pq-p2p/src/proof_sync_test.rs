//! Sync with authorization proofs (design §8.4 to §8.6), against a verifier double that answers
//! a fixed verdict and records the pairs it was asked about.

use std::sync::{Arc, Mutex};

use crate::authorization_proof::{
    AuthorizationProof, AuthorizationProofSettings, AuthorizationProofVerifier, ProofBytes,
    ProofDefect, ProofRejected, STANDARD_PROOF_FORMAT, TxSender,
};
use crate::block::RelayedBlock;
use crate::block::test_support::sealed;
use crate::hash::BlockHash;
use crate::message::{GetHeaders, Message, TxsReply};
use crate::node::tests::{
    FUNDS, NOW, TestNode, announce, balance, block_on, connect_with_work, disconnects, funded,
    messages_to, node_with, pool_peer, three_blocks, tx_ids_reply, txs_reply,
};
use crate::node::{Action, DisconnectReason, Node, Placement, SubmitOutcome};
use crate::storage::{MemoryStorage, Storage};
use crate::transaction::Transaction;
use crate::transaction::test_support::{address, body, forged, signed_by, transaction};
use crate::units::{PeerId, Work};

type Calls = Arc<Mutex<Vec<Vec<TxSender>>>>;

/// Answers `verdict` for every proof of the standard format, recording the pairs of each call.
struct RecordingVerifier {
    verdict: Result<(), ProofRejected>,
    calls: Calls,
}

impl AuthorizationProofVerifier for RecordingVerifier {
    fn format(&self) -> u8 {
        STANDARD_PROOF_FORMAT
    }

    fn verify(&self, tx_senders: &[TxSender], _proof: &[u8]) -> Result<(), ProofRejected> {
        self.calls.lock().unwrap().push(tx_senders.to_vec());
        self.verdict
    }
}

fn with_verifier(node: TestNode, verdict: Result<(), ProofRejected>) -> (TestNode, Calls) {
    let calls = Calls::default();
    let verifier = RecordingVerifier {
        verdict,
        calls: Arc::clone(&calls),
    };
    let node =
        node.with_authorization_proofs(Box::new(verifier), AuthorizationProofSettings::DEFAULT);
    (node, calls)
}

/// A node where accounts 1, 2 and 3 are funded, verifying proofs with `verdict`.
fn verifying_node(verdict: Result<(), ProofRejected>) -> (TestNode, Calls) {
    with_verifier(funded_node(), verdict)
}

fn funded_node() -> TestNode {
    node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]))
}

/// The pairs of `block`, each transaction found among `txs`.
fn pairs(block: &RelayedBlock, txs: &[&Transaction]) -> Vec<TxSender> {
    block
        .tx_ids
        .iter()
        .map(|tx_id| {
            let transaction = txs
                .iter()
                .find(|transaction| transaction.tx_hash() == *tx_id)
                .expect("a transaction of the block");
            TxSender {
                tx_id: *tx_id,
                sender: transaction.body.sender,
            }
        })
        .collect()
}

/// A proof of `blocks`, which follow `after`, carrying `proof_bytes`.
fn proof_of(
    after: BlockHash,
    blocks: &[RelayedBlock],
    txs: &[&Transaction],
    proof_bytes: &[u8],
) -> AuthorizationProof {
    AuthorizationProof {
        format: STANDARD_PROOF_FORMAT,
        after,
        last: blocks.last().expect("a range has a block").hash(),
        blocks: blocks.iter().map(|block| pairs(block, txs)).collect(),
        proof: ProofBytes::new(proof_bytes.to_vec()).expect("under the cap"),
    }
}

/// Connects peer `id` claiming more work and delivers the headers of `blocks`. Returns the peer
/// and what the node sent it.
fn headers_from(node: &mut TestNode, id: u64, blocks: &[RelayedBlock]) -> (PeerId, Vec<Message>) {
    connect_with_work(node, id, true, Work(4));
    let source = PeerId(id);
    let headers = blocks.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(source, Message::Headers(headers), NOW);
    (source, messages_to(&node.drain_actions(), source))
}

/// `source` answers the proof request open with it, if any, with no proof: it has none past
/// the end of the node's own, so the sync stops waiting for its proofs (proofs first).
fn no_more_proofs_from(node: &mut TestNode, source: PeerId) {
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
}

/// Delivers the end of the headers, the answer that `source` has no more proofs (the end of
/// the headers has the node ask again), the ID lists, then each of `txs` as it is asked for.
fn bodies_from(
    node: &mut TestNode,
    source: PeerId,
    blocks: &[RelayedBlock],
    txs: &[&Transaction],
) -> Vec<Action> {
    node.handle_message(source, Message::Headers(vec![]), NOW);
    no_more_proofs_from(node, source);
    node.handle_message(source, tx_ids_reply(blocks), NOW);
    for transaction in txs {
        node.handle_message(source, txs_reply(&[transaction]), NOW);
    }
    node.drain_actions()
}

#[test]
fn sync_with_a_proof_verifies_no_signature_in_its_range() {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    let (source, asked) = headers_from(&mut node, 1, &blocks);
    // Proofs first: the proofs are asked for, and the ID lists wait for the answer.
    assert_eq!(
        asked,
        vec![
            Message::GetHeaders(GetHeaders {
                locator: vec![hashes[2], genesis],
                stop_hash: None,
            }),
            Message::GetAuthorizationProofs(genesis),
        ]
    );
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![proof.clone()]),
        NOW,
    );
    // Checked over the range's pairs, then the node asks for the proofs that follow, and for
    // the ID lists of the blocks the proof covers.
    assert_eq!(*calls.lock().unwrap(), vec![proof.tx_senders()]);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::GetAuthorizationProofs(hashes[2]),
            Message::GetBlockTxIds(hashes.clone()),
        ]
    );

    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, hashes[2]);
    let metrics = node.metrics();
    assert_eq!(metrics.signatures_verified, 0);
    assert_eq!(metrics.txs_authorized_by_proof, 2);
    assert_eq!(metrics.authorization_proofs_verified, 1);
    // Every other rule ran: the blocks executed.
    assert_eq!(balance(&node, 3), FUNDS + 50);
    assert_eq!(
        node.storage().authorization_proof(genesis),
        Some(proof.clone())
    );
    assert_eq!(node.storage().proven_by(first_tx.tx_hash()), Some(genesis));

    // The proof is served to a syncing peer; the transactions it authorized are not.
    let peer = pool_peer(&mut node, 2);
    node.handle_message(peer, Message::GetAuthorizationProofs(genesis), NOW);
    node.handle_message(peer, Message::GetTxs(vec![first_tx.tx_hash()]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![
            Message::AuthorizationProofs(vec![proof]),
            Message::Txs(TxsReply {
                txs: vec![],
                not_found: vec![first_tx.tx_hash()],
            }),
        ]
    );
}

#[test]
fn without_a_verifier_sync_is_unchanged_and_proofs_are_neither_asked_for_nor_kept() {
    let mut node = funded_node();
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    let (source, asked) = headers_from(&mut node, 1, &blocks);
    assert_eq!(
        asked,
        vec![
            Message::GetHeaders(GetHeaders {
                locator: vec![hashes[2], genesis],
                stop_hash: None,
            }),
            Message::GetBlockTxIds(hashes.clone()),
        ]
    );
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.storage().authorization_proofs(), vec![]);

    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, hashes[2]);
    assert_eq!(node.metrics().signatures_verified, 2);
    assert_eq!(node.metrics().txs_authorized_by_proof, 0);
    node.handle_message(source, Message::GetAuthorizationProofs(genesis), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::AuthorizationProofs(vec![])]
    );
}

#[test]
fn a_rejected_proof_disconnects_its_server_and_signatures_are_verified() {
    let (mut node, calls) = verifying_node(Err(ProofRejected));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"forged");
    node.handle_message(prover, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            prover,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::Rejected,
            }
        )]
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);

    // Another peer serves the chain and has no proofs: every signature is verified.
    let (source, asked) = headers_from(&mut node, 2, &blocks);
    assert_eq!(asked[1], Message::GetAuthorizationProofs(genesis));
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 2);
    assert_eq!(node.metrics().txs_authorized_by_proof, 0);
}

#[test]
fn a_proof_an_honest_node_never_serves_disconnects_its_server() {
    let genesis = funded_node().tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let txs = [&first_tx, &third_tx];
    let valid = proof_of(genesis, &blocks, &txs, b"proof");
    let other_format = AuthorizationProof {
        format: 1,
        ..valid.clone()
    };
    let mut entry_missing = valid.clone();
    entry_missing.blocks.pop();
    let mut entry_added = valid.clone();
    entry_added.blocks.push(vec![]);
    let mut other_tx_id = valid.clone();
    other_tx_id.blocks[0][0].tx_id = third_tx.tx_hash();
    let cases = [
        (other_format, ProofDefect::Format { found: 1 }),
        (entry_missing, ProofDefect::BlockCount),
        (entry_added, ProofDefect::BlockCount),
        (other_tx_id, ProofDefect::Commitment),
    ];
    for (proof, defect) in cases {
        let (mut node, calls) = verifying_node(Ok(()));
        let (source, _) = headers_from(&mut node, 1, &blocks);
        node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
        assert_eq!(
            disconnects(&node.drain_actions()),
            vec![(
                source,
                DisconnectReason::InvalidAuthorizationProof { defect }
            )],
            "{defect:?}"
        );
        assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
        assert_eq!(node.storage().authorization_proofs(), vec![]);
    }

    // A range without transactions carries no proof bytes. Three empty blocks, so the chain
    // holds the work the peer claims.
    let (mut node, calls) = verifying_node(Ok(()));
    let mut empty = vec![block_on(genesis, &[], 7)];
    for nonce in 8..10 {
        empty.push(block_on(empty.last().unwrap().hash(), &[], nonce));
    }
    let (source, _) = headers_from(&mut node, 1, &empty);
    let with_bytes = proof_of(genesis, &empty, &[], b"x");
    node.handle_message(source, Message::AuthorizationProofs(vec![with_bytes]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            source,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::ProofForEmptyRange,
            }
        )]
    );
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
}

#[test]
fn a_proof_of_another_fork_is_ignored() {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    // A block the node never heard of, on genesis.
    let fork = block_on(genesis, &[], 9);
    let other = proof_of(genesis, &[fork], &[], &[]);
    node.handle_message(source, Message::AuthorizationProofs(vec![other]), NOW);
    // Nothing is kept and the peer is not asked again; its answer is in, so the sync goes on.
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: source,
            message: Message::GetBlockTxIds(blocks.iter().map(RelayedBlock::hash).collect()),
        }]
    );
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 2);
}

#[test]
fn a_body_of_another_sender_drops_the_proof_and_disconnects_its_server() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    // Someone signed the first transaction's ID with their own key: the verifier accepts the
    // pair, but the body names its real sender.
    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(prover, Message::AuthorizationProofs(vec![stranger]), NOW);
    node.drain_actions();
    let (source, _) = headers_from(&mut node, 2, &blocks);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            prover,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    // Its signature was verified instead, and so is the next one's: the proof is gone.
    node.handle_message(source, txs_reply(&[&third_tx]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 2);
    assert_eq!(node.metrics().txs_authorized_by_proof, 0);
}

#[test]
fn a_reorg_below_the_end_of_a_range_drops_its_proof() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // The node is on a one-block fork when a heavier chain arrives with a proof of the fork.
    let fork = block_on(genesis, &[], 9);
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &fork);
    assert_eq!(node.tip().hash, fork.hash());
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let fork_proof = proof_of(genesis, std::slice::from_ref(&fork), &[], &[]);
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![fork_proof.clone()]),
        NOW,
    );
    assert_eq!(node.storage().authorization_proofs(), vec![fork_proof]);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    // The proofs now reach height 1, so the ID list of the heavier chain's first block is
    // asked for while the peer is asked for the proofs past the fork's block.
    node.handle_message(source, tx_ids_reply(&blocks[..1]), NOW);

    // The switch reverts the fork's block: its proof goes, and is no longer served.
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    node.handle_message(source, Message::GetAuthorizationProofs(genesis), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::AuthorizationProofs(vec![])]
    );
}

#[test]
fn after_a_dropped_proof_its_transactions_stay_authorized_and_are_pooled_once_verified() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.metrics().signatures_verified, 0);

    // A heavier chain of empty blocks: the switch reverts the proven range, and its
    // transactions return. Each is pooled only once its own signature verifies.
    let announcer = pool_peer(&mut node, 3);
    let mut parent = genesis;
    for nonce in 10..14 {
        let block = block_on(parent, &[], nonce);
        parent = block.hash();
        announce(&mut node, announcer, &block);
    }
    assert_eq!(node.tip().hash, parent);
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.metrics().signatures_verified, 2);
    for transaction in [&first_tx, &third_tx] {
        assert!(node.pool().contains(transaction.tx_hash()));
        assert_eq!(node.storage().proven_by(transaction.tx_hash()), None);
    }
}

#[test]
fn a_restart_keeps_the_proofs_and_their_pending_bodies() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);

    // Restarted before any body arrived: it asks for the proofs after the one it holds, and
    // the bodies are accepted on that one.
    let storage: MemoryStorage = node.into_storage();
    let restarted = Node::new(
        funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]),
        storage,
        crate::rules::test_support::rules(),
        NOW,
    );
    let (mut node, calls) = with_verifier(restarted, Ok(()));
    node.drain_actions();
    let (source, asked) = headers_from(&mut node, 1, &blocks);
    assert_eq!(asked[1], Message::GetAuthorizationProofs(blocks[2].hash()));
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.metrics().txs_authorized_by_proof, 2);
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
}

#[test]
fn switching_to_a_proven_chain_keeps_its_proof() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // The node is on a one-block fork; the proven chain it switches to does not hold that
    // block.
    let fork = block_on(genesis, &[], 9);
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &fork);
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![proof.clone()]),
        NOW,
    );
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().blocks_disconnected, 1);
    assert_eq!(node.metrics().authorization_proofs_dropped, 0);
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.storage().authorization_proofs(), vec![proof]);
}

#[test]
fn a_range_of_no_block_disconnects_its_server() {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, _, _) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let no_block = AuthorizationProof {
        format: STANDARD_PROOF_FORMAT,
        after: genesis,
        last: genesis,
        blocks: vec![],
        proof: ProofBytes::new(vec![]).expect("empty"),
    };
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![no_block.clone(), no_block]),
        NOW,
    );
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            source,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::BlockCount,
            }
        )]
    );
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
}

#[test]
fn a_pair_that_contradicts_a_held_body_disconnects_its_server_before_verifying() {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    // The node holds the first transaction already, in its pool.
    let relay = pool_peer(&mut node, 3);
    node.handle_message(relay, Message::TxAnnounce(vec![first_tx.tx_hash()]), NOW);
    node.handle_message(relay, txs_reply(&[&first_tx]), NOW);
    assert!(node.pool().contains(first_tx.tx_hash()));
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(prover, Message::AuthorizationProofs(vec![stranger]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            prover,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_proof_of_abandoned_headers_is_dropped_before_the_next_request() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (first_source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(first_source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    // The peer leaves before any of its blocks is pending, and another serves another chain:
    // the node asks from genesis again, not from a block it no longer knows.
    node.peer_disconnected(first_source, NOW);
    let mut other_chain = vec![block_on(genesis, &[], 20)];
    for nonce in 21..23 {
        other_chain.push(block_on(other_chain.last().unwrap().hash(), &[], nonce));
    }
    let (_, asked) = headers_from(&mut node, 2, &other_chain);
    assert_eq!(asked[1], Message::GetAuthorizationProofs(genesis));
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_proven_sender_is_forgotten_once_its_transaction_arrives_by_its_signature() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    let proven_senders = |node: &TestNode| node.proofs.as_ref().unwrap().proven_senders.len();
    assert_eq!(proven_senders(&node), 2);
    // Relayed before its block is pending: verified by its signature, and no longer awaited.
    let relay = pool_peer(&mut node, 3);
    node.handle_message(relay, Message::TxAnnounce(vec![first_tx.tx_hash()]), NOW);
    node.handle_message(relay, txs_reply(&[&first_tx]), NOW);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(proven_senders(&node), 1);
}

#[test]
fn a_body_from_the_server_of_a_mismatched_proof_is_still_verified_and_accepted() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    // One peer serves both the proof and the bodies, and its proof names a stranger for the
    // first transaction.
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(source, Message::AuthorizationProofs(vec![stranger]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    // The body is verified and accepted before its server is disconnected.
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            source,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(node.storage().proven_by(first_tx.tx_hash()), None);
    assert!(node.storage().has_tx(first_tx.tx_hash()));
    assert_eq!(node.tip().hash, blocks[1].hash());
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_reorg_drops_a_proof_whose_range_runs_into_a_peers_synced_headers() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // Three empty blocks: the node holds the first on its chain, a peer's sync the other two.
    let first = block_on(genesis, &[], 1);
    let second = block_on(first.hash(), &[], 2);
    let third = block_on(second.hash(), &[], 3);
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &first);
    assert_eq!(node.tip().hash, first.hash());
    let (source, _) = headers_from(&mut node, 1, &[second.clone(), third.clone()]);
    let proof = proof_of(genesis, &[first.clone(), second, third], &[], &[]);
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);

    // A heavier chain of four empty blocks reverts the first block, which the range holds.
    let mut parent = genesis;
    for nonce in 30..34 {
        let block = block_on(parent, &[], nonce);
        parent = block.hash();
        announce(&mut node, announcer, &block);
    }
    assert_eq!(node.tip().hash, parent);
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_proof_of_a_stored_side_chain_the_peer_serves_as_heavier_is_used() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // The node's chain is two empty blocks; it also stores a one-block fork.
    let announcer = pool_peer(&mut node, 3);
    let main_first = block_on(genesis, &[], 1);
    let main_second = block_on(main_first.hash(), &[], 2);
    let side_first = block_on(genesis, &[], 10);
    for block in [&main_first, &main_second, &side_first] {
        announce(&mut node, announcer, block);
    }
    assert_eq!(node.tip().hash, main_second.hash());
    // A peer serves the fork, now three blocks long and heavier; its first block is stored
    // already, so only the other two are synced.
    let side_second = block_on(side_first.hash(), &[], 11);
    let side_third = block_on(side_second.hash(), &[], 12);
    let side = [side_first, side_second, side_third];
    let (source, _) = headers_from(&mut node, 1, &side);
    let proof = proof_of(genesis, &side, &[], &[]);
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![proof.clone()]),
        NOW,
    );
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![proof]);
}

#[test]
fn a_proof_of_a_stored_prefix_of_the_peers_chain_is_kept_and_asked_past() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let announcer = pool_peer(&mut node, 3);
    let main_first = block_on(genesis, &[], 1);
    let main_second = block_on(main_first.hash(), &[], 2);
    let side_first = block_on(genesis, &[], 10);
    for block in [&main_first, &main_second, &side_first] {
        announce(&mut node, announcer, block);
    }
    let side_second = block_on(side_first.hash(), &[], 11);
    let side_third = block_on(side_second.hash(), &[], 12);
    let side = [side_first.clone(), side_second, side_third];
    let (source, _) = headers_from(&mut node, 1, &side);
    // A proof of the stored first block alone: on the peer's chain, though not a synced header.
    let prefix = proof_of(genesis, std::slice::from_ref(&side_first), &[], &[]);
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![prefix.clone()]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(side_first.hash())]
    );
    assert_eq!(node.metrics().authorization_proofs_dropped, 0);
    assert_eq!(node.storage().authorization_proofs(), vec![prefix]);
}

#[test]
fn a_body_for_the_pool_that_contradicts_its_proven_pair_drops_the_proof() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(prover, Message::AuthorizationProofs(vec![stranger]), NOW);
    node.drain_actions();
    // Relayed before its block is pending: the body names its real sender, so the proof goes,
    // its server is disconnected, and the body is verified and pooled as usual.
    let relay = pool_peer(&mut node, 3);
    node.handle_message(relay, Message::TxAnnounce(vec![first_tx.tx_hash()]), NOW);
    node.handle_message(relay, txs_reply(&[&first_tx]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            prover,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert!(node.pool().contains(first_tx.tx_hash()));
}

#[test]
fn a_reverted_blocks_proof_deletions_are_returned_for_the_tip_moves_write() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let fork = block_on(genesis, &[], 9);
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &fork);
    let (blocks, _, _) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let fork_proof = proof_of(genesis, std::slice::from_ref(&fork), &[], &[]);
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![fork_proof.clone()]),
        NOW,
    );
    // The deletion is handed back, not written: the table changes only with the tip move.
    let ops = node.drop_proofs_holding(fork.hash(), crate::units::Height(1));
    assert_eq!(
        ops,
        vec![crate::storage::WriteOp::DeleteAuthorizationProof { after: genesis }]
    );
    assert_eq!(node.storage().authorization_proofs(), vec![fork_proof]);
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
}

#[test]
fn a_peer_that_never_answers_holds_the_sync_for_the_request_timeout_and_late_or_repeated_answers_are_handled()
 {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, asked) = headers_from(&mut node, 1, &blocks);
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1], Message::GetAuthorizationProofs(genesis));
    node.handle_message(source, Message::Headers(vec![]), NOW);
    // No answer: the blocks wait for the request timeout, counted from the first tick that
    // finds the request open, and no longer.
    let timeout = node.config().request_timeout_secs;
    node.tick(NOW);
    node.tick(NOW + timeout - 1);
    assert_eq!(messages_to(&node.drain_actions(), source), vec![]);
    let later = NOW + timeout;
    node.tick(later);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBlockTxIds(
            blocks.iter().map(RelayedBlock::hash).collect()
        )]
    );
    // The sync goes on, verifying signatures, and the silent peer is not disconnected.
    node.handle_message(source, tx_ids_reply(&blocks), later);
    for transaction in [&first_tx, &third_tx] {
        node.handle_message(source, txs_reply(&[transaction]), later);
    }
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 2);

    // A late answer is checked and kept, its range now on the chain, and awaits no body.
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![proof.clone()]),
        later,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(blocks[2].hash())]
    );
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    assert_eq!(node.proofs.as_ref().unwrap().proven_senders.len(), 0);

    // The same answer again, then once more unasked: ignored, with no penalty and nothing kept.
    for _ in 0..2 {
        node.handle_message(
            source,
            Message::AuthorizationProofs(vec![proof.clone()]),
            NOW,
        );
        assert_eq!(node.drain_actions(), vec![]);
    }
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![proof]);
}

#[test]
fn a_reply_that_opens_with_a_held_proof_still_extends_the_chain_with_the_rest() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // Six empty blocks, as two pages of headers.
    let mut chain = vec![block_on(genesis, &[], 40)];
    for nonce in 41..46 {
        chain.push(block_on(chain.last().unwrap().hash(), &[], nonce));
    }
    let (first_page, second_page) = chain.split_at(3);
    let held = proof_of(genesis, first_page, &[], &[]);
    let next = proof_of(first_page[2].hash(), second_page, &[], &[]);
    // Two peers are asked at once, both from genesis.
    let (first_peer, first_asked) = headers_from(&mut node, 1, first_page);
    let (second_peer, second_asked) = headers_from(&mut node, 2, first_page);
    for asked in [first_asked, second_asked] {
        assert_eq!(
            proof_requests(asked),
            vec![Message::GetAuthorizationProofs(genesis)]
        );
    }
    // The first gives the proof of the first three blocks.
    node.handle_message(
        first_peer,
        Message::AuthorizationProofs(vec![held.clone()]),
        NOW,
    );
    // The second serves all six blocks and answers its request with both proofs.
    let headers = second_page
        .iter()
        .map(|block| sealed(block.header))
        .collect();
    node.handle_message(second_peer, Message::Headers(headers), NOW);
    node.drain_actions();
    node.handle_message(
        second_peer,
        Message::AuthorizationProofs(vec![held.clone(), next.clone()]),
        NOW,
    );
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.metrics().authorization_proofs_verified, 2);
    let mut stored = node.storage().authorization_proofs();
    stored.sort_by_key(|proof| proof.last != held.last);
    assert_eq!(stored, vec![held, next]);
}

#[test]
fn a_request_a_full_cap_held_back_goes_out_once_bodies_free_room() {
    // Room for two proven senders: one proof of two transactions fills it.
    let calls = Calls::default();
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Arc::clone(&calls),
    };
    let settings = AuthorizationProofSettings {
        max_proven_senders: 2,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    // Full: the follow-up request waits, and the blocks the proof covers are fetched.
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBlockTxIds(
            blocks.iter().map(RelayedBlock::hash).collect()
        )]
    );
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    // The first body frees room: the request goes out, from the proof's end.
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(blocks[2].hash())]
    );
}

#[test]
fn blocks_past_the_end_of_the_proofs_wait_until_the_peer_has_no_more_proofs() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    let (source, _) = headers_from(&mut node, 1, &blocks);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    assert_eq!(messages_to(&node.drain_actions(), source), vec![]);

    // A proof of the first block: its data is fetched, and the two blocks after it wait for
    // the answer to the request that follows.
    let proof = proof_of(genesis, &blocks[..1], &[&first_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::GetAuthorizationProofs(hashes[0]),
            Message::GetBlockTxIds(vec![hashes[0]]),
        ]
    );
    node.handle_message(source, tx_ids_reply(&blocks[..1]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetTxs(vec![first_tx.tx_hash()])]
    );
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    assert_eq!(node.tip().hash, hashes[0]);
    assert_eq!(messages_to(&node.drain_actions(), source), vec![]);
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);

    // The peer has no more: the rest is fetched, and its signatures are verified.
    no_more_proofs_from(&mut node, source);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBlockTxIds(hashes[1..].to_vec())]
    );
    node.handle_message(source, tx_ids_reply(&blocks[1..]), NOW);
    node.handle_message(source, txs_reply(&[&third_tx]), NOW);
    assert_eq!(node.tip().hash, hashes[2]);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);
}

#[test]
fn a_request_to_a_peer_that_answered_without_proofs_holds_nothing_back() {
    use crate::units::Height;

    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    // The first request holds back every block past genesis.
    assert_eq!(node.proofs_first_height(NOW), Some(Height::GENESIS));
    no_more_proofs_from(&mut node, source);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBlockTxIds(
            blocks.iter().map(RelayedBlock::hash).collect()
        )]
    );

    // The peer answered without proofs. The end of its headers has the node ask it again,
    // and that request holds nothing back: a peer cannot delay every sync by answering each
    // request late.
    node.handle_message(source, Message::Headers(vec![]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    assert_eq!(node.proofs_first_height(NOW), None);

    // Once a reply of its is kept, the request that follows holds the blocks past it back.
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(blocks[2].hash())]
    );
    assert_eq!(node.proofs_first_height(NOW), Some(Height(3)));
}

#[test]
fn peers_a_full_cap_keeps_from_being_asked_hold_the_syncs_back_for_the_request_timeout() {
    use crate::units::Height;

    // Room for two proven senders: one proof of two transactions fills it.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        max_proven_senders: 2,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    // Full: the peer is not asked for the proofs that follow, and the blocks past the proof
    // wait for the bodies that free room.
    assert_eq!(node.proofs_first_height(NOW), Some(Height(3)));

    // The bodies never come. The wait lasts the request timeout from the first tick that
    // finds the peer not asked, and no longer.
    let timeout = node.config().request_timeout_secs;
    node.tick(NOW);
    assert_eq!(node.proofs.as_ref().unwrap().deferred_first_seen, Some(NOW));
    assert_eq!(node.proofs_first_height(NOW + timeout - 1), Some(Height(3)));
    assert_eq!(node.proofs_first_height(NOW + timeout), None);

    // A body frees room: the peer is asked, and that request starts a wait of its own.
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    assert_eq!(node.proofs.as_ref().unwrap().deferred_first_seen, None);
    assert_eq!(node.proofs_first_height(NOW + timeout), Some(Height(3)));
}

#[test]
fn a_proof_of_headers_its_peer_has_not_sent_yet_does_not_count_as_having_no_proofs() {
    use crate::units::Height;

    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (mut blocks, first_tx, third_tx) = three_blocks(genesis);
    blocks.push(block_on(blocks[2].hash(), &[], 4));
    // The peer has sent a full page of headers, the first three, and is asked for the next.
    let (source, _) = headers_from(&mut node, 1, &blocks[..3]);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![proof.clone()]),
        NOW,
    );
    // Its range ends at a header the node does not know: nothing is checked or kept.
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    node.drain_actions();

    // The fourth header comes: the peer is asked again, and that request holds the blocks
    // back, as one to a peer that answered with no proofs would not.
    let fourth = vec![sealed(blocks[3].header)];
    node.handle_message(source, Message::Headers(fourth), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    assert_eq!(node.proofs_first_height(NOW), Some(Height::GENESIS));
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
}

#[test]
fn a_peer_is_excused_for_a_proof_of_an_unknown_range_only_once() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // Six blocks: two full pages of headers, so the peer's header sync is under way across
    // two replies.
    let mut blocks = vec![block_on(genesis, &[], 1)];
    for seed in 2..=6 {
        blocks.push(block_on(blocks.last().unwrap().hash(), &[], seed));
    }
    let unknown = proof_of(genesis, &[block_on(genesis, &[], 99)], &[], &[]);
    let (source, _) = headers_from(&mut node, 1, &blocks[..3]);
    // The first reply of a range the node does not know is excused: the next page's request
    // holds the blocks back.
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![unknown.clone()]),
        NOW,
    );
    let second_page = blocks[3..6]
        .iter()
        .map(|block| sealed(block.header))
        .collect();
    node.handle_message(source, Message::Headers(second_page), NOW);
    assert_eq!(
        node.proofs_first_height(NOW),
        Some(crate::units::Height::GENESIS)
    );
    assert!(
        !node
            .proofs
            .as_ref()
            .unwrap()
            .answered_without_proofs
            .contains(&source)
    );
    // The second is not: the peer counts as one without proofs, whose requests hold nothing
    // back.
    node.handle_message(source, Message::AuthorizationProofs(vec![unknown]), NOW);
    assert!(
        node.proofs
            .as_ref()
            .unwrap()
            .answered_without_proofs
            .contains(&source)
    );
    assert_eq!(node.proofs_first_height(NOW), None);
}

#[test]
fn a_block_past_the_proofs_does_not_keep_back_the_covered_blocks_queued_behind_it() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, _) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    // The first two blocks are pending, announced by another peer.
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &blocks[0]);
    announce(&mut node, announcer, &blocks[1]);
    assert!(node.pending().contains(hashes[0]));
    assert!(node.pending().contains(hashes[1]));
    // A proof of the first block, and a request for the proofs after it, which is open.
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks[..1], &[&first_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.drain_actions();

    // The peer's queue holds the second block, which waits for proofs, ahead of the first,
    // which the proof covers: the order an abandoned header queue leaves.
    let state = node.peers.get_mut(&source).unwrap();
    state.sync_queue = [hashes[1], hashes[0]].into();
    state.sync_in_flight.clear();
    node.schedule_sync(source, NOW);
    let state = &node.peers[&source];
    assert_eq!(
        state.sync_in_flight.iter().copied().collect::<Vec<_>>(),
        vec![hashes[0]]
    );
    assert_eq!(
        state.sync_queue.iter().copied().collect::<Vec<_>>(),
        vec![hashes[1]]
    );
}

#[test]
fn a_peer_awaited_for_proofs_that_disconnects_no_longer_holds_the_other_syncs_back() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, _, _) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    // Two peers serve the chain. One says it has no proofs, the other says nothing.
    let (silent, _) = headers_from(&mut node, 1, &blocks);
    let (source, _) = headers_from(&mut node, 2, &blocks);
    no_more_proofs_from(&mut node, source);
    assert_eq!(node.drain_actions(), vec![]);

    node.peer_disconnected(silent, NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBlockTxIds(hashes)]
    );
}

/// The proof requests among `messages`.
fn proof_requests(messages: Vec<Message>) -> Vec<Message> {
    messages
        .into_iter()
        .filter(|message| matches!(message, Message::GetAuthorizationProofs(_)))
        .collect()
}

#[test]
fn a_never_includable_body_of_another_sender_still_drops_the_proof() {
    use ledger_core::Definition;

    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // Changing a definition is not supported: no block can include this transaction.
    let never_includable = signed_by(
        1,
        crate::transaction::TxBody {
            definition: Some(Definition::new(vec![1]).unwrap()),
            ..body(1, 0, 2, 2, 100)
        },
    );
    // Three blocks, for the work the peers claim; the first lists it.
    let first = block_on(genesis, &[&never_includable], 1);
    let second = block_on(first.hash(), &[], 2);
    let third = block_on(second.hash(), &[], 3);
    let blocks = [first, second, third];
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    let mut stranger = proof_of(genesis, &blocks, &[&never_includable], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(prover, Message::AuthorizationProofs(vec![stranger]), NOW);
    node.drain_actions();
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    let (source, _) = headers_from(&mut node, 2, &blocks);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    node.handle_message(source, txs_reply(&[&never_includable]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![
            (source, DisconnectReason::NeverIncludableTx),
            (
                prover,
                DisconnectReason::InvalidAuthorizationProof {
                    defect: ProofDefect::SenderMismatch,
                }
            ),
        ]
    );
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_proof_of_a_branch_a_finished_sync_left_behind_is_dropped_before_the_next_request() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // A peer is asked for its chain; meanwhile another chain of the same work arrives first.
    connect_with_work(&mut node, 1, true, Work(4));
    let source = PeerId(1);
    let announcer = pool_peer(&mut node, 3);
    let mut main = vec![block_on(genesis, &[], 1)];
    for nonce in 2..4 {
        main.push(block_on(main.last().unwrap().hash(), &[], nonce));
    }
    for block in &main {
        announce(&mut node, announcer, block);
    }
    // The peer serves its branch with a proof of it, and its sync finishes: the branch is
    // stored beside the current chain, which the tie leaves in place, and the peer stays.
    let mut branch = vec![block_on(genesis, &[], 10)];
    for nonce in 11..13 {
        branch.push(block_on(branch.last().unwrap().hash(), &[], nonce));
    }
    let headers = branch.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(source, Message::Headers(headers), NOW);
    let proof = proof_of(genesis, &branch, &[], &[]);
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    bodies_from(&mut node, source, &branch, &[]);
    assert_eq!(node.tip().hash, main[2].hash());
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![],
        "the peer stays connected"
    );
    // A heavier peer's next page asks from genesis, not from the branch's end.
    connect_with_work(&mut node, 2, true, Work(5));
    let mut longer: Vec<_> = main.iter().map(|block| sealed(block.header)).collect();
    longer.push(sealed(block_on(main[2].hash(), &[], 4).header));
    node.handle_message(PeerId(2), Message::Headers(longer), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), PeerId(2))),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_proven_body_deleted_with_its_pending_block_is_judged_by_its_proof_again() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    // The third block's body comes with authorization bytes that verify nothing: the proof
    // authorizes it. The first block's never comes.
    let unsigned_third = forged(2, third_tx.body.clone());
    node.handle_message(source, txs_reply(&[&unsigned_third]), NOW);
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);
    assert_eq!(node.proven_sender(third_tx.tx_hash()), None);
    // The pending blocks are forgotten; the body, which its own bytes do not authorize, goes
    // with them, and its pair is again one whose body the node waits for.
    node.tick(NOW + 1_000_000);
    assert!(!node.storage().has_tx(third_tx.tx_hash()));
    assert_eq!(
        node.proven_sender(third_tx.tx_hash()),
        Some((third_tx.body.sender, genesis))
    );
}

#[test]
fn a_copy_submitted_while_a_pending_block_lists_its_proven_body_replaces_it() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    // The third block's body comes with bytes that verify nothing, and the proof authorizes
    // it; the first block's never comes, so the blocks stay pending and list it.
    node.handle_message(source, txs_reply(&[&forged(2, third_tx.body.clone())]), NOW);
    node.drain_actions();
    let tx_id = third_tx.tx_hash();
    // Held in memory with its blocks, marked with its proof; nothing is written yet.
    assert_eq!(node.pending().held_proven_by(tx_id), Some(genesis));
    assert!(!node.storage().has_tx(tx_id));
    // A copy submitted locally is verified, replaces the held bytes and is pooled.
    assert_eq!(
        node.submit_transaction(third_tx.clone(), NOW),
        SubmitOutcome::Placed(Placement::Pool)
    );
    assert!(node.pool().contains(tx_id));
    assert_eq!(node.storage().tx(tx_id).as_ref(), Some(&third_tx));
    assert_eq!(node.storage().proven_by(tx_id), None);
    assert_eq!(node.pending().held_proven_by(tx_id), None);
}

#[test]
fn a_reverted_proven_body_gives_way_to_a_copy_whose_signature_verifies() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    // The bodies come with authorization bytes that verify nothing; the proof authorizes them.
    let unsigned = [
        forged(1, first_tx.body.clone()),
        forged(2, third_tx.body.clone()),
    ];
    bodies_from(&mut node, source, &blocks, &[&unsigned[0], &unsigned[1]]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    // A heavier chain reverts them. Their bytes do not verify, so neither is pooled; the
    // reverted blocks still hold them.
    let announcer = pool_peer(&mut node, 3);
    let mut parent = genesis;
    for nonce in 10..14 {
        let block = block_on(parent, &[], nonce);
        parent = block.hash();
        announce(&mut node, announcer, &block);
    }
    assert_eq!(node.tip().hash, parent);
    assert!(node.pool().is_empty());
    node.drain_actions();
    // An announced copy is fetched, and its verified signature replaces the held bytes.
    node.handle_message(
        announcer,
        Message::TxAnnounce(vec![first_tx.tx_hash()]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), announcer),
        vec![Message::GetTxs(vec![first_tx.tx_hash()])]
    );
    node.handle_message(announcer, txs_reply(&[&first_tx]), NOW);
    // A copy submitted locally does the same.
    assert_eq!(
        node.submit_transaction(third_tx.clone(), NOW),
        SubmitOutcome::Placed(Placement::Pool)
    );
    for transaction in [&first_tx, &third_tx] {
        let tx_id = transaction.tx_hash();
        assert!(node.pool().contains(tx_id));
        assert_eq!(node.storage().tx(tx_id).as_ref(), Some(transaction));
        assert_eq!(node.storage().proven_by(tx_id), None);
    }
}

#[test]
fn a_request_a_full_cap_held_back_goes_out_once_a_mismatch_drops_the_proof() {
    // Room for two proven senders: one proof of two transactions fills it.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        max_proven_senders: 2,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(prover, Message::AuthorizationProofs(vec![stranger]), NOW);
    node.drain_actions();
    // Another peer's request waits for room.
    let (source, asked) = headers_from(&mut node, 2, &blocks);
    assert_eq!(proof_requests(asked), vec![]);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    // The first body names its real sender: the proof goes, and with it every proven sender.
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
}

#[test]
#[should_panic(expected = "max_proven_senders must be at least 1")]
fn a_cap_of_no_proven_sender_is_refused() {
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        max_proven_senders: 0,
        ..AuthorizationProofSettings::DEFAULT
    };
    let _ = funded_node().with_authorization_proofs(Box::new(verifier), settings);
}

#[test]
fn a_proven_body_whose_own_signature_verifies_leaves_proven_senders_for_good() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    // The third block's body arrives with its real signature and is taken on the proof.
    node.handle_message(source, txs_reply(&[&third_tx]), NOW);
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);
    // Its account's nonce is taken in the pool by a better-paying transaction.
    let better = crate::transaction::test_support::transaction(2, 0, 5, 3, 50);
    assert_eq!(
        node.submit_transaction(better.clone(), NOW),
        SubmitOutcome::Placed(Placement::Pool)
    );
    // The pending blocks are forgotten, and the body is offered to the pool, which the better
    // transaction holds. Its signature verifies there, so the body counts as verified though it
    // is not pooled, and its pair does not come back.
    node.tick(NOW + 1_000_000);
    assert!(!node.pool().contains(third_tx.tx_hash()));
    assert_eq!(node.proven_sender(third_tx.tx_hash()), None);
    assert_eq!(node.metrics().signatures_verified, 2);
}

/// A node with `verdict`'s verifier that synced `three_blocks` from a peer without proofs.
fn synced_node(
    verdict: Result<(), ProofRejected>,
) -> (TestNode, Calls, Vec<RelayedBlock>, Vec<Transaction>) {
    let (mut node, calls) = verifying_node(verdict);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    (node, calls, blocks, vec![first_tx, third_tx])
}

#[test]
fn an_own_proof_of_the_current_chain_is_checked_kept_and_served() {
    let (mut node, calls, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    assert_eq!(
        node.authorization_proofs_end(),
        Some((genesis, crate::units::Height::GENESIS))
    );
    let proof = proof_of(genesis, &blocks, &[&txs[0], &txs[1]], b"own");
    assert_eq!(node.add_own_authorization_proof(proof.clone()), Ok(()));
    assert_eq!(*calls.lock().unwrap(), vec![proof.tx_senders()]);
    assert_eq!(
        node.authorization_proofs_end(),
        Some((blocks[2].hash(), crate::units::Height(3)))
    );
    let peer = pool_peer(&mut node, 4);
    node.handle_message(peer, Message::GetAuthorizationProofs(genesis), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![Message::AuthorizationProofs(vec![proof])]
    );
}

#[test]
fn an_own_proof_is_refused_with_its_reason() {
    use crate::node::OwnProofRefused;

    // No verifier: nothing is kept.
    let mut plain = funded_node();
    let genesis = plain.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let txs = [&first_tx, &third_tx];
    assert_eq!(plain.authorization_proofs_end(), None);
    assert_eq!(
        plain.add_own_authorization_proof(proof_of(genesis, &blocks, &txs, b"own")),
        Err(OwnProofRefused::NoVerifier)
    );

    let (mut node, _, blocks, _) = synced_node(Ok(()));
    // Not from the end of the node's proofs.
    assert_eq!(
        node.add_own_authorization_proof(proof_of(blocks[0].hash(), &blocks[1..], &txs, b"own")),
        Err(OwnProofRefused::NotExtending)
    );
    // A block the node never stored.
    let unknown = block_on(genesis, &[], 77);
    assert_eq!(
        node.add_own_authorization_proof(proof_of(genesis, &[unknown], &[], &[])),
        Err(OwnProofRefused::NotOnChain)
    );
    // One entry short of the range.
    let mut short = proof_of(genesis, &blocks, &txs, b"own");
    short.blocks.pop();
    assert_eq!(
        node.add_own_authorization_proof(short),
        Err(OwnProofRefused::Defect(ProofDefect::BlockCount))
    );
    // The verifier rejects it.
    let (mut node, _, blocks, _) = synced_node(Err(ProofRejected));
    assert_eq!(
        node.add_own_authorization_proof(proof_of(genesis, &blocks, &txs, b"own")),
        Err(OwnProofRefused::Defect(ProofDefect::Rejected))
    );
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn a_reorg_that_drops_proofs_asks_every_peer_again_from_the_new_end() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    // The node is on a one-block fork, with a proof of it, when a heavier chain arrives.
    let fork = block_on(genesis, &[], 9);
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &fork);
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let fork_proof = proof_of(genesis, std::slice::from_ref(&fork), &[], &[]);
    node.handle_message(source, Message::AuthorizationProofs(vec![fork_proof]), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetAuthorizationProofs(fork.hash())]
    );
    // The proofs reach height 1: the ID list of the heavier chain's first block is asked for.
    node.handle_message(source, tx_ids_reply(&blocks[..1]), NOW);
    // The heavier chain's peer has no proof past the fork's block, so the node stops asking it.
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![]
    );
    // The switch drops the fork's proof: every peer is asked again, from genesis.
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.handle_message(source, txs_reply(&[&first_tx, &third_tx]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    let actions = node.drain_actions();
    for peer in [source, announcer] {
        assert_eq!(
            proof_requests(messages_to(&actions, peer)),
            vec![Message::GetAuthorizationProofs(genesis)]
        );
    }
}

#[test]
fn a_reply_of_held_proofs_only_asks_its_peer_again_from_the_new_end() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let mut chain = vec![block_on(genesis, &[], 50)];
    for nonce in 51..53 {
        chain.push(block_on(chain.last().unwrap().hash(), &[], nonce));
    }
    let held = proof_of(genesis, &chain, &[], &[]);
    // Two peers are asked at once, from genesis, and both answer with the same proof.
    let (first_peer, _) = headers_from(&mut node, 1, &chain);
    let (second_peer, _) = headers_from(&mut node, 2, &chain);
    node.handle_message(
        first_peer,
        Message::AuthorizationProofs(vec![held.clone()]),
        NOW,
    );
    node.drain_actions();
    // The second reply holds only what the node took from the first: its peer is asked again,
    // from the new end, for what it may have past it.
    node.handle_message(second_peer, Message::AuthorizationProofs(vec![held]), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), second_peer)),
        vec![Message::GetAuthorizationProofs(chain[2].hash())]
    );
    // An empty answer from there ends it until the peer's next headers.
    node.handle_message(second_peer, Message::AuthorizationProofs(vec![]), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), second_peer)),
        vec![]
    );
}

#[test]
fn a_switch_onto_a_proven_chain_keeps_its_proof_while_requests_are_held_back() {
    // Room for one proven sender: the proof of two fills it, so the follow-up request waits.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        max_proven_senders: 1,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    // The node is on a two-block fork, so it switches only once the proven chain's third
    // block is complete, with the last body.
    let fork = block_on(genesis, &[], 9);
    let fork_tip = block_on(fork.hash(), &[], 10);
    let announcer = pool_peer(&mut node, 3);
    announce(&mut node, announcer, &fork);
    announce(&mut node, announcer, &fork_tip);
    assert_eq!(node.tip().hash, fork_tip.hash());
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(
        source,
        Message::AuthorizationProofs(vec![proof.clone()]),
        NOW,
    );
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![]
    );
    // The last body frees room and completes the chain, whose switch reverts the fork's block.
    // The request held back goes out once the switch is done, not in the middle of it, when
    // the proven chain is not yet the current one.
    let actions = bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().blocks_disconnected, 2);
    assert_eq!(node.metrics().authorization_proofs_dropped, 0);
    assert_eq!(node.storage().authorization_proofs(), vec![proof]);
    assert_eq!(
        proof_requests(messages_to(&actions, source)),
        vec![Message::GetAuthorizationProofs(blocks[2].hash())]
    );
}

#[test]
fn a_restart_on_a_table_whose_proofs_name_each_other_stops_at_the_cycle() {
    let mut node = funded_node();
    let genesis = node.tip().hash;
    let elsewhere = BlockHash(ledger_core::Digest([7; 32]));
    let empty_range = |after, last| AuthorizationProof {
        format: STANDARD_PROOF_FORMAT,
        after,
        last,
        blocks: vec![vec![]],
        proof: ProofBytes::new(Vec::new()).expect("under the cap"),
    };
    // A damaged table: the second proof leads back to genesis.
    node.storage.write(vec![
        crate::storage::WriteOp::PutAuthorizationProof {
            proof: empty_range(genesis, elsewhere),
        },
        crate::storage::WriteOp::PutAuthorizationProof {
            proof: empty_range(elsewhere, genesis),
        },
    ]);
    let (node, _) = with_verifier(node, Ok(()));
    let links: Vec<(BlockHash, BlockHash)> = node
        .proofs
        .as_ref()
        .expect("a verifier")
        .links
        .iter()
        .map(|link| (link.after, link.last))
        .collect();
    assert_eq!(links, vec![(genesis, elsewhere)]);
}

#[test]
fn a_pair_restored_after_its_proof_was_replaced_is_judged_by_the_proof_that_covers_it() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    // A proof of the first block, then one of the other two, which covers the third's pair.
    let first = proof_of(genesis, &blocks[..1], &[&first_tx], b"proof");
    let rest = proof_of(blocks[0].hash(), &blocks[1..], &[&third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![first, rest]), NOW);
    assert_eq!(node.metrics().authorization_proofs_verified, 2);
    // The third block's body was held, taken on a proof keyed by another `after` that has been
    // dropped since; its row keeps that `after`. Deleted unverified, its pair comes back on the
    // proof that covers it now.
    let tx_id = third_tx.tx_hash();
    node.proofs
        .as_mut()
        .expect("a verifier")
        .proven_senders
        .remove(&tx_id);
    let dropped_after = BlockHash(ledger_core::Digest([7; 32]));
    node.restore_proven_sender(tx_id, third_tx.body.sender, dropped_after);
    assert_eq!(
        node.proven_sender(tx_id),
        Some((third_tx.body.sender, blocks[0].hash()))
    );
    // A pair no held proof names stays out.
    let stranger = crate::transaction::test_support::transaction(3, 0, 2, 2, 50);
    node.restore_proven_sender(stranger.tx_hash(), stranger.body.sender, dropped_after);
    assert_eq!(node.proven_sender(stranger.tx_hash()), None);
}

#[test]
fn a_restart_does_not_trust_stored_proofs_of_another_format() {
    let mut node = funded_node();
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let mut other_format = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    other_format.format = STANDARD_PROOF_FORMAT.wrapping_add(1);
    node.storage
        .write(vec![crate::storage::WriteOp::PutAuthorizationProof {
            proof: other_format,
        }]);
    // A verifier of the standard format restores nothing from it: no chain of proofs, no
    // proven sender, and nothing to serve.
    let (mut node, _) = with_verifier(node, Ok(()));
    assert!(node.proofs.as_ref().expect("a verifier").links.is_empty());
    assert_eq!(node.proven_sender(first_tx.tx_hash()), None);
    let peer = pool_peer(&mut node, 1);
    node.drain_actions();
    node.handle_message(peer, Message::GetAuthorizationProofs(genesis), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![Message::AuthorizationProofs(vec![])]
    );
}

/// Three blocks on `parent` whose second transaction is ahead of its account's nonce at
/// `parent`, so that the pool refuses it: held for the pending blocks alone. Returns the
/// blocks and their two transactions.
fn blocks_with_a_tx_ahead(parent: BlockHash) -> (Vec<RelayedBlock>, Transaction, Transaction) {
    let (first_tx, ahead_tx) = (transaction(1, 0, 2, 2, 100), transaction(1, 1, 2, 3, 50));
    let first = block_on(parent, &[&first_tx], 1);
    let second = block_on(first.hash(), &[&ahead_tx], 2);
    let third = block_on(second.hash(), &[], 3);
    (vec![first, second, third], first_tx, ahead_tx)
}

#[test]
fn a_pair_that_contradicts_a_body_held_for_a_pending_block_disconnects_its_server() {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, ahead_tx) = blocks_with_a_tx_ahead(genesis);
    let (prover, _) = headers_from(&mut node, 1, &blocks);
    // The peer has no proof yet, so the blocks are fetched by their signatures.
    no_more_proofs_from(&mut node, prover);
    node.handle_message(prover, tx_ids_reply(&blocks), NOW);
    // The second block's body arrives, its signature verified, and the first's does not: it
    // is held in memory for the pending blocks, not in `txs`.
    node.handle_message(prover, txs_reply(&[&ahead_tx]), NOW);
    assert!(node.pending().holds(ahead_tx.tx_hash()));
    assert!(!node.storage().has_tx(ahead_tx.tx_hash()));
    // The end of the peer's headers has the node ask it for proofs again.
    node.handle_message(prover, Message::Headers(vec![]), NOW);
    node.drain_actions();

    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &ahead_tx], b"proof");
    stranger.blocks[1][0].sender = address(9);
    node.handle_message(prover, Message::AuthorizationProofs(vec![stranger]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            prover,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
}

#[test]
fn a_proven_body_held_for_a_pending_block_is_served_only_once_its_own_signature_verifies() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, ahead_tx) = blocks_with_a_tx_ahead(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &ahead_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    // The second block's body comes and the proof authorizes it, its signature unchecked; the
    // first block's never comes, so the blocks stay pending.
    node.handle_message(source, txs_reply(&[&ahead_tx]), NOW);
    node.drain_actions();
    let tx_id = ahead_tx.tx_hash();
    assert_eq!(node.pending().held_proven_by(tx_id), Some(genesis));
    assert_eq!(node.metrics().signatures_verified, 0);

    // Not served: its signature was never verified (design §2.3).
    let peer = pool_peer(&mut node, 2);
    node.handle_message(peer, Message::GetTxs(vec![tx_id]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![Message::Txs(TxsReply {
            txs: vec![],
            not_found: vec![tx_id],
        })]
    );

    // Announced, the held bytes are placed, their signature verified first. The pool refuses
    // a transaction ahead of its account's nonce; it stays held, now as verified, and served.
    node.handle_message(peer, Message::TxAnnounce(vec![tx_id]), NOW);
    node.drain_actions();
    assert_eq!(node.metrics().signatures_verified, 1);
    assert!(!node.pool().contains(tx_id));
    assert!(node.pending().holds(tx_id));
    assert_eq!(node.pending().held_proven_by(tx_id), None);
    node.handle_message(peer, Message::GetTxs(vec![tx_id]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![Message::Txs(TxsReply {
            txs: vec![ahead_tx.clone()],
            not_found: vec![],
        })]
    );
}
