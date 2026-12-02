//! Sync with authorization proofs (design §8.4 to §8.6), against a verifier double that answers
//! a fixed verdict and records the pairs it was asked about.

use std::sync::{Arc, Mutex};

use crate::authorization_proof::{
    AuthorizationProof, AuthorizationProofSettings, AuthorizationProofVerifier, ChainProof,
    ProofBytes, ProofDefect, ProofOutput, ProofRejected, ProvenRange, ProvenRangesReply,
    STANDARD_PROOF_FORMAT, TxSender,
};
use crate::block::RelayedBlock;
use crate::block::test_support::sealed;
use crate::hash::{BlockHash, TxHash};
use crate::merkle::tx_list_root;
use crate::message::{BodiesReply, GetHeaders, Message, TxsReply};
use crate::node::tests::{
    FUNDS, NOW, TestNode, announce, balance, block_on, connect_with_work, disconnects, funded,
    messages_to, node_with, pool_peer, three_blocks, tx_ids_reply, txs_reply,
};
use crate::node::{Action, DisconnectReason, Node, Placement, SubmitOutcome};
use crate::storage::{MemoryStorage, Storage, WriteOp};
use crate::transaction::Transaction;
use crate::transaction::test_support::{address, body, forged, signed_by, transaction};
use crate::units::{Height, PeerId, Work};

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

    /// The Merkle root of the list's transaction IDs: one output per list.
    fn list_output(&self, tx_senders: &[TxSender]) -> ProofOutput {
        let tx_ids: Vec<TxHash> = tx_senders.iter().map(|pair| pair.tx_id).collect();
        ProofOutput(*tx_list_root(&tx_ids).as_bytes())
    }

    /// Each byte of `left`, tripled, plus the byte of `right`: it depends on the order.
    fn combined_output(&self, left: &ProofOutput, right: &ProofOutput) -> ProofOutput {
        ProofOutput(std::array::from_fn(|index| {
            left.0[index].wrapping_mul(3).wrapping_add(right.0[index])
        }))
    }

    /// The proof of an output is, here, the output's own bytes.
    fn verify_output(&self, output: &ProofOutput, proof: &[u8]) -> Result<(), ProofRejected> {
        self.verdict?;
        if proof == output.0 {
            Ok(())
        } else {
            Err(ProofRejected)
        }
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

/// `source` answers the node's request for `transaction`: with its body alone if the node asked
/// for that, a verified proof naming its pair (design §8.8), and otherwise whole.
fn answer(node: &mut TestNode, source: PeerId, transaction: &Transaction) {
    let body_only = node
        .in_flight
        .get(&transaction.tx_hash())
        .is_some_and(|request| request.body_only);
    let reply = if body_only {
        Message::Bodies(BodiesReply {
            bodies: vec![transaction.body.clone()],
            not_found: vec![],
        })
    } else {
        txs_reply(&[transaction])
    };
    node.handle_message(source, reply, NOW);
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
        answer(node, source, transaction);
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
    // Asked for without its authorization, as the proof names its pair.
    answer(&mut node, source, &first_tx);
    let actions = node.drain_actions();
    assert_eq!(
        disconnects(&actions),
        vec![(
            prover,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    // Its signature is needed now: it is asked for again, whole, and verified.
    assert_eq!(
        messages_to(&actions, source),
        vec![Message::GetTxs(vec![first_tx.tx_hash()])]
    );
    answer(&mut node, source, &first_tx);
    // The next one was asked for as a body while the proof stood; it is asked for whole too.
    answer(&mut node, source, &third_tx);
    answer(&mut node, source, &third_tx);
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
fn after_a_dropped_proof_its_transactions_stay_authorized_and_wait_for_a_signed_copy() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    assert_eq!(node.metrics().signatures_verified, 0);

    // A heavier chain of empty blocks: the switch reverts the proven range, and its
    // transactions return. Held without their authorization, they stay authorized by the
    // proof that is gone, and none is pooled: that needs a copy whose signature verifies.
    let announcer = pool_peer(&mut node, 3);
    let mut parent = genesis;
    for nonce in 10..14 {
        let block = block_on(parent, &[], nonce);
        parent = block.hash();
        announce(&mut node, announcer, &block);
    }
    assert_eq!(node.tip().hash, parent);
    assert_eq!(node.metrics().authorization_proofs_dropped, 1);
    assert_eq!(node.metrics().signatures_verified, 0);
    assert!(node.pool().is_empty());
    for transaction in [&first_tx, &third_tx] {
        let tx_id = transaction.tx_hash();
        assert_eq!(node.storage().proven_by(tx_id), Some(genesis));
        assert_eq!(node.storage().tx(tx_id), None);
        assert_eq!(
            node.storage().tx_body(tx_id),
            Some(transaction.body.clone())
        );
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
    answer(&mut node, relay, &first_tx);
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
    answer(&mut node, relay, &first_tx);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(proven_senders(&node), 1);
}

#[test]
fn a_body_of_another_sender_from_the_proofs_own_server_is_not_taken_on_the_proof() {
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
    // The body comes without its authorization: it shows the proof wrong, but nothing
    // verifies it. It is asked for again, whole, before its server is disconnected.
    answer(&mut node, source, &first_tx);
    let actions = node.drain_actions();
    assert_eq!(
        messages_to(&actions, source),
        vec![Message::GetTxs(vec![first_tx.tx_hash()])]
    );
    assert_eq!(
        disconnects(&actions),
        vec![(
            source,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    assert_eq!(node.metrics().txs_authorized_by_proof, 0);
    assert!(!node.storage().has_tx(first_tx.tx_hash()));
    assert_eq!(node.tip().hash, genesis);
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
    answer(&mut node, relay, &first_tx);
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
    answer(&mut node, source, &first_tx);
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
    // The proof names its transaction, so that is asked for as its body alone.
    node.handle_message(source, tx_ids_reply(&blocks[..1]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBodies(vec![first_tx.tx_hash()])]
    );
    answer(&mut node, source, &first_tx);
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
    answer(&mut node, source, &first_tx);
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

#[test]
fn a_peer_of_a_version_without_body_requests_is_asked_for_whole_transactions() {
    use crate::message::Handshake;
    use crate::peer::Direction;
    use crate::units::ProtocolVersion;

    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    // A peer that speaks version 3, which has no `GetBodies`.
    let source = PeerId(1);
    let address = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
    node.peer_connected(source, address, Direction::Outbound, NOW);
    let handshake = Message::Handshake(Handshake {
        version: ProtocolVersion::V3,
        network: node.config().network,
        relay_txs: true,
        seals_candidates: false,
        tip: genesis,
        work: Work(4),
    });
    node.handle_message(source, handshake, NOW);
    assert!(!node.takes_body_requests(source));
    let headers = blocks.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(source, Message::Headers(headers), NOW);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.drain_actions();

    // The proof names both transactions, and they are asked for whole: the peer could not
    // decode a request for bodies. They are still taken on the proof, and their
    // authorizations are not kept.
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetTxs(vec![
            first_tx.tx_hash(),
            third_tx.tx_hash()
        ])]
    );
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    node.handle_message(source, txs_reply(&[&third_tx]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.metrics().txs_authorized_by_proof, 2);
    assert_eq!(node.storage().tx(first_tx.tx_hash()), None);
    assert_eq!(
        node.storage().tx_body(first_tx.tx_hash()),
        Some(first_tx.body.clone())
    );
}

#[test]
fn a_node_that_keeps_authorizations_asks_for_proven_transactions_whole_and_verifies_them() {
    // A prover's node: it holds a verifier and keeps every authorization.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        discard_proven_authorizations: false,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.drain_actions();
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetTxs(vec![
            first_tx.tx_hash(),
            third_tx.tx_hash()
        ])]
    );
    node.handle_message(source, txs_reply(&[&first_tx]), NOW);
    node.handle_message(source, txs_reply(&[&third_tx]), NOW);
    assert_eq!(node.tip().hash, blocks[2].hash());
    // It can prove these blocks again: it holds their transactions whole, each verified.
    assert_eq!(node.metrics().signatures_verified, 2);
    assert_eq!(node.metrics().txs_authorized_by_proof, 0);
    assert_eq!(node.metrics().authorizations_discarded, 0);
    for transaction in [&first_tx, &third_tx] {
        let tx_id = transaction.tx_hash();
        assert_eq!(node.storage().tx(tx_id), Some(transaction.clone()));
        assert_eq!(node.storage().proven_by(tx_id), None);
    }
}

/// A synced node that holds its own proofs of three ranges, one per block: the first block's
/// transaction, none (the second block is empty), and the third block's. Returns the outputs
/// of the first and third ranges' proofs.
fn node_with_three_own_ranges() -> (TestNode, Vec<RelayedBlock>, [ProofOutput; 2]) {
    let (mut node, _, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    let ranges = [
        proof_of(genesis, &blocks[..1], &[&txs[0]], b"first"),
        proof_of(blocks[0].hash(), &blocks[1..2], &[], &[]),
        proof_of(blocks[1].hash(), &blocks[2..], &[&txs[1]], b"third"),
    ];
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let outputs = [0, 2].map(|index| verifier.list_output(&ranges[index].tx_senders()));
    for range in ranges {
        assert_eq!(node.add_own_authorization_proof(range), Ok(()));
    }
    (node, blocks, outputs)
}

/// The chain proof ending at `last`, which the test verifier accepts when its bytes are
/// `output`'s.
fn chain_proof_of(last: BlockHash, output: ProofOutput) -> ChainProof {
    ChainProof {
        format: STANDARD_PROOF_FORMAT,
        last,
        proof: ProofBytes::new(output.0.to_vec()).expect("under the cap"),
    }
}

#[test]
fn the_chain_proof_grows_by_the_ranges_asked_for_and_skips_a_range_without_transactions() {
    use crate::node::{ChainProofRange, ChainProofStep};
    use crate::units::Height;

    let (mut node, blocks, [first_output, third_output]) = node_with_three_own_ranges();
    let first_range = ChainProofRange {
        proof: ProofBytes::new(b"first".to_vec()).unwrap(),
        output: first_output,
        last: blocks[0].hash(),
        last_height: Height(1),
    };
    let third_range = ChainProofRange {
        proof: ProofBytes::new(b"third".to_vec()).unwrap(),
        output: third_output,
        last: blocks[2].hash(),
        last_height: Height(3),
    };
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.next_chain_proof_step(0, Height(u64::MAX)), None);
    // Every range with transactions, from genesis, when as many are asked for: the second
    // range has none, and is skipped.
    assert_eq!(
        node.next_chain_proof_step(16, Height(u64::MAX)),
        Some(ChainProofStep {
            chain: None,
            ranges: vec![first_range.clone(), third_range.clone()],
        })
    );
    // One at a time: the chain proof up to the first range is that range's proof.
    assert_eq!(
        node.next_chain_proof_step(1, Height(u64::MAX)),
        Some(ChainProofStep {
            chain: None,
            ranges: vec![first_range],
        })
    );
    let first = chain_proof_of(blocks[0].hash(), first_output);
    assert_eq!(node.chain_proof_height(), None);
    assert_eq!(node.add_own_chain_proof(first.clone()), Ok(()));
    assert_eq!(node.chain_proof(), Some(first.clone()));
    assert_eq!(node.chain_proof_height(), Some(Height(1)));

    // The next range with transactions is the third.
    assert_eq!(
        node.next_chain_proof_step(16, Height(u64::MAX)),
        Some(ChainProofStep {
            chain: Some((first.proof, first_output)),
            ranges: vec![third_range],
        })
    );
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let both = verifier.combined_output(&first_output, &third_output);
    // The same output ends at the second range too, which adds nothing to it.
    let at_second = chain_proof_of(blocks[1].hash(), first_output);
    assert_eq!(node.add_own_chain_proof(at_second.clone()), Ok(()));
    assert_eq!(node.chain_proof(), Some(at_second));
    let whole = chain_proof_of(blocks[2].hash(), both);
    assert_eq!(node.add_own_chain_proof(whole.clone()), Ok(()));
    assert_eq!(node.chain_proof(), Some(whole.clone()));
    assert_eq!(node.storage().chain_proof(), Some(whole));
    // It reaches the last range: nothing is left to combine.
    assert_eq!(node.next_chain_proof_step(16, Height(u64::MAX)), None);
}

#[test]
fn a_chain_proof_is_refused_with_its_reason_and_the_one_held_stays() {
    use crate::node::ChainProofRefused;

    let (mut node, blocks, [first_output, third_output]) = node_with_three_own_ranges();
    let first = chain_proof_of(blocks[0].hash(), first_output);
    assert_eq!(node.add_own_chain_proof(first.clone()), Ok(()));

    // Another format.
    let mut other_format = chain_proof_of(blocks[2].hash(), third_output);
    other_format.format = STANDARD_PROOF_FORMAT + 1;
    assert_eq!(
        node.add_own_chain_proof(other_format),
        Err(ChainProofRefused::Format {
            found: STANDARD_PROOF_FORMAT + 1
        })
    );
    // A block no range of the node ends at.
    assert_eq!(
        node.add_own_chain_proof(chain_proof_of(node.chain().genesis_hash(), first_output)),
        Err(ChainProofRefused::NotARangeEnd)
    );
    // The first range's proof is not the chain proof up to the third, nor is the two outputs
    // combined in the other order.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    for wrong in [
        first_output,
        verifier.combined_output(&third_output, &first_output),
    ] {
        assert_eq!(
            node.add_own_chain_proof(chain_proof_of(blocks[2].hash(), wrong)),
            Err(ChainProofRefused::Rejected)
        );
    }
    assert_eq!(node.chain_proof(), Some(first));

    // A node without a verifier keeps none, and has nothing to combine.
    let mut plain = funded_node();
    assert_eq!(
        plain.add_own_chain_proof(chain_proof_of(blocks[0].hash(), first_output)),
        Err(ChainProofRefused::NoVerifier)
    );
    assert_eq!(plain.next_chain_proof_step(16, Height(u64::MAX)), None);
    assert_eq!(plain.chain_proof(), None);

    // Ranges without a transaction have nothing to prove.
    let (mut empty, _) = verifying_node(Ok(()));
    let genesis = empty.tip().hash;
    let lone = block_on(genesis, &[], 1);
    let announcer = pool_peer(&mut empty, 3);
    announce(&mut empty, announcer, &lone);
    assert_eq!(
        empty.add_own_authorization_proof(proof_of(genesis, std::slice::from_ref(&lone), &[], &[])),
        Ok(())
    );
    assert_eq!(empty.next_chain_proof_step(16, Height(u64::MAX)), None);
    assert_eq!(
        empty.add_own_chain_proof(chain_proof_of(lone.hash(), first_output)),
        Err(ChainProofRefused::NoTransactions)
    );
}

#[test]
fn dropping_the_range_a_chain_proof_ends_at_drops_the_chain_proof() {
    let (mut node, blocks, [first_output, third_output]) = node_with_three_own_ranges();
    // A node that keeps its ranges' proofs under the chain proof; one that drops them is in
    // `a_reorg_under_the_chain_proof_drops_the_ranges_whose_proofs_it_replaced`.
    node.proofs
        .as_mut()
        .unwrap()
        .settings
        .drop_range_proofs_under_chain_proof = false;
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let whole = chain_proof_of(
        blocks[2].hash(),
        verifier.combined_output(&first_output, &third_output),
    );
    assert_eq!(node.add_own_chain_proof(whole), Ok(()));

    // The third range's proof goes, as on a reorg below its end: the chain proof ended there.
    let ops = node.drop_proofs_from(2);
    assert_eq!(
        ops,
        vec![
            WriteOp::DeleteAuthorizationProof {
                after: blocks[1].hash()
            },
            WriteOp::DeleteChainProof,
        ]
    );
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.chain_proof_height(), None);
    // The prover starts it again from the first range.
    assert_eq!(
        node.next_chain_proof_step(1, Height(u64::MAX))
            .map(|step| (step.chain, step.ranges[0].last)),
        Some((None, blocks[0].hash()))
    );

    // A chain proof that ends before the dropped ranges stays.
    let first = chain_proof_of(blocks[0].hash(), first_output);
    assert_eq!(node.add_own_chain_proof(first.clone()), Ok(()));
    assert_eq!(
        node.drop_proofs_from(1),
        vec![WriteOp::DeleteAuthorizationProof {
            after: blocks[0].hash()
        }]
    );
    assert_eq!(node.chain_proof(), Some(first));
}

#[test]
fn a_restart_keeps_the_chain_proof_only_while_its_last_range_is_held() {
    let restart = |node: TestNode| {
        let storage: MemoryStorage = node.into_storage();
        let restarted = Node::new(
            funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]),
            storage,
            crate::rules::test_support::rules(),
            NOW,
        );
        with_verifier(restarted, Ok(())).0
    };
    let (mut node, blocks, [first_output, third_output]) = node_with_three_own_ranges();
    let first = chain_proof_of(blocks[0].hash(), first_output);
    assert_eq!(node.add_own_chain_proof(first.clone()), Ok(()));
    let mut node = restart(node);
    assert_eq!(node.chain_proof(), Some(first.clone()));
    // The ranges' outputs were computed again from the stored proofs: the next step is the
    // same as before the restart.
    assert_eq!(
        node.next_chain_proof_step(16, Height(u64::MAX))
            .map(|step| (
                step.chain,
                step.ranges
                    .iter()
                    .map(|range| (range.output, range.last))
                    .collect::<Vec<_>>()
            )),
        Some((
            Some((first.proof, first_output)),
            vec![(third_output, blocks[2].hash())]
        ))
    );

    // A stored chain proof whose last range the node no longer holds is not its chain proof.
    let genesis = node.chain().genesis_hash();
    node.storage
        .write(vec![WriteOp::DeleteAuthorizationProof { after: genesis }]);
    let node = restart(node);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(genesis)
    );
    assert_eq!(node.chain_proof(), None);
}

/// The chain proof of all three ranges of [`node_with_three_own_ranges`].
fn chain_proof_of_three_ranges(blocks: &[RelayedBlock], outputs: [ProofOutput; 2]) -> ChainProof {
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    chain_proof_of(
        blocks[2].hash(),
        verifier.combined_output(&outputs[0], &outputs[1]),
    )
}

/// The proof bytes the node stores for the range that follows `after`.
fn stored_proof_bytes(node: &TestNode, after: BlockHash) -> Vec<u8> {
    node.storage()
        .authorization_proof(after)
        .expect("the range is stored")
        .proof
        .as_slice()
        .to_vec()
}

#[test]
fn a_chain_proof_takes_the_place_of_the_proofs_of_the_ranges_it_covers() {
    let (mut node, blocks, outputs) = node_with_three_own_ranges();
    let genesis = node.chain().genesis_hash();
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    // By range, whatever order the storage lists them in.
    let pairs_stored = |node: &TestNode| -> Vec<Vec<TxSender>> {
        [genesis, hashes[0], hashes[1]]
            .iter()
            .map(|after| {
                node.storage()
                    .authorization_proof(*after)
                    .expect("the range is stored")
                    .tx_senders()
            })
            .collect()
    };
    let pairs_before = pairs_stored(&node);
    assert_eq!(stored_proof_bytes(&node, genesis), b"first".to_vec());

    // The chain proof up to the first range: that range's own proof goes, its pairs stay, and
    // the third range, past the chain proof, keeps its proof.
    let first = chain_proof_of(hashes[0], outputs[0]);
    assert_eq!(node.add_own_chain_proof(first.clone()), Ok(()));
    assert_eq!(stored_proof_bytes(&node, genesis), Vec::<u8>::new());
    assert_eq!(stored_proof_bytes(&node, hashes[1]), b"third".to_vec());
    assert_eq!(node.metrics().range_proofs_dropped_under_chain_proof, 1);
    assert_eq!(pairs_stored(&node), pairs_before);
    // The next step needs the chain proof and the third range's proof, not the first's.
    let step = node
        .next_chain_proof_step(16, Height(u64::MAX))
        .expect("the third range is past the chain proof");
    assert_eq!(step.chain, Some((first.proof, outputs[0])));
    assert_eq!(step.ranges.len(), 1);
    assert_eq!(step.ranges[0].last, hashes[2]);

    // The chain proof of all three: one proof is all the node holds. The second range has no
    // transactions and never had a proof: it is not counted.
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    assert_eq!(node.add_own_chain_proof(whole.clone()), Ok(()));
    assert_eq!(stored_proof_bytes(&node, hashes[1]), Vec::<u8>::new());
    assert_eq!(node.metrics().range_proofs_dropped_under_chain_proof, 2);
    assert_eq!(pairs_stored(&node), pairs_before);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(hashes[2])
    );
    assert_eq!(node.next_chain_proof_step(16, Height(u64::MAX)), None);

    // It serves the ranges listed with the chain proof, and no range's own proof.
    let (asker, _) = headers_from_a_peer_with_ranges(&mut node, 2, &[]);
    node.drain_actions();
    node.handle_message(asker, Message::GetProvenRanges(genesis), NOW);
    node.handle_message(asker, Message::GetAuthorizationProofs(genesis), NOW);
    let served = messages_to(&node.drain_actions(), asker);
    assert_eq!(served.len(), 2);
    let Message::ProvenRanges(listed) = &served[0] else {
        panic!("not a listing: {:?}", served[0]);
    };
    assert_eq!(
        listed
            .ranges
            .iter()
            .map(|range| (range.after, range.last))
            .collect::<Vec<_>>(),
        vec![
            (genesis, hashes[0]),
            (hashes[0], hashes[1]),
            (hashes[1], hashes[2])
        ]
    );
    assert_eq!(listed.chain_proof, Some(whole.clone()));
    assert_eq!(served[1], Message::AuthorizationProofs(vec![]));

    // A restart finds the same: the ranges stand on the stored chain proof.
    let node = restarted(node);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(hashes[2])
    );
    assert_eq!(node.chain_proof(), Some(whole));
    assert_eq!(pairs_stored(&node), pairs_before);
}

#[test]
fn a_node_set_to_keep_its_ranges_proofs_keeps_them_under_the_chain_proof() {
    let (mut node, blocks, outputs) = node_with_three_own_ranges();
    let genesis = node.chain().genesis_hash();
    node.proofs
        .as_mut()
        .unwrap()
        .settings
        .drop_range_proofs_under_chain_proof = false;
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    assert_eq!(node.add_own_chain_proof(whole), Ok(()));
    assert_eq!(stored_proof_bytes(&node, genesis), b"first".to_vec());
    assert_eq!(
        stored_proof_bytes(&node, blocks[1].hash()),
        b"third".to_vec()
    );
    assert_eq!(node.metrics().range_proofs_dropped_under_chain_proof, 0);
    // And it asks no peer for a chain proof to put in their place.
    let (source, _) = headers_from_a_peer_of(&mut node, 2, &[], crate::units::ProtocolVersion::V6);
    node.request_proofs(source);
    node.handle_message(
        source,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    no_more_proofs_from(&mut node, source);
    let asked = messages_to(&node.drain_actions(), source);
    assert!(
        !asked
            .iter()
            .any(|message| matches!(message, Message::GetChainProof(_))),
        "{asked:?}"
    );
}

#[test]
fn a_reorg_under_the_chain_proof_drops_the_ranges_whose_proofs_it_replaced() {
    let (mut node, blocks, outputs) = node_with_three_own_ranges();
    let genesis = node.chain().genesis_hash();
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    assert_eq!(node.add_own_chain_proof(whole), Ok(()));

    // The third range goes, as on a reorg below its end. The chain proof ended there, and it
    // was the only proof left of the ranges before it: nothing proves them now, so they go
    // too, and the prover proves them again from the authorizations it keeps.
    assert_eq!(
        node.drop_proofs_from(2),
        vec![
            WriteOp::DeleteAuthorizationProof { after: genesis },
            WriteOp::DeleteAuthorizationProof {
                after: blocks[0].hash()
            },
            WriteOp::DeleteAuthorizationProof {
                after: blocks[1].hash()
            },
            WriteOp::DeleteChainProof,
        ]
    );
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(genesis)
    );
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.next_chain_proof_step(16, Height(u64::MAX)), None);
}

#[test]
fn the_chain_proof_stays_at_or_below_the_height_given() {
    let (mut node, blocks, outputs) = node_with_three_own_ranges();
    let lasts = |node: &TestNode, max_height: u64| -> Option<Vec<BlockHash>> {
        node.next_chain_proof_step(16, Height(max_height))
            .map(|step| step.ranges.iter().map(|range| range.last).collect())
    };
    // The ranges end at heights 1, 2 and 3; the second has no transactions.
    assert_eq!(lasts(&node, 0), None);
    assert_eq!(lasts(&node, 1), Some(vec![blocks[0].hash()]));
    assert_eq!(lasts(&node, 2), Some(vec![blocks[0].hash()]));
    assert_eq!(
        lasts(&node, 3),
        Some(vec![blocks[0].hash(), blocks[2].hash()])
    );
    // Past the chain proof it is the same limit.
    let first = chain_proof_of(blocks[0].hash(), outputs[0]);
    assert_eq!(node.add_own_chain_proof(first), Ok(()));
    assert_eq!(lasts(&node, 2), None);
    assert_eq!(lasts(&node, 3), Some(vec![blocks[2].hash()]));
}

/// A node that holds its own proofs of three ranges, and a peer of the version with
/// `GetChainProof` that has just answered that it has no proof past them. Returns what the
/// node sent the peer after that answer.
fn level_with_a_peer_that_serves_chain_proofs() -> (
    TestNode,
    Vec<RelayedBlock>,
    [ProofOutput; 2],
    PeerId,
    Vec<Message>,
) {
    let (mut node, blocks, outputs) = node_with_three_own_ranges();
    let (source, _) = headers_from_a_peer_of(&mut node, 2, &[], crate::units::ProtocolVersion::V6);
    // As when the peer's next headers come: it is asked for its ranges, then for proofs, and
    // has neither past the node's end.
    node.request_proofs(source);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetProvenRanges(blocks[2].hash())]
    );
    node.handle_message(
        source,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    no_more_proofs_from(&mut node, source);
    let sent = messages_to(&node.drain_actions(), source);
    (node, blocks, outputs, source, sent)
}

#[test]
fn a_node_level_with_a_peer_swaps_its_ranges_proofs_for_the_peers_chain_proof() {
    let (mut node, blocks, outputs, source, sent) = level_with_a_peer_that_serves_chain_proofs();
    let genesis = node.chain().genesis_hash();
    // It holds ranges with their own proofs and no chain proof: it asks for the peer's.
    assert_eq!(
        sent.iter()
            .filter(|message| matches!(message, Message::GetChainProof(_)))
            .collect::<Vec<_>>(),
        vec![&Message::GetChainProof(genesis)]
    );
    // An answer from a peer that was not asked is ignored.
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    let unasked = pool_peer(&mut node, 4);
    node.drain_actions();
    node.handle_message(unasked, Message::ChainProof(Some(whole.clone())), NOW);
    assert_eq!(node.chain_proof(), None);

    // The peer's chain proof ends at the node's last range and verifies for the node's ranges:
    // it is kept in their proofs' place.
    node.handle_message(source, Message::ChainProof(Some(whole.clone())), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.chain_proof(), Some(whole.clone()));
    assert_eq!(node.storage().chain_proof(), Some(whole.clone()));
    assert_eq!(node.metrics().chain_proofs_verified, 1);
    assert_eq!(node.metrics().range_proofs_dropped_under_chain_proof, 2);
    assert_eq!(stored_proof_bytes(&node, genesis), Vec::<u8>::new());
    assert_eq!(
        stored_proof_bytes(&node, blocks[1].hash()),
        Vec::<u8>::new()
    );
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[2].hash())
    );

    // The same answer again was not asked for, and nothing is left to swap: the peer is not
    // asked again when it next has no more proofs.
    node.handle_message(source, Message::ChainProof(Some(whole.clone())), NOW);
    assert_eq!(node.metrics().chain_proofs_verified, 1);
    node.handle_message(source, Message::GetChainProof(genesis), NOW);
    node.handle_message(source, Message::GetChainProof(blocks[0].hash()), NOW);
    node.handle_message(source, Message::GetChainProof(blocks[2].hash()), NOW);
    node.handle_message(
        source,
        Message::GetChainProof(BlockHash::from([9; 32])),
        NOW,
    );
    // It serves it on: to a node that holds no chain proof or a shorter one, not to one that
    // holds as much, nor from a block that ends no range.
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::ChainProof(Some(whole.clone())),
            Message::ChainProof(Some(whole)),
            Message::ChainProof(None),
            Message::ChainProof(None),
        ]
    );
}

#[test]
fn a_chain_proof_the_node_cannot_use_is_ignored_and_its_peer_not_asked_again() {
    // Not of the node's ranges; of another format; ending at a block that ends no range of
    // the node's.
    type MakeChainProof = fn(&[RelayedBlock], [ProofOutput; 2]) -> ChainProof;
    let unusable: [MakeChainProof; 3] = [
        |blocks, outputs| chain_proof_of(blocks[2].hash(), outputs[0]),
        |blocks, outputs| {
            let mut other_format = chain_proof_of_three_ranges(blocks, outputs);
            other_format.format = STANDARD_PROOF_FORMAT + 1;
            other_format
        },
        |blocks, outputs| {
            let mut ends_elsewhere = chain_proof_of_three_ranges(blocks, outputs);
            ends_elsewhere.last = BlockHash::from([9; 32]);
            ends_elsewhere
        },
    ];
    for make in unusable {
        let (mut node, blocks, outputs, source, _) = level_with_a_peer_that_serves_chain_proofs();
        let genesis = node.chain().genesis_hash();
        node.handle_message(
            source,
            Message::ChainProof(Some(make(&blocks, outputs))),
            NOW,
        );
        // No penalty: the peer may cut the chain into other ranges.
        assert_eq!(node.drain_actions(), vec![]);
        assert_eq!(node.chain_proof(), None);
        assert_eq!(node.metrics().chain_proofs_verified, 0);
        assert_eq!(node.metrics().range_proofs_dropped_under_chain_proof, 0);
        assert_eq!(stored_proof_bytes(&node, genesis), b"first".to_vec());
        // Each answer is a whole proof: the peer is not asked for it again.
        node.request_chain_proof(source);
        assert_eq!(node.drain_actions(), vec![]);
    }
}

#[test]
fn an_own_chain_proof_that_ends_no_further_than_the_one_held_is_refused() {
    use crate::node::ChainProofRefused;

    let (mut node, blocks, outputs) = node_with_three_own_ranges();
    let genesis = node.chain().genesis_hash();
    // A peer's chain proof of all three ranges is kept while the node's prover still
    // combines one of the first range alone.
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    assert_eq!(node.add_own_chain_proof(whole.clone()), Ok(()));
    let shorter = chain_proof_of(blocks[0].hash(), outputs[0]);
    assert_eq!(
        node.add_own_chain_proof(shorter),
        Err(ChainProofRefused::NotPastHeld)
    );
    assert_eq!(
        node.add_own_chain_proof(whole.clone()),
        Err(ChainProofRefused::NotPastHeld)
    );
    // The longer one stands, and every range under it is still the node's after a restart:
    // under the shorter one the third range, whose own proof went, would have had none.
    assert_eq!(node.chain_proof(), Some(whole.clone()));
    assert_eq!(stored_proof_bytes(&node, genesis), Vec::<u8>::new());
    let node = restarted(node);
    assert_eq!(node.chain_proof(), Some(whole));
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[2].hash())
    );
}

#[test]
fn the_second_of_two_peers_to_answer_with_the_same_chain_proof_stays_askable() {
    let (mut node, blocks, outputs, first, _) = level_with_a_peer_that_serves_chain_proofs();
    let genesis = node.chain().genesis_hash();
    let (second, _) = headers_from_a_peer_of(&mut node, 3, &[], crate::units::ProtocolVersion::V6);
    node.request_chain_proof(second);
    assert_eq!(
        messages_to(&node.drain_actions(), second),
        vec![Message::GetChainProof(genesis)]
    );
    // Both were asked while the node held no chain proof, and both serve the same one.
    let first_range = chain_proof_of(blocks[0].hash(), outputs[0]);
    node.handle_message(first, Message::ChainProof(Some(first_range.clone())), NOW);
    node.handle_message(second, Message::ChainProof(Some(first_range.clone())), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.chain_proof(), Some(first_range));
    assert_eq!(node.metrics().chain_proofs_verified, 1);
    // The second answer brought nothing new, by no fault of its peer: when that peer's chain
    // proof has grown it is asked again, from the end of the one the node holds.
    assert!(
        !node
            .proofs
            .as_ref()
            .unwrap()
            .chain_proof_unusable
            .contains(&second)
    );
    node.request_chain_proof(second);
    assert_eq!(
        messages_to(&node.drain_actions(), second),
        vec![Message::GetChainProof(blocks[0].hash())]
    );
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    node.handle_message(second, Message::ChainProof(Some(whole.clone())), NOW);
    assert_eq!(node.chain_proof(), Some(whole));
    assert_eq!(node.metrics().chain_proofs_verified, 2);
}

#[test]
fn a_chain_proof_asked_for_before_proofs_were_dropped_is_not_awaited_after() {
    let (mut node, blocks, outputs, source, _) = level_with_a_peer_that_serves_chain_proofs();
    let genesis = node.chain().genesis_hash();
    // The third range goes, as on a reorg below its end, while the answer is on its way,
    // and the peer is asked again before that answer comes.
    node.drop_proofs_from(2);
    node.drain_actions();
    node.request_chain_proof(source);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetChainProof(genesis)]
    );
    // The first answer is to the request before the drop, of a range the node no longer
    // holds. It is not taken for the answer to the second request: it does not mark its
    // peer, and the second request stays open.
    let whole = chain_proof_of_three_ranges(&blocks, outputs);
    node.handle_message(source, Message::ChainProof(Some(whole)), NOW);
    // The peers are asked for proofs again from the new end, as after any drop; nobody is
    // disconnected.
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.metrics().chain_proofs_verified, 0);
    let state = node.proofs.as_ref().unwrap();
    assert!(!state.chain_proof_unusable.contains(&source));
    assert!(state.chain_proof_requested.contains(&source));
    assert!(state.chain_proof_answers_to_ignore.is_empty());
    // The answer to the second request is of the ranges the node holds now, and is kept.
    let first_range = chain_proof_of(blocks[0].hash(), outputs[0]);
    node.handle_message(source, Message::ChainProof(Some(first_range.clone())), NOW);
    assert_eq!(node.chain_proof(), Some(first_range));
    assert_eq!(node.metrics().chain_proofs_verified, 1);

    // A peer that leaves owes nothing when it comes back.
    let (mut node, _, _, source, _) = level_with_a_peer_that_serves_chain_proofs();
    node.drop_proofs_from(2);
    assert_eq!(
        node.proofs.as_ref().unwrap().chain_proof_answers_to_ignore[&source],
        1
    );
    node.peer_disconnected(source, NOW);
    assert!(
        node.proofs
            .as_ref()
            .unwrap()
            .chain_proof_answers_to_ignore
            .is_empty()
    );
}

#[test]
fn a_chain_proof_that_ends_on_headers_the_node_gave_up_on_is_not_taken() {
    use crate::node::ChainProofRefused;

    // A proof of headers whose blocks never came: the range is held, off the current chain,
    // until the node next asks for proofs.
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (first_source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let chain_proof = chain_proof_of(blocks[2].hash(), verifier.list_output(&proof.tx_senders()));
    node.handle_message(first_source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
    assert_eq!(node.tip().hash, genesis);

    let (source, _) = headers_from_a_peer_of(&mut node, 2, &[], crate::units::ProtocolVersion::V6);
    node.drain_actions();
    node.proofs
        .as_mut()
        .unwrap()
        .chain_proof_requested
        .insert(source);
    node.handle_message(source, Message::ChainProof(Some(chain_proof.clone())), NOW);
    // The range keeps its own proof, and the peer is not marked: on its chain the proof is good.
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.metrics().chain_proofs_verified, 0);
    assert_eq!(stored_proof_bytes(&node, genesis), b"proof".to_vec());
    assert!(
        !node
            .proofs
            .as_ref()
            .unwrap()
            .chain_proof_unusable
            .contains(&source)
    );
    // The node's own prover is refused the same.
    assert_eq!(
        node.add_own_chain_proof(chain_proof),
        Err(ChainProofRefused::NotARangeEnd)
    );
}

#[test]
fn a_node_still_syncing_takes_the_chain_proof_of_ranges_whose_blocks_are_to_come() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) =
        headers_from_a_peer_of(&mut node, 1, &blocks, crate::units::ProtocolVersion::V6);
    // The peer lists no ranges, then serves one range's proof, then has no more.
    node.handle_message(
        source,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let chain_proof = chain_proof_of(blocks[2].hash(), verifier.list_output(&proof.tx_senders()));
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.drain_actions();
    // Whichever of the two it is asked next, it has nothing past the node's end.
    node.handle_message(
        source,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    no_more_proofs_from(&mut node, source);
    let asked = messages_to(&node.drain_actions(), source);
    assert!(
        asked.contains(&Message::GetChainProof(genesis)),
        "{asked:?}"
    );
    // None of the blocks has come: the range is on the peer's headers, not on the current
    // chain. Its proof was taken there, and so is the chain proof.
    assert_eq!(node.tip().hash, genesis);
    node.handle_message(source, Message::ChainProof(Some(chain_proof.clone())), NOW);
    assert_eq!(node.chain_proof(), Some(chain_proof));
    assert_eq!(node.metrics().chain_proofs_verified, 1);
    assert_eq!(stored_proof_bytes(&node, genesis), Vec::<u8>::new());
}

#[test]
fn a_peer_without_a_chain_proof_yet_is_asked_again_and_an_older_peer_never() {
    let (mut node, _, _, source, _) = level_with_a_peer_that_serves_chain_proofs();
    // It has none: nothing changes, and it may be asked the next time.
    node.handle_message(source, Message::ChainProof(None), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.chain_proof(), None);
    node.request_chain_proof(source);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetChainProof(node.chain().genesis_hash())]
    );
    // While that request is open it is not sent again.
    node.request_chain_proof(source);
    assert_eq!(node.drain_actions(), vec![]);

    // A peer of the version before has no such message: it is not asked.
    let (mut node, _, _) = node_with_three_own_ranges();
    let (older, _) = headers_from_a_peer_with_ranges(&mut node, 2, &[]);
    node.request_proofs(older);
    node.handle_message(
        older,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    no_more_proofs_from(&mut node, older);
    let sent = messages_to(&node.drain_actions(), older);
    assert!(
        !sent
            .iter()
            .any(|message| matches!(message, Message::GetChainProof(_))),
        "{sent:?}"
    );
}

#[test]
fn a_node_without_a_chain_proof_or_a_verifier_serves_none() {
    let (mut node, blocks, _) = node_with_three_own_ranges();
    let genesis = node.chain().genesis_hash();
    let asker = pool_peer(&mut node, 4);
    node.drain_actions();
    node.handle_message(asker, Message::GetChainProof(genesis), NOW);
    node.handle_message(asker, Message::GetChainProof(blocks[0].hash()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![Message::ChainProof(None), Message::ChainProof(None)]
    );
    let mut plain = funded_node();
    let asker = pool_peer(&mut plain, 4);
    plain.drain_actions();
    plain.handle_message(asker, Message::GetChainProof(genesis), NOW);
    assert_eq!(
        messages_to(&plain.drain_actions(), asker),
        vec![Message::ChainProof(None)]
    );
}

/// Connects peer `id`, which speaks the version that has `GetProvenRanges`, claiming more
/// work, and delivers the headers of `blocks`. Returns the peer and what the node sent it.
fn headers_from_a_peer_with_ranges(
    node: &mut TestNode,
    id: u64,
    blocks: &[RelayedBlock],
) -> (PeerId, Vec<Message>) {
    headers_from_a_peer_of(node, id, blocks, crate::units::ProtocolVersion::V5)
}

/// Connects peer `id`, which speaks `version`, claiming more work, and delivers the headers
/// of `blocks`. Returns the peer and what the node sent it.
fn headers_from_a_peer_of(
    node: &mut TestNode,
    id: u64,
    blocks: &[RelayedBlock],
    version: crate::units::ProtocolVersion,
) -> (PeerId, Vec<Message>) {
    use crate::message::Handshake;
    use crate::peer::Direction;

    let source = PeerId(id);
    let address =
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, u8::try_from(id).unwrap()));
    node.peer_connected(source, address, Direction::Outbound, NOW);
    let handshake = Message::Handshake(Handshake {
        version,
        network: node.config().network,
        relay_txs: true,
        seals_candidates: false,
        tip: node.tip().hash,
        work: Work(4),
    });
    node.handle_message(source, handshake, NOW);
    node.drain_actions();
    let headers = blocks.iter().map(|block| sealed(block.header)).collect();
    node.handle_message(source, Message::Headers(headers), NOW);
    (source, messages_to(&node.drain_actions(), source))
}

/// The three ranges of [`three_blocks`], one per block, as a peer lists them for its chain
/// proof, and that chain proof for the test verifier: the first block's transaction, none, and
/// the third block's.
fn three_ranges_and_their_chain_proof(
    genesis: BlockHash,
    blocks: &[RelayedBlock],
    first_tx: &Transaction,
    third_tx: &Transaction,
) -> (Vec<ProvenRange>, ChainProof) {
    let ranges: Vec<ProvenRange> = [
        proof_of(genesis, &blocks[..1], &[first_tx], &[]),
        proof_of(blocks[0].hash(), &blocks[1..2], &[], &[]),
        proof_of(blocks[1].hash(), &blocks[2..], &[third_tx], &[]),
    ]
    .into_iter()
    .map(|range| ProvenRange {
        after: range.after,
        last: range.last,
        blocks: range.blocks,
    })
    .collect();
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let output_of = |range: &ProvenRange| {
        let pairs: Vec<TxSender> = range.blocks.iter().flatten().copied().collect();
        verifier.list_output(&pairs)
    };
    let output = verifier.combined_output(&output_of(&ranges[0]), &output_of(&ranges[2]));
    (ranges, chain_proof_of(blocks[2].hash(), output))
}

#[test]
fn a_node_takes_a_peers_ranges_on_its_one_chain_proof_and_serves_them_on() {
    let (mut node, calls) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    let (source, asked) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    // A peer of this version is asked for its ranges and their one proof, not for proofs.
    assert_eq!(asked[1], Message::GetProvenRanges(genesis));
    assert_eq!(asked.len(), 2);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);

    // The first page lists one range and no proof yet: nothing is kept, the blocks still
    // wait, and the node asks on from the end of what was listed.
    let first_page = ProvenRangesReply {
        ranges: ranges[..1].to_vec(),
        chain_proof: None,
    };
    node.handle_message(source, Message::ProvenRanges(first_page), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetProvenRanges(hashes[0])]
    );
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(genesis)
    );

    // The last page brings the proof: one check, of an output, for all three ranges.
    let last_page = ProvenRangesReply {
        ranges: ranges[1..].to_vec(),
        chain_proof: Some(chain_proof.clone()),
    };
    node.handle_message(source, Message::ProvenRanges(last_page), NOW);
    assert_eq!(*calls.lock().unwrap(), Vec::<Vec<TxSender>>::new());
    assert_eq!(node.metrics().chain_proofs_verified, 1);
    assert_eq!(node.metrics().authorization_proofs_verified, 3);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(hashes[2])
    );
    assert_eq!(node.chain_proof(), Some(chain_proof.clone()));
    // Each range is stored without a proof of its own.
    for range in node.storage().authorization_proofs() {
        assert_eq!(range.proof.as_slice(), &[] as &[u8]);
    }
    // The peer is asked for what lies past its chain proof, and the covered blocks are fetched.
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::GetProvenRanges(hashes[2]),
            Message::GetBlockTxIds(hashes.clone()),
        ]
    );
    // Nothing past it under a chain proof: the peer is asked for the ranges' own proofs.
    node.handle_message(
        source,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(hashes[2])]
    );
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.drain_actions();
    // The bodies come alone, and no signature is verified.
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    answer(&mut node, source, &first_tx);
    answer(&mut node, source, &third_tx);
    assert_eq!(node.tip().hash, hashes[2]);
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.metrics().txs_authorized_by_proof, 2);

    // It serves another node the same way: the ranges, then the proof with the last of them.
    let (asker, _) = headers_from_a_peer_with_ranges(&mut node, 2, &[]);
    node.handle_message(asker, Message::GetProvenRanges(genesis), NOW);
    node.handle_message(asker, Message::GetProvenRanges(hashes[0]), NOW);
    node.handle_message(asker, Message::GetProvenRanges(hashes[2]), NOW);
    // It holds no range's own proof, so it serves none.
    node.handle_message(asker, Message::GetAuthorizationProofs(genesis), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![
            Message::ProvenRanges(ProvenRangesReply {
                ranges: ranges.clone(),
                chain_proof: Some(chain_proof.clone()),
            }),
            Message::ProvenRanges(ProvenRangesReply {
                ranges: ranges[1..].to_vec(),
                chain_proof: Some(chain_proof),
            }),
            Message::ProvenRanges(ProvenRangesReply::default()),
            Message::AuthorizationProofs(vec![]),
        ]
    );
}

#[test]
fn a_peer_that_listed_no_ranges_is_asked_for_proofs_until_it_has_no_more() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, _) = three_blocks(genesis);
    let hashes: Vec<BlockHash> = blocks.iter().map(RelayedBlock::hash).collect();
    let (source, asked) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    assert_eq!(asked[1], Message::GetProvenRanges(genesis));
    // No chain proof: the peer is asked for the ranges' own proofs.
    node.handle_message(
        source,
        Message::ProvenRanges(ProvenRangesReply::default()),
        NOW,
    );
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    // A proof comes: the next request is for proofs again, with no question about ranges
    // in between.
    let proof = proof_of(genesis, &blocks[..1], &[&first_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    let sent = messages_to(&node.drain_actions(), source);
    assert_eq!(sent[0], Message::GetAuthorizationProofs(hashes[0]));
    assert!(!sent.contains(&Message::GetProvenRanges(hashes[0])));
    // It has no more proofs. When its headers have the node ask again, its chain proof may
    // have grown: it is asked for ranges.
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    node.drain_actions();
    node.handle_message(source, Message::Headers(vec![]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetProvenRanges(hashes[0])]
    );
}

#[test]
fn a_chain_proof_that_is_not_of_the_ranges_listed_disconnects_its_server() {
    let rejected = DisconnectReason::InvalidAuthorizationProof {
        defect: ProofDefect::Rejected,
    };
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);

    // The proof of the first range alone, for all three.
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let pairs: Vec<TxSender> = ranges[0].blocks.iter().flatten().copied().collect();
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let of_one_range = chain_proof_of(blocks[2].hash(), verifier.list_output(&pairs));
    let reply = ProvenRangesReply {
        ranges: ranges.clone(),
        chain_proof: Some(of_one_range),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(disconnects(&node.drain_actions()), vec![(source, rejected)]);

    // The right proof, said to end before the last range listed.
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 2, &blocks);
    let mut ends_early = chain_proof.clone();
    ends_early.last = blocks[1].hash();
    let reply = ProvenRangesReply {
        ranges: ranges.clone(),
        chain_proof: Some(ends_early),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(disconnects(&node.drain_actions()), vec![(source, rejected)]);

    // A range whose pairs are not the ones its block's header commits to.
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 3, &blocks);
    let mut other_pairs = ranges.clone();
    other_pairs[0].blocks[0][0].tx_id = third_tx.tx_hash();
    let reply = ProvenRangesReply {
        ranges: other_pairs,
        chain_proof: Some(chain_proof.clone()),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            source,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::Commitment
            }
        )]
    );

    // A chain proof with no range listed: it ends at the last range listed, so it is of
    // nothing.
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 5, &blocks);
    let reply = ProvenRangesReply {
        ranges: vec![],
        chain_proof: Some(chain_proof.clone()),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(disconnects(&node.drain_actions()), vec![(source, rejected)]);

    // Nothing was kept of any of them, and a reply nobody asked for is ignored.
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.metrics().chain_proofs_verified, 0);
    let unasked = pool_peer(&mut node, 4);
    let reply = ProvenRangesReply {
        ranges,
        chain_proof: Some(chain_proof),
    };
    node.handle_message(unasked, Message::ProvenRanges(reply), NOW);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.storage().authorization_proofs(), vec![]);
}

#[test]
fn ranges_past_what_the_node_holds_unproven_are_asked_for_one_proof_at_a_time() {
    // Room for four pairs or blocks of ranges without their proof.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        max_unproven_pairs: 4,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    let reply = ProvenRangesReply {
        ranges,
        chain_proof: Some(chain_proof),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    // Three blocks and two pairs are over the room, a block counting as a pair does: nothing
    // is kept, and the peer is asked for proofs.
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    assert_eq!(node.storage().authorization_proofs(), vec![]);
    assert_eq!(node.chain_proof(), None);
}

#[test]
fn a_listing_the_nodes_proofs_moved_under_is_dropped_and_its_peer_asked_again() {
    let (mut node, _, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &txs[0], &txs[1]);
    // A peer lists the first range; its chain proof is still to come.
    let (source, asked) = headers_from_a_peer_with_ranges(&mut node, 5, &[]);
    assert_eq!(asked, vec![]);
    node.request_proofs(source);
    node.drain_actions();
    let first_page = ProvenRangesReply {
        ranges: ranges[..1].to_vec(),
        chain_proof: None,
    };
    // The listing's wait starts at the first tick that finds its request open.
    node.tick(NOW);
    node.handle_message(source, Message::ProvenRanges(first_page), NOW);
    node.drain_actions();
    // Meanwhile the node's own prover proves that range: the end of its proofs moves.
    let own = proof_of(genesis, &blocks[..1], &[&txs[0]], b"own");
    assert_eq!(node.add_own_authorization_proof(own), Ok(()));

    // The rest of the listing, with the proof of all three ranges. Checked against the
    // node's range and the three listed it would be refused; the peer is honest, so what it
    // listed is dropped and it is asked again, from the node's new end.
    let last_page = ProvenRangesReply {
        ranges: ranges[1..].to_vec(),
        chain_proof: Some(chain_proof),
    };
    node.handle_message(source, Message::ProvenRanges(last_page), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(
        messages_to(&actions, source),
        vec![Message::GetProvenRanges(blocks[0].hash())]
    );
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[0].hash())
    );
    assert_eq!(node.metrics().chain_proofs_verified, 0);
    // The request it is asked again with goes on with the listing's wait: it began at the
    // first tick, so it holds the syncs back until one timeout from then, not from now.
    let timeout = node.config().request_timeout_secs;
    assert_eq!(
        node.proofs.as_ref().unwrap().requested[&source].first_seen,
        Some(NOW)
    );
    assert_eq!(node.proofs_first_height(NOW + timeout), None);
}

#[test]
fn a_first_page_from_before_the_nodes_proofs_moved_has_its_peer_asked_again_from_the_end() {
    let (mut node, _, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    let (ranges, _) = three_ranges_and_their_chain_proof(genesis, &blocks, &txs[0], &txs[1]);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 5, &[]);
    node.request_proofs(source);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetProvenRanges(genesis)]
    );
    // The node's own prover proves the first range before the peer answers.
    let own = proof_of(genesis, &blocks[..1], &[&txs[0]], b"own");
    assert_eq!(node.add_own_authorization_proof(own), Ok(()));
    // The peer's first page starts at genesis, where it was asked from: it no longer follows
    // the node's proofs. It is dropped, and the peer is asked again from where they end now.
    let page = ProvenRangesReply {
        ranges: ranges[..1].to_vec(),
        chain_proof: None,
    };
    node.handle_message(source, Message::ProvenRanges(page.clone()), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(
        messages_to(&actions, source),
        vec![Message::GetProvenRanges(blocks[0].hash())]
    );
    // The same page again answers a request made from the node's end with ranges from
    // elsewhere: it is dropped, and the peer is not asked in a loop.
    node.handle_message(source, Message::ProvenRanges(page), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(messages_to(&actions, source), vec![]);
}

#[test]
fn a_page_that_does_not_follow_the_ones_before_it_is_dropped_without_asking_again() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, _) = three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    // A first page that follows, then the same page again where the second range belongs.
    let page = ProvenRangesReply {
        ranges: ranges[..1].to_vec(),
        chain_proof: None,
    };
    node.handle_message(source, Message::ProvenRanges(page.clone()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetProvenRanges(blocks[0].hash())]
    );
    node.handle_message(source, Message::ProvenRanges(page.clone()), NOW);
    // The listing is dropped, and the peer is not asked again: alternating the two pages
    // would otherwise keep a request open with it, and the syncs waiting, for ever.
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(proof_requests(messages_to(&actions, source)), vec![]);
    assert_eq!(node.proofs.as_ref().unwrap().unproven.len(), 0);
    assert_eq!(node.proofs_first_height(NOW), None);
    // A page it sends on its own after that is not asked for, and is ignored.
    node.handle_message(source, Message::ProvenRanges(page), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![]
    );
}

#[test]
fn a_peer_whose_listing_is_over_the_room_is_asked_for_proofs_until_proofs_are_dropped() {
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let settings = AuthorizationProofSettings {
        max_unproven_pairs: 4,
        ..AuthorizationProofSettings::DEFAULT
    };
    let mut node = funded_node().with_authorization_proofs(Box::new(verifier), settings);
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    let reply = ProvenRangesReply {
        ranges,
        chain_proof: Some(chain_proof),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    // A proof comes: the next request is for proofs, not for the listing that would pass the
    // room again.
    let proof = proof_of(genesis, &blocks[..1], &[&first_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetAuthorizationProofs(blocks[0].hash())]
    );
    assert!(
        node.proofs
            .as_ref()
            .unwrap()
            .listed_too_much
            .contains(&source)
    );
    // Once the node's proofs are dropped, what the peer could list from the new end is
    // another matter: it is asked for ranges again.
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    let ops = node.drop_proofs_from(0);
    assert_eq!(
        ops,
        vec![WriteOp::DeleteAuthorizationProof { after: genesis }]
    );
    node.storage.write(ops);
    node.ask_again_after_dropped_proofs();
    assert_eq!(
        proof_requests(messages_to(&node.drain_actions(), source)),
        vec![Message::GetProvenRanges(genesis)]
    );
}

/// A node with a verifier restarted on `node`'s storage.
fn restarted(node: TestNode) -> TestNode {
    let storage: MemoryStorage = node.into_storage();
    let restarted = Node::new(
        funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]),
        storage,
        crate::rules::test_support::rules(),
        NOW,
    );
    with_verifier(restarted, Ok(())).0
}

/// `num_pairs` pairs no transaction has, for a stored range: serving reads the rows as they
/// are.
fn stored_pairs(seed: u8, num_pairs: usize) -> Vec<TxSender> {
    (0..num_pairs)
        .map(|index| {
            let mut tx_id = [seed; 32];
            tx_id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            TxSender {
                tx_id: TxHash::from(tx_id),
                sender: address(seed),
            }
        })
        .collect()
}

#[test]
fn a_reply_of_ranges_holds_at_most_the_pairs_of_one_proof_and_the_last_brings_the_chain_proof() {
    use crate::authorization_proof::MAX_AUTHORIZATION_PROOF_TXS;

    // Three stored ranges, one per block, under a chain proof that ends at the third. The
    // first two hold exactly the pairs one reply carries, or one more.
    let serving = |num_second_range_pairs: usize| {
        let (mut node, _, blocks, _) = synced_node(Ok(()));
        let genesis = node.chain().genesis_hash();
        let range =
            |after: BlockHash, block: &RelayedBlock, pairs: Vec<TxSender>| AuthorizationProof {
                format: STANDARD_PROOF_FORMAT,
                after,
                last: block.hash(),
                blocks: vec![pairs],
                proof: ProofBytes::new(b"own".to_vec()).expect("under the cap"),
            };
        let ranges = vec![
            range(genesis, &blocks[0], stored_pairs(1, 16_000)),
            range(
                blocks[0].hash(),
                &blocks[1],
                stored_pairs(2, num_second_range_pairs),
            ),
            range(blocks[1].hash(), &blocks[2], stored_pairs(3, 1)),
        ];
        let chain_proof = chain_proof_of(blocks[2].hash(), ProofOutput([7; 32]));
        let mut ops: Vec<WriteOp> = ranges
            .iter()
            .cloned()
            .map(|proof| WriteOp::PutAuthorizationProof { proof })
            .collect();
        ops.push(WriteOp::PutChainProof {
            chain_proof: chain_proof.clone(),
        });
        node.storage.write(ops);
        let listed: Vec<ProvenRange> = ranges
            .into_iter()
            .map(|range| ProvenRange {
                after: range.after,
                last: range.last,
                blocks: range.blocks,
            })
            .collect();
        (restarted(node), genesis, blocks, listed, chain_proof)
    };

    // Exactly the cap: the first two ranges go in one reply, with no proof yet; the third
    // comes with the chain proof when asked from the end of the second.
    assert_eq!(MAX_AUTHORIZATION_PROOF_TXS, 16_384);
    let (mut node, genesis, blocks, listed, chain_proof) = serving(384);
    let (asker, _) = headers_from_a_peer_with_ranges(&mut node, 2, &[]);
    node.handle_message(asker, Message::GetProvenRanges(genesis), NOW);
    node.handle_message(asker, Message::GetProvenRanges(blocks[1].hash()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![
            Message::ProvenRanges(ProvenRangesReply {
                ranges: listed[..2].to_vec(),
                chain_proof: None,
            }),
            Message::ProvenRanges(ProvenRangesReply {
                ranges: listed[2..].to_vec(),
                chain_proof: Some(chain_proof),
            }),
        ]
    );

    // One pair over: the second range waits for the next reply.
    let (mut node, genesis, _, listed, _) = serving(385);
    let (asker, _) = headers_from_a_peer_with_ranges(&mut node, 2, &[]);
    node.handle_message(asker, Message::GetProvenRanges(genesis), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![Message::ProvenRanges(ProvenRangesReply {
            ranges: listed[..1].to_vec(),
            chain_proof: None,
        })]
    );
}

#[test]
fn a_reply_of_ranges_holds_at_most_64_of_them() {
    use crate::authorization_proof::MAX_PROVEN_RANGES_PER_REPLY;

    // Seventy blocks without transactions, each a range of its own, under a chain proof that
    // ends at the block numbered `chain_proof_end`.
    let serving = |chain_proof_end: usize| {
        let mut config = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
        // The blocks are stamped a second apart, all at one time of the node's clock.
        config.max_future_timestamp_secs = 70;
        let (mut node, _) = with_verifier(node_with(config), Ok(()));
        let genesis = node.tip().hash;
        let announcer = pool_peer(&mut node, 3);
        let mut blocks: Vec<RelayedBlock> = Vec::new();
        for seed in 1..=70 {
            let parent = blocks.last().map_or(genesis, RelayedBlock::hash);
            let block = block_on(parent, &[], seed);
            announce(&mut node, announcer, &block);
            assert_eq!(
                node.add_own_authorization_proof(proof_of(
                    parent,
                    std::slice::from_ref(&block),
                    &[],
                    &[]
                )),
                Ok(())
            );
            blocks.push(block);
        }
        assert_eq!(node.tip().hash, blocks[69].hash());
        let chain_proof = chain_proof_of(blocks[chain_proof_end - 1].hash(), ProofOutput([7; 32]));
        node.storage.write(vec![WriteOp::PutChainProof {
            chain_proof: chain_proof.clone(),
        }]);
        let listed: Vec<ProvenRange> = blocks
            .iter()
            .map(|block| ProvenRange {
                after: block.header.parent_hash,
                last: block.hash(),
                blocks: vec![vec![]],
            })
            .collect();
        (restarted(node), genesis, blocks, listed, chain_proof)
    };
    assert_eq!(MAX_PROVEN_RANGES_PER_REPLY, 64);

    // The chain proof ends past the first reply: 64 ranges, then the six left with the proof.
    let (mut node, genesis, blocks, listed, chain_proof) = serving(70);
    let (asker, _) = headers_from_a_peer_with_ranges(&mut node, 4, &[]);
    node.handle_message(asker, Message::GetProvenRanges(genesis), NOW);
    node.handle_message(asker, Message::GetProvenRanges(blocks[63].hash()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![
            Message::ProvenRanges(ProvenRangesReply {
                ranges: listed[..64].to_vec(),
                chain_proof: None,
            }),
            Message::ProvenRanges(ProvenRangesReply {
                ranges: listed[64..].to_vec(),
                chain_proof: Some(chain_proof),
            }),
        ]
    );

    // The chain proof ends exactly at the 64th range: one reply, with the proof. The ranges
    // past the chain proof are not listed.
    let (mut node, genesis, blocks, listed, chain_proof) = serving(64);
    let (asker, _) = headers_from_a_peer_with_ranges(&mut node, 4, &[]);
    node.handle_message(asker, Message::GetProvenRanges(genesis), NOW);
    node.handle_message(asker, Message::GetProvenRanges(blocks[63].hash()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), asker),
        vec![
            Message::ProvenRanges(ProvenRangesReply {
                ranges: listed[..64].to_vec(),
                chain_proof: Some(chain_proof),
            }),
            Message::ProvenRanges(ProvenRangesReply::default()),
        ]
    );
}

#[test]
fn a_listing_holds_the_syncs_back_for_one_timeout_in_all_and_then_lets_its_ranges_go() {
    use crate::units::Height;

    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, _) = three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    let timeout = node.config().request_timeout_secs;
    // The peer's headers end here, so that no header request is left to time out.
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.drain_actions();
    // The wait starts at the first tick that finds the request open.
    node.tick(NOW);
    assert_eq!(node.proofs_first_height(NOW), Some(Height::GENESIS));

    // A page comes just before the wait ends. The request for the next page is part of the
    // same listing: it does not start the wait again.
    let page = ProvenRangesReply {
        ranges: ranges[..1].to_vec(),
        chain_proof: None,
    };
    node.handle_message(source, Message::ProvenRanges(page), NOW + timeout - 1);
    // The next page is awaited from the first tick that finds its request open.
    node.tick(NOW + timeout - 1);
    assert_eq!(
        node.proofs_first_height(NOW + timeout - 1),
        Some(Height::GENESIS)
    );
    assert_eq!(node.proofs_first_height(NOW + timeout), None);
    assert_eq!(node.proofs.as_ref().unwrap().unproven.len(), 1);

    // The syncs go on, and the ranges are kept while the next page may come, for one timeout.
    node.tick(NOW + timeout);
    assert_eq!(node.proofs.as_ref().unwrap().unproven.len(), 1);
    node.tick(NOW + 2 * timeout - 2);
    assert_eq!(node.proofs.as_ref().unwrap().unproven.len(), 1);
    // It does not come: the ranges the peer listed are let go.
    let late = NOW + 2 * timeout - 1;
    node.tick(late);
    assert_eq!(node.proofs.as_ref().unwrap().unproven.len(), 0);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);

    // The page comes after all. What it extends is gone, and asking for the listing again
    // would go the same way: the peer is asked for the ranges' own proofs, once, and that
    // request holds nothing back.
    let late_page = ProvenRangesReply {
        ranges: ranges[1..2].to_vec(),
        chain_proof: None,
    };
    node.handle_message(source, Message::ProvenRanges(late_page), late);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(
        proof_requests(messages_to(&actions, source)),
        vec![Message::GetAuthorizationProofs(genesis)]
    );
    assert_eq!(node.proofs_first_height(late), None);
    assert_eq!(node.proofs.as_ref().unwrap().unproven.len(), 0);
    // Another page of the listing nobody waits for any more is ignored.
    let stray_page = ProvenRangesReply {
        ranges: ranges[2..].to_vec(),
        chain_proof: None,
    };
    node.handle_message(source, Message::ProvenRanges(stray_page), late);
    assert_eq!(node.drain_actions(), vec![]);
}

#[test]
fn a_listing_longer_than_the_wait_completes_while_its_pages_keep_coming() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    let timeout = node.config().request_timeout_secs;
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.drain_actions();
    node.tick(NOW);

    // Three pages, each just within the timeout of the one before: twice the wait in all.
    let mut at = NOW;
    for (index, range) in ranges.iter().enumerate() {
        at += timeout - 1;
        node.tick(at);
        let page = ProvenRangesReply {
            ranges: vec![range.clone()],
            chain_proof: (index == 2).then(|| chain_proof.clone()),
        };
        node.handle_message(source, Message::ProvenRanges(page), at);
        // The request for the next page is first found open here.
        node.tick(at);
    }
    assert!(at > NOW + 2 * timeout);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    // The syncs stopped waiting after one timeout, and the chain proof is kept all the same.
    assert_eq!(node.chain_proof(), Some(chain_proof));
    assert_eq!(node.metrics().chain_proofs_verified, 1);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[2].hash())
    );
}

#[test]
fn dropping_the_chain_proof_drops_the_ranges_taken_on_it() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    let reply = ProvenRangesReply {
        ranges,
        chain_proof: Some(chain_proof),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[2].hash())
    );
    assert_eq!(node.proofs.as_ref().unwrap().proven_senders.len(), 2);

    // The last range goes, as on a reorg below its end. The chain proof ended there, and it
    // was the only proof of the two ranges before it: they go too, with their pairs.
    let ops = node.drop_proofs_from(2);
    assert_eq!(
        ops,
        vec![
            WriteOp::DeleteAuthorizationProof { after: genesis },
            WriteOp::DeleteAuthorizationProof {
                after: blocks[0].hash()
            },
            WriteOp::DeleteAuthorizationProof {
                after: blocks[1].hash()
            },
            WriteOp::DeleteChainProof,
        ]
    );
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(genesis)
    );
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.proofs.as_ref().unwrap().proven_senders.len(), 0);
}

#[test]
fn a_restart_trusts_ranges_without_their_own_proof_only_under_the_stored_chain_proof() {
    let restart = |node: TestNode| {
        let storage: MemoryStorage = node.into_storage();
        let restarted = Node::new(
            funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]),
            storage,
            crate::rules::test_support::rules(),
            NOW,
        );
        with_verifier(restarted, Ok(())).0
    };
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from_a_peer_with_ranges(&mut node, 1, &blocks);
    let (ranges, chain_proof) =
        three_ranges_and_their_chain_proof(genesis, &blocks, &first_tx, &third_tx);
    let reply = ProvenRangesReply {
        ranges,
        chain_proof: Some(chain_proof.clone()),
    };
    node.handle_message(source, Message::ProvenRanges(reply), NOW);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[2].hash())
    );

    // The chain proof is stored with them: they are the node's after a restart, with the
    // pairs whose bodies are still to come.
    let mut node = restart(node);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(blocks[2].hash())
    );
    assert_eq!(node.chain_proof(), Some(chain_proof));
    assert_eq!(node.proofs.as_ref().unwrap().proven_senders.len(), 2);

    // Without it, a range that has transactions and no proof of its own proves nothing: the
    // chain of proofs ends before the first of them.
    node.storage.write(vec![WriteOp::DeleteChainProof]);
    let node = restart(node);
    assert_eq!(
        node.authorization_proofs_end().map(|end| end.0),
        Some(genesis)
    );
    assert_eq!(node.chain_proof(), None);
    assert_eq!(node.proofs.as_ref().unwrap().proven_senders.len(), 0);
}

/// The requests for proofs or for ranges among `messages`.
fn proof_requests(messages: Vec<Message>) -> Vec<Message> {
    messages
        .into_iter()
        .filter(|message| {
            matches!(
                message,
                Message::GetAuthorizationProofs(_) | Message::GetProvenRanges(_)
            )
        })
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
    answer(&mut node, source, &never_includable);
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
    answer(&mut node, source, &unsigned_third);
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
    // The third block's body comes alone, and the proof authorizes it; the first block's
    // never comes, so the blocks stay pending and list it.
    answer(&mut node, source, &third_tx);
    node.drain_actions();
    let tx_id = third_tx.tx_hash();
    // Held in memory with its blocks, as its body alone, marked with its proof; nothing is
    // written yet.
    assert_eq!(node.pending().held_proven_by(tx_id), Some(genesis));
    assert_eq!(node.pending().held(tx_id), None);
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
    answer(&mut node, announcer, &first_tx);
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
    answer(&mut node, source, &first_tx);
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
fn a_transaction_that_comes_whole_while_a_proof_names_it_is_held_without_its_authorization() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    // The peer has no proof yet, so the transactions are asked for whole. The end of its
    // headers has the node ask it for proofs again.
    no_more_proofs_from(&mut node, source);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.drain_actions();
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetTxs(vec![
            first_tx.tx_hash(),
            third_tx.tx_hash()
        ])]
    );
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    // It arrives whole and names the proven sender: taken on the proof, and its authorization,
    // which nothing verified, is not kept (design §8.8).
    answer(&mut node, source, &first_tx);
    let tx_id = first_tx.tx_hash();
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.storage().tx(tx_id), None);
    assert_eq!(node.storage().tx_body(tx_id), Some(first_tx.body.clone()));
    assert_eq!(node.storage().proven_by(tx_id), Some(genesis));
    // Asked for by its own peer as a transaction, it is not found; as a body, it is.
    let peer = pool_peer(&mut node, 4);
    node.handle_message(peer, Message::GetTxs(vec![tx_id]), NOW);
    node.handle_message(peer, Message::GetBodies(vec![tx_id]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![
            Message::Txs(TxsReply {
                txs: vec![],
                not_found: vec![tx_id],
            }),
            Message::Bodies(BodiesReply {
                bodies: vec![first_tx.body.clone()],
                not_found: vec![],
            }),
        ]
    );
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
fn a_proven_range_is_fetched_as_bodies_and_held_without_authorizations() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    // The proof names both pairs: both are asked for as bodies alone, in one message.
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![
            Message::GetAuthorizationProofs(blocks[2].hash()),
            Message::GetBlockTxIds(blocks.iter().map(RelayedBlock::hash).collect()),
            Message::GetBodies(vec![first_tx.tx_hash(), third_tx.tx_hash()]),
        ]
    );
    for transaction in [&first_tx, &third_tx] {
        node.handle_message(
            source,
            Message::Bodies(BodiesReply {
                bodies: vec![transaction.body.clone()],
                not_found: vec![],
            }),
            NOW,
        );
    }
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.metrics().txs_authorized_by_proof, 2);
    assert_eq!(balance(&node, 1), FUNDS - 100 - balance_cost(&first_tx));
    for transaction in [&first_tx, &third_tx] {
        let tx_id = transaction.tx_hash();
        assert_eq!(node.storage().tx(tx_id), None);
        assert_eq!(
            node.storage().tx_body(tx_id),
            Some(transaction.body.clone())
        );
        assert_eq!(node.storage().proven_by(tx_id), Some(genesis));
    }
    // Nothing was discarded: no authorization was held.
    assert_eq!(node.metrics().authorizations_discarded, 0);
}

/// What `transaction` cost its sender beyond its transfers: its fee at the test base price.
fn balance_cost(transaction: &Transaction) -> u128 {
    let gas = crate::transaction::test_support::one_transfer_gas();
    u128::from(gas) * (1 + *transaction.body.priority)
}

#[test]
fn an_own_proof_discards_the_authorizations_of_its_blocks_on_the_chain() {
    let (mut node, _, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    for transaction in &txs {
        assert_eq!(
            node.storage().tx(transaction.tx_hash()),
            Some(transaction.clone())
        );
    }
    let proof = proof_of(genesis, &blocks, &[&txs[0], &txs[1]], b"own");
    assert_eq!(node.add_own_authorization_proof(proof), Ok(()));
    // Both were verified by their signatures, and the proof now covers their blocks: their
    // bodies stay, their authorizations go (design §8.8).
    assert_eq!(node.metrics().authorizations_discarded, 2);
    for transaction in &txs {
        let tx_id = transaction.tx_hash();
        assert_eq!(node.storage().tx(tx_id), None);
        assert_eq!(
            node.storage().tx_body(tx_id),
            Some(transaction.body.clone())
        );
        assert_eq!(node.storage().proven_by(tx_id), Some(genesis));
    }
    // Served as bodies, no longer as transactions.
    let peer = pool_peer(&mut node, 4);
    let tx_ids: Vec<_> = txs.iter().map(Transaction::tx_hash).collect();
    node.handle_message(peer, Message::GetTxs(tx_ids.clone()), NOW);
    node.handle_message(peer, Message::GetBodies(tx_ids.clone()), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![
            Message::Txs(TxsReply {
                txs: vec![],
                not_found: tx_ids,
            }),
            Message::Bodies(BodiesReply {
                bodies: txs
                    .iter()
                    .map(|transaction| transaction.body.clone())
                    .collect(),
                not_found: vec![],
            }),
        ]
    );
}

#[test]
fn a_node_that_keeps_authorizations_keeps_them_under_its_proofs() {
    // A prover's node: the setting off.
    let verifier = RecordingVerifier {
        verdict: Ok(()),
        calls: Calls::default(),
    };
    let mut node = funded_node().with_authorization_proofs(
        Box::new(verifier),
        AuthorizationProofSettings {
            discard_proven_authorizations: false,
            ..AuthorizationProofSettings::DEFAULT
        },
    );
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    node.handle_message(source, Message::AuthorizationProofs(vec![]), NOW);
    bodies_from(&mut node, source, &blocks, &[&first_tx, &third_tx]);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"own");
    assert_eq!(node.add_own_authorization_proof(proof), Ok(()));
    assert_eq!(node.metrics().authorizations_discarded, 0);
    for transaction in [&first_tx, &third_tx] {
        assert_eq!(
            node.storage().tx(transaction.tx_hash()),
            Some(transaction.clone())
        );
        assert_eq!(node.storage().proven_by(transaction.tx_hash()), None);
    }
}

#[test]
fn a_block_that_joins_the_chain_under_a_held_proof_has_its_authorizations_discarded() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    // The peer has no proof yet, so both transactions are asked for whole; the end of its
    // headers has the node ask it for proofs again. The third block's transaction comes first
    // and is verified by its signature; its block waits for the first.
    no_more_proofs_from(&mut node, source);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    answer(&mut node, source, &third_tx);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert_eq!(node.tip().hash, genesis);
    // The proof arrives: no block of its range is on the chain yet, so nothing is discarded.
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    assert_eq!(node.metrics().authorizations_discarded, 0);
    // The first block's transaction is taken on the proof; all three blocks join the chain,
    // and the third's verified authorization goes as its block joins (E4).
    answer(&mut node, source, &first_tx);
    assert_eq!(node.tip().hash, blocks[2].hash());
    assert_eq!(node.metrics().authorizations_discarded, 1);
    let tx_id = third_tx.tx_hash();
    assert_eq!(node.storage().tx(tx_id), None);
    assert_eq!(node.storage().tx_body(tx_id), Some(third_tx.body.clone()));
    assert_eq!(node.storage().proven_by(tx_id), Some(genesis));
}

#[test]
fn any_node_serves_the_bodies_it_holds_and_ignores_bodies_it_did_not_ask_for() {
    // A node without a verifier, with a transaction in its pool.
    let mut node = funded_node();
    let relay = pool_peer(&mut node, 1);
    let pooled = crate::transaction::test_support::transaction(1, 0, 2, 2, 100);
    let unknown = crate::transaction::test_support::transaction(2, 0, 2, 3, 50);
    node.handle_message(relay, Message::TxAnnounce(vec![pooled.tx_hash()]), NOW);
    node.handle_message(relay, txs_reply(&[&pooled]), NOW);
    assert!(node.pool().contains(pooled.tx_hash()));
    node.drain_actions();
    node.handle_message(
        relay,
        Message::GetBodies(vec![pooled.tx_hash(), unknown.tx_hash()]),
        NOW,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), relay),
        vec![Message::Bodies(BodiesReply {
            bodies: vec![pooled.body.clone()],
            not_found: vec![unknown.tx_hash()],
        })]
    );
    // A body nobody asked for is dropped: not held, not penalized.
    node.handle_message(
        relay,
        Message::Bodies(BodiesReply {
            bodies: vec![unknown.body.clone()],
            not_found: vec![],
        }),
        NOW,
    );
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
    assert!(!node.storage().has_tx(unknown.tx_hash()));
}

#[test]
fn a_proof_whose_pair_contradicts_a_body_held_without_its_authorization_is_refused() {
    let (mut node, calls, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    let own = proof_of(genesis, &blocks, &[&txs[0], &txs[1]], b"own");
    assert_eq!(node.add_own_authorization_proof(own), Ok(()));
    let tx_id = txs[0].tx_hash();
    assert_eq!(node.storage().tx(tx_id), None, "held as its body alone");
    // A heavier peer serves a fourth block that lists the same transaction, with a proof
    // naming a stranger as its sender: the held body shows the pair wrong.
    let fourth = block_on(blocks[2].hash(), &[&txs[0]], 4);
    connect_with_work(&mut node, 2, true, Work(5));
    let mut headers: Vec<_> = blocks.iter().map(|block| sealed(block.header)).collect();
    headers.push(sealed(fourth.header));
    node.handle_message(PeerId(2), Message::Headers(headers), NOW);
    let mut stranger = proof_of(
        blocks[2].hash(),
        std::slice::from_ref(&fourth),
        &[&txs[0]],
        b"proof",
    );
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(PeerId(2), Message::AuthorizationProofs(vec![stranger]), NOW);
    assert_eq!(
        disconnects(&node.drain_actions()),
        vec![(
            PeerId(2),
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    // Only the own proof reached the verifier.
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(node.metrics().authorization_proofs_verified, 1);
}

#[test]
fn a_body_asked_for_again_whole_keeps_its_other_sources() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    // One peer serves the proof and the bodies, and its proof names a stranger for the first
    // transaction; another announces the first block, so it can serve that transaction too.
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let mut stranger = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    stranger.blocks[0][0].sender = address(9);
    node.handle_message(source, Message::AuthorizationProofs(vec![stranger]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    let other = pool_peer(&mut node, 3);
    announce(&mut node, other, &blocks[0]);
    node.drain_actions();
    // The body shows the proof wrong: its server goes, and the transaction, now needed whole,
    // is asked of the other source.
    answer(&mut node, source, &first_tx);
    let actions = node.drain_actions();
    assert_eq!(
        disconnects(&actions),
        vec![(
            source,
            DisconnectReason::InvalidAuthorizationProof {
                defect: ProofDefect::SenderMismatch,
            }
        )]
    );
    let requests: Vec<Message> = messages_to(&actions, other)
        .into_iter()
        .filter(|message| matches!(message, Message::GetTxs(_)))
        .collect();
    assert_eq!(requests, vec![Message::GetTxs(vec![first_tx.tx_hash()])]);
    answer(&mut node, other, &first_tx);
    assert_eq!(node.metrics().signatures_verified, 1);
    assert!(node.storage().has_tx(first_tx.tx_hash()));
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
fn a_block_that_lists_a_body_held_without_its_authorization_does_not_ask_for_it() {
    let (mut node, _, blocks, txs) = synced_node(Ok(()));
    let genesis = node.chain().genesis_hash();
    let own = proof_of(genesis, &blocks, &[&txs[0], &txs[1]], b"own");
    assert_eq!(node.add_own_authorization_proof(own), Ok(()));
    assert_eq!(
        node.storage().tx(txs[0].tx_hash()),
        None,
        "held as its body alone"
    );
    // A competing block at the first height lists the same transaction: it is held, so the
    // block is stored at once, with nothing asked of its announcer.
    let fork = block_on(genesis, &[&txs[0]], 50);
    let announcer = pool_peer(&mut node, 4);
    let actions = announce(&mut node, announcer, &fork);
    let requests: Vec<Message> = messages_to(&actions, announcer)
        .into_iter()
        .filter(|message| matches!(message, Message::GetTxs(_) | Message::GetBodies(_)))
        .collect();
    assert_eq!(requests, vec![]);
    assert!(node.chain().contains(fork.hash()));
    assert_eq!(node.tip().hash, blocks[2].hash());
}

#[test]
fn an_announced_block_asks_for_what_a_proof_names_as_bodies() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    // The proof comes with a sync's headers; the first block then comes by announcement.
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    let announcer = pool_peer(&mut node, 3);
    node.drain_actions();
    let actions = announce(&mut node, announcer, &blocks[0]);
    let requests: Vec<Message> = messages_to(&actions, announcer)
        .into_iter()
        .filter(|message| matches!(message, Message::GetTxs(_) | Message::GetBodies(_)))
        .collect();
    assert_eq!(requests, vec![Message::GetBodies(vec![first_tx.tx_hash()])]);
}

#[test]
fn a_transaction_a_proof_names_that_its_peer_lacks_whole_is_asked_of_it_as_a_body() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    // Asked for whole before the proof came: the peer first said it had none, and the end of
    // its headers had the node ask again.
    no_more_proofs_from(&mut node, source);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    node.drain_actions();
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.drain_actions();
    // The peer discarded its authorization: it has the body only.
    node.handle_message(
        source,
        Message::Txs(TxsReply {
            txs: vec![],
            not_found: vec![first_tx.tx_hash()],
        }),
        NOW + 1,
    );
    assert_eq!(
        messages_to(&node.drain_actions(), source),
        vec![Message::GetBodies(vec![first_tx.tx_hash()])]
    );
    // Asking the same peer again gives it no more time: the request keeps the deadline it
    // had, so a peer cannot keep it from its other sources by answering.
    assert_eq!(
        node.in_flight[&first_tx.tx_hash()].deadline,
        NOW + node.config().request_timeout_secs
    );
    answer(&mut node, source, &first_tx);
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);
    assert_eq!(node.metrics().signatures_verified, 0);
}

#[test]
fn a_body_not_found_moves_the_request_to_its_fallback() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, third_tx) = three_blocks(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &third_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    let other = pool_peer(&mut node, 3);
    announce(&mut node, other, &blocks[0]);
    node.drain_actions();
    let not_found = Message::Bodies(BodiesReply {
        bodies: vec![],
        not_found: vec![first_tx.tx_hash()],
    });
    // From a peer it was not asked of: nothing changes.
    node.handle_message(other, not_found.clone(), NOW);
    assert_eq!(messages_to(&node.drain_actions(), other), vec![]);
    // From the peer asked: the other source is asked, for the body again.
    node.handle_message(source, not_found, NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), other),
        vec![Message::GetBodies(vec![first_tx.tx_hash()])]
    );
    answer(&mut node, other, &first_tx);
    assert_eq!(node.metrics().txs_authorized_by_proof, 1);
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
fn a_proven_body_held_for_a_pending_block_is_served_as_a_body_and_never_whole() {
    let (mut node, _) = verifying_node(Ok(()));
    let genesis = node.tip().hash;
    let (blocks, first_tx, ahead_tx) = blocks_with_a_tx_ahead(genesis);
    let (source, _) = headers_from(&mut node, 1, &blocks);
    let proof = proof_of(genesis, &blocks, &[&first_tx, &ahead_tx], b"proof");
    node.handle_message(source, Message::AuthorizationProofs(vec![proof]), NOW);
    node.handle_message(source, Message::Headers(vec![]), NOW);
    node.handle_message(source, tx_ids_reply(&blocks), NOW);
    // The second block's body comes, alone, and the proof authorizes it; the first block's
    // never comes, so the blocks stay pending.
    answer(&mut node, source, &ahead_tx);
    node.drain_actions();
    let tx_id = ahead_tx.tx_hash();
    assert_eq!(node.pending().held_proven_by(tx_id), Some(genesis));
    assert_eq!(node.pending().held(tx_id), None);
    assert_eq!(node.metrics().signatures_verified, 0);

    // Not served whole: the node holds no authorization of it (design §2.3, §8.8). Its body
    // is served, as any body is.
    let peer = pool_peer(&mut node, 2);
    node.handle_message(peer, Message::GetTxs(vec![tx_id]), NOW);
    node.handle_message(peer, Message::GetBodies(vec![tx_id]), NOW);
    assert_eq!(
        messages_to(&node.drain_actions(), peer),
        vec![
            Message::Txs(TxsReply {
                txs: vec![],
                not_found: vec![tx_id],
            }),
            Message::Bodies(BodiesReply {
                bodies: vec![ahead_tx.body.clone()],
                not_found: vec![],
            }),
        ]
    );

    // Announced, it is not asked for whole: a pending block lists it, and its body is held.
    node.handle_message(peer, Message::TxAnnounce(vec![tx_id]), NOW);
    assert_eq!(messages_to(&node.drain_actions(), peer), vec![]);
    assert_eq!(node.metrics().signatures_verified, 0);
    assert_eq!(node.pending().held_proven_by(tx_id), Some(genesis));
}
