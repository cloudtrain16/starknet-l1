//! Serving `GetProvenRanges` (design §8.5). The rows of the proven chain are written straight
//! into the node's storage, since nothing in the node writes them yet. The blocks hold no
//! transactions; the handler serves the records as they are stored and reads no transaction, so
//! the records here are made up to tell the blocks apart.

use crate::authorization_proof::{ProofBytes, ProofOutput};
use crate::authorization_record::{AuthorizationRecord, KeyBits};
use crate::block::RelayedBlock;
use crate::chain_proof::ChainProof;
use crate::hash::BlockHash;
use crate::message::Message;
use crate::node::tests::{
    FUNDS, NOW, TestNode, announce, block_on, disconnects, funded, messages_to, node_with,
    pool_peer,
};
use crate::proven_range::ProvenRange;
use crate::proven_ranges_reply::{
    ListedRange, MAX_RECORDS_PER_REPLY, ProvenRangesReply, RangeListing,
};
use crate::storage::{Storage, WriteOp};
use crate::units::{Height, PeerId};

const FORMAT: u8 = 255;

fn owner(byte: u8) -> AuthorizationRecord {
    AuthorizationRecord::Covered {
        owner_keys: KeyBits::from_byte(byte),
        custody_keys: KeyBits::NONE,
    }
}

/// The records stored for the block at `height`: as many as its height, so that the blocks
/// differ and one has none short of height 1.
fn records_at(height: u64) -> Vec<AuthorizationRecord> {
    (0..height)
        .map(|index| owner(u8::try_from(height * 10 + index).unwrap()))
        .collect()
}

fn proof_bytes(byte: u8) -> ProofBytes {
    ProofBytes::new(vec![byte; 16]).expect("under the cap")
}

/// A node on a chain of five blocks after genesis, and a peer. Returns the hashes by height,
/// genesis first.
fn node_on_five_blocks() -> (TestNode, PeerId, Vec<BlockHash>) {
    let mut node = node_with(funded(&[(1, FUNDS)]));
    let peer = pool_peer(&mut node, 1);
    let mut hashes = vec![node.tip().hash];
    for height in 1..=5 {
        let block: RelayedBlock = block_on(*hashes.last().unwrap(), &[], height);
        announce(&mut node, peer, &block);
        hashes.push(block.hash());
    }
    assert_eq!(node.tip().height, Height(5));
    assert_eq!(node.tip().hash, hashes[5]);
    (node, peer, hashes)
}

fn range(hashes: &[BlockHash], after_height: u64, last_height: u64) -> WriteOp {
    WriteOp::PutProvenRange {
        range: ProvenRange {
            after: hashes[usize::try_from(after_height).unwrap()],
            last: hashes[usize::try_from(last_height).unwrap()],
            last_height: Height(last_height),
            num_entries: last_height,
            digest: Some(ProofOutput([u8::try_from(last_height).unwrap(); 32])),
        },
    }
}

fn chain_proof(hashes: &[BlockHash], last_height: u64) -> ChainProof {
    let byte = u8::try_from(last_height).unwrap();
    ChainProof {
        format: FORMAT,
        last: hashes[usize::try_from(last_height).unwrap()],
        last_height: Height(last_height),
        output: ProofOutput([byte; 32]),
        proof: proof_bytes(byte),
    }
}

/// Ranges 0 to 2, 2 to 3 and 3 to 5, the records of every block, a checkpoint at height 3 and
/// the latest chain proof at height 5.
fn write_proven_chain(node: &mut TestNode, hashes: &[BlockHash]) {
    let mut ops = vec![
        range(hashes, 0, 2),
        range(hashes, 2, 3),
        range(hashes, 3, 5),
        WriteOp::PutCheckpoint {
            chain_proof: chain_proof(hashes, 3),
        },
        WriteOp::PutChainProof {
            chain_proof: chain_proof(hashes, 5),
        },
    ];
    for height in 1..=5 {
        ops.push(WriteOp::PutBlockRecords {
            block_hash: hashes[usize::try_from(height).unwrap()],
            records: records_at(height),
        });
    }
    node.storage.write(ops);
}

fn listed(hashes: &[BlockHash], last_height: u64, record_heights: &[u64]) -> ListedRange {
    ListedRange {
        last: hashes[usize::try_from(last_height).unwrap()],
        records: record_heights
            .iter()
            .flat_map(|height| records_at(*height))
            .collect(),
    }
}

/// What the node answers `peer` asking from the block at `after`.
fn reply_from(node: &mut TestNode, peer: PeerId, after: BlockHash) -> ProvenRangesReply {
    node.handle_message(peer, Message::GetProvenRanges(after), NOW);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    match messages_to(&actions, peer).as_slice() {
        [Message::ProvenRanges(reply)] => reply.clone(),
        other => panic!("one ProvenRanges reply, got {other:?}"),
    }
}

fn ranges(listed_ranges: Vec<ListedRange>, proof_byte: u8) -> ProvenRangesReply {
    ProvenRangesReply::Ranges(
        RangeListing::new(listed_ranges, FORMAT, proof_bytes(proof_byte)).expect("a listing"),
    )
}

#[test]
fn a_node_lists_its_ranges_up_to_the_next_checkpoint_or_its_latest_chain_proof() {
    let (mut node, peer, hashes) = node_on_five_blocks();
    // With nothing proven it lists nothing.
    assert_eq!(
        reply_from(&mut node, peer, hashes[0]),
        ProvenRangesReply::Nothing
    );
    write_proven_chain(&mut node, &hashes);

    // From genesis: the two ranges up to the checkpoint at height 3, each with the records of
    // its blocks in chain order, and the checkpoint's proof, not the latest one.
    assert_eq!(
        reply_from(&mut node, peer, hashes[0]),
        ranges(
            vec![listed(&hashes, 2, &[1, 2]), listed(&hashes, 3, &[3])],
            3
        )
    );
    // From inside the checkpoint's interval, at a range end: what is left of it.
    assert_eq!(
        reply_from(&mut node, peer, hashes[2]),
        ranges(vec![listed(&hashes, 3, &[3])], 3)
    );
    // From the checkpoint: no checkpoint lies ahead, so up to the latest chain proof.
    assert_eq!(
        reply_from(&mut node, peer, hashes[3]),
        ranges(vec![listed(&hashes, 5, &[4, 5])], 5)
    );
    // From the end of the latest chain proof: nothing.
    assert_eq!(
        reply_from(&mut node, peer, hashes[5]),
        ProvenRangesReply::Nothing
    );
}

#[test]
fn a_node_lists_nothing_from_a_block_that_starts_no_range_of_its_chain() {
    let (mut node, peer, hashes) = node_on_five_blocks();
    write_proven_chain(&mut node, &hashes);
    // Inside a range, a block the node does not know, and a block of a side chain.
    let side: RelayedBlock = block_on(hashes[1], &[], 77);
    announce(&mut node, peer, &side);
    assert_eq!(node.tip().hash, hashes[5], "the side block does not win");
    for after in [hashes[1], hashes[4], BlockHash::from([9; 32]), side.hash()] {
        assert_eq!(
            reply_from(&mut node, peer, after),
            ProvenRangesReply::Nothing,
            "from {after:?}"
        );
    }
}

/// A write that breaks the proven chain of [`write_proven_chain`], given the chain's hashes.
type BreakingWrite = fn(&[BlockHash]) -> WriteOp;

#[test]
fn a_node_lists_nothing_where_its_rows_do_not_make_a_whole_listing() {
    // Each case breaks one thing between the block asked from and the proof's end.
    let cases: [(&str, BreakingWrite, u64); 5] = [
        (
            "the records of a block are missing",
            |hashes| WriteOp::DeleteBlockRecords {
                block_hash: hashes[2],
            },
            0,
        ),
        (
            "a range is missing",
            |hashes| WriteOp::DeleteProvenRange { after: hashes[2] },
            0,
        ),
        (
            "a range passes the checkpoint it should end at",
            |hashes| range(hashes, 2, 4),
            0,
        ),
        (
            "a range ends at a block that is not the chain's at its height",
            |hashes| WriteOp::PutProvenRange {
                range: ProvenRange {
                    after: hashes[3],
                    last: BlockHash::from([9; 32]),
                    last_height: Height(5),
                    num_entries: 0,
                    digest: None,
                },
            },
            3,
        ),
        (
            "the chain proof ends at a block that is not the chain's at its height",
            |hashes| WriteOp::PutChainProof {
                chain_proof: ChainProof {
                    last: BlockHash::from([9; 32]),
                    ..chain_proof(hashes, 5)
                },
            },
            3,
        ),
    ];
    for (name, broken, after_height) in cases {
        let (mut node, peer, hashes) = node_on_five_blocks();
        write_proven_chain(&mut node, &hashes);
        node.storage.write(vec![broken(&hashes)]);
        assert_eq!(
            reply_from(
                &mut node,
                peer,
                hashes[usize::try_from(after_height).unwrap()]
            ),
            ProvenRangesReply::Nothing,
            "{name}"
        );
    }
}

#[test]
fn a_listing_that_would_pass_the_records_of_one_reply_is_not_sent() {
    let (mut node, peer, hashes) = node_on_five_blocks();
    write_proven_chain(&mut node, &hashes);
    // At the cap the listing goes out; one record more and it does not.
    let fill = |num_records: usize| WriteOp::PutBlockRecords {
        block_hash: hashes[4],
        records: vec![AuthorizationRecord::NotCovered; num_records],
    };
    let others = records_at(5).len();
    node.storage
        .write(vec![fill(MAX_RECORDS_PER_REPLY - others)]);
    match reply_from(&mut node, peer, hashes[3]) {
        ProvenRangesReply::Ranges(listing) => {
            assert_eq!(listing.ranges()[0].records.len(), MAX_RECORDS_PER_REPLY);
        }
        ProvenRangesReply::Nothing => panic!("at the cap the listing is sent"),
    }
    node.storage
        .write(vec![fill(MAX_RECORDS_PER_REPLY - others + 1)]);
    assert_eq!(
        reply_from(&mut node, peer, hashes[3]),
        ProvenRangesReply::Nothing
    );
}

#[test]
fn a_proven_ranges_reply_nobody_asked_for_is_ignored() {
    let (mut node, peer, hashes) = node_on_five_blocks();
    let before = node.metrics();
    for reply in [
        ProvenRangesReply::Nothing,
        ranges(vec![listed(&hashes, 2, &[1, 2])], 3),
    ] {
        node.handle_message(peer, Message::ProvenRanges(reply), NOW);
        assert!(node.drain_actions().is_empty());
    }
    assert_eq!(node.metrics(), before);
    assert_eq!(node.storage.proven_range(hashes[0]), None);
    assert_eq!(node.storage.chain_proof(), None);
}
