//! Serving `GetProvenRanges` (design §8.5), extending the proven chain from a listing (design
//! §8.4), dropping what a reorg reverts of it (design §8.6), and asking peers for proven
//! ranges (design §8.5).
//!
//! The serving tests write the rows of the proven chain straight into the node's storage. Their
//! blocks hold no transactions; the handler serves the records as they are stored and reads no
//! transaction, so the records there are made up to tell the blocks apart. The tests of
//! extending run on blocks with transactions, with a verifier of their own.

use ledger_core::KeyHash;

use crate::authorization_proof::{
    AuthorizationEntry, CHECKPOINT_ENTRIES, ProofBytes, ProofOutput, authorization_list_hash,
};
use crate::authorization_record::{
    AuthorizationRecord, DefaultRecordError, KeyBitOutOfRange, KeyBits, RecordError,
};
use crate::block::RelayedBlock;
use crate::chain_proof::ChainProof;
use crate::hash::{BlockHash, DomainTag, ledger_hash};
use crate::interval_size::IntervalSize;
use crate::message::Message;
use crate::node::fast_sync::{DerivedRange, listed_size_and_output};
use crate::node::tests::{
    FUNDS, NOW, TestNode, announce, block_on, connect_with_work, deliver, disconnects, funded,
    messages_to, node_with, pool_peer,
};
use crate::node::{
    Action, DisconnectReason, ExtendProvenChainError, Node, PROOF_REQUEST_TIMEOUT_SECS,
    PROVEN_RANGES_ASK_INTERVAL_SECS, ProvenTip,
};
use crate::proof_verifier::{ProofCheckId, ProofVerifier};
use crate::proven_range::ProvenRange;
use crate::proven_ranges_reply::{
    ListedRange, MAX_RECORDS_PER_REPLY, ProvenRangesReply, RangeListing,
};
use crate::rules::test_support::rules;
use crate::storage::{Storage, WriteOp};
use crate::transaction::Transaction;
use crate::transaction::test_support::transaction;
use crate::units::{Height, PeerId, Work};

pub(crate) const FORMAT: u8 = 255;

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

// ---------------------------------------------------------------------------------------------
// Extending the proven chain
// ---------------------------------------------------------------------------------------------

/// A verifier that hashes where the real one proves: a range's digest is the hash of its
/// entries, a fold the hash of its two inputs, and the only proof with an output is the
/// output's own bytes.
pub(crate) struct HashingVerifier;

const FOLD_TAG: DomainTag = DomainTag::new("TEST/FOLD");

impl ProofVerifier for HashingVerifier {
    fn format(&self) -> u8 {
        FORMAT
    }

    fn range_digest(&self, entries: &[AuthorizationEntry]) -> Option<ProofOutput> {
        (!entries.is_empty()).then(|| ProofOutput(authorization_list_hash(entries).0))
    }

    fn fold_output(&self, chain_output: &ProofOutput, range_digest: &ProofOutput) -> ProofOutput {
        ProofOutput(ledger_hash(FOLD_TAG, &[&chain_output.0, &range_digest.0]).0)
    }

    fn verifies(&self, proof: &ProofBytes, output: &ProofOutput) -> bool {
        proof.as_slice() == output.0
    }
}

/// The entry of `transaction`: its ID with the hash of its sender's one key.
fn entry(transaction: &Transaction) -> AuthorizationEntry {
    AuthorizationEntry {
        tx_id: transaction.tx_hash(),
        key_hash: KeyHash(transaction.body.sender.0),
    }
}

pub(crate) fn digest(transactions: &[&Transaction]) -> ProofOutput {
    let entries: Vec<AuthorizationEntry> = transactions.iter().map(|tx| entry(tx)).collect();
    HashingVerifier.range_digest(&entries).expect("entries")
}

pub(crate) fn fold(chain_output: ProofOutput, range_digest: ProofOutput) -> ProofOutput {
    HashingVerifier.fold_output(&chain_output, &range_digest)
}

/// The record of a transaction its sender's key signed.
pub(crate) const SIGNED: AuthorizationRecord = AuthorizationRecord::Covered {
    owner_keys: KeyBits::from_byte(1),
    custody_keys: KeyBits::NONE,
};

/// A listing of `ranges`, each the height it ends at with its records, whose proof is the one
/// the hashing verifier accepts for `output`.
pub(crate) fn listing(
    hashes: &[BlockHash],
    ranges: &[(u64, &[AuthorizationRecord])],
    output: ProofOutput,
) -> RangeListing {
    let listed_ranges = ranges
        .iter()
        .map(|(last_height, records)| ListedRange {
            last: hashes[usize::try_from(*last_height).unwrap()],
            records: records.to_vec(),
        })
        .collect();
    RangeListing::new(
        listed_ranges,
        FORMAT,
        ProofBytes::new(output.0.to_vec()).expect("under the cap"),
    )
    .expect("a listing")
}

/// A node with the hashing verifier on a chain of six blocks after genesis, and the hashes by
/// height. Blocks 1, 3, 4 and 6 hold the transactions returned, in this order: one, two, one
/// and one; blocks 2 and 5 hold none.
pub(crate) fn node_on_blocks_with_transactions() -> (TestNode, Vec<BlockHash>, Vec<Transaction>) {
    let mut node = node_with(funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]));
    node.set_proof_verifier(Box::new(HashingVerifier));
    let peer = pool_peer(&mut node, 1);
    let txs = vec![
        transaction(1, 0, 1, 2, 10),
        transaction(1, 1, 1, 2, 10),
        transaction(3, 0, 1, 2, 10),
        transaction(3, 1, 1, 2, 10),
        transaction(1, 2, 1, 2, 10),
    ];
    let blocks: [&[usize]; 6] = [&[0], &[], &[1, 2], &[3], &[], &[4]];
    let mut hashes = vec![node.tip().hash];
    for (salt, indexes) in (1..).zip(blocks) {
        let block_txs: Vec<&Transaction> = indexes.iter().map(|index| &txs[*index]).collect();
        for tx in &block_txs {
            deliver(&mut node, peer, tx);
        }
        let block = block_on(*hashes.last().unwrap(), &block_txs, salt);
        announce(&mut node, peer, &block);
        hashes.push(block.hash());
    }
    assert_eq!(node.tip().hash, hashes[6]);
    (node, hashes, txs)
}

pub(crate) fn stored_range(
    node: &TestNode,
    hashes: &[BlockHash],
    after_height: u64,
) -> Option<ProvenRange> {
    node.storage
        .proven_range(hashes[usize::try_from(after_height).unwrap()])
}

#[test]
fn a_listing_over_held_blocks_extends_the_proven_chain_and_is_then_served() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[0],
            end_height: Height(0),
            since_checkpoint: IntervalSize::EMPTY,
        }
    );
    // Two ranges: blocks 1 to 3, with three transactions, and block 4, with one.
    let first_digest = digest(&[&txs[0], &txs[1], &txs[2]]);
    let second_digest = digest(&[&txs[3]]);
    let output = fold(first_digest, second_digest);
    let listed = listing(&hashes, &[(3, &[SIGNED; 3]), (4, &[SIGNED])], output);
    assert_eq!(node.extend_proven_chain(hashes[0], &listed), Ok(()));

    assert_eq!(
        stored_range(&node, &hashes, 0),
        Some(ProvenRange {
            after: hashes[0],
            last: hashes[3],
            last_height: Height(3),
            num_entries: 3,
            digest: Some(first_digest),
        })
    );
    assert_eq!(
        stored_range(&node, &hashes, 3),
        Some(ProvenRange {
            after: hashes[3],
            last: hashes[4],
            last_height: Height(4),
            num_entries: 1,
            digest: Some(second_digest),
        })
    );
    // One row of records per block, the blocks without transactions included.
    let records_of = |height: usize| node.storage.block_records(hashes[height]);
    assert_eq!(records_of(1), Some(vec![SIGNED]));
    assert_eq!(records_of(2), Some(vec![]));
    assert_eq!(records_of(3), Some(vec![SIGNED; 2]));
    assert_eq!(records_of(4), Some(vec![SIGNED]));
    assert_eq!(records_of(5), None);
    assert_eq!(
        node.storage.chain_proof(),
        Some(ChainProof {
            format: FORMAT,
            last: hashes[4],
            last_height: Height(4),
            output,
            proof: listed.proof().clone(),
        })
    );
    assert_eq!(node.storage.checkpoint_heights(), vec![]);
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[4],
            end_height: Height(4),
            since_checkpoint: IntervalSize {
                num_ranges: 2,
                num_records: 4,
                num_entries: 4,
            },
        }
    );
    // The signatures stay: the node verified them itself.
    for tx in &txs[..4] {
        assert_eq!(node.storage.tx(tx.tx_hash()), Some(tx.clone()));
    }

    // A peer that asks from genesis is sent the listing back.
    let peer = pool_peer(&mut node, 2);
    assert_eq!(
        reply_from(&mut node, peer, hashes[0]),
        ProvenRangesReply::Ranges(listed)
    );

    // The next range folds onto the output the chain proof ended with.
    let third_digest = digest(&[&txs[4]]);
    let next_output = fold(output, third_digest);
    let next = listing(&hashes, &[(6, &[SIGNED])], next_output);
    assert_eq!(node.extend_proven_chain(hashes[4], &next), Ok(()));
    assert_eq!(
        node.storage.chain_proof().map(|proof| proof.output),
        Some(next_output)
    );
    assert_eq!(node.proven_tip().end, hashes[6]);
    assert_eq!(node.proven_tip().since_checkpoint.num_ranges, 3);
    // A node that restarts finds the same proven tip in its rows.
    let proven_tip = node.proven_tip();
    let restarted: TestNode = Node::new(node.config().clone(), node.into_storage(), rules(), NOW);
    assert_eq!(restarted.proven_tip(), proven_tip);
}

#[test]
fn a_listing_that_does_not_hold_is_refused_and_nothing_is_written() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let first_digest = digest(&[&txs[0], &txs[1], &txs[2]]);
    let owner_bit_1 = AuthorizationRecord::Covered {
        owner_keys: KeyBits::from_byte(0b10),
        custody_keys: KeyBits::NONE,
    };
    let unsigned = AuthorizationRecord::Covered {
        owner_keys: KeyBits::NONE,
        custody_keys: KeyBits::NONE,
    };
    let co_signed = AuthorizationRecord::Covered {
        owner_keys: KeyBits::from_byte(1),
        custody_keys: KeyBits::from_byte(1),
    };
    let record_error = |tx: &Transaction, error| ExtendProvenChainError::Record {
        tx_id: tx.tx_hash(),
        error,
    };
    let side: RelayedBlock = block_on(hashes[2], &[], 77);
    let peer = pool_peer(&mut node, 2);
    announce(&mut node, peer, &side);
    let mut with_side = hashes.clone();
    with_side[3] = side.hash();
    let mut unknown = hashes.clone();
    unknown[3] = BlockHash::from([9; 32]);

    let cases: Vec<(&str, BlockHash, RangeListing, ExtendProvenChainError)> = vec![
        (
            "it starts past where the proven chain ends",
            hashes[2],
            listing(&hashes, &[(3, &[SIGNED; 2])], first_digest),
            ExtendProvenChainError::NotAtProvenEnd {
                proven_end: hashes[0],
            },
        ),
        (
            "a range ends at a block the node does not hold",
            hashes[0],
            listing(&unknown, &[(3, &[SIGNED; 3])], first_digest),
            ExtendProvenChainError::RangeNotOnChain { index: 0 },
        ),
        (
            "a range ends at a block of a side chain",
            hashes[0],
            listing(&with_side, &[(3, &[SIGNED; 3])], first_digest),
            ExtendProvenChainError::RangeNotOnChain { index: 0 },
        ),
        (
            "a range ends where the one before it does",
            hashes[0],
            listing(&hashes, &[(3, &[SIGNED; 3]), (3, &[])], first_digest),
            ExtendProvenChainError::RangeNotOnChain { index: 1 },
        ),
        (
            "a record is missing",
            hashes[0],
            listing(&hashes, &[(4, &[SIGNED; 2])], first_digest),
            ExtendProvenChainError::RecordCount { index: 0 },
        ),
        (
            "there is a record too many",
            hashes[0],
            listing(&hashes, &[(3, &[SIGNED; 4])], first_digest),
            ExtendProvenChainError::RecordCount { index: 0 },
        ),
        (
            "a record names a key the account does not have",
            hashes[0],
            listing(
                &hashes,
                &[(3, &[SIGNED, owner_bit_1, SIGNED])],
                first_digest,
            ),
            record_error(
                &txs[1],
                DefaultRecordError::Record(RecordError::Owner(KeyBitOutOfRange {
                    index: 1,
                    num_keys: 1,
                })),
            ),
        ),
        (
            "a covered record names no key",
            hashes[0],
            listing(&hashes, &[(3, &[unsigned, SIGNED, SIGNED])], first_digest),
            record_error(&txs[0], DefaultRecordError::NoKey),
        ),
        (
            "a record names a custodian's key",
            hashes[0],
            listing(&hashes, &[(3, &[SIGNED, SIGNED, co_signed])], first_digest),
            record_error(
                &txs[2],
                DefaultRecordError::Record(RecordError::UnexpectedCustodianKeys),
            ),
        ),
        (
            "a range has no entry: its blocks hold no transaction",
            hashes[0],
            listing(&hashes, &[(1, &[SIGNED]), (2, &[])], digest(&[&txs[0]])),
            ExtendProvenChainError::EmptyRange { index: 1 },
        ),
        (
            "a range has no entry: no transaction of it is covered",
            hashes[0],
            listing(
                &hashes,
                &[(1, &[AuthorizationRecord::NotCovered])],
                digest(&[&txs[0]]),
            ),
            ExtendProvenChainError::EmptyRange { index: 0 },
        ),
        (
            "the proof is of other entries",
            hashes[0],
            listing(&hashes, &[(3, &[SIGNED; 3])], digest(&[&txs[0], &txs[1]])),
            ExtendProvenChainError::ProofRejected,
        ),
    ];
    for (name, after, listed, refusal) in cases {
        assert_eq!(
            node.extend_proven_chain(after, &listed),
            Err(refusal),
            "{name}"
        );
        assert_eq!(node.proven_tip().end, hashes[0], "{name}");
        assert_eq!(node.storage.chain_proof(), None, "{name}");
        assert_eq!(stored_range(&node, &hashes, 0), None, "{name}");
        assert_eq!(node.storage.block_records(hashes[1]), None, "{name}");
    }

    // A proof of another format, and a node with no verifier.
    let good = listing(&hashes, &[(3, &[SIGNED; 3])], first_digest);
    let other_format = RangeListing::new(good.ranges().to_vec(), 0, good.proof().clone()).unwrap();
    assert_eq!(
        node.extend_proven_chain(hashes[0], &other_format),
        Err(ExtendProvenChainError::WrongFormat { found: 0 })
    );
    node.proof_verifier = None;
    assert_eq!(
        node.extend_proven_chain(hashes[0], &good),
        Err(ExtendProvenChainError::NoVerifier)
    );
}

#[test]
fn a_transaction_the_proof_does_not_cover_needs_the_signature_the_node_holds() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    // Of block 3's two transactions the proof covers the second alone.
    let records = [SIGNED, AuthorizationRecord::NotCovered, SIGNED];
    let output = digest(&[&txs[0], &txs[2]]);
    let listed = listing(&hashes, &[(3, &records)], output);

    // Held as its body alone, the first has no signature to stand on.
    let mut without_signature = node_on_blocks_with_transactions().0;
    without_signature
        .storage
        .write(vec![WriteOp::PutProvenBody {
            body: txs[1].body.clone(),
            after: hashes[0],
        }]);
    assert_eq!(
        without_signature.extend_proven_chain(hashes[0], &listed),
        Err(ExtendProvenChainError::NotCoveredWithoutSignature {
            tx_id: txs[1].tx_hash()
        })
    );

    assert_eq!(node.extend_proven_chain(hashes[0], &listed), Ok(()));
    assert_eq!(
        stored_range(&node, &hashes, 0).map(|range| range.num_entries),
        Some(2)
    );
    assert_eq!(
        node.storage.block_records(hashes[3]),
        Some(records[1..].to_vec())
    );
    assert_eq!(
        node.proven_tip().since_checkpoint,
        IntervalSize {
            num_ranges: 1,
            num_records: 3,
            num_entries: 2,
        }
    );
}

/// Whether the node holds `tx` as its body alone, marked with the block `after` (design §8.7).
fn held_as_body_alone(node: &TestNode, tx: &Transaction, after: BlockHash) -> bool {
    let tx_id = tx.tx_hash();
    node.storage.tx(tx_id).is_none()
        && node.storage.tx_body(tx_id) == Some(tx.body.clone())
        && node.storage.proven_by(tx_id) == Some(after)
}

#[test]
fn a_node_set_to_replace_signatures_holds_what_its_proven_chain_covers_as_bodies_alone() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    node.config.replace_proven_signatures = true;
    // Blocks 1 to 3, of whose three transactions the proof covers the first and the last.
    let records = [SIGNED, AuthorizationRecord::NotCovered, SIGNED];
    let output = digest(&[&txs[0], &txs[2]]);
    let listed = listing(&hashes, &[(3, &records)], output);
    assert_eq!(node.extend_proven_chain(hashes[0], &listed), Ok(()));
    // The next tick replaces the covered ones. The one the proof does not cover keeps its
    // signature, and so do those past the proven chain.
    node.tick(NOW);
    assert!(held_as_body_alone(&node, &txs[0], hashes[0]));
    assert!(held_as_body_alone(&node, &txs[2], hashes[0]));
    for tx in [&txs[1], &txs[3], &txs[4]] {
        assert_eq!(node.storage.tx(tx.tx_hash()), Some(tx.clone()));
    }

    extend_by_one_range(
        &mut node,
        &hashes,
        3,
        4,
        1,
        fold(output, digest(&[&txs[3]])),
    );
    node.tick(NOW);
    assert!(held_as_body_alone(&node, &txs[3], hashes[3]));
    assert_eq!(node.storage.tx(txs[4].tx_hash()), Some(txs[4].clone()));
}

#[test]
#[should_panic(expected = "a block's records are one per transaction")]
fn replacing_signatures_over_a_records_row_shorter_than_its_block_is_a_broken_invariant() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    node.config.replace_proven_signatures = true;
    let records = [SIGNED, AuthorizationRecord::NotCovered, SIGNED];
    let listed = listing(&hashes, &[(3, &records)], digest(&[&txs[0], &txs[2]]));
    assert_eq!(node.extend_proven_chain(hashes[0], &listed), Ok(()));
    // A row the node wrote itself, one record per transaction, broken to hold none.
    node.storage.write(vec![WriteOp::PutBlockRecords {
        block_hash: hashes[1],
        records: Vec::new(),
    }]);
    node.tick(NOW);
}

#[test]
fn a_node_set_to_replace_signatures_at_a_start_does_so_for_the_ranges_it_proved_before() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_3 = fold(digests[0], digests[1]);
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, digests[0]);
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    extend_by_one_range(&mut node, &hashes, 3, 4, 1, fold(at_3, digests[2]));
    // Not set to replace them, it keeps them.
    node.tick(NOW);
    for tx in &txs {
        assert_eq!(node.storage.tx(tx.tx_hash()), Some(tx.clone()));
    }

    // Started again and set to, it goes through its ranges from genesis, at most a range
    // past the one in which it read the records of the transactions a tick allows: one here.
    let mut config = node.config().clone();
    config.replace_proven_signatures = true;
    let mut node: TestNode = Node::new(config, node.into_storage(), rules(), NOW);
    node.replace_signatures(1);
    assert!(held_as_body_alone(&node, &txs[0], hashes[0]));
    assert_eq!(node.storage.tx(txs[1].tx_hash()), Some(txs[1].clone()));
    node.replace_signatures(1);
    assert!(held_as_body_alone(&node, &txs[1], hashes[1]));
    assert!(held_as_body_alone(&node, &txs[2], hashes[1]));
    assert_eq!(node.storage.tx(txs[3].tx_hash()), Some(txs[3].clone()));
    node.replace_signatures(1);
    assert!(held_as_body_alone(&node, &txs[3], hashes[3]));
    // At the proven chain's end it stops: block 6 keeps its signature.
    node.replace_signatures(1);
    assert_eq!(node.replaced_signatures_to, (hashes[4], Height(4)));
    assert_eq!(node.storage.tx(txs[4].tx_hash()), Some(txs[4].clone()));
}

#[test]
fn a_reverted_transaction_whose_signature_was_replaced_does_not_return_to_the_pool() {
    // The same reorg on a node that replaces the signatures and on one that keeps them.
    let digests = four_digests(&node_on_blocks_with_transactions().2);
    let at_3 = fold(digests[0], digests[1]);
    for replaces in [false, true] {
        let (mut node, hashes, txs) = node_on_blocks_with_transactions();
        node.config.replace_proven_signatures = replaces;
        extend_by_one_range(&mut node, &hashes, 0, 1, 1, digests[0]);
        extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
        extend_by_one_range(&mut node, &hashes, 3, 4, 1, fold(at_3, digests[2]));
        node.tick(NOW);
        assert_eq!(held_as_body_alone(&node, &txs[2], hashes[1]), replaces);

        // A branch from block 2 reverts blocks 3 to 6. Its first block holds the first of
        // block 3's transactions again, and block 6's, which no proof covered. Block 3's
        // second, the first of its sender's, is valid on the branch, and returns to the pool
        // only from the node that holds its signature.
        let branch = reorg_to_a_branch_on(&mut node, hashes[2], &[&txs[1], &txs[4]], 5);
        assert_eq!(node.pool().contains(txs[2].tx_hash()), !replaces);

        // The proven chain, back at block 1, goes on over the branch, and the node replaces
        // the signature of block 6's transaction once its new range is proven.
        let on_the_branch = RangeListing::new(
            vec![ListedRange {
                last: branch[1],
                records: vec![SIGNED; 2],
            }],
            FORMAT,
            ProofBytes::new(fold(digests[0], digest(&[&txs[1], &txs[4]])).0.to_vec()).unwrap(),
        )
        .unwrap();
        assert_eq!(node.extend_proven_chain(hashes[1], &on_the_branch), Ok(()));
        node.tick(NOW);
        assert_eq!(held_as_body_alone(&node, &txs[4], hashes[1]), replaces);
    }
}

#[test]
fn the_cap_on_entries_counts_the_listing_alone() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let listed = listing(&hashes, &[(1, &[SIGNED])], digest(&[&txs[0]]));
    // The count is of the listing alone, whatever the node's interval holds.
    node.proven_tip.since_checkpoint.num_entries = CHECKPOINT_ENTRIES;
    assert_eq!(node.extend_proven_chain(hashes[0], &listed), Ok(()));
}

#[test]
fn a_listing_holds_at_most_the_entries_of_an_interval() {
    let hashes: Vec<BlockHash> = (0..3).map(|byte| BlockHash::from([byte; 32])).collect();
    let digests = [ProofOutput([1; 32]), ProofOutput([2; 32])];
    let listed = listing(&hashes, &[(1, &[]), (2, &[])], fold(digests[0], digests[1]));
    // The entries of a listing whose two ranges hold `num_entries`.
    let num_listed = |num_entries: [u64; 2]| {
        let derived_ranges =
            [(0, Height(1)), (1, Height(2))].map(|(index, last_height)| DerivedRange {
                range: ProvenRange {
                    after: hashes[index],
                    last: hashes[index + 1],
                    last_height,
                    num_entries: num_entries[index],
                    digest: Some(digests[index]),
                },
                block_records: Vec::new(),
            });
        listed_size_and_output(&HashingVerifier, &listed, None, &derived_ranges)
            .map(|(size, _)| size.num_entries)
    };
    // Exactly the number, and one entry more.
    assert_eq!(
        num_listed([CHECKPOINT_ENTRIES - 96, 96]),
        Ok(CHECKPOINT_ENTRIES)
    );
    assert_eq!(
        num_listed([CHECKPOINT_ENTRIES - 96, 97]),
        Err(ExtendProvenChainError::TooManyEntries {
            num_entries: CHECKPOINT_ENTRIES + 1
        })
    );
}

#[test]
fn no_listing_extends_a_proven_chain_that_ends_off_the_current_chain() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let at_1 = digest(&[&txs[0]]);
    let at_3 = fold(at_1, digest(&[&txs[1], &txs[2]]));
    let listed = listing(&hashes, &[(1, &[SIGNED]), (3, &[SIGNED; 2])], at_3);
    assert_eq!(node.extend_proven_chain(hashes[0], &listed), Ok(()));

    // A branch from block 2 with more work than the chain: blocks 3 to 6 are reverted. The
    // node drops the range that ended at block 3 (design §8.6); here its proven tip is put
    // back there, as in a node whose rows were not cleaned.
    let peer = pool_peer(&mut node, 2);
    let mut branch = vec![hashes[2]];
    for salt in 50..55 {
        let block: RelayedBlock = block_on(*branch.last().unwrap(), &[], salt);
        announce(&mut node, peer, &block);
        branch.push(block.hash());
    }
    assert_eq!(node.tip().hash, branch[5]);
    assert_eq!(node.proven_tip().end, hashes[1]);
    node.proven_tip.end = hashes[3];
    node.proven_tip.end_height = Height(3);

    // A listing that starts at that end and goes on over the new branch is not taken: the
    // range it would store starts at a block that is not below it on the chain.
    let over_the_branch = RangeListing::new(
        vec![ListedRange {
            last: branch[5],
            records: vec![],
        }],
        FORMAT,
        ProofBytes::new(at_3.0.to_vec()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        node.extend_proven_chain(hashes[3], &over_the_branch),
        Err(ExtendProvenChainError::ProvenEndNotOnChain {
            proven_end: hashes[3]
        })
    );
    assert_eq!(node.storage.chain_proof(), None);
    assert_eq!(stored_range(&node, &hashes, 3), None);
    assert_eq!(node.storage.block_records(branch[5]), None);
}

/// A full interval of `num_ranges` ranges: one entry more does not fit.
pub(crate) const fn full(num_ranges: u64) -> IntervalSize {
    IntervalSize {
        num_ranges,
        num_records: CHECKPOINT_ENTRIES,
        num_entries: CHECKPOINT_ENTRIES,
    }
}

#[test]
fn the_replaced_chain_proof_is_kept_as_a_checkpoint_when_its_interval_is_full() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = [
        digest(&[&txs[0]]),
        digest(&[&txs[1], &txs[2]]),
        digest(&[&txs[3]]),
        digest(&[&txs[4]]),
    ];
    let outputs = [
        digests[0],
        fold(digests[0], digests[1]),
        fold(fold(digests[0], digests[1]), digests[2]),
        fold(fold(fold(digests[0], digests[1]), digests[2]), digests[3]),
    ];
    let digest_after = |node: &TestNode, after_height: u64| {
        stored_range(node, &hashes, after_height).map(|range| range.digest)
    };

    // The first range, then a second that fits the interval: the chain proof is replaced.
    let first = listing(&hashes, &[(1, &[SIGNED])], outputs[0]);
    assert_eq!(node.extend_proven_chain(hashes[0], &first), Ok(()));
    node.proven_tip.since_checkpoint = IntervalSize {
        num_ranges: 1,
        num_records: CHECKPOINT_ENTRIES - 2,
        num_entries: CHECKPOINT_ENTRIES - 2,
    };
    let second = listing(&hashes, &[(3, &[SIGNED; 2])], outputs[1]);
    assert_eq!(node.extend_proven_chain(hashes[1], &second), Ok(()));
    assert_eq!(node.storage.checkpoint_heights(), vec![]);
    assert_eq!(
        node.proven_tip().since_checkpoint.num_entries,
        CHECKPOINT_ENTRIES
    );

    // The third would carry the interval past the number: the chain proof at height 3 is
    // kept, and the third range starts the next interval.
    let third = listing(&hashes, &[(4, &[SIGNED])], outputs[2]);
    assert_eq!(node.extend_proven_chain(hashes[3], &third), Ok(()));
    assert_eq!(node.storage.checkpoint_heights(), vec![Height(3)]);
    assert_eq!(
        node.storage.checkpoint(Height(3)),
        Some(ChainProof {
            format: FORMAT,
            last: hashes[3],
            last_height: Height(3),
            output: outputs[1],
            proof: second.proof().clone(),
        })
    );
    assert_eq!(
        node.proven_tip().since_checkpoint,
        IntervalSize {
            num_ranges: 1,
            num_records: 1,
            num_entries: 1,
        }
    );
    // With one checkpoint every range still has its digest.
    assert_eq!(digest_after(&node, 0), Some(Some(digests[0])));
    assert_eq!(digest_after(&node, 1), Some(Some(digests[1])));

    // A second checkpoint, at height 4: the ranges up to the first lose their digests, and
    // the ranges since keep theirs.
    node.proven_tip.since_checkpoint = full(1);
    let fourth = listing(&hashes, &[(6, &[SIGNED])], outputs[3]);
    assert_eq!(node.extend_proven_chain(hashes[4], &fourth), Ok(()));
    assert_eq!(
        node.storage.checkpoint_heights(),
        vec![Height(3), Height(4)]
    );
    assert_eq!(digest_after(&node, 0), Some(None));
    assert_eq!(digest_after(&node, 1), Some(None));
    assert_eq!(digest_after(&node, 3), Some(Some(digests[2])));
    assert_eq!(digest_after(&node, 4), Some(Some(digests[3])));
    assert_eq!(
        node.storage.chain_proof().map(|proof| proof.last_height),
        Some(Height(6))
    );

    // A node that restarts counts its interval from its last checkpoint.
    let restarted: TestNode = Node::new(node.config().clone(), node.into_storage(), rules(), NOW);
    assert_eq!(
        restarted.proven_tip(),
        ProvenTip {
            end: hashes[6],
            end_height: Height(6),
            since_checkpoint: IntervalSize {
                num_ranges: 1,
                num_records: 1,
                num_entries: 1,
            },
        }
    );
}

#[test]
fn without_its_latest_chain_proof_a_node_folds_the_digests_onto_its_checkpoint() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = [
        digest(&[&txs[0]]),
        digest(&[&txs[1], &txs[2]]),
        digest(&[&txs[3]]),
        digest(&[&txs[4]]),
    ];
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    let at_6 = fold(at_4, digests[3]);
    assert_eq!(
        node.extend_proven_chain(hashes[0], &listing(&hashes, &[(1, &[SIGNED])], at_1)),
        Ok(())
    );
    node.proven_tip.since_checkpoint = full(1);
    // A checkpoint at height 1, then ranges to heights 3 and 4.
    let two_ranges = listing(&hashes, &[(3, &[SIGNED; 2]), (4, &[SIGNED])], at_4);
    assert_eq!(node.extend_proven_chain(hashes[1], &two_ranges), Ok(()));
    assert_eq!(node.storage.checkpoint_heights(), vec![Height(1)]);

    // The chain proof at height 4 is gone, as after a reorg that reverted what came after:
    // the output there is the checkpoint's with the two digests folded on.
    node.storage.write(vec![WriteOp::DeleteChainProof]);
    let last = listing(&hashes, &[(6, &[SIGNED])], at_6);
    let mut without_digest = Node::new(node.config().clone(), node.into_storage(), rules(), NOW);
    without_digest.set_proof_verifier(Box::new(HashingVerifier));
    assert_eq!(without_digest.proven_tip().end, hashes[4]);
    assert_eq!(without_digest.extend_proven_chain(hashes[4], &last), Ok(()));
    assert_eq!(
        without_digest
            .storage
            .chain_proof()
            .map(|proof| proof.output),
        Some(at_6)
    );
    // No chain proof ended the interval, so none became a checkpoint.
    assert_eq!(without_digest.storage.checkpoint_heights(), vec![Height(1)]);

    // With a digest missing there is no output to fold onto.
    // Back at height 4 with the digest of the range before it missing: there is no output to
    // fold onto.
    let mut node = without_digest;
    let range_to_3 = node.storage.proven_range(hashes[1]).unwrap();
    node.storage.write(vec![
        WriteOp::DeleteChainProof,
        WriteOp::DeleteProvenRange { after: hashes[4] },
        WriteOp::PutProvenRange {
            range: ProvenRange {
                digest: None,
                ..range_to_3
            },
        },
    ]);
    node.proven_tip = ProvenTip::from_storage(&node.storage, &node.chain);
    assert_eq!(node.proven_tip().end, hashes[4]);
    assert_eq!(
        node.extend_proven_chain(hashes[4], &last),
        Err(ExtendProvenChainError::NoOutputToFoldOnto)
    );
}

// ---------------------------------------------------------------------------------------------
// Reorgs of the proven chain
// ---------------------------------------------------------------------------------------------

/// The digests of the four ranges the reorg tests prove on the chain of
/// [`node_on_blocks_with_transactions`], which end at heights 1, 3, 4 and 6.
pub(crate) fn four_digests(txs: &[Transaction]) -> [ProofOutput; 4] {
    [
        digest(&[&txs[0]]),
        digest(&[&txs[1], &txs[2]]),
        digest(&[&txs[3]]),
        digest(&[&txs[4]]),
    ]
}

/// Extends the proven chain by one range, from the block at `after_height` to the one at
/// `last_height`, whose transactions are all signed, under the chain proof with `output`.
pub(crate) fn extend_by_one_range(
    node: &mut TestNode,
    hashes: &[BlockHash],
    after_height: u64,
    last_height: u64,
    num_txs: usize,
    output: ProofOutput,
) {
    let listed = listing(hashes, &[(last_height, &vec![SIGNED; num_txs])], output);
    assert_eq!(
        node.extend_proven_chain(hashes[usize::try_from(after_height).unwrap()], &listed),
        Ok(())
    );
}

/// Moves the node to a branch of `num_blocks` blocks on `parent`, the first of which holds
/// `first_block_txs`: enough blocks to hold more work than the chain it leaves. Returns the
/// branch's hashes, `parent` first.
fn reorg_to_a_branch_on(
    node: &mut TestNode,
    parent: BlockHash,
    first_block_txs: &[&Transaction],
    num_blocks: u64,
) -> Vec<BlockHash> {
    let peer = pool_peer(node, 9);
    let mut branch = vec![parent];
    for index in 0..num_blocks {
        let block_txs = if index == 0 { first_block_txs } else { &[] };
        let block: RelayedBlock = block_on(*branch.last().unwrap(), block_txs, 50 + index);
        announce(node, peer, &block);
        branch.push(block.hash());
    }
    assert_eq!(node.tip().hash, *branch.last().unwrap(), "the branch wins");
    branch
}

#[test]
fn a_reorg_drops_the_ranges_it_reverts_and_the_node_goes_on_from_those_below() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    let at_6 = fold(at_4, digests[3]);
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    extend_by_one_range(&mut node, &hashes, 3, 4, 1, at_4);

    // A reorg above the proven chain's end takes nothing from it.
    let above = reorg_to_a_branch_on(&mut node, hashes[4], &[], 3);
    assert_eq!(node.proven_tip().end, hashes[4]);
    assert_eq!(
        node.storage.chain_proof().map(|proof| proof.last),
        Some(hashes[4])
    );
    assert_eq!(node.proven_end_proof(), node.storage.chain_proof());
    // Back on the first chain, which the node still holds, by two more blocks on it: one
    // more than the branch has.
    let mut hashes = hashes;
    let peer = pool_peer(&mut node, 8);
    for salt in 30..32 {
        let block: RelayedBlock = block_on(*hashes.last().unwrap(), &[], salt);
        announce(&mut node, peer, &block);
        hashes.push(block.hash());
    }
    assert_eq!(node.tip().hash, hashes[8], "longer than {above:?}");
    extend_by_one_range(&mut node, &hashes, 4, 6, 1, at_6);

    // A branch from block 4 reverts blocks 5 to 8, and with block 6 the range that ends
    // there: the range, its blocks' records and the chain proof go; the ranges below stay.
    let branch = reorg_to_a_branch_on(&mut node, hashes[4], &[&txs[4]], 5);
    assert_eq!(stored_range(&node, &hashes, 4), None);
    assert_eq!(node.storage.block_records(hashes[5]), None);
    assert_eq!(node.storage.block_records(hashes[6]), None);
    assert_eq!(node.storage.chain_proof(), None);
    assert_eq!(node.proven_end_proof(), None);
    assert_eq!(
        stored_range(&node, &hashes, 3).map(|range| range.digest),
        Some(Some(digests[2]))
    );
    assert_eq!(node.storage.block_records(hashes[4]), Some(vec![SIGNED]));
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[4],
            end_height: Height(4),
            since_checkpoint: IntervalSize {
                num_ranges: 3,
                num_records: 4,
                num_entries: 4,
            },
        }
    );
    // With no chain proof and no checkpoint it lists nothing for now.
    let asker = pool_peer(&mut node, 3);
    assert_eq!(
        reply_from(&mut node, asker, hashes[0]),
        ProvenRangesReply::Nothing
    );

    // The branch's first block holds the transaction block 6 held. Its range folds onto the
    // digests the node kept, and the node lists its proven chain again.
    let on_the_branch = RangeListing::new(
        vec![ListedRange {
            last: branch[1],
            records: vec![SIGNED],
        }],
        FORMAT,
        ProofBytes::new(at_6.0.to_vec()).unwrap(),
    )
    .unwrap();
    assert_eq!(node.extend_proven_chain(hashes[4], &on_the_branch), Ok(()));
    assert_eq!(node.proven_tip().end, branch[1]);
    assert_eq!(
        reply_from(&mut node, asker, hashes[4]),
        ProvenRangesReply::Ranges(on_the_branch)
    );
}

#[test]
fn a_reorg_below_the_last_checkpoint_falls_back_to_the_one_before() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    let at_6 = fold(at_4, digests[3]);
    // Checkpoints at heights 1 and 4: the interval between them holds two ranges.
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    node.proven_tip.since_checkpoint = full(1);
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    extend_by_one_range(&mut node, &hashes, 3, 4, 1, at_4);
    node.proven_tip.since_checkpoint = full(2);
    extend_by_one_range(&mut node, &hashes, 4, 6, 1, at_6);
    assert_eq!(
        node.storage.checkpoint_heights(),
        vec![Height(1), Height(4)]
    );

    // A branch from block 3 reverts block 4, where the last checkpoint ends: it goes, with
    // the range that ends there and the one after. The range to height 3 stays, with the
    // digest the node kept for it.
    let branch = reorg_to_a_branch_on(&mut node, hashes[3], &[&txs[3]], 4);
    assert_eq!(node.storage.checkpoint_heights(), vec![Height(1)]);
    assert_eq!(node.storage.chain_proof(), None);
    assert_eq!(stored_range(&node, &hashes, 3), None);
    assert_eq!(stored_range(&node, &hashes, 4), None);
    assert_eq!(
        stored_range(&node, &hashes, 1).map(|range| range.digest),
        Some(Some(digests[1]))
    );
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[3],
            end_height: Height(3),
            since_checkpoint: IntervalSize {
                num_ranges: 1,
                num_records: 2,
                num_entries: 2,
            },
        }
    );
    // The next range verifies from the checkpoint at height 1 and that digest.
    let on_the_branch = RangeListing::new(
        vec![ListedRange {
            last: branch[1],
            records: vec![SIGNED],
        }],
        FORMAT,
        ProofBytes::new(at_4.0.to_vec()).unwrap(),
    )
    .unwrap();
    assert_eq!(node.extend_proven_chain(hashes[3], &on_the_branch), Ok(()));
    assert_eq!(node.proven_tip().end, branch[1]);
}

#[test]
fn a_reorg_below_the_checkpoint_before_the_last_takes_the_proven_chain_back_to_what_it_can_verify()
{
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    let at_6 = fold(at_4, digests[3]);
    // Checkpoints at heights 3 and 4. With the second, the two ranges up to the first lose
    // their digests.
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    node.proven_tip.since_checkpoint = full(2);
    extend_by_one_range(&mut node, &hashes, 3, 4, 1, at_4);
    node.proven_tip.since_checkpoint = full(1);
    extend_by_one_range(&mut node, &hashes, 4, 6, 1, at_6);
    assert_eq!(
        node.storage.checkpoint_heights(),
        vec![Height(3), Height(4)]
    );
    assert_eq!(
        stored_range(&node, &hashes, 0).map(|range| range.digest),
        Some(None)
    );

    // A branch from block 2 reverts block 3: both checkpoints go. The range to height 1 is
    // below the fork, but the node has no digest of it and no checkpoint under it, so it
    // cannot say what the chain proof there states: the proven chain goes back to genesis.
    reorg_to_a_branch_on(&mut node, hashes[2], &[&txs[1], &txs[2]], 5);
    assert_eq!(node.storage.checkpoint_heights(), vec![]);
    assert_eq!(node.storage.chain_proof(), None);
    for after_height in [0, 1, 3, 4] {
        assert_eq!(stored_range(&node, &hashes, after_height), None);
    }
    for block_hash in &hashes[1..] {
        assert_eq!(node.storage.block_records(*block_hash), None);
    }
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[0],
            end_height: Height(0),
            since_checkpoint: IntervalSize::EMPTY,
        }
    );
    // From there a listing extends it again, the range to height 1 first.
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    assert_eq!(node.proven_tip().end, hashes[1]);
}

#[test]
fn a_reorg_that_drops_a_checkpoint_does_not_give_back_the_digests_it_took() {
    let (mut node, mut hashes, txs) = node_on_blocks_with_transactions();
    // A seventh block with a transaction, for a fifth range.
    let peer = pool_peer(&mut node, 8);
    let fifth_tx = transaction(3, 2, 1, 2, 10);
    deliver(&mut node, peer, &fifth_tx);
    let seventh: RelayedBlock = block_on(hashes[6], &[&fifth_tx], 7);
    announce(&mut node, peer, &seventh);
    hashes.push(seventh.hash());
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    let at_6 = fold(at_4, digests[3]);
    let at_7 = fold(at_6, digest(&[&fifth_tx]));
    // Checkpoints at heights 1, 4 and 6. The interval between the first two holds two
    // ranges, to heights 3 and 4, which lose their digests when the third is made.
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    node.proven_tip.since_checkpoint = full(1);
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    extend_by_one_range(&mut node, &hashes, 3, 4, 1, at_4);
    node.proven_tip.since_checkpoint = full(2);
    extend_by_one_range(&mut node, &hashes, 4, 6, 1, at_6);
    node.proven_tip.since_checkpoint = full(1);
    extend_by_one_range(&mut node, &hashes, 6, 7, 1, at_7);
    assert_eq!(
        node.storage.checkpoint_heights(),
        vec![Height(1), Height(4), Height(6)]
    );
    let digest_after = |node: &TestNode, after_height: u64| {
        stored_range(node, &hashes, after_height).map(|range| range.digest)
    };
    assert_eq!(digest_after(&node, 1), Some(None));
    assert_eq!(digest_after(&node, 3), Some(None));
    assert_eq!(digest_after(&node, 4), Some(Some(digests[3])));

    // A first reorg, from block 5, drops the checkpoint at height 6 with the two ranges
    // after height 4. The checkpoint at height 4 is the last again, and the ranges up to it
    // are still without their digests.
    reorg_to_a_branch_on(&mut node, hashes[5], &[], 3);
    assert_eq!(
        node.storage.checkpoint_heights(),
        vec![Height(1), Height(4)]
    );
    assert_eq!(node.proven_tip().end, hashes[4]);
    assert_eq!(digest_after(&node, 1), Some(None));

    // A second reorg, before any new checkpoint, from block 3: the checkpoint at height 4
    // goes, and the range to height 3 is below the fork. It is after the checkpoint before
    // the last, but it has no digest, so the node cannot say what the chain proof at its end
    // states: the proven chain goes back to the checkpoint at height 1.
    reorg_to_a_branch_on(&mut node, hashes[3], &[], 6);
    assert_eq!(node.storage.checkpoint_heights(), vec![Height(1)]);
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[1],
            end_height: Height(1),
            since_checkpoint: IntervalSize::EMPTY,
        }
    );
    assert_eq!(stored_range(&node, &hashes, 1), None);
    assert_eq!(stored_range(&node, &hashes, 3), None);
    assert_eq!(node.storage.block_records(hashes[2]), None);
    assert_eq!(node.storage.block_records(hashes[3]), None);
    assert_eq!(node.storage.block_records(hashes[1]), Some(vec![SIGNED]));
    assert_eq!(node.proven_end_proof(), node.storage.checkpoint(Height(1)));
    // From there a listing extends it again.
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    assert_eq!(node.proven_tip().end, hashes[3]);
}

#[test]
fn a_node_takes_its_proven_chain_back_to_its_last_checkpoint_when_told() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let at_3 = fold(at_1, digests[1]);
    let at_4 = fold(at_3, digests[2]);
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    // With no checkpoint, back to genesis.
    node.rewind_proven_chain_to_last_checkpoint();
    assert_eq!(node.proven_tip().end, hashes[0]);
    assert_eq!(node.storage.chain_proof(), None);
    assert_eq!(stored_range(&node, &hashes, 0), None);
    assert_eq!(node.storage.block_records(hashes[1]), None);
    assert_eq!(node.proven_end_proof(), None);

    // With a checkpoint at height 1 and two ranges after it, back to the checkpoint, whose
    // proof is then the one the proven chain ends with.
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, at_1);
    node.proven_tip.since_checkpoint = full(1);
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    extend_by_one_range(&mut node, &hashes, 3, 4, 1, at_4);
    assert_eq!(node.proven_end_proof(), node.storage.chain_proof());
    node.rewind_proven_chain_to_last_checkpoint();
    assert_eq!(
        node.proven_tip(),
        ProvenTip {
            end: hashes[1],
            end_height: Height(1),
            since_checkpoint: IntervalSize::EMPTY,
        }
    );
    assert_eq!(node.storage.chain_proof(), None);
    assert_eq!(stored_range(&node, &hashes, 1), None);
    assert_eq!(stored_range(&node, &hashes, 3), None);
    assert_eq!(node.storage.block_records(hashes[3]), None);
    assert_eq!(node.storage.block_records(hashes[1]), Some(vec![SIGNED]));
    assert_eq!(node.proven_end_proof(), node.storage.checkpoint(Height(1)));
    assert_eq!(
        node.proven_end_proof().map(|proof| proof.output),
        Some(at_1)
    );
    // And it goes on from the checkpoint.
    extend_by_one_range(&mut node, &hashes, 1, 3, 2, at_3);
    assert_eq!(node.proven_tip().end, hashes[3]);
}

// ---------------------------------------------------------------------------------------------
// Asking for proven ranges
// ---------------------------------------------------------------------------------------------

/// The requests for proven ranges among `actions`, each with the peer it goes to, in the
/// order they were sent.
fn proven_ranges_requests(actions: &[crate::node::Action]) -> Vec<(PeerId, BlockHash)> {
    actions
        .iter()
        .filter_map(|action| match action {
            crate::node::Action::Send {
                peer,
                message: Message::GetProvenRanges(after),
            } => Some((*peer, *after)),
            _ => None,
        })
        .collect()
}

/// What the node asks for proven ranges on a tick at `now`, and of whom.
fn asked_on_tick(node: &mut TestNode, now: u64) -> Vec<(PeerId, BlockHash)> {
    node.tick(now);
    proven_ranges_requests(&node.drain_actions())
}

/// The node's actions since they were last drained, with each proof it asked to have verified
/// checked by the hashing verifier and the verdict given back at once, as a transport does
/// later: the actions the verdicts caused follow, and no [`Action::VerifyProof`] is left.
pub(crate) fn actions_with_proofs_checked(node: &mut TestNode) -> Vec<Action> {
    let mut actions = Vec::new();
    let mut unchecked = node.drain_actions();
    while !unchecked.is_empty() {
        for action in unchecked {
            match action {
                Action::VerifyProof {
                    check,
                    proof,
                    output,
                } => {
                    let verifies = HashingVerifier.verifies(&proof, &output);
                    assert_eq!(node.proof_verified(check, verifies, NOW), None);
                }
                other => actions.push(other),
            }
        }
        unchecked = node.drain_actions();
    }
    actions
}

/// The proofs the node asked to have verified among `actions`, by the names of the checks.
fn proof_checks(actions: &[Action]) -> Vec<ProofCheckId> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::VerifyProof { check, .. } => Some(*check),
            _ => None,
        })
        .collect()
}

/// The node's actions on a `ProvenRanges` reply from `peer`, the proof it asks to have
/// verified checked at once ([`actions_with_proofs_checked`]).
fn replied(node: &mut TestNode, peer: PeerId, reply: ProvenRangesReply) -> Vec<Action> {
    node.handle_message(peer, Message::ProvenRanges(reply), NOW);
    actions_with_proofs_checked(node)
}

/// The peer [`node_on_blocks_with_transactions`] connects.
const FIRST_PEER: PeerId = PeerId(1);

#[test]
fn a_synced_node_with_a_verifier_asks_a_peer_and_extends_its_proven_chain_by_the_reply() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_3 = fold(digests[0], digests[1]);
    let at_6 = fold(fold(at_3, digests[2]), digests[3]);
    // From where its proven chain ends: genesis.
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    // One request at a time.
    assert_eq!(asked_on_tick(&mut node, NOW + 1), vec![]);

    // The reply is one interval of the peer's; the node asks for the next at once.
    let first = listing(&hashes, &[(1, &[SIGNED]), (3, &[SIGNED; 2])], at_3);
    let actions = replied(&mut node, FIRST_PEER, ProvenRangesReply::Ranges(first));
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(node.proven_tip().end, hashes[3]);
    assert_eq!(
        proven_ranges_requests(&actions),
        vec![(FIRST_PEER, hashes[3])]
    );
    let second = listing(&hashes, &[(4, &[SIGNED]), (6, &[SIGNED])], at_6);
    let actions = replied(&mut node, FIRST_PEER, ProvenRangesReply::Ranges(second));
    assert_eq!(node.proven_tip().end, hashes[6]);
    assert_eq!(
        node.storage.chain_proof().map(|proof| proof.output),
        Some(at_6)
    );
    // Its proven chain ends at its tip: nothing to ask for, now or later.
    assert_eq!(proven_ranges_requests(&actions), vec![]);
    assert_eq!(asked_on_tick(&mut node, NOW + 1_000), vec![]);
}

#[test]
fn a_reply_that_extends_nothing_is_asked_for_again_only_after_the_interval() {
    let (mut node, hashes, _) = node_on_blocks_with_transactions();
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    let actions = replied(&mut node, FIRST_PEER, ProvenRangesReply::Nothing);
    assert_eq!(actions, vec![]);
    assert_eq!(node.proven_tip().end, hashes[0]);
    let before_the_interval = NOW + PROVEN_RANGES_ASK_INTERVAL_SECS - 1;
    assert_eq!(asked_on_tick(&mut node, before_the_interval), vec![]);
    assert_eq!(
        asked_on_tick(&mut node, before_the_interval + 1),
        vec![(FIRST_PEER, hashes[0])]
    );
}

#[test]
fn a_node_asks_nobody_without_a_verifier() {
    let (mut node, _, _) = node_on_blocks_with_transactions();
    node.proof_verifier = None;
    assert_eq!(asked_on_tick(&mut node, NOW), vec![]);
    assert_eq!(asked_on_tick(&mut node, NOW + 1_000), vec![]);
}

#[test]
fn a_peer_that_does_not_answer_holds_the_node_back_for_the_timeout_and_another_is_asked() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let second_peer = pool_peer(&mut node, 2);
    // The lowest ID first among peers never asked.
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    let before_the_deadline = NOW + PROOF_REQUEST_TIMEOUT_SECS - 1;
    assert_eq!(asked_on_tick(&mut node, before_the_deadline), vec![]);
    // At the deadline the request is given up, with no penalty, and the other peer is asked.
    node.tick(before_the_deadline + 1);
    let actions = node.drain_actions();
    assert_eq!(disconnects(&actions), vec![]);
    assert_eq!(
        proven_ranges_requests(&actions),
        vec![(second_peer, hashes[0])]
    );
    // The first peer's answer comes too late: the node no longer waits for it.
    let late = listing(&hashes, &[(1, &[SIGNED])], digest(&[&txs[0]]));
    let actions = replied(
        &mut node,
        FIRST_PEER,
        ProvenRangesReply::Ranges(late.clone()),
    );
    assert_eq!(actions, vec![]);
    assert_eq!(node.proven_tip().end, hashes[0]);
    // The second peer's is the one asked for.
    replied(&mut node, second_peer, ProvenRangesReply::Ranges(late));
    assert_eq!(node.proven_tip().end, hashes[1]);
}

#[test]
fn a_request_to_a_peer_that_left_is_forgotten() {
    let (mut node, hashes, _) = node_on_blocks_with_transactions();
    let second_peer = pool_peer(&mut node, 2);
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    node.peer_disconnected(FIRST_PEER, NOW);
    node.drain_actions();
    // No deadline to wait for: the next tick asks the peer that is left.
    assert_eq!(
        asked_on_tick(&mut node, NOW + 1),
        vec![(second_peer, hashes[0])]
    );
}

#[test]
fn a_listing_that_is_wrong_for_anyone_disconnects_its_sender_and_one_the_node_cannot_take_does_not()
{
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let second_peer = pool_peer(&mut node, 2);
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    // A range that ends at a block the node does not hold: the peer may be ahead of it.
    let mut ahead = hashes.clone();
    ahead[3] = BlockHash::from([9; 32]);
    let beyond = listing(&ahead, &[(3, &[SIGNED; 3])], digest(&[&txs[0]]));
    let actions = replied(&mut node, FIRST_PEER, ProvenRangesReply::Ranges(beyond));
    assert_eq!(actions, vec![]);
    assert_eq!(node.num_peers(), 2);

    // The other peer is asked next, and answers with a proof of other entries.
    assert_eq!(
        asked_on_tick(&mut node, NOW + 1),
        vec![(second_peer, hashes[0])]
    );
    let false_proof = listing(&hashes, &[(1, &[SIGNED])], digest(&[&txs[1]]));
    let actions = replied(
        &mut node,
        second_peer,
        ProvenRangesReply::Ranges(false_proof),
    );
    assert_eq!(
        disconnects(&actions),
        vec![(
            second_peer,
            DisconnectReason::InvalidProvenRanges(ExtendProvenChainError::ProofRejected)
        )]
    );
    assert_eq!(node.proven_tip().end, hashes[0]);
    assert_eq!(node.storage.chain_proof(), None);
}

#[test]
fn the_errors_that_are_the_listing_s_fault_are_those_no_state_of_the_node_explains() {
    let tx_id = transaction(1, 0, 1, 2, 10).tx_hash();
    let block = BlockHash::from([9; 32]);
    let the_listing_s = [
        ExtendProvenChainError::WrongFormat { found: 0 },
        ExtendProvenChainError::RecordCount { index: 0 },
        ExtendProvenChainError::Record {
            tx_id,
            error: DefaultRecordError::NoKey,
        },
        ExtendProvenChainError::EmptyRange { index: 0 },
        ExtendProvenChainError::TooManyEntries {
            num_entries: CHECKPOINT_ENTRIES + 1,
        },
        ExtendProvenChainError::ProofRejected,
    ];
    let the_node_s = [
        ExtendProvenChainError::NoVerifier,
        ExtendProvenChainError::NotAtProvenEnd { proven_end: block },
        ExtendProvenChainError::ProvenEndNotOnChain { proven_end: block },
        ExtendProvenChainError::RangeNotOnChain { index: 0 },
        ExtendProvenChainError::NotCoveredWithoutSignature { tx_id },
        ExtendProvenChainError::NoOutputToFoldOnto,
    ];
    for error in the_listing_s {
        assert!(error.is_the_listing_s_fault(), "{error:?}");
    }
    for error in the_node_s {
        assert!(!error.is_the_listing_s_fault(), "{error:?}");
    }
}

#[test]
fn a_node_that_asks_a_node_that_lists_ends_with_the_same_proven_chain() {
    // Two nodes on the same chain: one was given the proven chain by a prover, in two
    // steps, and the other asks it.
    let (mut lister, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_3 = fold(digests[0], digests[1]);
    let at_6 = fold(fold(at_3, digests[2]), digests[3]);
    let first = listing(&hashes, &[(1, &[SIGNED]), (3, &[SIGNED; 2])], at_3);
    assert_eq!(lister.extend_proven_chain(hashes[0], &first), Ok(()));
    let second = listing(&hashes, &[(4, &[SIGNED]), (6, &[SIGNED])], at_6);
    assert_eq!(lister.extend_proven_chain(hashes[3], &second), Ok(()));

    let (mut asker, asker_hashes, _) = node_on_blocks_with_transactions();
    assert_eq!(asker_hashes, hashes);
    asker.tick(NOW);
    let mut to_lister = messages_to(&asker.drain_actions(), FIRST_PEER);
    let mut num_requests = 0;
    while let Some(request) = to_lister.pop() {
        assert!(
            matches!(request, Message::GetProvenRanges(_)),
            "{request:?}"
        );
        num_requests += 1;
        lister.handle_message(FIRST_PEER, request, NOW);
        let replies = messages_to(&lister.drain_actions(), FIRST_PEER);
        assert_eq!(replies.len(), 1);
        for reply in replies {
            asker.handle_message(FIRST_PEER, reply, NOW);
        }
        let actions = actions_with_proofs_checked(&mut asker);
        assert_eq!(disconnects(&actions), vec![]);
        to_lister = messages_to(&actions, FIRST_PEER);
    }
    // The lister holds no checkpoint, so its one listing is its whole proven chain.
    assert_eq!(num_requests, 1);
    assert_eq!(asker.proven_tip(), lister.proven_tip());
    assert_eq!(asker.storage.chain_proof(), lister.storage.chain_proof());
    for after_height in [0, 1, 3, 4] {
        assert_eq!(
            stored_range(&asker, &hashes, after_height),
            stored_range(&lister, &hashes, after_height)
        );
    }
    for block_hash in &hashes[1..] {
        assert_eq!(
            asker.storage.block_records(*block_hash),
            lister.storage.block_records(*block_hash)
        );
    }
}

#[test]
fn a_peer_that_owes_an_answer_is_not_asked_again_and_its_late_answer_is_no_fault() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    // The deadline passes. The peer, the only one, is not asked again, however long it takes:
    // a reply names no request, so a second one could be answered by the first one's listing.
    let after_the_deadline = NOW + PROOF_REQUEST_TIMEOUT_SECS;
    assert_eq!(asked_on_tick(&mut node, after_the_deadline), vec![]);
    assert_eq!(asked_on_tick(&mut node, NOW + 1_000), vec![]);
    // Meanwhile the proven chain moves on, here by a prover's listing.
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, digests[0]);

    // The late answer was made for the request from genesis. Checked from where the proven
    // chain ends now it would not hold; it is not checked at all, and costs the peer nothing.
    let late = listing(&hashes, &[(1, &[SIGNED])], digests[0]);
    let actions = replied(&mut node, FIRST_PEER, ProvenRangesReply::Ranges(late));
    assert_eq!(actions, vec![]);
    assert_eq!(node.num_peers(), 1);
    assert_eq!(node.proven_tip().end, hashes[1]);
    // The peer has answered: it is asked again, from the new end.
    assert_eq!(
        asked_on_tick(&mut node, NOW + 1_001),
        vec![(FIRST_PEER, hashes[1])]
    );

    // It lets that request pass its deadline too, and then reconnects: what it owed went with
    // the connection, and it is asked again.
    assert_eq!(asked_on_tick(&mut node, NOW + 2_000), vec![]);
    assert_eq!(asked_on_tick(&mut node, NOW + 3_000), vec![]);
    node.peer_disconnected(FIRST_PEER, NOW + 3_000);
    pool_peer(&mut node, FIRST_PEER.0);
    assert_eq!(
        asked_on_tick(&mut node, NOW + 3_001),
        vec![(FIRST_PEER, hashes[1])]
    );
}

#[test]
fn a_peer_that_reconnects_is_not_asked_sooner_than_one_that_stayed() {
    let (mut node, hashes, _) = node_on_blocks_with_transactions();
    let second_peer = pool_peer(&mut node, 2);
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    replied(&mut node, FIRST_PEER, ProvenRangesReply::Nothing);
    // The first peer leaves and comes back from the same address: to the node it is a peer
    // that was never asked. The second peer is asked next all the same, and the first not
    // before the interval since its address was asked has passed.
    node.peer_disconnected(FIRST_PEER, NOW);
    pool_peer(&mut node, FIRST_PEER.0);
    node.drain_actions();
    assert_eq!(
        asked_on_tick(&mut node, NOW + 1),
        vec![(second_peer, hashes[0])]
    );
    replied(&mut node, second_peer, ProvenRangesReply::Nothing);
    let before_the_interval = NOW + PROVEN_RANGES_ASK_INTERVAL_SECS - 1;
    assert_eq!(asked_on_tick(&mut node, before_the_interval), vec![]);
    assert_eq!(
        asked_on_tick(&mut node, before_the_interval + 1),
        vec![(FIRST_PEER, hashes[0])]
    );
}

#[test]
fn the_peer_whose_listing_extended_the_proven_chain_is_asked_again_before_any_other() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let third_peer = pool_peer(&mut node, 3);
    // The first peer lists nothing, so the third is asked.
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    replied(&mut node, FIRST_PEER, ProvenRangesReply::Nothing);
    assert_eq!(
        asked_on_tick(&mut node, NOW + 1),
        vec![(third_peer, hashes[0])]
    );
    // A peer that was never asked connects, with an ID below the third's.
    pool_peer(&mut node, 2);
    // The third peer's listing extends the proven chain: the next request is its own.
    let listed = listing(&hashes, &[(1, &[SIGNED])], digest(&[&txs[0]]));
    let actions = replied(&mut node, third_peer, ProvenRangesReply::Ranges(listed));
    assert_eq!(
        proven_ranges_requests(&actions),
        vec![(third_peer, hashes[1])]
    );
}

#[test]
fn a_node_that_is_not_synced_asks_nobody() {
    let (mut node, hashes, _) = node_on_blocks_with_transactions();
    // A peer that claims more work than the node holds: the node syncs from it, and until
    // that sync ends it asks no peer for proven ranges.
    let actions = connect_with_work(&mut node, 2, true, Work(1_000));
    assert_eq!(proven_ranges_requests(&actions), vec![]);
    assert!(!node.is_synced());
    assert_eq!(asked_on_tick(&mut node, NOW), vec![]);
    assert_eq!(asked_on_tick(&mut node, NOW + 1), vec![]);
    // The peer leaves, and with it the sync: the node asks the peer that is left.
    node.peer_disconnected(PeerId(2), NOW + 1);
    node.drain_actions();
    assert!(node.is_synced());
    assert_eq!(
        asked_on_tick(&mut node, NOW + 2),
        vec![(FIRST_PEER, hashes[0])]
    );
}

// ---------------------------------------------------------------------------------------------
// The verdict of a listing's proof comes after the listing
// ---------------------------------------------------------------------------------------------

/// The node's actions on a `ProvenRanges` reply from `peer`, the proof it asks to have
/// verified left unchecked.
fn replied_unchecked(node: &mut TestNode, peer: PeerId, reply: ProvenRangesReply) -> Vec<Action> {
    node.handle_message(peer, Message::ProvenRanges(reply), NOW);
    node.drain_actions()
}

/// A node that asked its first peer for proven ranges and was sent the listing of blocks 1
/// to 3, whose proof it waits for the verdict of, with the name of that check; the hashes
/// by height, and the digests of [`four_digests`].
fn node_awaiting_the_verdict_of_a_peer_s_listing()
-> (TestNode, Vec<BlockHash>, [ProofOutput; 4], ProofCheckId) {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    let listed = listing(
        &hashes,
        &[(1, &[SIGNED]), (3, &[SIGNED; 2])],
        fold(digests[0], digests[1]),
    );
    let actions = replied_unchecked(&mut node, FIRST_PEER, ProvenRangesReply::Ranges(listed));
    let [check] = proof_checks(&actions)[..] else {
        panic!("one proof to verify, got {actions:?}");
    };
    (node, hashes, digests, check)
}

#[test]
fn a_peer_s_listing_is_written_once_its_proof_is_verified_and_nothing_is_asked_meanwhile() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_3 = fold(digests[0], digests[1]);
    assert_eq!(asked_on_tick(&mut node, NOW), vec![(FIRST_PEER, hashes[0])]);
    let listed = listing(&hashes, &[(1, &[SIGNED]), (3, &[SIGNED; 2])], at_3);
    let reply = ProvenRangesReply::Ranges(listed.clone());

    // The node asks for the proof to be verified with the output it derived, and that is all.
    let check = ProofCheckId(0);
    assert_eq!(
        replied_unchecked(&mut node, FIRST_PEER, reply.clone()),
        vec![Action::VerifyProof {
            check,
            proof: listed.proof().clone(),
            output: at_3,
        }]
    );
    assert_eq!(node.proven_tip().end, hashes[0]);
    assert_eq!(node.storage.chain_proof(), None);
    // While it waits it asks nobody, however long: the verdict is no peer's to give. And a
    // second listing is one it did not ask for.
    assert_eq!(asked_on_tick(&mut node, NOW + 1_000), vec![]);
    assert_eq!(replied_unchecked(&mut node, FIRST_PEER, reply), vec![]);

    assert_eq!(node.proof_verified(check, true, NOW + 1_000), None);
    assert_eq!(node.proven_tip().end, hashes[3]);
    assert_eq!(
        node.storage.chain_proof().map(|proof| proof.output),
        Some(at_3)
    );
    // The peer whose listing it was is asked for the next.
    assert_eq!(
        node.drain_actions(),
        vec![Action::Send {
            peer: FIRST_PEER,
            message: Message::GetProvenRanges(hashes[3]),
        }]
    );
}

#[test]
fn the_verdict_of_a_listing_whose_peer_left_writes_it_if_it_verifies_and_disconnects_nobody() {
    for verifies in [true, false] {
        let (mut node, hashes, _, check) = node_awaiting_the_verdict_of_a_peer_s_listing();
        node.peer_disconnected(FIRST_PEER, NOW);
        assert_eq!(node.drain_actions(), vec![]);
        assert_eq!(node.proof_verified(check, verifies, NOW), None);
        // Nobody to disconnect, and nobody to ask for the next ranges.
        assert_eq!(node.drain_actions(), vec![], "verifies: {verifies}");
        let proven_end = if verifies { hashes[3] } else { hashes[0] };
        assert_eq!(node.proven_tip().end, proven_end, "verifies: {verifies}");
    }
}

#[test]
fn a_listing_the_chain_moved_under_while_its_proof_was_verified_is_not_written_at_no_cost() {
    // A reorg takes block 3, which the listing ends at, off the current chain.
    let (mut node, hashes, _, check) = node_awaiting_the_verdict_of_a_peer_s_listing();
    reorg_to_a_branch_on(&mut node, hashes[2], &[], 5);
    node.drain_actions();
    assert_eq!(node.proof_verified(check, true, NOW), None);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.proven_tip().end, hashes[0]);
    assert_eq!(stored_range(&node, &hashes, 0), None);
    assert_eq!(node.storage.chain_proof(), None);

    // A prover's listing extends the proven chain first: the peer's was folded onto the
    // chain as it was before.
    let (mut node, hashes, digests, check) = node_awaiting_the_verdict_of_a_peer_s_listing();
    extend_by_one_range(&mut node, &hashes, 0, 1, 1, digests[0]);
    assert_eq!(node.proof_verified(check, true, NOW), None);
    assert_eq!(node.drain_actions(), vec![]);
    assert_eq!(node.proven_tip().end, hashes[1]);
    assert_eq!(
        node.storage.chain_proof().map(|proof| proof.output),
        Some(digests[0])
    );
}

#[test]
fn a_caller_s_listing_gets_its_result_with_the_verdict() {
    let (mut node, hashes, txs) = node_on_blocks_with_transactions();
    let digests = four_digests(&txs);
    let at_1 = digests[0];
    let over_1 = listing(&hashes, &[(1, &[SIGNED])], at_1);
    // A listing that fails before its proof is looked at asks for nothing.
    assert_eq!(
        node.begin_extend_proven_chain(hashes[1], &over_1),
        Err(ExtendProvenChainError::NotAtProvenEnd {
            proven_end: hashes[0]
        })
    );
    assert_eq!(node.drain_actions(), vec![]);

    // Three times the same listing: a caller may give a listing before the last one's
    // verdict.
    let checks: Vec<ProofCheckId> = (0..3)
        .map(|_| node.begin_extend_proven_chain(hashes[0], &over_1).unwrap())
        .collect();
    assert_eq!(proof_checks(&node.drain_actions()), checks);
    assert_eq!(
        node.proof_verified(checks[0], false, NOW),
        Some(Err(ExtendProvenChainError::ProofRejected))
    );
    assert_eq!(node.proven_tip().end, hashes[0]);
    assert_eq!(node.proof_verified(checks[1], true, NOW), Some(Ok(())));
    assert_eq!(node.proven_tip().end, hashes[1]);
    // The third was folded onto the proven chain as it was before the second was written.
    assert_eq!(
        node.proof_verified(checks[2], true, NOW),
        Some(Err(ExtendProvenChainError::NotAtProvenEnd {
            proven_end: hashes[1]
        }))
    );

    // A reorg above the proven chain's end leaves that chain as it is, and takes the block
    // the next listing ends at.
    let over_3 = listing(&hashes, &[(3, &[SIGNED; 2])], fold(at_1, digests[1]));
    let check = node.begin_extend_proven_chain(hashes[1], &over_3).unwrap();
    reorg_to_a_branch_on(&mut node, hashes[2], &[], 5);
    assert_eq!(
        node.proof_verified(check, true, NOW),
        Some(Err(ExtendProvenChainError::RangeNotOnChain { index: 0 }))
    );
    assert_eq!(node.proven_tip().end, hashes[1]);
    assert_eq!(stored_range(&node, &hashes, 1), None);
    assert_eq!(disconnects(&node.drain_actions()), vec![]);
}

#[test]
#[should_panic(expected = "a verdict names a check the node asked for and was not told of yet")]
fn a_verdict_the_node_does_not_wait_for_is_a_broken_invariant() {
    let (mut node, _, _, check) = node_awaiting_the_verdict_of_a_peer_s_listing();
    assert_eq!(node.proof_verified(check, true, NOW), None);
    node.proof_verified(check, true, NOW);
}
