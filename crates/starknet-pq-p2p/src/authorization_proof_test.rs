//! An authorization proof's encoding: its exact layout, round trips, and every cap enforced
//! before anything past the length is read.

use ledger_core::{Decode, DecodeError, Digest, Encode, decode_exact};

use super::*;

fn tx_sender(byte: u8) -> TxSender {
    TxSender {
        tx_id: TxHash(Digest([byte; 32])),
        sender: Address(Digest([byte ^ 0xff; 32])),
    }
}

fn proof(blocks: Vec<Vec<TxSender>>, proof_bytes: Vec<u8>) -> AuthorizationProof {
    AuthorizationProof {
        format: STANDARD_PROOF_FORMAT,
        after: BlockHash(Digest([0xaa; 32])),
        last: BlockHash(Digest([0xbb; 32])),
        blocks,
        proof: ProofBytes::new(proof_bytes).expect("under the cap"),
    }
}

#[test]
fn test_a_pair_is_the_tx_id_then_the_sender() {
    let pair = tx_sender(1);
    let mut expected = vec![1u8; 32];
    expected.extend([0xfe; 32]);
    assert_eq!(pair.encode(), expected);
    assert_eq!(decode_exact::<TxSender>(&expected), Ok(pair));
}

#[test]
fn test_a_proof_is_format_after_last_blocks_then_proof_bytes() {
    let value = proof(vec![vec![tx_sender(1)], vec![]], vec![7, 8]);
    let mut expected = vec![STANDARD_PROOF_FORMAT];
    expected.extend([0xaa; 32]);
    expected.extend([0xbb; 32]);
    expected.extend(2u32.to_le_bytes());
    expected.extend(1u32.to_le_bytes());
    expected.extend(tx_sender(1).encode());
    expected.extend(0u32.to_le_bytes());
    expected.extend(2u32.to_le_bytes());
    expected.extend([7, 8]);
    assert_eq!(value.encode(), expected);
    assert_eq!(decode_exact::<AuthorizationProof>(&expected), Ok(value));
}

#[test]
fn test_proofs_round_trip() {
    for value in [
        proof(vec![], vec![]),
        proof(vec![vec![]; 3], vec![]),
        proof(
            vec![vec![tx_sender(1), tx_sender(2)], vec![], vec![tx_sender(3)]],
            vec![9; 1_000],
        ),
    ] {
        assert_eq!(
            decode_exact::<AuthorizationProof>(&value.encode()),
            Ok(value)
        );
    }
}

#[test]
fn test_pairs_are_the_blocks_lists_joined_in_order() {
    let value = proof(
        vec![vec![tx_sender(1), tx_sender(2)], vec![], vec![tx_sender(3)]],
        vec![],
    );
    assert_eq!(
        value.tx_senders(),
        vec![tx_sender(1), tx_sender(2), tx_sender(3)]
    );
}

#[test]
fn test_a_proof_at_every_cap_has_the_longest_encoding() {
    let mut blocks = vec![vec![]; MAX_AUTHORIZATION_PROOF_BLOCKS];
    blocks[0] = vec![tx_sender(1); MAX_AUTHORIZATION_PROOF_TXS];
    let value = proof(blocks, vec![0; MAX_AUTHORIZATION_PROOF_BYTES]);
    let encoded = value.encode();
    assert_eq!(encoded.len(), MAX_AUTHORIZATION_PROOF_ENCODED_BYTES);
    assert_eq!(decode_exact::<AuthorizationProof>(&encoded), Ok(value));
}

#[test]
fn test_more_blocks_than_the_cap_are_refused() {
    let mut encoded = proof(vec![], vec![]).encode();
    // The block count sits after the format byte and the two hashes.
    encoded[65..69].copy_from_slice(&(MAX_AUTHORIZATION_PROOF_BLOCKS as u32 + 1).to_le_bytes());
    assert_eq!(
        decode_exact::<AuthorizationProof>(&encoded),
        Err(DecodeError::LengthOverCap {
            type_name: "AuthorizationProof.blocks",
            len: 1_025,
            cap: 1_024,
        })
    );
}

#[test]
fn test_more_transactions_than_the_cap_over_all_blocks_are_refused() {
    // 16,000 pairs in the first block leave room for 384 in the second, which claims 385.
    assert_eq!(MAX_AUTHORIZATION_PROOF_TXS, 16_384);
    let mut encoded = vec![STANDARD_PROOF_FORMAT];
    encoded.extend([0xaa; 32]);
    encoded.extend([0xbb; 32]);
    encoded.extend(2u32.to_le_bytes());
    encoded.extend(16_000u32.to_le_bytes());
    for _ in 0..16_000 {
        encoded.extend(tx_sender(1).encode());
    }
    encoded.extend(385u32.to_le_bytes());
    assert_eq!(
        AuthorizationProof::decode_from(&mut Reader::new(&encoded)),
        Err(DecodeError::LengthOverCap {
            type_name: "AuthorizationProof.txs",
            len: 385,
            cap: 384,
        })
    );
}

#[test]
fn test_proof_bytes_over_the_cap_are_refused() {
    let mut encoded = proof(vec![], vec![]).encode();
    let len_at = encoded.len() - 4;
    encoded[len_at..].copy_from_slice(&(MAX_AUTHORIZATION_PROOF_BYTES as u32 + 1).to_le_bytes());
    assert_eq!(
        decode_exact::<AuthorizationProof>(&encoded),
        Err(DecodeError::LengthOverCap {
            type_name: "AuthorizationProof.proof",
            len: 262_145,
            cap: 262_144,
        })
    );
}

#[test]
fn test_a_chain_proof_is_format_last_then_proof_bytes_and_is_never_empty() {
    let chain_proof = ChainProof {
        format: STANDARD_PROOF_FORMAT,
        last: BlockHash(Digest([0xbb; 32])),
        proof: ProofBytes::new(vec![7, 8, 9]).expect("under the cap"),
    };
    let mut expected = vec![STANDARD_PROOF_FORMAT];
    expected.extend([0xbb; 32]);
    expected.extend(3u32.to_le_bytes());
    expected.extend([7, 8, 9]);
    assert_eq!(chain_proof.encode(), expected);
    assert_eq!(decode_exact::<ChainProof>(&expected), Ok(chain_proof));

    // No proof bytes: a chain proof always has some.
    let mut empty = vec![STANDARD_PROOF_FORMAT];
    empty.extend([0xbb; 32]);
    empty.extend(0u32.to_le_bytes());
    assert_eq!(
        decode_exact::<ChainProof>(&empty),
        Err(DecodeError::Empty {
            type_name: "ChainProof.proof"
        })
    );
    // Cut anywhere, and one byte too long.
    for num_bytes in [0, 1, 32, 36, expected.len() - 1] {
        assert!(
            decode_exact::<ChainProof>(&expected[..num_bytes]).is_err(),
            "{num_bytes} bytes"
        );
    }
    let mut extended = expected.clone();
    extended.push(0);
    assert_eq!(
        decode_exact::<ChainProof>(&extended),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // Proof bytes over the cap are refused by their length.
    let mut over = vec![STANDARD_PROOF_FORMAT];
    over.extend([0xbb; 32]);
    over.extend(
        u32::try_from(MAX_AUTHORIZATION_PROOF_BYTES + 1)
            .unwrap()
            .to_le_bytes(),
    );
    assert!(decode_exact::<ChainProof>(&over).is_err());
}

fn proven_ranges() -> ProvenRangesReply {
    ProvenRangesReply {
        ranges: vec![
            ProvenRange {
                after: BlockHash(Digest([0xaa; 32])),
                last: BlockHash(Digest([0xbb; 32])),
                blocks: vec![vec![tx_sender(1)], vec![]],
            },
            ProvenRange {
                after: BlockHash(Digest([0xbb; 32])),
                last: BlockHash(Digest([0xcc; 32])),
                blocks: vec![vec![tx_sender(2), tx_sender(3)]],
            },
        ],
        chain_proof: Some(ChainProof {
            format: STANDARD_PROOF_FORMAT,
            last: BlockHash(Digest([0xcc; 32])),
            proof: ProofBytes::new(vec![9; 4]).expect("under the cap"),
        }),
    }
}

#[test]
fn test_proven_ranges_are_the_ranges_then_whether_a_chain_proof_follows() {
    let reply = proven_ranges();
    let mut expected = 2u32.to_le_bytes().to_vec();
    // The first range: two blocks, of one pair and of none.
    expected.extend([0xaa; 32]);
    expected.extend([0xbb; 32]);
    expected.extend(2u32.to_le_bytes());
    expected.extend(1u32.to_le_bytes());
    expected.extend(tx_sender(1).encode());
    expected.extend(0u32.to_le_bytes());
    // The second: one block of two pairs.
    expected.extend([0xbb; 32]);
    expected.extend([0xcc; 32]);
    expected.extend(1u32.to_le_bytes());
    expected.extend(2u32.to_le_bytes());
    expected.extend(tx_sender(2).encode());
    expected.extend(tx_sender(3).encode());
    // The chain proof follows.
    expected.push(1);
    expected.push(STANDARD_PROOF_FORMAT);
    expected.extend([0xcc; 32]);
    expected.extend(4u32.to_le_bytes());
    expected.extend([9; 4]);
    assert_eq!(reply.encode(), expected);
    assert_eq!(decode_exact::<ProvenRangesReply>(&expected), Ok(reply));

    // No range and no chain proof: a count of 0 and the byte 0.
    let nothing = ProvenRangesReply::default();
    assert_eq!(nothing.encode(), vec![0, 0, 0, 0, 0]);
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&[0, 0, 0, 0, 0]),
        Ok(nothing)
    );
}

#[test]
fn test_proven_ranges_past_a_cap_cut_short_or_with_another_tag_are_refused() {
    let encoded = proven_ranges().encode();
    // Cut anywhere, and one byte too long.
    for num_bytes in [
        0,
        3,
        4,
        40,
        68,
        72,
        140,
        encoded.len() - 42,
        encoded.len() - 1,
    ] {
        assert!(
            decode_exact::<ProvenRangesReply>(&encoded[..num_bytes]).is_err(),
            "{num_bytes} bytes"
        );
    }
    let mut extended = encoded.clone();
    extended.push(0);
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&extended),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );

    // Whether a chain proof follows is 0 or 1, and nothing else.
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&[0, 0, 0, 0, 2]),
        Err(DecodeError::UnknownTag {
            type_name: "ProvenRanges.chain_proof",
            tag: 2
        })
    );

    // More ranges than a reply holds, refused by the count before any range is read.
    let too_many_ranges = u32::try_from(MAX_PROVEN_RANGES_PER_REPLY + 1)
        .unwrap()
        .to_le_bytes();
    assert!(decode_exact::<ProvenRangesReply>(&too_many_ranges).is_err());

    // The most ranges a reply holds, claimed by a frame that holds none: refused when the
    // first is read, with nothing allocated for the 64.
    let claimed = u32::try_from(MAX_PROVEN_RANGES_PER_REPLY)
        .unwrap()
        .to_le_bytes();
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&claimed),
        Err(DecodeError::UnexpectedEnd {
            needed: 32,
            remaining: 0
        })
    );

    // More blocks than a range holds.
    let mut too_many_blocks = 1u32.to_le_bytes().to_vec();
    too_many_blocks.extend([0xaa; 32]);
    too_many_blocks.extend([0xbb; 32]);
    too_many_blocks.extend(
        u32::try_from(MAX_AUTHORIZATION_PROOF_BLOCKS + 1)
            .unwrap()
            .to_le_bytes(),
    );
    assert!(decode_exact::<ProvenRangesReply>(&too_many_blocks).is_err());

    // More pairs than a reply holds over all its ranges: the first range takes every pair
    // but one, and the second asks for two.
    let block_of = |num_pairs: usize| {
        let mut block = u32::try_from(num_pairs).unwrap().to_le_bytes().to_vec();
        for _ in 0..num_pairs {
            block.extend(tx_sender(7).encode());
        }
        block
    };
    let mut too_many_pairs = 2u32.to_le_bytes().to_vec();
    too_many_pairs.extend([0xaa; 32]);
    too_many_pairs.extend([0xbb; 32]);
    too_many_pairs.extend(1u32.to_le_bytes());
    too_many_pairs.extend(block_of(MAX_AUTHORIZATION_PROOF_TXS - 1));
    let at_the_cap = too_many_pairs.len();
    too_many_pairs.extend([0xbb; 32]);
    too_many_pairs.extend([0xcc; 32]);
    too_many_pairs.extend(1u32.to_le_bytes());
    let mut exactly = too_many_pairs.clone();
    exactly.extend(block_of(1));
    exactly.push(0);
    assert!(decode_exact::<ProvenRangesReply>(&exactly).is_ok());
    assert!(exactly.len() > at_the_cap);
    too_many_pairs.extend(block_of(2));
    too_many_pairs.push(0);
    assert!(decode_exact::<ProvenRangesReply>(&too_many_pairs).is_err());
}

#[test]
fn test_a_truncated_proof_is_refused() {
    let encoded = proof(vec![vec![tx_sender(1)]], vec![1, 2, 3]).encode();
    assert_eq!(
        decode_exact::<AuthorizationProof>(&encoded[..encoded.len() - 1]),
        Err(DecodeError::UnexpectedEnd {
            needed: 3,
            remaining: 2,
        })
    );
}
