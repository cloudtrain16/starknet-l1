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
