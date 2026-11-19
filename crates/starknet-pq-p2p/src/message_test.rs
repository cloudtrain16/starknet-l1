use super::*;
use crate::authorization_proof::{ProofBytes, STANDARD_PROOF_FORMAT, TxSender};
use crate::block::test_support::header;
use crate::transaction::test_support::transaction;
use ledger_core::decode_exact;

fn sample_proof() -> AuthorizationProof {
    AuthorizationProof {
        format: STANDARD_PROOF_FORMAT,
        after: BlockHash::from([10; 32]),
        last: BlockHash::from([11; 32]),
        blocks: vec![
            vec![TxSender {
                tx_id: TxHash::from([12; 32]),
                sender: crate::hash::Address::from([13; 32]),
            }],
            vec![],
        ],
        proof: ProofBytes::new(vec![14; 100]).expect("under the cap"),
    }
}

fn sample_handshake() -> Handshake {
    Handshake {
        version: ProtocolVersion::V1,
        network: NetworkId(7),
        relay_txs: true,
        tip: BlockHash::from([3; 32]),
        work: Work(1234),
    }
}

#[test]
fn every_message_round_trips() {
    let block = RelayedBlock {
        header: header(BlockHash::from([1; 32]), 5),
        tx_ids: vec![TxHash::from([2; 32]), TxHash::from([3; 32])],
    };
    let messages = vec![
        Message::Handshake(sample_handshake()),
        Message::Handshake(Handshake {
            relay_txs: false,
            ..sample_handshake()
        }),
        Message::TxAnnounce(vec![TxHash::from([4; 32]), TxHash::from([5; 32])]),
        Message::GetTxs(vec![TxHash::from([5; 32])]),
        Message::GetTxs(vec![]),
        Message::Txs(TxsReply {
            txs: vec![transaction(1, 0, 5, 2, 10)],
            not_found: vec![TxHash::from([6; 32])],
        }),
        Message::BlockAnnounce(block.clone()),
        Message::GetHeaders(GetHeaders {
            locator: vec![BlockHash::from([7; 32])],
            stop_hash: None,
        }),
        Message::GetHeaders(GetHeaders {
            locator: vec![BlockHash::from([7; 32]), BlockHash::from([8; 32])],
            stop_hash: Some(BlockHash::from([9; 32])),
        }),
        Message::Headers(vec![block.header, block.header]),
        Message::Headers(vec![]),
        Message::GetBlockTxIds(vec![block.hash()]),
        Message::BlockTxIds(BlockTxIdsReply {
            blocks: vec![BlockTxIds {
                block_hash: block.hash(),
                tx_ids: block.tx_ids.clone(),
            }],
            not_found: vec![BlockHash::from([9; 32])],
        }),
        Message::GetAuthorizationProofs(BlockHash::from([10; 32])),
        Message::AuthorizationProofs(vec![]),
        Message::AuthorizationProofs(vec![sample_proof(), sample_proof()]),
    ];
    let mut kinds_seen = [false; 11];
    for message in messages {
        let encoded = message.encode();
        assert_eq!(
            decode_exact::<Message>(&encoded),
            Ok(message.clone()),
            "{}",
            message.name()
        );
        // The kind is the tag that opens the encoding, and names the message.
        assert_eq!(message.kind(), usize::from(encoded[0]));
        assert_eq!(message.name(), Message::KIND_NAMES[message.kind()]);
        kinds_seen[message.kind()] = true;
    }
    assert_eq!(kinds_seen, [true; 11]);
}

#[test]
fn kinds_are_named_in_tag_order() {
    assert_eq!(
        Message::KIND_NAMES,
        [
            "Handshake",
            "TxAnnounce",
            "GetTxs",
            "Txs",
            "BlockAnnounce",
            "GetHeaders",
            "Headers",
            "GetBlockTxIds",
            "BlockTxIds",
            "GetAuthorizationProofs",
            "AuthorizationProofs",
        ]
    );
    assert_eq!(Message::Txs(TxsReply::default()).name(), "Txs");
    assert_eq!(Message::Txs(TxsReply::default()).kind(), 3);
}

#[test]
fn unknown_tags_are_rejected() {
    assert_eq!(
        decode_exact::<Message>(&[11]),
        Err(DecodeError::UnknownTag {
            type_name: "Message",
            tag: 11
        })
    );
    let mut bytes = vec![Message::GET_HEADERS_TAG];
    encode_list::<BlockHash>(&[], &mut bytes);
    bytes.push(2);
    assert_eq!(
        decode_exact::<Message>(&bytes),
        Err(DecodeError::UnknownTag {
            type_name: "GetHeaders.stop_hash",
            tag: 2
        })
    );
    let mut bytes = Message::Handshake(sample_handshake()).encode();
    // version (2) + network (8) after the tag.
    bytes[1 + 2 + 8] = 2;
    assert_eq!(
        decode_exact::<Message>(&bytes),
        Err(DecodeError::UnknownTag {
            type_name: "Handshake.relay_txs",
            tag: 2
        })
    );
}

#[test]
fn empty_input_and_truncated_handshake_fail() {
    assert_eq!(
        decode_exact::<Message>(&[]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
    let bytes = Message::Handshake(sample_handshake()).encode();
    assert!(decode_exact::<Message>(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn list_caps_are_enforced() {
    let cases: [(u8, &'static str, usize); 6] = [
        (
            Message::TX_ANNOUNCE_TAG,
            "TxAnnounce",
            MAX_TX_IDS_PER_ANNOUNCE,
        ),
        (Message::GET_TXS_TAG, "GetTxs", MAX_TX_IDS_PER_REQUEST),
        (Message::HEADERS_TAG, "Headers", MAX_HEADERS_PER_MESSAGE),
        (
            Message::GET_HEADERS_TAG,
            "GetHeaders.locator",
            MAX_LOCATOR_HASHES,
        ),
        (
            Message::GET_BLOCK_TX_IDS_TAG,
            "GetBlockTxIds",
            MAX_BLOCKS_PER_TX_IDS_REQUEST,
        ),
        (
            Message::AUTHORIZATION_PROOFS_TAG,
            "AuthorizationProofs",
            MAX_AUTHORIZATION_PROOFS_PER_REPLY,
        ),
    ];
    for (tag, what, max) in cases {
        let mut bytes = vec![tag];
        (max as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            decode_exact::<Message>(&bytes),
            Err(DecodeError::LengthOverCap {
                type_name: what,
                len: (max + 1) as u64,
                cap: max,
            })
        );
    }
}

#[test]
fn only_payloads_use_the_bulk_channel() {
    assert_eq!(Message::Txs(TxsReply::default()).channel(), Channel::Bulk);
    assert_eq!(
        Message::BlockTxIds(BlockTxIdsReply::default()).channel(),
        Channel::Bulk
    );
    assert_eq!(
        Message::AuthorizationProofs(vec![]).channel(),
        Channel::Bulk
    );
    for message in [
        Message::Handshake(sample_handshake()),
        Message::TxAnnounce(vec![]),
        Message::GetTxs(vec![]),
        Message::Headers(vec![]),
        Message::GetBlockTxIds(vec![]),
        Message::GetAuthorizationProofs(BlockHash::from([1; 32])),
    ] {
        assert_eq!(message.channel(), Channel::Control, "{}", message.name());
    }
}
