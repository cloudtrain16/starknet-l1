use super::*;
use crate::authorization_proof::{
    ChainProof, ProofBytes, ProvenRange, STANDARD_PROOF_FORMAT, TxSender,
};
use crate::block::test_support::{header, relayed, sealed};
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
        version: ProtocolVersion::V3,
        network: NetworkId(7),
        relay_txs: true,
        seals_candidates: false,
        tip: BlockHash::from([3; 32]),
        work: Work(1234),
    }
}

#[test]
fn every_message_round_trips() {
    let block = relayed(
        header(BlockHash::from([1; 32]), 5),
        vec![TxHash::from([2; 32]), TxHash::from([3; 32])],
    );
    let messages = vec![
        Message::Handshake(sample_handshake()),
        Message::Handshake(Handshake {
            relay_txs: false,
            seals_candidates: true,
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
        Message::Headers(vec![sealed(block.header), sealed(block.header)]),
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
        Message::Candidate(block.header),
        Message::CandidateSeal(CandidateSeal {
            block_hash: block.hash(),
            seal: block.seal.clone(),
        }),
        Message::GetBodies(vec![TxHash::from([15; 32]), TxHash::from([16; 32])]),
        Message::GetBodies(vec![]),
        Message::Bodies(BodiesReply {
            bodies: vec![
                transaction(1, 0, 5, 2, 10).body,
                transaction(2, 3, 1, 1, 7).body,
            ],
            not_found: vec![TxHash::from([17; 32])],
        }),
        Message::Bodies(BodiesReply::default()),
        Message::GetChainProof(BlockHash::from([24; 32])),
        Message::ChainProof(None),
        Message::ChainProof(Some(ChainProof {
            format: 0,
            last: BlockHash::from([25; 32]),
            proof: ProofBytes::new(vec![4, 5]).expect("under the cap"),
        })),
        Message::GetProvenRanges(BlockHash::from([18; 32])),
        Message::ProvenRanges(ProvenRangesReply::default()),
        Message::ProvenRanges(ProvenRangesReply {
            ranges: vec![
                ProvenRange {
                    after: BlockHash::from([19; 32]),
                    last: BlockHash::from([20; 32]),
                    blocks: vec![
                        vec![TxSender {
                            tx_id: TxHash::from([21; 32]),
                            sender: crate::hash::Address::from([22; 32]),
                        }],
                        vec![],
                    ],
                },
                ProvenRange {
                    after: BlockHash::from([20; 32]),
                    last: BlockHash::from([23; 32]),
                    blocks: vec![vec![]],
                },
            ],
            chain_proof: Some(ChainProof {
                format: 0,
                last: BlockHash::from([23; 32]),
                proof: ProofBytes::new(vec![1, 2, 3]).expect("under the cap"),
            }),
        }),
    ];
    let mut kinds_seen = [false; 19];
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
    assert_eq!(kinds_seen, [true; 19]);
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
            "Candidate",
            "CandidateSeal",
            "GetBodies",
            "Bodies",
            "GetProvenRanges",
            "ProvenRanges",
            "GetChainProof",
            "ChainProof",
        ]
    );
    assert_eq!(
        Message::Candidate(header(BlockHash::from([1; 32]), 5)).kind(),
        11
    );
    assert_eq!(Message::Txs(TxsReply::default()).name(), "Txs");
    assert_eq!(Message::Txs(TxsReply::default()).kind(), 3);
}

#[test]
fn unknown_tags_are_rejected() {
    assert_eq!(
        decode_exact::<Message>(&[19]),
        Err(DecodeError::UnknownTag {
            type_name: "Message",
            tag: 19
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
    let mut bytes = Message::Handshake(sample_handshake()).encode();
    bytes[1 + 2 + 8 + 1] = 2;
    assert_eq!(
        decode_exact::<Message>(&bytes),
        Err(DecodeError::UnknownTag {
            type_name: "Handshake.seals_candidates",
            tag: 2
        })
    );
}

#[test]
fn the_handshake_flags_are_one_byte_each_after_the_network() {
    let bytes = Message::Handshake(Handshake {
        relay_txs: false,
        seals_candidates: true,
        ..sample_handshake()
    })
    .encode();
    assert_eq!(bytes[1 + 2 + 8..1 + 2 + 8 + 2], [0, 1]);
    assert_eq!(bytes.len(), 1 + 2 + 8 + 2 + 32 + 16);
}

#[test]
fn the_candidate_messages_have_fixed_bounds_and_fail_when_cut() {
    let block = relayed(header(BlockHash::from([1; 32]), 5), vec![]);
    let candidate = Message::Candidate(block.header).encode();
    assert_eq!(candidate.len(), CANDIDATE_BYTES);
    assert_eq!(CANDIDATE_BYTES, 1 + 136);
    assert_eq!(MAX_CANDIDATE_SEAL_BYTES, 1 + 32 + 18_460);
    let candidate_seal = Message::CandidateSeal(CandidateSeal {
        block_hash: block.hash(),
        seal: block.seal.clone(),
    })
    .encode();
    assert!(candidate_seal.len() <= MAX_CANDIDATE_SEAL_BYTES);
    for encoded in [candidate, candidate_seal] {
        for len in 1..encoded.len() {
            assert!(
                matches!(
                    decode_exact::<Message>(&encoded[..len]),
                    Err(DecodeError::UnexpectedEnd { .. })
                ),
                "cut to {len} bytes"
            );
        }
    }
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
    let cases: [(u8, &'static str, usize); 8] = [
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
        (Message::GET_BODIES_TAG, "GetBodies", MAX_TX_IDS_PER_REQUEST),
        (
            Message::BODIES_TAG,
            "BodiesReply.bodies",
            MAX_TX_IDS_PER_REQUEST,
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
fn a_bodies_reply_s_not_found_list_is_capped() {
    // An empty list of bodies, then one ID more than the cap.
    let mut bytes = vec![Message::BODIES_TAG];
    0u32.encode_to(&mut bytes);
    (MAX_TX_IDS_PER_REQUEST as u32 + 1).encode_to(&mut bytes);
    assert_eq!(
        decode_exact::<Message>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "BodiesReply.not_found",
            len: (MAX_TX_IDS_PER_REQUEST + 1) as u64,
            cap: MAX_TX_IDS_PER_REQUEST,
        })
    );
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
    assert_eq!(
        Message::Bodies(BodiesReply::default()).channel(),
        Channel::Bulk
    );
    for message in [
        Message::Handshake(sample_handshake()),
        Message::TxAnnounce(vec![]),
        Message::GetTxs(vec![]),
        Message::Headers(vec![]),
        Message::GetBlockTxIds(vec![]),
        Message::GetAuthorizationProofs(BlockHash::from([1; 32])),
        Message::Candidate(header(BlockHash::from([1; 32]), 5)),
        Message::GetBodies(vec![]),
    ] {
        assert_eq!(message.channel(), Channel::Control, "{}", message.name());
    }
}

#[test]
fn the_sealed_messages_fit_a_frame_at_their_largest() {
    assert_eq!(Seal::MAX_ENCODED_BYTES, 18_460);
    assert_eq!(MAX_HEADERS_REPLY_BYTES, 1 + 4 + 2_000 * (136 + 18_460));
    assert_eq!(MAX_BLOCK_ANNOUNCE_BYTES, 1 + 136 + 18_460 + 4 + 16_384 * 32);
    assert_eq!(MAX_MESSAGE_BYTES, 67_108_864);
}

#[test]
fn a_headers_reply_over_the_cap_is_rejected() {
    let mut bytes = vec![Message::HEADERS_TAG];
    (MAX_HEADERS_PER_MESSAGE as u32 + 1).encode_to(&mut bytes);
    assert_eq!(
        decode_exact::<Message>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "Headers",
            len: MAX_HEADERS_PER_MESSAGE as u64 + 1,
            cap: MAX_HEADERS_PER_MESSAGE,
        })
    );
}

#[test]
fn a_headers_reply_cut_inside_a_seal_is_rejected() {
    let encoded = Message::Headers(vec![sealed(header(BlockHash::from([1; 32]), 5))]).encode();
    assert!(matches!(
        decode_exact::<Message>(&encoded[..encoded.len() - 1]),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
}

#[test]
fn a_chain_proof_reply_is_none_or_one_proof_and_nothing_else() {
    let chain_proof = ChainProof {
        format: 0,
        last: BlockHash::from([7; 32]),
        proof: ProofBytes::new(vec![1, 2, 3]).expect("under the cap"),
    };
    let encoded = Message::ChainProof(Some(chain_proof)).encode();
    assert!(encoded.len() <= MAX_CHAIN_PROOF_REPLY_BYTES);
    assert_eq!(&encoded[..2], &[18, 1]);
    assert_eq!(Message::ChainProof(None).encode(), vec![18, 0]);
    // The mark that says whether a proof follows is 0 or 1.
    let mut other_mark = encoded.clone();
    other_mark[1] = 2;
    assert_eq!(
        decode_exact::<Message>(&other_mark),
        Err(DecodeError::UnknownTag {
            type_name: "ChainProof.present",
            tag: 2
        })
    );
    // Every strict prefix is refused, and so are bytes after the proof or after "none".
    for len in 0..encoded.len() {
        assert!(
            matches!(
                decode_exact::<Message>(&encoded[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes"
        );
    }
    assert_eq!(
        decode_exact::<Message>(&[18, 0, 0]),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // A request is the tag and a block hash.
    let request = Message::GetChainProof(BlockHash::from([7; 32])).encode();
    assert_eq!(request.len(), 33);
    assert_eq!(request[0], 17);
    assert!(matches!(
        decode_exact::<Message>(&request[..32]),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
}
