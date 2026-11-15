use ledger_core::Digest;
use ledger_core::transaction::Definition;
use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::units::Target;

use super::*;

fn stored_header(status: BlockStatus) -> StoredHeader {
    StoredHeader {
        header: BlockHeader {
            parent_hash: BlockHash::from([7; 32]),
            tx_list_commitment: Digest([8; 32]),
            gas: 9,
            base_price: 10,
            reward_address: Address::from([11; 32]),
            timestamp: 12,
            difficulty_target: Target(13),
            nonce: 14,
        },
        height: Height(15),
        total_work: Work(u128::MAX - 16),
        status,
    }
}

#[test]
fn a_stored_header_round_trips_with_either_status() {
    for status in [BlockStatus::Stored, BlockStatus::StateInvalid] {
        let stored = stored_header(status);
        let bytes = encode_stored_header(&stored);
        let mut reader = Reader::new(&bytes);
        assert_eq!(decode_stored_header(&mut reader), Ok(stored));
        assert_eq!(reader.remaining_len(), 0);
    }
}

#[test]
fn an_unknown_block_status_is_refused() {
    let mut bytes = encode_stored_header(&stored_header(BlockStatus::Stored));
    *bytes.last_mut().unwrap() = 2;
    assert_eq!(
        decode_stored_header(&mut Reader::new(&bytes)),
        Err(DecodeError::UnknownTag {
            type_name: "BlockStatus",
            tag: 2
        })
    );
}

#[test]
fn a_chain_tip_and_a_transaction_id_list_round_trip() {
    let tip = ChainTip {
        hash: BlockHash::from([1; 32]),
        height: Height(2),
        total_work: Work(3),
    };
    assert_eq!(
        decode_chain_tip(&mut Reader::new(&encode_chain_tip(&tip))),
        Ok(tip)
    );
    for tx_ids in [vec![], vec![TxHash::from([4; 32]), TxHash::from([5; 32])]] {
        assert_eq!(
            decode_tx_ids(&mut Reader::new(&encode_tx_ids(&tx_ids))),
            Ok(tx_ids)
        );
    }
}

#[test]
fn an_account_round_trips_with_and_without_a_written_definition() {
    for definition in [None, Some(Definition::new(vec![1, 2, 3]).unwrap())] {
        let record = AccountRecord {
            balance: Amount(u128::MAX),
            nonce: Nonce(77),
            definition,
        };
        let bytes = encode_account(&record);
        let mut reader = Reader::new(&bytes);
        assert_eq!(decode_account(&mut reader), Ok(record));
        assert_eq!(reader.remaining_len(), 0);
    }
}

#[test]
fn an_account_with_an_empty_written_definition_is_refused() {
    let mut bytes = encode_account(&AccountRecord::default());
    *bytes.last_mut().unwrap() = 1;
    assert_eq!(
        decode_account(&mut Reader::new(&bytes)),
        Err(DecodeError::Empty {
            type_name: "Definition"
        })
    );
}

#[test]
fn a_block_undo_round_trips_with_and_without_records() {
    let empty = BlockUndo::default();
    let bytes = encode_block_undo(&empty);
    assert_eq!(bytes, [0u8; 8]);
    assert_eq!(decode_block_undo(&mut Reader::new(&bytes)), Ok(empty));

    let undo = BlockUndo {
        overwritten: vec![
            (
                Address(Digest([1; 32])),
                AccountRecord {
                    balance: Amount(700),
                    nonce: Nonce(3),
                    definition: None,
                },
            ),
            (
                Address(Digest([2; 32])),
                AccountRecord {
                    balance: Amount(u128::MAX),
                    nonce: Nonce(u64::MAX),
                    definition: Some(Definition::new(vec![9, 8, 7]).unwrap()),
                },
            ),
        ],
        created: vec![Address(Digest([3; 32])), Address(Digest([4; 32]))],
    };
    let bytes = encode_block_undo(&undo);
    let mut reader = Reader::new(&bytes);
    assert_eq!(decode_block_undo(&mut reader), Ok(undo));
    assert_eq!(reader.remaining_len(), 0);
}

#[test]
fn a_truncated_block_undo_is_refused() {
    let undo = BlockUndo {
        overwritten: vec![(
            Address(Digest([1; 32])),
            AccountRecord {
                balance: Amount(1),
                nonce: Nonce(0),
                definition: None,
            },
        )],
        created: vec![Address(Digest([3; 32]))],
    };
    let bytes = encode_block_undo(&undo);
    for len in 0..bytes.len() {
        assert!(
            decode_block_undo(&mut Reader::new(&bytes[..len])).is_err(),
            "a prefix of {len} bytes decoded"
        );
    }
}

#[test]
fn ban_keys_keep_the_two_address_families_apart() {
    let v4: IpAddr = "10.0.0.1".parse().unwrap();
    let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    assert_ne!(ban_key(v4), ban_key(mapped));
    assert_eq!(ban_key(v4).parse::<IpAddr>(), Ok(v4));
    assert_eq!(ban_key(mapped).parse::<IpAddr>(), Ok(mapped));
}
