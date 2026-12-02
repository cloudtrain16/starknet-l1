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

fn account(balance: u128, nonce: u64, definition: Option<Vec<u8>>) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        definition: definition.map(|bytes| Definition::new(bytes).unwrap()),
    }
}

/// An undo record of four rows in key order: two that existed, one of them with a written
/// definition, and two that were absent.
fn sample_block_undo() -> BlockUndo {
    BlockUndo {
        rows_before: vec![
            StateRow::Account(Address(Digest([1; 32])), account(700, 3, None)),
            StateRow::Account(
                Address(Digest([2; 32])),
                account(u128::MAX, u64::MAX, Some(vec![9, 8, 7])),
            ),
            StateRow::Account(Address(Digest([3; 32])), AccountRecord::default()),
            StateRow::Account(Address(Digest([4; 32])), AccountRecord::default()),
        ],
    }
}

fn decode_whole_block_undo(bytes: &[u8]) -> Result<BlockUndo, BlockUndoDecodeError> {
    let mut reader = Reader::new(bytes);
    let undo = decode_block_undo(&mut reader)?;
    match reader.remaining_len() {
        0 => Ok(undo),
        num_bytes => Err(DecodeError::TrailingBytes { num_bytes }.into()),
    }
}

/// The encoding of an undo record of `entries`, each already encoded.
fn block_undo_bytes(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = u32::try_from(entries.len()).unwrap().to_le_bytes().to_vec();
    for entry in entries {
        bytes.extend_from_slice(entry);
    }
    bytes
}

/// An entry of the `accounts` table at the address of 32 bytes `address_byte`, whose row was
/// absent before the block.
fn absent_entry(address_byte: u8) -> Vec<u8> {
    let mut entry = vec![0];
    entry.extend_from_slice(&[address_byte; 32]);
    entry.push(0);
    entry
}

/// An entry of the `accounts` table at the address of 32 bytes `address_byte`, whose row was
/// `row` before the block.
fn present_entry(address_byte: u8, row: &[u8]) -> Vec<u8> {
    let mut entry = vec![0];
    entry.extend_from_slice(&[address_byte; 32]);
    entry.push(1);
    entry.extend_from_slice(&u32::try_from(row.len()).unwrap().to_le_bytes());
    entry.extend_from_slice(row);
    entry
}

#[test]
fn a_block_undo_round_trips_with_and_without_records() {
    let empty = BlockUndo::default();
    let bytes = encode_block_undo(&empty);
    assert_eq!(bytes, [0u8; 4]);
    assert_eq!(decode_whole_block_undo(&bytes), Ok(empty));

    let undo = sample_block_undo();
    let bytes = encode_block_undo(&undo);
    let mut reader = Reader::new(&bytes);
    assert_eq!(decode_block_undo(&mut reader), Ok(undo));
    assert_eq!(reader.remaining_len(), 0);
}

#[test]
fn a_block_undo_is_a_count_then_per_entry_a_table_tag_a_key_and_the_earlier_value() {
    let undo = BlockUndo {
        rows_before: vec![
            StateRow::Account(Address(Digest([0xa1; 32])), account(0x0102, 3, None)),
            StateRow::Account(Address(Digest([0xa2; 32])), AccountRecord::default()),
        ],
    };
    let mut expected = vec![2, 0, 0, 0];
    // The first entry: the `accounts` table, the address, the mark of a row that existed,
    // and the row with its length: a balance of 16 bytes, a nonce of 8 and the definition tag.
    expected.push(0);
    expected.extend_from_slice(&[0xa1; 32]);
    expected.push(1);
    expected.extend_from_slice(&[25, 0, 0, 0]);
    expected.extend_from_slice(&0x0102_u128.to_le_bytes());
    expected.extend_from_slice(&3_u64.to_le_bytes());
    expected.push(0);
    // The second: the same table, the address, and the mark of an absent row with no value.
    expected.push(0);
    expected.extend_from_slice(&[0xa2; 32]);
    expected.push(0);
    assert_eq!(encode_block_undo(&undo), expected);
    // The helpers of the tests below build the same bytes.
    assert_eq!(
        block_undo_bytes(&[
            present_entry(0xa1, &encode_account(&account(0x0102, 3, None))),
            absent_entry(0xa2),
        ]),
        expected
    );
}

#[test]
fn a_truncated_block_undo_is_refused() {
    let bytes = encode_block_undo(&sample_block_undo());
    for len in 0..bytes.len() {
        assert!(
            matches!(
                decode_whole_block_undo(&bytes[..len]),
                Err(BlockUndoDecodeError::Encoding(
                    DecodeError::UnexpectedEnd { .. }
                ))
            ),
            "a prefix of {len} bytes: {:?}",
            decode_whole_block_undo(&bytes[..len])
        );
    }
}

#[test]
fn a_block_undo_entry_of_an_unknown_table_is_refused() {
    let mut entry = absent_entry(5);
    entry[0] = 1;
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[absent_entry(4), entry])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "state table",
            tag: 1,
        }))
    );
}

#[test]
fn a_block_undo_entry_with_an_unknown_presence_mark_is_refused() {
    let mut entry = absent_entry(5);
    *entry.last_mut().unwrap() = 2;
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[entry])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "undo entry presence",
            tag: 2,
        }))
    );
}

#[test]
fn block_undo_entries_out_of_key_order_are_refused() {
    let row = encode_account(&account(1, 0, None));
    // In order, the entries decode.
    assert!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry(1),
            present_entry(2, &row),
            absent_entry(3),
        ]))
        .is_ok()
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry(1),
            absent_entry(3),
            present_entry(2, &row),
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 2 })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            present_entry(2, &row),
            absent_entry(1)
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 1 })
    );
}

#[test]
fn a_repeated_block_undo_entry_is_refused() {
    let row = encode_account(&account(1, 0, None));
    // The same key twice, with the same value or with another.
    for second in [absent_entry(2), present_entry(2, &row)] {
        assert_eq!(
            decode_whole_block_undo(&block_undo_bytes(&[
                absent_entry(1),
                absent_entry(2),
                second
            ])),
            Err(BlockUndoDecodeError::RepeatedEntry { index: 2 })
        );
    }
}

#[test]
fn a_block_undo_entry_marked_present_with_the_empty_record_is_refused() {
    // The empty record has one encoding in an undo record: the absent mark.
    let empty_row = encode_account(&AccountRecord::default());
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry(1),
            present_entry(2, &empty_row),
        ])),
        Err(BlockUndoDecodeError::AbsentValueMarkedPresent { index: 1 })
    );
}

#[test]
fn a_block_undo_entry_whose_row_is_longer_than_its_record_or_malformed_is_refused() {
    // A row without a written definition ends at the definition tag.
    let mut long_row = encode_account(&account(1, 0, None));
    long_row.push(0);
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry(1, &long_row)])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::TrailingBytes {
            num_bytes: 1
        }))
    );
    // A row cut short inside the entry, with the next entry's bytes after it.
    let short_row = &encode_account(&account(1, 0, None))[..24];
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            present_entry(1, short_row),
            absent_entry(2)
        ])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        }))
    );
    let mut unknown_definition_tag = encode_account(&account(1, 0, None));
    *unknown_definition_tag.last_mut().unwrap() = 7;
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry(
            1,
            &unknown_definition_tag
        )])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "AccountRecord definition",
            tag: 7
        }))
    );
    // Bytes after the last entry are left to the caller, which refuses them.
    let mut trailing = block_undo_bytes(&[absent_entry(1)]);
    trailing.push(0);
    let mut reader = Reader::new(&trailing);
    assert!(decode_block_undo(&mut reader).is_ok());
    assert_eq!(reader.remaining_len(), 1);
}

#[test]
fn a_block_undo_count_above_the_entries_is_refused_before_anything_is_allocated() {
    let mut bytes = u32::MAX.to_le_bytes().to_vec();
    bytes.extend_from_slice(&absent_entry(1));
    assert_eq!(
        decode_whole_block_undo(&bytes),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        }))
    );
}

#[test]
fn each_block_undo_error_says_what_is_wrong() {
    assert_eq!(
        BlockUndoDecodeError::OutOfKeyOrder { index: 2 }.to_string(),
        "undo entry 2 is out of key order"
    );
    assert_eq!(
        BlockUndoDecodeError::RepeatedEntry { index: 3 }.to_string(),
        "undo entry 3 repeats the key before it"
    );
    assert_eq!(
        BlockUndoDecodeError::AbsentValueMarkedPresent { index: 4 }.to_string(),
        "undo entry 4 is marked present with the value of an absent row"
    );
    assert_eq!(
        BlockUndoDecodeError::from(DecodeError::UnknownTag {
            type_name: "state table",
            tag: 9
        })
        .to_string(),
        "unknown state table tag 9"
    );
}

/// An account record that is not the empty one.
fn generated_record() -> impl proptest::strategy::Strategy<Value = AccountRecord> {
    use proptest::prelude::*;
    (
        any::<u128>(),
        any::<u64>(),
        proptest::option::of(proptest::collection::vec(any::<u8>(), 1..40)),
    )
        .prop_map(|(balance, nonce, definition)| account(balance, nonce, definition))
        .prop_filter("the empty record is the absent row", |record| {
            *record != AccountRecord::default()
        })
}

/// An undo record as the executor makes one: rows of distinct keys in key order, each absent
/// or holding a record.
fn generated_block_undo() -> impl proptest::strategy::Strategy<Value = BlockUndo> {
    use proptest::prelude::*;
    proptest::collection::btree_map(
        any::<[u8; 32]>(),
        proptest::option::of(generated_record()),
        0..8,
    )
    .prop_map(|rows| BlockUndo {
        rows_before: rows
            .into_iter()
            .map(|(address, record)| {
                StateRow::Account(Address(Digest(address)), record.unwrap_or_default())
            })
            .collect(),
    })
}

proptest::proptest! {
    /// Round trip: an undo record decodes back from its encoding, with nothing left over.
    #[test]
    fn any_block_undo_round_trips(undo in generated_block_undo()) {
        let bytes = encode_block_undo(&undo);
        proptest::prop_assert_eq!(decode_whole_block_undo(&bytes), Ok(undo));
    }

    /// Canonical: any byte string is refused, or is the encoding of the record it decodes
    /// to. The strings are encodings with some bytes changed, cut or added, which reach the
    /// decoder's every branch, where random bytes would stop at the count.
    #[test]
    fn any_bytes_are_refused_or_are_the_encoding_of_what_they_decode_to(
        undo in generated_block_undo(),
        changes in proptest::collection::vec(
            (proptest::prelude::any::<proptest::sample::Index>(), proptest::prelude::any::<u8>()),
            0..4,
        ),
        num_bytes_cut in 0usize..3,
        added in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..3),
    ) {
        let mut bytes = encode_block_undo(&undo);
        for (index, byte) in changes {
            let index = index.index(bytes.len());
            bytes[index] = byte;
        }
        bytes.truncate(bytes.len().saturating_sub(num_bytes_cut));
        bytes.extend_from_slice(&added);
        if let Ok(decoded) = decode_whole_block_undo(&bytes) {
            proptest::prop_assert_eq!(encode_block_undo(&decoded), bytes);
            // What decodes is in key order with no key twice.
            let keys: Vec<_> = decoded.rows_before.iter().map(StateRow::key).collect();
            proptest::prop_assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
        }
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
