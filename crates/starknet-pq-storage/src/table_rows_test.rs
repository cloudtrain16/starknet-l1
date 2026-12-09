use ledger_core::{Digest, MAX_ALERT_LEVEL, MAX_DELAY_BOUND_SECONDS};
use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::units::Target;

use super::*;
use crate::generated_state_rows::{
    account_config, delayed_transfer, generated_account_config, generated_delayed_action,
    generated_queue_key, generated_queued_transfer, generated_slots, queue_key, queued_transfer,
    slots_of,
};

fn stored_header(status: BlockStatus) -> StoredHeader {
    StoredHeader {
        header: BlockHeader {
            parent_hash: BlockHash::from([7; 32]),
            tx_list_commitment: Digest([8; 32]),
            release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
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
fn test_an_account_row_is_the_balance_the_nonce_the_alert_level_and_its_time_in_33_bytes() {
    let record = AccountRecord {
        alert_raised_at: 1_700_000_000,
        ..account(0x0102, 3, AlertLevel::Medium)
    };
    let mut expected = 0x0102_u128.to_le_bytes().to_vec();
    expected.extend_from_slice(&3_u64.to_le_bytes());
    expected.push(2);
    expected.extend_from_slice(&1_700_000_000_u64.to_le_bytes());
    let bytes = encode_account(&record);
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), 33);
    for alert_level in AlertLevel::ALL {
        for alert_raised_at in [0, 1, u64::MAX] {
            let record = AccountRecord {
                alert_raised_at,
                ..account(u128::MAX, 77, alert_level)
            };
            let bytes = encode_account(&record);
            let mut reader = Reader::new(&bytes);
            assert_eq!(decode_account(&mut reader), Ok(record));
            assert_eq!(reader.remaining_len(), 0);
        }
    }
}

#[test]
fn test_an_account_row_written_before_the_alert_time_is_refused() {
    // A row of format version 5 and before ends with the alert level, in 25 bytes.
    let mut bytes = 500_u128.to_le_bytes().to_vec();
    bytes.extend_from_slice(&4_u64.to_le_bytes());
    bytes.push(0);
    assert_eq!(
        decode_account(&mut Reader::new(&bytes)),
        Err(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 0
        })
    );
}

#[test]
fn an_account_row_with_a_level_above_the_highest_or_cut_short_is_refused() {
    let mut bytes = encode_account(&account(1, 0, AlertLevel::None));
    // The level follows the balance and the nonce.
    assert_eq!(bytes[24], 0);
    bytes[24] = MAX_ALERT_LEVEL + 1;
    assert_eq!(
        decode_account(&mut Reader::new(&bytes)),
        Err(DecodeError::UnknownTag {
            type_name: "AlertLevel",
            tag: MAX_ALERT_LEVEL + 1
        })
    );
    let bytes = encode_account(&account(1, 0, AlertLevel::None));
    for len in 0..bytes.len() {
        assert!(matches!(
            decode_account(&mut Reader::new(&bytes[..len])),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
    }
}

/// A record whose alert was raised at second 0, as every record is until a rule writes the
/// time.
fn account(balance: u128, nonce: u64, alert_level: AlertLevel) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level,
        alert_raised_at: 0,
    }
}

/// An undo record of rows of every state table in key order, some that existed and some
/// that were absent.
fn sample_block_undo() -> BlockUndo {
    BlockUndo {
        rows_before: vec![
            StateRow::Account(Address(Digest([1; 32])), account(700, 3, AlertLevel::None)),
            StateRow::Account(
                Address(Digest([2; 32])),
                account(u128::MAX, u64::MAX, AlertLevel::High),
            ),
            StateRow::Account(Address(Digest([3; 32])), AccountRecord::default()),
            StateRow::Account(Address(Digest([4; 32])), AccountRecord::default()),
            StateRow::AccountConfig(Address(Digest([1; 32])), Some(account_config(1))),
            StateRow::AccountConfig(Address(Digest([5; 32])), None),
            StateRow::DelayedAction(TxHash::from([1; 32]), Some(delayed_transfer(1))),
            StateRow::DelayedAction(TxHash::from([6; 32]), None),
            StateRow::DelayedByAccount(Address(Digest([1; 32])), slots_of(&[1, 5])),
            StateRow::DelayedByAccount(Address(Digest([7; 32])), DelayedSlots::default()),
            StateRow::DelayedTransfer(queue_key(120, 1), Some(queued_transfer(1))),
            StateRow::DelayedTransfer(queue_key(120, 2), None),
            StateRow::DelayedTransfer(queue_key(u64::MAX, 0), Some(queued_transfer(8))),
            StateRow::DelayedSequence(2),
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

/// The tags of the state tables in an undo entry.
const ACCOUNTS: u8 = 0;
const ACCOUNT_CONFIGS: u8 = 1;
const DELAYED_ACTIONS: u8 = 2;
const DELAYED_BY_ACCOUNT: u8 = 3;
const DELAYED_TRANSFERS: u8 = 4;
const DELAYED_META: u8 = 5;

/// An entry of the table tagged `table` at the key of 32 bytes `key_byte`, whose row was
/// absent before the block.
fn absent_entry_of(table: u8, key_byte: u8) -> Vec<u8> {
    let mut entry = vec![table];
    entry.extend_from_slice(&[key_byte; 32]);
    entry.push(0);
    entry
}

/// An entry of the table tagged `table` at the key of 32 bytes `key_byte`, whose row was
/// `row` before the block.
fn present_entry_of(table: u8, key_byte: u8, row: &[u8]) -> Vec<u8> {
    let mut entry = vec![table];
    entry.extend_from_slice(&[key_byte; 32]);
    entry.push(1);
    entry.extend_from_slice(&u32::try_from(row.len()).unwrap().to_le_bytes());
    entry.extend_from_slice(row);
    entry
}

/// The start of an entry of the `delayed_transfers` table: its tag, then the key of 16 bytes,
/// the release time before the sequence number, each big-endian.
fn queue_entry_start(release_time: u64, sequence_number: u64) -> Vec<u8> {
    let mut entry = vec![DELAYED_TRANSFERS];
    entry.extend_from_slice(&release_time.to_be_bytes());
    entry.extend_from_slice(&sequence_number.to_be_bytes());
    entry
}

/// An entry of the `delayed_transfers` table whose row was absent before the block.
fn absent_queue_entry(release_time: u64, sequence_number: u64) -> Vec<u8> {
    let mut entry = queue_entry_start(release_time, sequence_number);
    entry.push(0);
    entry
}

/// An entry of the `delayed_transfers` table whose row was `row` before the block.
fn present_queue_entry(release_time: u64, sequence_number: u64, row: &[u8]) -> Vec<u8> {
    let mut entry = queue_entry_start(release_time, sequence_number);
    entry.push(1);
    entry.extend_from_slice(&u32::try_from(row.len()).unwrap().to_le_bytes());
    entry.extend_from_slice(row);
    entry
}

/// The entry of the `delayed_meta` table, which has one row and so no key, whose row was
/// absent before the block.
fn absent_sequence_entry() -> Vec<u8> {
    vec![DELAYED_META, 0]
}

/// The entry of the `delayed_meta` table whose row was `row` before the block.
fn present_sequence_entry(row: &[u8]) -> Vec<u8> {
    let mut entry = vec![DELAYED_META, 1];
    entry.extend_from_slice(&u32::try_from(row.len()).unwrap().to_le_bytes());
    entry.extend_from_slice(row);
    entry
}

/// An entry of the `accounts` table whose row was absent before the block.
fn absent_entry(address_byte: u8) -> Vec<u8> {
    absent_entry_of(ACCOUNTS, address_byte)
}

/// An entry of the `accounts` table whose row was `row` before the block.
fn present_entry(address_byte: u8, row: &[u8]) -> Vec<u8> {
    present_entry_of(ACCOUNTS, address_byte, row)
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
            StateRow::Account(
                Address(Digest([0xa1; 32])),
                account(0x0102, 3, AlertLevel::None),
            ),
            StateRow::Account(Address(Digest([0xa2; 32])), AccountRecord::default()),
        ],
    };
    let mut expected = vec![2, 0, 0, 0];
    // The first entry: the `accounts` table, the address, the mark of a row that existed,
    // and the row with its length: a balance of 16 bytes, a nonce of 8, the alert level and
    // the time it was raised.
    expected.push(0);
    expected.extend_from_slice(&[0xa1; 32]);
    expected.push(1);
    expected.extend_from_slice(&[33, 0, 0, 0]);
    expected.extend_from_slice(&0x0102_u128.to_le_bytes());
    expected.extend_from_slice(&3_u64.to_le_bytes());
    expected.push(0);
    expected.extend_from_slice(&[0; 8]);
    // The second: the same table, the address, and the mark of an absent row with no value.
    expected.push(0);
    expected.extend_from_slice(&[0xa2; 32]);
    expected.push(0);
    assert_eq!(encode_block_undo(&undo), expected);
    // The helpers of the tests below build the same bytes.
    assert_eq!(
        block_undo_bytes(&[
            present_entry(0xa1, &encode_account(&account(0x0102, 3, AlertLevel::None))),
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
    // 6 follows the last table.
    for tag in [6, 7, u8::MAX] {
        assert_eq!(
            decode_whole_block_undo(&block_undo_bytes(&[
                absent_entry(4),
                absent_entry_of(tag, 5)
            ])),
            Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
                type_name: "state table",
                tag,
            }))
        );
    }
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
    let row = encode_account(&account(1, 0, AlertLevel::None));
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
    let row = encode_account(&account(1, 0, AlertLevel::None));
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
    // An account row ends at the time its alert was raised.
    let mut long_row = encode_account(&account(1, 0, AlertLevel::None));
    long_row.push(0);
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry(1, &long_row)])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::TrailingBytes {
            num_bytes: 1
        }))
    );
    // A row cut short inside the entry, with the next entry's bytes after it.
    let short_row = &encode_account(&account(1, 0, AlertLevel::None))[..32];
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            present_entry(1, short_row),
            absent_entry(2)
        ])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 7
        }))
    );
    // The level follows the balance and the nonce.
    let mut unknown_alert_level = encode_account(&account(1, 0, AlertLevel::None));
    unknown_alert_level[24] = 7;
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry(1, &unknown_alert_level)])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "AlertLevel",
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
        proptest::sample::select(AlertLevel::ALL.to_vec()),
        any::<u64>(),
    )
        .prop_map(
            |(balance, nonce, alert_level, alert_raised_at)| AccountRecord {
                alert_raised_at,
                ..account(balance, nonce, alert_level)
            },
        )
        .prop_filter("the empty record is the absent row", |record| {
            *record != AccountRecord::default()
        })
}

/// An undo record as the executor makes one: rows of every state table, of distinct keys in
/// key order, each absent or holding a row.
fn generated_block_undo() -> impl proptest::strategy::Strategy<Value = BlockUndo> {
    use proptest::prelude::*;
    (
        proptest::collection::btree_map(
            any::<[u8; 32]>(),
            proptest::option::of(generated_record()),
            0..5,
        ),
        proptest::collection::btree_map(
            any::<[u8; 32]>(),
            proptest::option::of(generated_account_config()),
            0..4,
        ),
        proptest::collection::btree_map(
            any::<[u8; 32]>(),
            proptest::option::of(generated_delayed_action()),
            0..4,
        ),
        proptest::collection::btree_map(
            any::<[u8; 32]>(),
            // A present entry holds a row, so not the slots with none used.
            proptest::option::of(
                generated_slots().prop_filter("an absent row", |slots| !slots.is_empty()),
            ),
            0..4,
        ),
        proptest::collection::btree_map(
            generated_queue_key(),
            proptest::option::of(generated_queued_transfer()),
            0..4,
        ),
        // No entry of the counter, one that was absent, which is 0, or one of any value.
        proptest::option::of(prop_oneof![1 => Just(0_u64), 3 => any::<u64>()]),
    )
        .prop_map(
            |(
                accounts,
                account_configs,
                delayed_actions,
                slots_by_account,
                queued_transfers,
                next_sequence_number,
            )| BlockUndo {
                rows_before: accounts
                    .into_iter()
                    .map(|(address, record)| {
                        StateRow::Account(Address(Digest(address)), record.unwrap_or_default())
                    })
                    .chain(account_configs.into_iter().map(|(address, config)| {
                        StateRow::AccountConfig(Address(Digest(address)), config)
                    }))
                    .chain(delayed_actions.into_iter().map(|(hash, delayed_action)| {
                        StateRow::DelayedAction(TxHash::from(hash), delayed_action)
                    }))
                    .chain(slots_by_account.into_iter().map(|(address, slots)| {
                        StateRow::DelayedByAccount(
                            Address(Digest(address)),
                            slots.unwrap_or_default(),
                        )
                    }))
                    .chain(queued_transfers.into_iter().map(|(key, delayed_transfer)| {
                        StateRow::DelayedTransfer(key, delayed_transfer)
                    }))
                    .chain(next_sequence_number.map(StateRow::DelayedSequence))
                    .collect(),
            },
        )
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
fn a_block_undo_holds_rows_of_the_delayed_tables_under_their_own_tags() {
    let delayed = delayed_transfer(1);
    let slots = slots_of(&[4]);
    let undo = BlockUndo {
        rows_before: vec![
            StateRow::DelayedAction(TxHash::from([0xb1; 32]), Some(delayed.clone())),
            StateRow::DelayedAction(TxHash::from([0xb2; 32]), None),
            StateRow::DelayedByAccount(Address(Digest([0xc1; 32])), slots.clone()),
            StateRow::DelayedByAccount(Address(Digest([0xc2; 32])), DelayedSlots::default()),
        ],
    };
    // Each row is its table's own encoding: the action's, and the slots'.
    let expected = block_undo_bytes(&[
        present_entry_of(DELAYED_ACTIONS, 0xb1, &delayed.encode()),
        absent_entry_of(DELAYED_ACTIONS, 0xb2),
        present_entry_of(DELAYED_BY_ACCOUNT, 0xc1, &slots.encode()),
        absent_entry_of(DELAYED_BY_ACCOUNT, 0xc2),
    ]);
    assert_eq!(encode_block_undo(&undo), expected);
    assert_eq!(expected[4], 2);
    assert_eq!(decode_whole_block_undo(&expected), Ok(undo));
}

#[test]
fn a_block_undo_holds_rows_of_the_account_configs_table_under_its_own_tag() {
    let config = account_config(1);
    let undo = BlockUndo {
        rows_before: vec![
            StateRow::AccountConfig(Address(Digest([0xd1; 32])), Some(config.clone())),
            StateRow::AccountConfig(Address(Digest([0xd2; 32])), None),
        ],
    };
    // The row is the config row's own encoding. First the definition: two key hashes, the
    // threshold, the transfer delay, the owner delay, no recovery delay, one watchtower and the
    // guardian, 27 bytes and 32 for each hash or address. Then the cancel count, and the
    // pending change behind its byte: seven presence bytes, the transfer delay and the owner
    // delay, the signer set and the time of the request.
    assert_eq!(
        config.stored_definition_for_display().encode().len(),
        27 + 4 * 32
    );
    assert_eq!(
        config.encode().len(),
        27 + 4 * 32 + 8 + 1 + 7 + 2 * 8 + 1 + 8
    );
    let expected = block_undo_bytes(&[
        present_entry_of(ACCOUNT_CONFIGS, 0xd1, &config.encode()),
        absent_entry_of(ACCOUNT_CONFIGS, 0xd2),
    ]);
    assert_eq!(encode_block_undo(&undo), expected);
    assert_eq!(expected[4], 1);
    assert_eq!(decode_whole_block_undo(&expected), Ok(undo));
}

#[test]
fn a_block_undo_entry_whose_account_config_is_malformed_is_refused() {
    let entry_error = |row: &[u8]| {
        decode_whole_block_undo(&block_undo_bytes(&[present_entry_of(
            ACCOUNT_CONFIGS,
            1,
            row,
        )]))
    };
    let invalid = |reason: &'static str| {
        Err(BlockUndoDecodeError::Encoding(DecodeError::Invalid {
            type_name: "AccountDefinition",
            reason,
        }))
    };
    let row = account_config(1).encode();
    // The definition comes first. The count of key hashes, then the two hashes: the second set
    // below the first.
    let mut hashes_out_of_order = row.clone();
    hashes_out_of_order[36..68].copy_from_slice(&[0; 32]);
    assert_eq!(
        entry_error(&hashes_out_of_order),
        invalid("the keys are not sorted without repeats")
    );
    // The threshold follows the hashes: 3 of two keys.
    let mut threshold_above_the_keys = row.clone();
    assert_eq!(threshold_above_the_keys[68], 1);
    threshold_above_the_keys[68] = 3;
    assert_eq!(
        entry_error(&threshold_above_the_keys),
        invalid("the threshold is out of range")
    );
    // The delays follow, and are refused as delays: the transfer delay and the owner delay,
    // which are an hour each, then the recovery delay's tag.
    let invalid_delays = |reason: &'static str| {
        Err(BlockUndoDecodeError::Encoding(DecodeError::Invalid {
            type_name: "AccountDelays",
            reason,
        }))
    };
    assert_eq!(row[69..77], 3_600u64.to_le_bytes());
    assert_eq!(row[77..85], 3_600u64.to_le_bytes());
    assert_eq!(row[85], 0);
    // A transfer delay a second above the owner delay.
    let mut transfer_above_owner = row.clone();
    transfer_above_owner[69..77].copy_from_slice(&3_601u64.to_le_bytes());
    assert_eq!(
        entry_error(&transfer_above_owner),
        invalid_delays("the transfer delay is above the owner delay")
    );
    // An owner delay a second past the longest a delay can be.
    let mut long_owner_delay = row.clone();
    long_owner_delay[77..85].copy_from_slice(&(MAX_DELAY_BOUND_SECONDS + 1).to_le_bytes());
    assert_eq!(
        entry_error(&long_owner_delay),
        invalid_delays("the owner delay is too long")
    );
    // A tag of the recovery delay that names neither "never" nor a delay.
    let mut unknown_recovery_tag = row.clone();
    unknown_recovery_tag[85] = 2;
    assert_eq!(
        entry_error(&unknown_recovery_tag),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "RecoveryDelay",
            tag: 2,
        }))
    );
    let mut long_row = row.clone();
    long_row.push(0);
    assert_eq!(
        entry_error(&long_row),
        Err(BlockUndoDecodeError::Encoding(DecodeError::TrailingBytes {
            num_bytes: 1
        }))
    );
    // The row ends with the time its pending change was requested.
    assert_eq!(
        entry_error(&row[..row.len() - 1]),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 7
        }))
    );
    // The byte of the pending change follows the definition and the cancel count: neither none
    // nor some.
    let pending_change_at = 27 + 4 * 32 + 8;
    let mut unknown_pending_change = row.clone();
    assert_eq!(unknown_pending_change[pending_change_at], 1);
    unknown_pending_change[pending_change_at] = 2;
    assert_eq!(
        entry_error(&unknown_pending_change),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "AccountConfig.pending_change",
            tag: 2
        }))
    );
    // A row that ends where the definition does has no cancel count.
    assert_eq!(
        entry_error(&row[..27 + 4 * 32]),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 0
        }))
    );
}

#[test]
fn block_undo_entries_order_by_table_before_key() {
    // The same 32 bytes are four keys, one per table, in the order of the tables; the queue
    // and its counter come after them.
    let in_order = [
        absent_entry_of(ACCOUNTS, 9),
        absent_entry_of(ACCOUNT_CONFIGS, 9),
        absent_entry_of(DELAYED_ACTIONS, 9),
        absent_entry_of(DELAYED_BY_ACCOUNT, 9),
        absent_queue_entry(9, 9),
        absent_sequence_entry(),
    ];
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&in_order)),
        Ok(BlockUndo {
            rows_before: vec![
                StateRow::Account(Address(Digest([9; 32])), AccountRecord::default()),
                StateRow::AccountConfig(Address(Digest([9; 32])), None),
                StateRow::DelayedAction(TxHash::from([9; 32]), None),
                StateRow::DelayedByAccount(Address(Digest([9; 32])), DelayedSlots::default()),
                StateRow::DelayedTransfer(queue_key(9, 9), None),
                StateRow::DelayedSequence(0),
            ],
        })
    );
    // A lower key in a later table is in order; a later table before an earlier one is not.
    assert!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry_of(ACCOUNTS, 9),
            absent_entry_of(ACCOUNT_CONFIGS, 1),
            absent_entry_of(DELAYED_ACTIONS, 1),
        ]))
        .is_ok()
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry_of(ACCOUNT_CONFIGS, 1),
            absent_entry_of(ACCOUNTS, 9),
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 1 })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry_of(DELAYED_BY_ACCOUNT, 1),
            absent_entry_of(DELAYED_ACTIONS, 9),
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 1 })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_entry_of(DELAYED_ACTIONS, 9),
            present_entry_of(DELAYED_ACTIONS, 9, &delayed_transfer(1).encode()),
        ])),
        Err(BlockUndoDecodeError::RepeatedEntry { index: 1 })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_queue_entry(0, 0),
            absent_entry_of(DELAYED_BY_ACCOUNT, 9),
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 1 })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_sequence_entry(),
            absent_queue_entry(u64::MAX, u64::MAX),
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 1 })
    );
}

#[test]
fn test_a_block_undo_holds_rows_of_the_queue_and_its_counter_under_their_own_tags() {
    let queued = queued_transfer(1);
    let undo = BlockUndo {
        rows_before: vec![
            StateRow::DelayedTransfer(queue_key(0x0102, 3), Some(queued.clone())),
            StateRow::DelayedTransfer(queue_key(0x0102, 4), None),
            StateRow::DelayedSequence(0x0a0b),
        ],
    };
    let mut expected = vec![3, 0, 0, 0];
    // The first entry: the `delayed_transfers` table, the key of 16 bytes (the release time
    // then the sequence number, each big-endian), the mark of a row that existed, and the
    // row with its length.
    expected.push(4);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 2]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3]);
    expected.push(1);
    expected.extend_from_slice(&[133, 0, 0, 0]);
    expected.extend_from_slice(&queued.encode());
    // The second: the same table, the key, and the mark of an absent row with no value.
    expected.push(4);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 2]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 4]);
    expected.push(0);
    // The third: the `delayed_meta` table, no key, the mark of a row that existed, and the
    // next sequence number as the table holds it, 8 bytes little-endian.
    expected.push(5);
    expected.push(1);
    expected.extend_from_slice(&[8, 0, 0, 0]);
    expected.extend_from_slice(&[0x0b, 0x0a, 0, 0, 0, 0, 0, 0]);
    assert_eq!(encode_block_undo(&undo), expected);
    assert_eq!(decode_whole_block_undo(&expected), Ok(undo));

    // The counter that was absent is 0, under the absent mark.
    let counter_absent = BlockUndo {
        rows_before: vec![StateRow::DelayedSequence(0)],
    };
    assert_eq!(encode_block_undo(&counter_absent), [1, 0, 0, 0, 5, 0]);
    assert_eq!(
        decode_whole_block_undo(&[1, 0, 0, 0, 5, 0]),
        Ok(counter_absent)
    );
}

#[test]
fn test_block_undo_entries_of_the_queue_order_as_their_keys_do() {
    // By release time before sequence number: the greatest sequence number of one second is
    // below the least of the next.
    let in_order = [
        absent_queue_entry(0, 0),
        absent_queue_entry(0, u64::MAX),
        absent_queue_entry(1, 0),
        absent_queue_entry(u64::MAX, u64::MAX),
    ];
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&in_order)),
        Ok(BlockUndo {
            rows_before: vec![
                StateRow::DelayedTransfer(queue_key(0, 0), None),
                StateRow::DelayedTransfer(queue_key(0, u64::MAX), None),
                StateRow::DelayedTransfer(queue_key(1, 0), None),
                StateRow::DelayedTransfer(queue_key(u64::MAX, u64::MAX), None),
            ],
        })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_queue_entry(1, 0),
            absent_queue_entry(0, u64::MAX),
        ])),
        Err(BlockUndoDecodeError::OutOfKeyOrder { index: 1 })
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_queue_entry(120, 7),
            present_queue_entry(120, 7, &queued_transfer(1).encode()),
        ])),
        Err(BlockUndoDecodeError::RepeatedEntry { index: 1 })
    );
    // The counter has one row, so a second entry of it repeats the first.
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[
            absent_sequence_entry(),
            present_sequence_entry(&7_u64.to_le_bytes()),
        ])),
        Err(BlockUndoDecodeError::RepeatedEntry { index: 1 })
    );
}

#[test]
fn test_a_block_undo_entry_whose_queue_row_or_counter_is_malformed_is_refused() {
    let row = queued_transfer(1).encode();
    // The number of records paid for follows the request, the sender and two times: with one
    // transfer, two records are one too many.
    let num_records_at = 32 + 32 + 8 + 8;
    let mut more_records_than_transfers = row.clone();
    assert_eq!(more_records_than_transfers[num_records_at], 1);
    more_records_than_transfers[num_records_at] = 2;
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_queue_entry(
            120,
            0,
            &more_records_than_transfers
        )])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::Invalid {
            type_name: "DelayedTransfer",
            reason: "more records paid for than transfers",
        }))
    );
    let mut long_row = row.clone();
    long_row.push(0);
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_queue_entry(120, 0, &long_row)])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::TrailingBytes {
            num_bytes: 1
        }))
    );
    // Every cut of an entry is refused: within the key, at the mark, within the row.
    let entry = present_queue_entry(120, 0, &row);
    for num_bytes in 0..entry.len() {
        let result = decode_whole_block_undo(&block_undo_bytes(&[entry[..num_bytes].to_vec()]));
        assert!(
            matches!(
                result,
                Err(BlockUndoDecodeError::Encoding(
                    DecodeError::UnexpectedEnd { .. }
                ))
            ),
            "{num_bytes} bytes of the entry: {result:?}"
        );
    }

    // The counter is 8 bytes: 7 end early and 9 leave one over.
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_sequence_entry(&[1; 7])])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 7
        }))
    );
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_sequence_entry(&[1; 9])])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::TrailingBytes {
            num_bytes: 1
        }))
    );
    // The counter at 0 has one encoding in an undo record: the absent mark.
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_sequence_entry(&[0; 8])])),
        Err(BlockUndoDecodeError::AbsentValueMarkedPresent { index: 0 })
    );
    // The largest counter is a row like any other.
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_sequence_entry(&[0xff; 8])])),
        Ok(BlockUndo {
            rows_before: vec![StateRow::DelayedSequence(u64::MAX)],
        })
    );
}

#[test]
fn a_block_undo_entry_marked_present_with_no_slot_used_is_refused() {
    // The slots with none used have one encoding in an undo record: the absent mark.
    let empty_slots = DelayedSlots::default().encode();
    assert_eq!(empty_slots, [0; 3]);
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry_of(
            DELAYED_BY_ACCOUNT,
            1,
            &empty_slots
        )])),
        Err(BlockUndoDecodeError::AbsentValueMarkedPresent { index: 0 })
    );
}

#[test]
fn a_block_undo_entry_whose_delayed_row_is_malformed_is_refused() {
    // The custodian byte follows the 32-byte account; 2 is neither no nor yes.
    let mut unknown_custodian_byte = delayed_transfer(1).encode();
    unknown_custodian_byte[32] = 2;
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry_of(
            DELAYED_ACTIONS,
            1,
            &unknown_custodian_byte
        )])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::UnknownTag {
            type_name: "DelayedAction.signed_with_custodian",
            tag: 2
        }))
    );
    let mut long_action = delayed_transfer(1).encode();
    long_action.push(0);
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry_of(
            DELAYED_ACTIONS,
            1,
            &long_action
        )])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::TrailingBytes {
            num_bytes: 1
        }))
    );
    // Slots where one request is in two of them: two transfer slots of time 1 under the
    // same hash, no slot of definition changes and no lowering.
    let mut request_twice = vec![2];
    for _ in 0..2 {
        request_twice.extend_from_slice(&1_u64.to_le_bytes());
        request_twice.extend_from_slice(&[5; 32]);
    }
    request_twice.extend_from_slice(&[0, 0]);
    assert_eq!(
        decode_whole_block_undo(&block_undo_bytes(&[present_entry_of(
            DELAYED_BY_ACCOUNT,
            1,
            &request_twice
        )])),
        Err(BlockUndoDecodeError::Encoding(DecodeError::Invalid {
            type_name: "DelayedSlots",
            reason: "one request hash in two slots",
        }))
    );
}

#[test]
fn ban_keys_keep_the_two_address_families_apart() {
    let v4: IpAddr = "10.0.0.1".parse().unwrap();
    let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    assert_ne!(ban_key(v4), ban_key(mapped));
    assert_eq!(ban_key(v4).parse::<IpAddr>(), Ok(v4));
    assert_eq!(ban_key(mapped).parse::<IpAddr>(), Ok(mapped));
}
