//! The byte encoding of the table rows that are not already a protocol object. A transaction
//! row is the transaction's protocol encoding.

use core::cmp::Ordering;
use core::fmt;
use std::net::IpAddr;

use ledger_core::encoding::{
    Decode, DecodeError, Encode, Reader, decode_list, encode_len, encode_list,
};
use ledger_core::{
    AccountConfig, AccountRecord, AlertLevel, Amount, DELAYED_TRANSFER_KEY_BYTES, DelayedAction,
    DelayedSlots, DelayedTransfer, DelayedTransferKey, Nonce,
};
use starknet_pq_p2p::authorization_record::AuthorizationRecord;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::{Address, BlockHash, TxHash};
use starknet_pq_p2p::storage::{BlockStatus, BlockUndo, ChainTip, StateRow, StoredHeader};
use starknet_pq_p2p::units::{Height, Work};

const STATUS_STORED: u8 = 0;
const STATUS_STATE_INVALID: u8 = 1;
/// The tag of the `accounts` table in a `block_undo` entry. Tags follow the order of
/// `StateRowKey`'s variants, so that the order of the encoded entries is the key order.
const STATE_TABLE_ACCOUNTS: u8 = 0;
/// The tag of the `account_configs` table in a `block_undo` entry.
const STATE_TABLE_ACCOUNT_CONFIGS: u8 = 1;
/// The tag of the `delayed_actions` table in a `block_undo` entry.
const STATE_TABLE_DELAYED_ACTIONS: u8 = 2;
/// The tag of the `delayed_by_account` table in a `block_undo` entry.
const STATE_TABLE_DELAYED_BY_ACCOUNT: u8 = 3;
/// The tag of the `delayed_transfers` table in a `block_undo` entry.
const STATE_TABLE_DELAYED_TRANSFERS: u8 = 4;
/// The tag of the `delayed_meta` table in a `block_undo` entry.
const STATE_TABLE_DELAYED_META: u8 = 5;
/// The mark of a `block_undo` entry whose row did not exist before the block.
const ROW_ABSENT: u8 = 0;
/// The mark of a `block_undo` entry whose row existed before the block; the row follows.
const ROW_PRESENT: u8 = 1;

pub fn encode_stored_header(stored: &StoredHeader) -> Vec<u8> {
    let mut out = stored.header.encode();
    stored.height.encode_to(&mut out);
    stored.total_work.encode_to(&mut out);
    out.push(encode_status(stored.status));
    out
}

pub fn decode_stored_header(reader: &mut Reader<'_>) -> Result<StoredHeader, DecodeError> {
    Ok(StoredHeader {
        header: BlockHeader::decode_from(reader)?,
        height: Height::decode_from(reader)?,
        total_work: Work::decode_from(reader)?,
        status: match reader.read_u8()? {
            STATUS_STORED => BlockStatus::Stored,
            STATUS_STATE_INVALID => BlockStatus::StateInvalid,
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "BlockStatus",
                    tag,
                });
            }
        },
    })
}

const fn encode_status(status: BlockStatus) -> u8 {
    match status {
        BlockStatus::Stored => STATUS_STORED,
        BlockStatus::StateInvalid => STATUS_STATE_INVALID,
    }
}

pub fn encode_chain_tip(tip: &ChainTip) -> Vec<u8> {
    let mut out = tip.hash.encode();
    tip.height.encode_to(&mut out);
    tip.total_work.encode_to(&mut out);
    out
}

pub fn decode_chain_tip(reader: &mut Reader<'_>) -> Result<ChainTip, DecodeError> {
    Ok(ChainTip {
        hash: BlockHash::decode_from(reader)?,
        height: Height::decode_from(reader)?,
        total_work: Work::decode_from(reader)?,
    })
}

pub fn encode_tx_ids(tx_ids: &[TxHash]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + tx_ids.len() * 32);
    encode_list(tx_ids, &mut out);
    out
}

pub fn decode_tx_ids(reader: &mut Reader<'_>) -> Result<Vec<TxHash>, DecodeError> {
    // The row was written by this process from a validated block: the input bounds the count.
    decode_list(reader, "block transaction IDs", usize::MAX)
}

/// A `block_records` row: a `u32` count, then each record of the block, in block order.
pub fn encode_block_records(records: &[AuthorizationRecord]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + records.len() * 2);
    encode_list(records, &mut out);
    out
}

pub fn decode_block_records(
    reader: &mut Reader<'_>,
) -> Result<Vec<AuthorizationRecord>, DecodeError> {
    // The row was written by this process for a validated block: the input bounds the count.
    decode_list(reader, "block records", usize::MAX)
}

/// An `accounts` row: the balance, the nonce, the alert level and the time the alert was
/// raised, 33 bytes.
pub fn encode_account(record: &AccountRecord) -> Vec<u8> {
    let mut out = record.balance.encode();
    record.nonce.encode_to(&mut out);
    record.alert_level.encode_to(&mut out);
    record.alert_raised_at.encode_to(&mut out);
    out
}

pub fn decode_account(reader: &mut Reader<'_>) -> Result<AccountRecord, DecodeError> {
    Ok(AccountRecord {
        balance: Amount::decode_from(reader)?,
        nonce: Nonce::decode_from(reader)?,
        alert_level: AlertLevel::decode_from(reader)?,
        alert_raised_at: reader.read_u64()?,
    })
}

/// Why the bytes of a `block_undo` row are not the encoding of an undo record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockUndoDecodeError {
    /// The bytes are not the canonical encoding of the row's fields: they end early, a tag
    /// names no state table or no presence mark, or a value does not decode.
    Encoding(DecodeError),
    /// The key of entry `index`, counted from zero, is below the key of the entry before it.
    OutOfKeyOrder { index: usize },
    /// The key of entry `index`, counted from zero, is the key of the entry before it.
    RepeatedEntry { index: usize },
    /// Entry `index`, counted from zero, is marked as a row that existed, with the value an
    /// absent row reads as.
    AbsentValueMarkedPresent { index: usize },
}

impl fmt::Display for BlockUndoDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding(error) => write!(formatter, "{error}"),
            Self::OutOfKeyOrder { index } => {
                write!(formatter, "undo entry {index} is out of key order")
            }
            Self::RepeatedEntry { index } => {
                write!(formatter, "undo entry {index} repeats the key before it")
            }
            Self::AbsentValueMarkedPresent { index } => write!(
                formatter,
                "undo entry {index} is marked present with the value of an absent row"
            ),
        }
    }
}

impl std::error::Error for BlockUndoDecodeError {}

impl From<DecodeError> for BlockUndoDecodeError {
    fn from(error: DecodeError) -> Self {
        Self::Encoding(error)
    }
}

/// A `block_undo` row: a `u32` count of entries, then each entry of
/// [`BlockUndo::rows_before`]: the tag byte of its state table (0 for `accounts`, 1 for
/// `account_configs`, 2 for `delayed_actions`, 3 for `delayed_by_account`, 4 for
/// `delayed_transfers`, 5 for `delayed_meta`), its key in that table (an address or a request
/// hash of 32 bytes, the 16 bytes of a delayed transfer's key, or nothing for the one row of
/// `delayed_meta`), and its earlier value: the byte 0 for a row that was absent, or the byte 1
/// and the length-prefixed row of the table.
pub fn encode_block_undo(undo: &BlockUndo) -> Vec<u8> {
    let mut out = Vec::new();
    encode_len(undo.rows_before.len(), &mut out);
    for row_before in &undo.rows_before {
        let delayed_transfer_key: [u8; DELAYED_TRANSFER_KEY_BYTES];
        // The table's tag, the row's key in it, and the row as the table holds it.
        let (table, key, row) = match row_before {
            StateRow::Account(address, record) => (
                STATE_TABLE_ACCOUNTS,
                address.as_bytes().as_slice(),
                Some(encode_account(record)),
            ),
            StateRow::AccountConfig(address, config) => (
                STATE_TABLE_ACCOUNT_CONFIGS,
                address.as_bytes().as_slice(),
                config.as_ref().map(AccountConfig::encode),
            ),
            StateRow::DelayedAction(request_hash, delayed_action) => (
                STATE_TABLE_DELAYED_ACTIONS,
                request_hash.as_bytes().as_slice(),
                delayed_action.as_ref().map(DelayedAction::encode),
            ),
            StateRow::DelayedByAccount(address, slots) => (
                STATE_TABLE_DELAYED_BY_ACCOUNT,
                address.as_bytes().as_slice(),
                Some(slots.encode()),
            ),
            StateRow::DelayedTransfer(key, delayed_transfer) => {
                delayed_transfer_key = key.to_bytes();
                (
                    STATE_TABLE_DELAYED_TRANSFERS,
                    delayed_transfer_key.as_slice(),
                    delayed_transfer.as_ref().map(DelayedTransfer::encode),
                )
            }
            StateRow::DelayedSequence(next_sequence_number) => (
                STATE_TABLE_DELAYED_META,
                [].as_slice(),
                Some(next_sequence_number.encode()),
            ),
        };
        out.push(table);
        out.extend_from_slice(key);
        // A row that was absent is the absent mark, whatever value stands for it.
        let row = row.filter(|_| !row_before.is_absent());
        match row {
            None => out.push(ROW_ABSENT),
            Some(row) => {
                out.push(ROW_PRESENT);
                encode_len(row.len(), &mut out);
                out.extend_from_slice(&row);
            }
        }
    }
    out
}

/// The earlier value of a `block_undo` entry: `None` for the absent mark, or the row decoded
/// by `decode_row`, which must use every byte of the row's length.
fn decode_row_before<T>(
    reader: &mut Reader<'_>,
    row_name: &'static str,
    decode_row: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    match reader.read_u8()? {
        ROW_ABSENT => Ok(None),
        ROW_PRESENT => {
            let row_len = reader.read_len(row_name, usize::MAX)?;
            let mut row = Reader::new(reader.take(row_len)?);
            let value = decode_row(&mut row)?;
            match row.remaining_len() {
                0 => Ok(Some(value)),
                num_bytes => Err(DecodeError::TrailingBytes { num_bytes }),
            }
        }
        tag => Err(DecodeError::UnknownTag {
            type_name: "undo entry presence",
            tag,
        }),
    }
}

/// Reads a `block_undo` row. The entries must be in key order with no key twice, and an
/// absent row has one encoding, the absent mark.
///
/// # Errors
///
/// See [`BlockUndoDecodeError`].
pub fn decode_block_undo(reader: &mut Reader<'_>) -> Result<BlockUndo, BlockUndoDecodeError> {
    // The row was written by this process from an applied block: the input bounds the count.
    let num_entries = reader.read_len("undo entries", usize::MAX)?;
    // Every entry takes at least one byte, so the remaining input also bounds the count.
    let mut rows_before: Vec<StateRow> =
        Vec::with_capacity(num_entries.min(reader.remaining_len()));
    for index in 0..num_entries {
        // With each row, whether the entry carried it or the absent mark.
        let (row_before, was_present) = match reader.read_u8()? {
            STATE_TABLE_ACCOUNTS => {
                let address = Address::decode_from(reader)?;
                let record = decode_row_before(reader, "AccountRecord row", decode_account)?;
                let was_present = record.is_some();
                (
                    StateRow::Account(address, record.unwrap_or_default()),
                    was_present,
                )
            }
            STATE_TABLE_ACCOUNT_CONFIGS => {
                let address = Address::decode_from(reader)?;
                let config =
                    decode_row_before(reader, "AccountConfig row", AccountConfig::decode_from)?;
                let was_present = config.is_some();
                (StateRow::AccountConfig(address, config), was_present)
            }
            STATE_TABLE_DELAYED_ACTIONS => {
                let request_hash = TxHash::decode_from(reader)?;
                let delayed_action =
                    decode_row_before(reader, "DelayedAction row", DelayedAction::decode_from)?;
                let was_present = delayed_action.is_some();
                (
                    StateRow::DelayedAction(request_hash, delayed_action),
                    was_present,
                )
            }
            STATE_TABLE_DELAYED_BY_ACCOUNT => {
                let address = Address::decode_from(reader)?;
                let delayed_slots =
                    decode_row_before(reader, "DelayedSlots row", DelayedSlots::decode_from)?;
                let was_present = delayed_slots.is_some();
                (
                    StateRow::DelayedByAccount(address, delayed_slots.unwrap_or_default()),
                    was_present,
                )
            }
            STATE_TABLE_DELAYED_TRANSFERS => {
                let key = DelayedTransferKey::from_bytes(reader.take_array()?);
                let delayed_transfer =
                    decode_row_before(reader, "DelayedTransfer row", DelayedTransfer::decode_from)?;
                let was_present = delayed_transfer.is_some();
                (
                    StateRow::DelayedTransfer(key, delayed_transfer),
                    was_present,
                )
            }
            STATE_TABLE_DELAYED_META => {
                let next_sequence_number =
                    decode_row_before(reader, "next sequence number row", |row| row.read_u64())?;
                let was_present = next_sequence_number.is_some();
                // The counter with no row is 0, where it starts: that is the rule, and no
                // substitute for a missing value.
                (
                    StateRow::DelayedSequence(next_sequence_number.unwrap_or(0)),
                    was_present,
                )
            }
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "state table",
                    tag,
                }
                .into());
            }
        };
        // The absent mark is the one encoding of a row that was absent.
        if was_present && row_before.is_absent() {
            return Err(BlockUndoDecodeError::AbsentValueMarkedPresent { index });
        }
        if let Some(previous) = rows_before.last() {
            match row_before.key().cmp(&previous.key()) {
                Ordering::Greater => {}
                Ordering::Equal => return Err(BlockUndoDecodeError::RepeatedEntry { index }),
                Ordering::Less => return Err(BlockUndoDecodeError::OutOfKeyOrder { index }),
            }
        }
        rows_before.push(row_before);
    }
    Ok(BlockUndo { rows_before })
}

/// The key of a `bans` row: the address as text, which keeps IPv4 and IPv6 apart.
pub fn ban_key(ip: IpAddr) -> String {
    ip.to_string()
}

#[cfg(test)]
#[path = "table_rows_test.rs"]
mod tests;
