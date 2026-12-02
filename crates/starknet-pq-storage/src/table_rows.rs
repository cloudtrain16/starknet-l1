//! The byte encoding of the table rows that are not already a protocol object. A transaction
//! row is the transaction's protocol encoding.

use core::cmp::Ordering;
use core::fmt;
use std::net::IpAddr;

use ledger_core::encoding::{
    Decode, DecodeError, Encode, Reader, decode_list, encode_len, encode_list,
};
use ledger_core::transaction::{Definition, DefinitionError, MAX_DEFINITION_BYTES};
use ledger_core::{AccountRecord, Amount, Nonce};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::{Address, BlockHash, TxHash};
use starknet_pq_p2p::storage::{BlockStatus, BlockUndo, ChainTip, StateRow, StoredHeader};
use starknet_pq_p2p::units::{Height, Work};

const STATUS_STORED: u8 = 0;
const STATUS_STATE_INVALID: u8 = 1;
const DEFINITION_DEFAULT: u8 = 0;
const DEFINITION_WRITTEN: u8 = 1;
/// The tag of the `accounts` table in a `block_undo` entry. Tags follow the order of
/// `StateRowKey`'s variants, so that the order of the encoded entries is the key order.
const STATE_TABLE_ACCOUNTS: u8 = 0;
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

pub fn encode_account(record: &AccountRecord) -> Vec<u8> {
    let mut out = record.balance.encode();
    record.nonce.encode_to(&mut out);
    match &record.definition {
        None => out.push(DEFINITION_DEFAULT),
        Some(definition) => {
            out.push(DEFINITION_WRITTEN);
            out.extend_from_slice(definition.as_slice());
        }
    }
    out
}

/// The definition, when written, is the rest of the row.
pub fn decode_account(reader: &mut Reader<'_>) -> Result<AccountRecord, DecodeError> {
    let balance = Amount::decode_from(reader)?;
    let nonce = Nonce::decode_from(reader)?;
    let definition = match reader.read_u8()? {
        DEFINITION_DEFAULT => None,
        DEFINITION_WRITTEN => {
            let bytes = reader.take(reader.remaining_len())?.to_vec();
            Some(Definition::new(bytes).map_err(|error| match error {
                DefinitionError::Empty => DecodeError::Empty {
                    type_name: "Definition",
                },
                DefinitionError::OverCap { len } => DecodeError::LengthOverCap {
                    type_name: "Definition",
                    len: u64::try_from(len).unwrap_or(u64::MAX),
                    cap: MAX_DEFINITION_BYTES,
                },
            })?)
        }
        tag => {
            return Err(DecodeError::UnknownTag {
                type_name: "AccountRecord definition",
                tag,
            });
        }
    };
    Ok(AccountRecord {
        balance,
        nonce,
        definition,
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
/// [`BlockUndo::rows_before`]: the tag byte of its state table (0 for `accounts`), its key in
/// that table (the address), and its earlier value: the byte 0 for a row that was absent, or
/// the byte 1 and the length-prefixed row of the table.
pub fn encode_block_undo(undo: &BlockUndo) -> Vec<u8> {
    let mut out = Vec::new();
    encode_len(undo.rows_before.len(), &mut out);
    for row_before in &undo.rows_before {
        match row_before {
            StateRow::Account(address, record) => {
                out.push(STATE_TABLE_ACCOUNTS);
                address.encode_to(&mut out);
                if row_before.is_absent() {
                    out.push(ROW_ABSENT);
                } else {
                    out.push(ROW_PRESENT);
                    let row = encode_account(record);
                    encode_len(row.len(), &mut out);
                    out.extend_from_slice(&row);
                }
            }
        }
    }
    out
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
        let row_before = match reader.read_u8()? {
            STATE_TABLE_ACCOUNTS => {
                let address = Address::decode_from(reader)?;
                let record = match reader.read_u8()? {
                    ROW_ABSENT => AccountRecord::default(),
                    ROW_PRESENT => {
                        let row_len = reader.read_len("AccountRecord row", usize::MAX)?;
                        let mut row = Reader::new(reader.take(row_len)?);
                        let record = decode_account(&mut row)?;
                        if row.remaining_len() != 0 {
                            return Err(DecodeError::TrailingBytes {
                                num_bytes: row.remaining_len(),
                            }
                            .into());
                        }
                        // The absent mark is the one encoding of a row that was absent.
                        if record == AccountRecord::default() {
                            return Err(BlockUndoDecodeError::AbsentValueMarkedPresent { index });
                        }
                        record
                    }
                    tag => {
                        return Err(DecodeError::UnknownTag {
                            type_name: "undo entry presence",
                            tag,
                        }
                        .into());
                    }
                };
                StateRow::Account(address, record)
            }
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "state table",
                    tag,
                }
                .into());
            }
        };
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
