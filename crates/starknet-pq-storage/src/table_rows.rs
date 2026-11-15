//! The byte encoding of the table rows that are not already a protocol object. A transaction
//! row is the transaction's protocol encoding.

use std::net::IpAddr;

use ledger_core::encoding::{
    Decode, DecodeError, Encode, Reader, decode_list, encode_len, encode_list,
};
use ledger_core::transaction::{Definition, DefinitionError, MAX_DEFINITION_BYTES};
use ledger_core::{AccountRecord, Amount, Nonce};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::{Address, BlockHash, TxHash};
use starknet_pq_p2p::storage::{BlockStatus, BlockUndo, ChainTip, StoredHeader};
use starknet_pq_p2p::units::{Height, Work};

const STATUS_STORED: u8 = 0;
const STATUS_STATE_INVALID: u8 = 1;
const DEFINITION_DEFAULT: u8 = 0;
const DEFINITION_WRITTEN: u8 = 1;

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

/// A `block_undo` row: a `u32` count of overwritten records, each as its address and its
/// length-prefixed `accounts` row, then the list of created addresses.
pub fn encode_block_undo(undo: &BlockUndo) -> Vec<u8> {
    let mut out = Vec::new();
    encode_len(undo.overwritten.len(), &mut out);
    for (address, record) in &undo.overwritten {
        address.encode_to(&mut out);
        let row = encode_account(record);
        encode_len(row.len(), &mut out);
        out.extend_from_slice(&row);
    }
    encode_list(&undo.created, &mut out);
    out
}

pub fn decode_block_undo(reader: &mut Reader<'_>) -> Result<BlockUndo, DecodeError> {
    // The row was written by this process from an applied block: the input bounds the counts.
    let num_overwritten = reader.read_len("overwritten records", usize::MAX)?;
    let mut overwritten = Vec::new();
    for _ in 0..num_overwritten {
        let address = Address::decode_from(reader)?;
        let row_len = reader.read_len("AccountRecord row", usize::MAX)?;
        let mut row = Reader::new(reader.take(row_len)?);
        overwritten.push((address, decode_account(&mut row)?));
    }
    let created = decode_list(reader, "created addresses", usize::MAX)?;
    Ok(BlockUndo {
        overwritten,
        created,
    })
}

/// The key of a `bans` row: the address as text, which keeps IPv4 and IPv6 apart.
pub fn ban_key(ip: IpAddr) -> String {
    ip.to_string()
}

#[cfg(test)]
#[path = "table_rows_test.rs"]
mod tests;
