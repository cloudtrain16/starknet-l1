//! Block headers and blocks as relayed (design §6.1, §2.0).

use crate::hash::{Address, BlockHash, Digest, DomainTag, TxHash, ledger_hash};
use crate::units::Target;
use ledger_core::{Decode, DecodeError, Encode, Reader, decode_list, encode_list};

/// Domain tag of the block hash.
pub const BLOCK_HASH_TAG: DomainTag = DomainTag::new("SNPQ/BLOCK/v0");

/// Most transaction IDs one block may list on the wire. A network's gas limit keeps real blocks
/// far below it.
pub const MAX_TXS_PER_BLOCK_WIRE: usize = 16_384;

/// A block header (design §6.1). Proof of work is over its encoding. It says nothing about the
/// state: there is no state root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockHeader {
    pub parent_hash: BlockHash,
    /// Merkle root of the block's ordered transaction IDs ([`crate::merkle::tx_list_root`]).
    pub tx_list_commitment: Digest,
    /// Gas of the block's transactions. Every one of them executes, so it is also the paid gas.
    pub gas: u64,
    /// The base price in force for this block, computed from the parent's base price and gas.
    pub base_price: u64,
    /// The account the block reward is minted into (design §6.4).
    pub reward_address: Address,
    /// Seconds since the Unix epoch.
    pub timestamp: u64,
    pub difficulty_target: Target,
    pub nonce: u64,
}

impl BlockHeader {
    /// Encoded size, in bytes.
    pub const ENCODED_BYTES: usize = 32 + 32 + 8 + 8 + 32 + 8 + 16 + 8;

    /// The block hash: `H(BLOCK_HASH_TAG, encoding)`.
    pub fn hash(&self) -> BlockHash {
        BlockHash(ledger_hash(BLOCK_HASH_TAG, &[&self.encode()]))
    }
}

impl Encode for BlockHeader {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.parent_hash.encode_to(out);
        self.tx_list_commitment.encode_to(out);
        self.gas.encode_to(out);
        self.base_price.encode_to(out);
        self.reward_address.encode_to(out);
        self.timestamp.encode_to(out);
        self.difficulty_target.encode_to(out);
        self.nonce.encode_to(out);
    }
}

impl Decode for BlockHeader {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            parent_hash: BlockHash::decode_from(reader)?,
            tx_list_commitment: Digest::decode_from(reader)?,
            gas: reader.read_u64()?,
            base_price: reader.read_u64()?,
            reward_address: Address::decode_from(reader)?,
            timestamp: reader.read_u64()?,
            difficulty_target: Target::decode_from(reader)?,
            nonce: reader.read_u64()?,
        })
    }
}

/// A block as relayed: its header and the ordered IDs of its transactions, whose payloads
/// travel separately (design §2.0).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayedBlock {
    pub header: BlockHeader,
    pub tx_ids: Vec<TxHash>,
}

impl RelayedBlock {
    pub fn hash(&self) -> BlockHash {
        self.header.hash()
    }
}

impl Encode for RelayedBlock {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.header.encode_to(out);
        encode_list(&self.tx_ids, out);
    }
}

impl Decode for RelayedBlock {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            header: BlockHeader::decode_from(reader)?,
            tx_ids: decode_list(reader, "RelayedBlock.tx_ids", MAX_TXS_PER_BLOCK_WIRE)?,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A header on `parent_hash` with an empty transaction list, base price 1 and the easiest
    /// target; `nonce` tells siblings apart.
    pub fn header(parent_hash: BlockHash, nonce: u64) -> BlockHeader {
        BlockHeader {
            parent_hash,
            tx_list_commitment: crate::merkle::tx_list_root(&[]),
            gas: 0,
            base_price: 1,
            reward_address: Address::default(),
            timestamp: 1_700_000_000,
            difficulty_target: Target::EASIEST,
            nonce,
        }
    }
}

#[cfg(test)]
#[path = "block_test.rs"]
mod tests;
