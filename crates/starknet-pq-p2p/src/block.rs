//! Block headers and blocks as relayed (design §6.1, §2.0).

use crate::hash::{Address, BlockHash, Digest, DomainTag, TxHash, ledger_hash};
use crate::seal::Seal;
use crate::units::Target;
use ledger_core::{Decode, DecodeError, Encode, Reader, decode_list, encode_list};

/// Domain tag of the block hash.
pub const BLOCK_HASH_TAG: DomainTag = DomainTag::new("SNPQ/BLOCK/v0");

/// Most transaction IDs one block may list on the wire. A network's gas limit keeps real blocks
/// far below it.
pub const MAX_TXS_PER_BLOCK_WIRE: usize = 16_384;

/// A block header (design §6.1). Its proof of work is a [`Seal`] that commits to its hash and
/// travels beside it. There is no state root: of the state it commits only to what the release
/// phase did with the delayed transfers that were due (`release_commitment`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockHeader {
    pub parent_hash: BlockHash,
    /// Merkle root of the block's ordered transaction IDs ([`crate::merkle::tx_list_root`]).
    pub tx_list_commitment: Digest,
    /// Merkle root of what the block's release phase did with each delayed transfer it
    /// examined, in order ([`crate::release_outcome::release_commitment`]). The body carries
    /// none of it: every node derives the outcomes, and a block whose field is not what the
    /// node's own release phase gives is invalid.
    pub release_commitment: Digest,
    /// Gas of the block's transactions. Every one of them executes, so it is also the paid gas.
    pub gas: u64,
    /// The base price in force for this block, computed from the parent's base price and gas.
    pub base_price: u64,
    /// The account the block reward is minted into (design §6.4).
    pub reward_address: Address,
    /// Seconds since the Unix epoch.
    pub timestamp: u64,
    pub difficulty_target: Target,
}

impl BlockHeader {
    /// Encoded size, in bytes.
    pub const ENCODED_BYTES: usize = 32 + 32 + 32 + 8 + 8 + 32 + 8 + 16;

    /// The block hash: `H(BLOCK_HASH_TAG, encoding)`. It does not cover the seal, so a block is
    /// the same block under any seal.
    pub fn hash(&self) -> BlockHash {
        BlockHash(ledger_hash(BLOCK_HASH_TAG, &[&self.encode()]))
    }
}

impl Encode for BlockHeader {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.parent_hash.encode_to(out);
        self.tx_list_commitment.encode_to(out);
        self.release_commitment.encode_to(out);
        self.gas.encode_to(out);
        self.base_price.encode_to(out);
        self.reward_address.encode_to(out);
        self.timestamp.encode_to(out);
        self.difficulty_target.encode_to(out);
    }
}

impl Decode for BlockHeader {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            parent_hash: BlockHash::decode_from(reader)?,
            tx_list_commitment: Digest::decode_from(reader)?,
            release_commitment: Digest::decode_from(reader)?,
            gas: reader.read_u64()?,
            base_price: reader.read_u64()?,
            reward_address: Address::decode_from(reader)?,
            timestamp: reader.read_u64()?,
            difficulty_target: Target::decode_from(reader)?,
        })
    }
}

/// A header with its proof of work, as header sync carries it (design §3.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SealedHeader {
    pub header: BlockHeader,
    pub seal: Seal,
}

impl SealedHeader {
    /// Largest encoded size, in bytes.
    pub const MAX_ENCODED_BYTES: usize = BlockHeader::ENCODED_BYTES + Seal::MAX_ENCODED_BYTES;

    pub fn hash(&self) -> BlockHash {
        self.header.hash()
    }
}

impl Encode for SealedHeader {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.header.encode_to(out);
        self.seal.encode_to(out);
    }
}

impl Decode for SealedHeader {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            header: BlockHeader::decode_from(reader)?,
            seal: Seal::decode_from(reader)?,
        })
    }
}

/// A block as relayed: its header, its seal and the ordered IDs of its transactions, whose
/// payloads travel separately (design §2.0).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayedBlock {
    pub header: BlockHeader,
    /// Boxed: a seal is larger than the rest of the block's fixed part.
    pub seal: Box<Seal>,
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
        self.seal.encode_to(out);
        encode_list(&self.tx_ids, out);
    }
}

impl Decode for RelayedBlock {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            header: BlockHeader::decode_from(reader)?,
            seal: Box::new(Seal::decode_from(reader)?),
            tx_ids: decode_list(reader, "RelayedBlock.tx_ids", MAX_TXS_PER_BLOCK_WIRE)?,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::bitcoin_job::BitcoinJob;

    /// A header on `parent_hash` with an empty transaction list, no release, base price 1 and
    /// the easiest target; `salt` tells siblings apart, through the reward address.
    pub fn header(parent_hash: BlockHash, salt: u64) -> BlockHeader {
        let mut reward_address = [0u8; 32];
        reward_address[..8].copy_from_slice(&salt.to_le_bytes());
        BlockHeader {
            parent_hash,
            tx_list_commitment: crate::merkle::tx_list_root(&[]),
            release_commitment: crate::release_outcome::release_commitment(&[]),
            gas: 0,
            base_price: 1,
            reward_address: Address::from(reward_address),
            timestamp: 1_700_000_000,
            difficulty_target: Target::EASIEST,
        }
    }

    /// A seal of `header` that meets the easiest target; `extra_nonce` tells seals of one
    /// header apart.
    pub fn seal_with_extra_nonce(header: &BlockHeader, extra_nonce: u64) -> Seal {
        BitcoinJob::new(&header.hash(), extra_nonce)
            .expect("a block hash without the magic")
            .seal(0)
    }

    /// A seal of `header` that meets the easiest target.
    pub fn seal(header: &BlockHeader) -> Seal {
        seal_with_extra_nonce(header, 0)
    }

    /// `header` with [`seal`].
    pub fn sealed(header: BlockHeader) -> SealedHeader {
        SealedHeader {
            header,
            seal: seal(&header),
        }
    }

    /// The block of `header` and `tx_ids` as relayed, with [`seal`].
    pub fn relayed(header: BlockHeader, tx_ids: Vec<TxHash>) -> RelayedBlock {
        RelayedBlock {
            header,
            seal: Box::new(seal(&header)),
            tx_ids,
        }
    }
}

#[cfg(test)]
#[path = "block_test.rs"]
mod tests;
