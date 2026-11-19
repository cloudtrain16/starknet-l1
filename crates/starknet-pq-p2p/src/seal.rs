//! The seal of a merge-mined block: the proof that a Bitcoin-format block header carrying enough
//! SHA-256d work commits to one StarknetPQ block and to the miner that sealed it.
//!
//! The format is Bitcoin merged mining as Namecoin defined it (AuxPoW, `CAuxPow::check` in
//! namecoin-core's `src/auxpow.cpp`), so that existing pool software can produce a seal: the
//! parent block's coinbase transaction carries, in its input script, the root of a Merkle tree
//! of the blocks the miner works on, and each chain's leaf sits in a slot fixed by the chain's
//! ID. Byte orders and the slot formula are Namecoin's. Three things are stricter here: the
//! magic bytes are required, the coinbase transaction is parsed in full, and it must be longer
//! than a Merkle node.
//!
//! Nothing about the Bitcoin block is checked beyond that: not its previous block, its
//! timestamp, its own target or its other transactions. The header is a container for work.

use core::fmt;

use ledger_core::{BoundedBytes, BoundedVec, Decode, DecodeError, Encode, Reader};
use sha2::{Digest as _, Sha256};

use crate::hash::{Address, BlockHash, Digest, DomainTag, ledger_hash};
use crate::units::Target;

/// Domain tag of the commitment a seal's work covers.
pub const SEAL_COMMITMENT_TAG: DomainTag = DomainTag::new("SNPQ/SEAL/v0");

/// The bytes that announce the aux Merkle root in a coinbase input script (Namecoin's
/// `pchMergedMiningHeader`).
pub const MERGED_MINING_MAGIC: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];

/// Size of a Bitcoin block header, in bytes.
pub const BITCOIN_HEADER_BYTES: usize = 80;

/// Most bytes of a seal's coinbase transaction. A coinbase that pays many outputs can be a few
/// kilobytes; a miner whose coinbase is larger cannot seal a block.
pub const MAX_COINBASE_TX_BYTES: usize = 16_384;

/// Most hashes on the path from the coinbase transaction to the Bitcoin header's Merkle root.
/// A Bitcoin block holds fewer than 2^15 transactions.
pub const MAX_COINBASE_BRANCH_LEN: usize = 32;

/// Most hashes on the path from a chain's leaf to the aux Merkle root (Namecoin's limit).
pub const MAX_AUX_BRANCH_LEN: usize = 30;

/// Offset of the Merkle root in a Bitcoin block header: after the version and the previous
/// block hash.
pub(crate) const MERKLE_ROOT_OFFSET: usize = 4 + 32;

/// A Merkle node is two hashes. A transaction of this size could be passed off as one.
const MERKLE_NODE_BYTES: usize = 64;

/// Bytes after the magic in the coinbase input script: the aux root, the tree size, the slot
/// nonce.
const COMMITMENT_BYTES: usize = 32 + 4 + 4;

/// A SHA-256d hash in the byte order SHA-256 outputs it, which is the order Bitcoin hashes and
/// stores it in. Block explorers print the reverse.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Sha256dHash(pub [u8; 32]);

impl Sha256dHash {
    /// `SHA-256(SHA-256(bytes))`.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(Sha256::digest(bytes)).into())
    }

    /// The hash of a Merkle node whose children are `left` and `right`.
    fn of_node(left: &Self, right: &Self) -> Self {
        let mut node = [0u8; MERKLE_NODE_BYTES];
        node[..32].copy_from_slice(&left.0);
        node[32..].copy_from_slice(&right.0);
        Self::of(&node)
    }

    /// The bytes in the reverse order: the hash as a big-endian number, as Bitcoin compares it
    /// against a target and as the coinbase carries the aux root.
    fn reversed(&self) -> [u8; 32] {
        let mut bytes = self.0;
        bytes.reverse();
        bytes
    }
}

impl fmt::Debug for Sha256dHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Sha256dHash({})", Digest(self.0))
    }
}

impl Encode for Sha256dHash {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Sha256dHash {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.take_array().map(Self)
    }
}

/// The ID that fixes a chain's slot in a miner's aux Merkle tree. Each merge-mined chain has
/// its own, so that one coinbase can commit to a block of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainId(pub u32);

/// Why a coinbase transaction was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinbaseError {
    /// No longer than a Merkle node, so it could be an inner node of the transaction tree.
    NotLongerThanAMerkleNode,
    /// The bytes end before the transaction does.
    Truncated,
    /// Bytes follow the transaction.
    TrailingBytes,
    /// A length is not in its shortest encoding.
    NonCanonicalLength,
    /// Not exactly one input. A transaction serialized with its witness reads as none.
    NotOneInput,
    /// The input spends an output, so the transaction is not a coinbase.
    PreviousOutputNotNull,
}

/// Why a seal was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The Bitcoin header's hash is above the target.
    WorkNotMet,
    /// The coinbase transaction is not a well-formed coinbase.
    Coinbase(CoinbaseError),
    /// The coinbase transaction does not hash up its branch, at index 0, to the Bitcoin
    /// header's Merkle root.
    CoinbaseNotInHeader,
    /// The coinbase input script has no merged-mining magic.
    NoMagic,
    /// The coinbase input script has the magic more than once, so it could commit twice.
    RepeatedMagic,
    /// The coinbase input script ends before the aux root, tree size and slot nonce do.
    CommitmentTruncated,
    /// The tree size in the coinbase is not two to the power of the aux branch's length.
    TreeSizeMismatch,
    /// The commitment does not hash up the aux branch, at this chain's slot, to the aux root in
    /// the coinbase: the seal is for another block, another miner address or another chain.
    WrongAuxRoot,
}

impl fmt::Display for SealError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

impl std::error::Error for SealError {}

impl From<CoinbaseError> for SealError {
    fn from(error: CoinbaseError) -> Self {
        Self::Coinbase(error)
    }
}

/// The proof of work of one block (see the module documentation).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Seal {
    /// The miner that sealed the block. The work covers it, so it cannot be replaced; the
    /// protocol pays it nothing.
    pub miner_address: Address,
    /// The Bitcoin-format block header the work was done on.
    pub bitcoin_header: [u8; BITCOIN_HEADER_BYTES],
    /// The Bitcoin block's coinbase transaction, serialized without its witness: the bytes its
    /// transaction ID hashes.
    pub coinbase_tx: BoundedBytes<MAX_COINBASE_TX_BYTES>,
    /// The sibling hashes from the coinbase transaction, the first leaf, up to the Bitcoin
    /// header's Merkle root.
    pub coinbase_branch: BoundedVec<Sha256dHash, MAX_COINBASE_BRANCH_LEN>,
    /// The sibling hashes from this chain's slot up to the aux Merkle root. Empty when the
    /// miner commits to this chain alone.
    pub aux_branch: BoundedVec<Sha256dHash, MAX_AUX_BRANCH_LEN>,
}

impl Seal {
    /// Largest encoded size, in bytes: the address, the header, and each of the three
    /// variable parts at its cap behind its 4-byte length.
    pub const MAX_ENCODED_BYTES: usize = 32
        + BITCOIN_HEADER_BYTES
        + 4
        + MAX_COINBASE_TX_BYTES
        + 4
        + MAX_COINBASE_BRANCH_LEN * 32
        + 4
        + MAX_AUX_BRANCH_LEN * 32;

    /// What a miner at `miner_address` commits to when it seals the block `block_hash`:
    /// `H(SEAL_COMMITMENT_TAG, block_hash || miner_address)`.
    pub fn commitment(block_hash: &BlockHash, miner_address: &Address) -> Digest {
        ledger_hash(
            SEAL_COMMITMENT_TAG,
            &[block_hash.as_bytes(), &miner_address.encode()],
        )
    }

    /// The hash of the Bitcoin header as a big-endian number, the way Bitcoin compares it
    /// against a target: what [`Target::is_met_by`] is given.
    pub fn pow_digest(&self) -> Digest {
        Self::pow_digest_of(&self.bitcoin_header)
    }

    /// [`Self::pow_digest`] of a seal whose Bitcoin header is `bitcoin_header`.
    pub fn pow_digest_of(bitcoin_header: &[u8; BITCOIN_HEADER_BYTES]) -> Digest {
        Digest(Sha256dHash::of(bitcoin_header).reversed())
    }

    /// Checks that this seal is `target`'s worth of work on the block `block_hash`, for the
    /// chain `chain_id`.
    ///
    /// # Errors
    ///
    /// The first check that fails, in the order work, coinbase, inclusion, commitment.
    pub fn check(
        &self,
        block_hash: &BlockHash,
        chain_id: ChainId,
        target: Target,
    ) -> Result<(), SealError> {
        if !target.is_met_by(&self.pow_digest()) {
            return Err(SealError::WorkNotMet);
        }
        let commitment = Self::commitment(block_hash, &self.miner_address);
        self.check_commits_to(&Sha256dHash(commitment.0), chain_id)
    }

    /// Checks that the Bitcoin header commits, through its coinbase transaction, to `leaf` in
    /// the slot of `chain_id`, and to nothing else in that slot.
    fn check_commits_to(&self, leaf: &Sha256dHash, chain_id: ChainId) -> Result<(), SealError> {
        let input_script = coinbase_input_script(self.coinbase_tx.as_slice())?;

        let coinbase_txid = Sha256dHash::of(self.coinbase_tx.as_slice());
        let merkle_root =
            merkle_root_from_branch(&coinbase_txid, self.coinbase_branch.as_slice(), 0);
        let header_merkle_root = &self.bitcoin_header[MERKLE_ROOT_OFFSET..MERKLE_ROOT_OFFSET + 32];
        if merkle_root.0 != header_merkle_root {
            return Err(SealError::CoinbaseNotInHeader);
        }

        let magic_offset = find(input_script, &MERGED_MINING_MAGIC).ok_or(SealError::NoMagic)?;
        let after_magic_start = &input_script[magic_offset + 1..];
        if find(after_magic_start, &MERGED_MINING_MAGIC).is_some() {
            return Err(SealError::RepeatedMagic);
        }
        let mut commitment = Reader::new(&input_script[magic_offset + MERGED_MINING_MAGIC.len()..]);
        if commitment.remaining_len() < COMMITMENT_BYTES {
            return Err(SealError::CommitmentTruncated);
        }
        let truncated = |_: DecodeError| SealError::CommitmentTruncated;
        let aux_root_reversed: [u8; 32] = commitment.take_array().map_err(truncated)?;
        let tree_size = commitment.read_u32().map_err(truncated)?;
        let slot_nonce = commitment.read_u32().map_err(truncated)?;

        // At most MAX_AUX_BRANCH_LEN = 30, so the shift does not overflow.
        let tree_height = self.aux_branch.len();
        if tree_size != 1u32 << tree_height {
            return Err(SealError::TreeSizeMismatch);
        }
        let slot = expected_slot(slot_nonce, chain_id, tree_height);
        let aux_root = merkle_root_from_branch(leaf, self.aux_branch.as_slice(), slot);
        if aux_root.reversed() != aux_root_reversed {
            return Err(SealError::WrongAuxRoot);
        }
        Ok(())
    }
}

impl Encode for Seal {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.miner_address.encode_to(out);
        out.extend_from_slice(&self.bitcoin_header);
        self.coinbase_tx.encode_to(out);
        self.coinbase_branch.encode_to(out);
        self.aux_branch.encode_to(out);
    }
}

impl Decode for Seal {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            miner_address: Address::decode_from(reader)?,
            bitcoin_header: reader.take_array()?,
            coinbase_tx: BoundedBytes::decode_named(reader, "Seal.coinbase_tx")?,
            coinbase_branch: BoundedVec::decode_named(reader, "Seal.coinbase_branch")?,
            aux_branch: BoundedVec::decode_named(reader, "Seal.aux_branch")?,
        })
    }
}

/// The slot of the chain `chain_id` in an aux Merkle tree of height `tree_height` whose miner
/// chose `slot_nonce`: Namecoin's `CAuxPow::getExpectedIndex`. Fixing the slot keeps a miner
/// from committing to two blocks of one chain in one tree.
///
/// `tree_height` is at most [`MAX_AUX_BRANCH_LEN`].
pub fn expected_slot(slot_nonce: u32, chain_id: ChainId, tree_height: usize) -> u32 {
    const MULTIPLIER: u32 = 1_103_515_245;
    const INCREMENT: u32 = 12_345;
    let mut slot = slot_nonce;
    slot = slot.wrapping_mul(MULTIPLIER).wrapping_add(INCREMENT);
    slot = slot.wrapping_add(chain_id.0);
    slot = slot.wrapping_mul(MULTIPLIER).wrapping_add(INCREMENT);
    slot % (1u32 << tree_height)
}

/// The root of the Merkle tree in which `leaf` is leaf number `leaf_index` and `branch` holds
/// its sibling hashes from the leaves up: Namecoin's `CAuxPow::CheckMerkleBranch`.
pub fn merkle_root_from_branch(
    leaf: &Sha256dHash,
    branch: &[Sha256dHash],
    leaf_index: u32,
) -> Sha256dHash {
    let mut node = *leaf;
    let mut node_index = leaf_index;
    for sibling in branch {
        node = if node_index & 1 == 1 {
            Sha256dHash::of_node(sibling, &node)
        } else {
            Sha256dHash::of_node(&node, sibling)
        };
        node_index >>= 1;
    }
    node
}

/// The input script of the coinbase transaction `coinbase_tx`, after checking that the bytes
/// are exactly one transaction, in Bitcoin's serialization without witness, with a single input
/// that spends nothing.
///
/// # Errors
///
/// A [`CoinbaseError`] when they are not.
pub fn coinbase_input_script(coinbase_tx: &[u8]) -> Result<&[u8], CoinbaseError> {
    const NULL_OUTPUT_INDEX: u32 = u32::MAX;
    if coinbase_tx.len() <= MERKLE_NODE_BYTES {
        return Err(CoinbaseError::NotLongerThanAMerkleNode);
    }
    let truncated = |_: DecodeError| CoinbaseError::Truncated;
    let mut reader = Reader::new(coinbase_tx);

    let _version = reader.read_u32().map_err(truncated)?;
    if read_compact_size(&mut reader)? != 1 {
        return Err(CoinbaseError::NotOneInput);
    }
    let previous_tx: [u8; 32] = reader.take_array().map_err(truncated)?;
    let previous_output_index = reader.read_u32().map_err(truncated)?;
    if previous_tx != [0u8; 32] || previous_output_index != NULL_OUTPUT_INDEX {
        return Err(CoinbaseError::PreviousOutputNotNull);
    }
    let input_script = take_script(&mut reader)?;
    let _sequence = reader.read_u32().map_err(truncated)?;

    let num_outputs = read_compact_size(&mut reader)?;
    for _ in 0..num_outputs {
        let _value = reader.read_u64().map_err(truncated)?;
        take_script(&mut reader)?;
    }
    let _lock_time = reader.read_u32().map_err(truncated)?;
    if reader.remaining_len() != 0 {
        return Err(CoinbaseError::TrailingBytes);
    }
    Ok(input_script)
}

/// Reads a script: its length, then that many bytes.
fn take_script<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], CoinbaseError> {
    let len = read_compact_size(reader)?;
    let len = usize::try_from(len).map_err(|_| CoinbaseError::Truncated)?;
    reader.take(len).map_err(|_| CoinbaseError::Truncated)
}

/// Reads one of Bitcoin's variable-length integers (`CompactSize`), refusing an encoding longer
/// than the value needs, as Bitcoin does.
fn read_compact_size(reader: &mut Reader<'_>) -> Result<u64, CoinbaseError> {
    let truncated = |_: DecodeError| CoinbaseError::Truncated;
    let (value, least_for_width) = match reader.read_u8().map_err(truncated)? {
        0xfd => (u64::from(reader.read_u16().map_err(truncated)?), 0xfd),
        0xfe => (u64::from(reader.read_u32().map_err(truncated)?), 0x1_0000),
        0xff => (reader.read_u64().map_err(truncated)?, 0x1_0000_0000),
        short => (u64::from(short), 0),
    };
    if value < least_for_width {
        return Err(CoinbaseError::NonCanonicalLength);
    }
    Ok(value)
}

/// The offset of the first occurrence of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
#[path = "seal_test.rs"]
mod seal_test;
