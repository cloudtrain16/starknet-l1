//! A simulated Bitcoin mining job: the smallest Bitcoin-format block header and coinbase
//! transaction that commit to one StarknetPQ block, and the search for a header nonce whose
//! SHA-256d hash meets a target. It builds what [`Seal::check`] accepts, without a Bitcoin node:
//! the header's previous block, time and target are zero and its only transaction is the
//! coinbase.
//!
//! The job commits to its block alone, in an aux Merkle tree of one leaf. Such a tree has a
//! single slot, so the seal does not depend on the chain ID; only a miner that works on several
//! chains at once places each in its own slot.

use core::fmt;

use ledger_core::{BoundedBytes, BoundedVec};

use crate::hash::{Address, BlockHash};
use crate::seal::{
    BITCOIN_HEADER_BYTES, MAX_COINBASE_TX_BYTES, MERGED_MINING_MAGIC, MERKLE_ROOT_OFFSET, Seal,
    Sha256dHash,
};
use crate::units::Target;

/// Offset of the nonce in a Bitcoin block header: its last four bytes.
const NONCE_OFFSET: usize = BITCOIN_HEADER_BYTES - 4;

/// The bytes a Bitcoin coinbase input script starts with: a push of the block height, here 0.
const HEIGHT_PUSH: [u8; 4] = [0x03, 0x00, 0x00, 0x00];

/// Why no job exists for a block, a miner address and an extra nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitcoinJobError {
    /// The commitment itself contains the merged-mining magic, so the coinbase would carry it
    /// twice whatever the extra nonce. About one commitment in 2^27; the block can be sealed
    /// once its hash changes, or by a miner at another address.
    MagicInCommitment,
    /// The extra nonce contains the merged-mining magic. Another extra nonce works.
    MagicInExtraNonce,
}

impl fmt::Display for BitcoinJobError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

impl std::error::Error for BitcoinJobError {}

/// What one call to [`BitcoinJob::grind`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrindResult {
    /// The seal with the first nonce tried whose hash meets the target, if any did.
    pub seal: Option<Seal>,
    /// Hashes computed: up to and including the hit, or the whole range.
    pub num_hashes: u64,
}

/// A Bitcoin-format header and coinbase transaction that commit to one block for one miner
/// (see the module documentation). The header's nonce is the search variable; a job whose
/// 2^32 nonces are spent is followed by the job of the next extra nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinJob {
    miner_address: Address,
    coinbase_tx: BoundedBytes<MAX_COINBASE_TX_BYTES>,
    /// The header with a zero nonce.
    bitcoin_header: [u8; BITCOIN_HEADER_BYTES],
}

impl BitcoinJob {
    /// The job of a miner at `miner_address` that seals the block `block_hash`. `extra_nonce`
    /// goes into the coinbase, so each value gives another Merkle root and 2^32 more headers.
    ///
    /// # Errors
    ///
    /// A [`BitcoinJobError`] when the coinbase would carry the merged-mining magic twice.
    pub fn new(
        block_hash: &BlockHash,
        miner_address: Address,
        extra_nonce: u64,
    ) -> Result<Self, BitcoinJobError> {
        // One leaf: the aux root is the commitment itself, carried reversed like any aux root.
        let mut aux_root_reversed = Seal::commitment(block_hash, &miner_address).0;
        aux_root_reversed.reverse();
        let extra_nonce_bytes = extra_nonce.to_le_bytes();
        if contains_magic(&aux_root_reversed) {
            return Err(BitcoinJobError::MagicInCommitment);
        }
        if contains_magic(&extra_nonce_bytes) {
            return Err(BitcoinJobError::MagicInExtraNonce);
        }

        let mut input_script = Vec::with_capacity(56);
        input_script.extend_from_slice(&HEIGHT_PUSH);
        input_script.extend_from_slice(&MERGED_MINING_MAGIC);
        input_script.extend_from_slice(&aux_root_reversed);
        // The tree size, 1, and the slot nonce, 0. Neither they nor the height push hold a
        // byte of the magic, so it cannot straddle two of the script's parts.
        input_script.extend_from_slice(&1u32.to_le_bytes());
        input_script.extend_from_slice(&0u32.to_le_bytes());
        input_script.extend_from_slice(&extra_nonce_bytes);

        let mut coinbase_tx = Vec::with_capacity(128);
        coinbase_tx.extend_from_slice(&1u32.to_le_bytes());
        coinbase_tx.push(1);
        coinbase_tx.extend_from_slice(&[0u8; 32]);
        coinbase_tx.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase_tx.push(u8::try_from(input_script.len()).expect("the script is 56 bytes"));
        coinbase_tx.extend_from_slice(&input_script);
        coinbase_tx.extend_from_slice(&u32::MAX.to_le_bytes());
        // One output of no value to an unspendable script (OP_RETURN).
        coinbase_tx.push(1);
        coinbase_tx.extend_from_slice(&0u64.to_le_bytes());
        coinbase_tx.push(1);
        coinbase_tx.push(0x6a);
        coinbase_tx.extend_from_slice(&0u32.to_le_bytes());

        let mut bitcoin_header = [0u8; BITCOIN_HEADER_BYTES];
        bitcoin_header[..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
        // The coinbase is the only transaction, so its ID is the Merkle root.
        bitcoin_header[MERKLE_ROOT_OFFSET..MERKLE_ROOT_OFFSET + 32]
            .copy_from_slice(&Sha256dHash::of(&coinbase_tx).0);

        Ok(Self {
            miner_address,
            coinbase_tx: BoundedBytes::new(coinbase_tx).expect("the coinbase is far below the cap"),
            bitcoin_header,
        })
    }

    /// The seal whose Bitcoin header has the nonce `nonce`. It commits to the job's block
    /// whatever the nonce; whether it carries enough work is [`Seal::check`]'s to say.
    pub fn seal(&self, nonce: u32) -> Seal {
        Seal {
            miner_address: self.miner_address,
            bitcoin_header: self.header_with_nonce(nonce),
            coinbase_tx: self.coinbase_tx.clone(),
            coinbase_branch: BoundedVec::default(),
            aux_branch: BoundedVec::default(),
        }
    }

    /// Tries `max_nonces` nonces from `first_nonce` on (wrapping) and stops at the first whose
    /// header hash meets `target`.
    pub fn grind(&self, target: Target, first_nonce: u32, max_nonces: u32) -> GrindResult {
        let mut bitcoin_header = self.bitcoin_header;
        for offset in 0..max_nonces {
            let nonce = first_nonce.wrapping_add(offset);
            bitcoin_header[NONCE_OFFSET..].copy_from_slice(&nonce.to_le_bytes());
            if target.is_met_by(&Seal::pow_digest_of(&bitcoin_header)) {
                return GrindResult {
                    seal: Some(self.seal(nonce)),
                    num_hashes: u64::from(offset) + 1,
                };
            }
        }
        GrindResult {
            seal: None,
            num_hashes: u64::from(max_nonces),
        }
    }

    fn header_with_nonce(&self, nonce: u32) -> [u8; BITCOIN_HEADER_BYTES] {
        let mut bitcoin_header = self.bitcoin_header;
        bitcoin_header[NONCE_OFFSET..].copy_from_slice(&nonce.to_le_bytes());
        bitcoin_header
    }
}

fn contains_magic(bytes: &[u8]) -> bool {
    bytes
        .windows(MERGED_MINING_MAGIC.len())
        .any(|window| window == MERGED_MINING_MAGIC)
}

#[cfg(test)]
#[path = "bitcoin_job_test.rs"]
mod bitcoin_job_test;
