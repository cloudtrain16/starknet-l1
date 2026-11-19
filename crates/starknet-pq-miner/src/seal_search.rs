//! The search for a seal of one block candidate: simulated Bitcoin mining jobs for the
//! candidate's header, one extra nonce after the other, each ground through its 2^32 header
//! nonces. The search is memoryless, so one abandoned for another candidate loses nothing.

use starknet_pq_p2p::bitcoin_job::{BitcoinJob, BitcoinJobError};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::seal::Seal;

/// Nonces of one Bitcoin header: the nonce is 32 bits.
const NONCES_PER_JOB: u64 = 1 << 32;

/// What one call to [`SealSearch::grind`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrindResult {
    /// The first seal tried that meets the header's target, if any did.
    pub seal: Option<Seal>,
    /// Hashes computed: up to and including the hit, or all that were tried.
    pub num_hashes: u64,
}

/// The search for a seal of one header by one miner.
#[derive(Clone, Debug)]
pub struct SealSearch {
    header: BlockHeader,
    miner_address: Address,
    /// `None` when no job can commit to this header (see
    /// [`BitcoinJobError::MagicInCommitment`]).
    job: Option<BitcoinJob>,
    extra_nonce: u64,
    /// Header nonces of `job` tried so far, from nonce 0 up.
    nonces_tried_in_job: u64,
}

impl SealSearch {
    /// The search for a seal of `header` that names `miner_address`.
    pub fn new(header: BlockHeader, miner_address: Address) -> Self {
        let (job, extra_nonce) = job_from_extra_nonce(&header, miner_address, 0);
        Self {
            header,
            miner_address,
            job,
            extra_nonce,
            nonces_tried_in_job: 0,
        }
    }

    /// The header the search seals.
    pub const fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Whether no seal by this miner exists for this header: about one header in 2^27.
    pub const fn is_hopeless(&self) -> bool {
        self.job.is_none()
    }

    /// Tries the next nonces, at most `max_nonces` and at most to the end of the current job,
    /// and stops at the first whose seal meets the header's target.
    pub fn grind(&mut self, max_nonces: u32) -> GrindResult {
        let Some(job) = &self.job else {
            return GrindResult {
                seal: None,
                num_hashes: 0,
            };
        };
        let nonces_left_in_job = NONCES_PER_JOB - self.nonces_tried_in_job;
        let num_nonces =
            u32::try_from(nonces_left_in_job.min(u64::from(max_nonces))).unwrap_or(max_nonces);
        let first_nonce = u32::try_from(self.nonces_tried_in_job)
            .expect("fewer than 2^32 nonces of the job were tried");
        let result = job.grind(self.header.difficulty_target, first_nonce, num_nonces);
        self.nonces_tried_in_job += result.num_hashes;
        if self.nonces_tried_in_job == NONCES_PER_JOB {
            (self.job, self.extra_nonce) = job_from_extra_nonce(
                &self.header,
                self.miner_address,
                self.extra_nonce.wrapping_add(1),
            );
            self.nonces_tried_in_job = 0;
        }
        GrindResult {
            seal: result.seal,
            num_hashes: result.num_hashes,
        }
    }
}

/// The job of `miner_address` for `header` with the first usable extra nonce from `extra_nonce`
/// on, and that extra nonce; no job when the header cannot be committed to.
fn job_from_extra_nonce(
    header: &BlockHeader,
    miner_address: Address,
    extra_nonce: u64,
) -> (Option<BitcoinJob>, u64) {
    let block_hash = header.hash();
    let mut extra_nonce = extra_nonce;
    loop {
        match BitcoinJob::new(&block_hash, miner_address, extra_nonce) {
            Ok(job) => return (Some(job), extra_nonce),
            Err(BitcoinJobError::MagicInExtraNonce) => extra_nonce = extra_nonce.wrapping_add(1),
            Err(BitcoinJobError::MagicInCommitment) => return (None, extra_nonce),
        }
    }
}

#[cfg(test)]
#[path = "seal_search_test.rs"]
mod seal_search_test;
