//! Which block candidate a miner seals, without I/O or a clock.
//!
//! The miner earns nothing from the protocol, so every candidate on the tip is the same to it:
//! it draws one uniformly at random, and draws again whenever the candidates change and at every
//! job refresh, so that over time each producer's blocks are sealed as often as any other's.
//! After it found a seal it waits: the block is on its way, and sealing a second candidate on
//! the same tip would only make a fork.

use std::collections::HashSet;

use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::{Address, BlockHash};
use starknet_pq_p2p::seal::Seal;
use starknet_pq_p2p::units::PeerId;

use crate::seal_search::SealSearch;
use crate::split_mix64::SplitMix64;

/// A seal the miner found, and the peer whose candidate it is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundSeal {
    pub peer: PeerId,
    pub block_hash: BlockHash,
    pub seal: Seal,
}

/// What one call to [`Sealer::grind`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealerStep {
    pub found: Option<FoundSeal>,
    /// Hashes computed.
    pub num_hashes: u64,
}

/// The miner's choice of a candidate and its search for that candidate's seal.
#[derive(Clone, Debug)]
pub struct Sealer {
    miner_address: Address,
    generator: SplitMix64,
    /// The candidates the miner may seal, one per peer.
    candidates: Vec<(PeerId, BlockHeader)>,
    /// Candidates among `candidates` that are not drawn again: sealed already, or impossible
    /// to seal.
    done: HashSet<BlockHash>,
    job: Option<(PeerId, SealSearch)>,
    jobs_started: u64,
}

impl Sealer {
    /// A sealer for the miner at `miner_address`, whose draws follow from `seed`.
    pub fn new(miner_address: Address, seed: u64) -> Self {
        Self {
            miner_address,
            generator: SplitMix64::new(seed),
            candidates: Vec::new(),
            done: HashSet::new(),
            job: None,
            jobs_started: 0,
        }
    }

    /// The candidates changed to `candidates`: a job starts on one of them, if there is any
    /// the miner has not sealed.
    pub fn set_candidates(&mut self, candidates: Vec<(PeerId, BlockHeader)>) {
        let block_hashes: HashSet<BlockHash> =
            candidates.iter().map(|(_, header)| header.hash()).collect();
        self.done.retain(|done| block_hashes.contains(done));
        self.candidates = candidates;
        self.start_job();
    }

    /// The job refresh: a candidate is drawn again, whether a job was running or not.
    pub fn refresh(&mut self) {
        self.start_job();
    }

    /// The peer and the block of the job, if one is running.
    pub fn job(&self) -> Option<(PeerId, BlockHash)> {
        self.job
            .as_ref()
            .map(|(peer, search)| (*peer, search.header().hash()))
    }

    /// Jobs started so far.
    pub const fn jobs_started(&self) -> u64 {
        self.jobs_started
    }

    /// Tries at most `max_nonces` nonces of the job. A seal ends the job; the next one starts
    /// with new candidates or at the refresh.
    pub fn grind(&mut self, max_nonces: u32) -> SealerStep {
        let Some((peer, search)) = &mut self.job else {
            return SealerStep {
                found: None,
                num_hashes: 0,
            };
        };
        let result = search.grind(max_nonces);
        let found = result.seal.map(|seal| FoundSeal {
            peer: *peer,
            block_hash: search.header().hash(),
            seal,
        });
        if let Some(found) = &found {
            self.done.insert(found.block_hash);
            self.job = None;
        }
        SealerStep {
            found,
            num_hashes: result.num_hashes,
        }
    }

    /// Draws a candidate among those not done and starts its search; no job if none is left.
    fn start_job(&mut self) {
        self.job = None;
        loop {
            let open: Vec<&(PeerId, BlockHeader)> = self
                .candidates
                .iter()
                .filter(|(_, header)| !self.done.contains(&header.hash()))
                .collect();
            if open.is_empty() {
                return;
            }
            let num_open = u64::try_from(open.len()).expect("a count fits in 64 bits");
            let drawn = usize::try_from(self.generator.below(num_open))
                .expect("an index below the count fits in usize");
            let (peer, header) = *open[drawn];
            let search = SealSearch::new(header, self.miner_address);
            if search.is_hopeless() {
                self.done.insert(header.hash());
                continue;
            }
            self.job = Some((peer, search));
            self.jobs_started += 1;
            return;
        }
    }
}

#[cfg(test)]
#[path = "sealer_test.rs"]
mod sealer_test;
