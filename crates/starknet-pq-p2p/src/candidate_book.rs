//! The block candidates a producer makes per reward address (design §6.8, planned): each a
//! header made from a shared template for one address, kept by block hash for the proof of
//! work that may come back for it. The node does not use it yet: it remembers its candidates
//! as design §6.5 says.

use core::fmt;
use core::num::NonZeroUsize;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use crate::block::BlockHeader;
use crate::hash::{Address, BlockHash};
use crate::producer::SharedTemplate;

/// A block candidate: the header of a shared template for one reward address and one
/// timestamp, with its block hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    block_hash: BlockHash,
    header: BlockHeader,
    template: Arc<SharedTemplate>,
}

impl Candidate {
    /// The candidate of `template` that pays `reward_address` and is stamped `timestamp`, in
    /// seconds since the Unix epoch. Costs one header hash.
    pub fn new(template: Arc<SharedTemplate>, reward_address: Address, timestamp: u64) -> Self {
        let header = template.header(reward_address, timestamp);
        Self {
            block_hash: header.hash(),
            header,
            template,
        }
    }

    /// The hash of `header`.
    pub const fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// The header a proof of work for this candidate seals.
    pub const fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// The address the candidate's block pays.
    pub const fn reward_address(&self) -> Address {
        self.header.reward_address
    }

    /// The shared template the header was made from, which holds the block's transactions.
    pub const fn template(&self) -> &Arc<SharedTemplate> {
        &self.template
    }
}

/// The most candidates a [`CandidateBook`] holds: at least one, since a book that holds none
/// could not keep the candidate it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateCap(NonZeroUsize);

impl CandidateCap {
    /// 1,000 candidates (*policy*): a safety limit no producer should reach.
    pub const DEFAULT: Self = Self(NonZeroUsize::new(1_000).expect("1,000 is not zero"));

    /// A cap of `max_candidates`; an error if it is zero.
    pub const fn new(max_candidates: usize) -> Result<Self, ZeroCandidateCap> {
        match NonZeroUsize::new(max_candidates) {
            Some(max_candidates) => Ok(Self(max_candidates)),
            None => Err(ZeroCandidateCap),
        }
    }

    /// The number of candidates: at least one.
    pub const fn get(self) -> usize {
        self.0.get()
    }
}

/// A cap of zero candidates was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroCandidateCap;

impl fmt::Display for ZeroCandidateCap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the cap on remembered candidates must be at least one")
    }
}

impl std::error::Error for ZeroCandidateCap {}

/// What [`CandidateBook::insert`] did.
#[must_use = "a forgotten candidate means the cap was reached, which the caller reports"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insertion {
    /// The hash of the oldest candidate, which the book forgot to stay within its cap; `None`
    /// if it forgot nothing.
    pub forgotten: Option<BlockHash>,
}

/// The candidates a producer remembers, by block hash, at most a cap of them, with the latest
/// candidate of each reward address.
#[derive(Debug)]
pub struct CandidateBook {
    cap: CandidateCap,
    by_hash: HashMap<BlockHash, Candidate>,
    /// The hashes of `by_hash`, each once, in the order the candidates were first inserted:
    /// oldest first.
    oldest_first: VecDeque<BlockHash>,
    /// Per reward address, the hash of the candidate inserted last for it, while the book
    /// holds that candidate: every value is a key of `by_hash`.
    latest_by_address: HashMap<Address, BlockHash>,
}

impl CandidateBook {
    /// An empty book that holds at most `cap` candidates.
    pub fn new(cap: CandidateCap) -> Self {
        Self {
            cap,
            by_hash: HashMap::new(),
            oldest_first: VecDeque::new(),
            latest_by_address: HashMap::new(),
        }
    }

    /// The most candidates the book holds.
    pub const fn cap(&self) -> CandidateCap {
        self.cap
    }

    /// The number of candidates held: at most the cap.
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Whether the book holds no candidate.
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// Holds `candidate` and makes it the latest of its reward address. A book at its cap first
    /// forgets its oldest candidate, the one inserted before every other it holds, and says so
    /// in the result; if that one was the latest of its address, the address then has none.
    /// A candidate the book holds already keeps its age and forgets nothing.
    pub fn insert(&mut self, candidate: Candidate) -> Insertion {
        let block_hash = candidate.block_hash();
        let reward_address = candidate.reward_address();
        let mut forgotten = None;
        if !self.by_hash.contains_key(&block_hash) {
            if self.by_hash.len() == self.cap.get() {
                forgotten = Some(self.forget_oldest());
            }
            self.by_hash.insert(block_hash, candidate);
            self.oldest_first.push_back(block_hash);
        }
        self.latest_by_address.insert(reward_address, block_hash);
        Insertion { forgotten }
    }

    /// Forgets the oldest candidate of a book that holds one, and returns its hash.
    fn forget_oldest(&mut self) -> BlockHash {
        let oldest_hash = self
            .oldest_first
            .pop_front()
            .expect("a book at its cap holds a candidate, since the cap is at least one");
        let oldest = self
            .by_hash
            .remove(&oldest_hash)
            .expect("every hash in the age order is held");
        if self.latest_by_address.get(&oldest.reward_address()) == Some(&oldest_hash) {
            self.latest_by_address.remove(&oldest.reward_address());
        }
        oldest_hash
    }

    /// The candidate whose block hash is `block_hash`; `None` if the book holds none.
    pub fn get(&self, block_hash: BlockHash) -> Option<&Candidate> {
        self.by_hash.get(&block_hash)
    }

    /// The candidate inserted last for `reward_address`; `None` if none was inserted since the
    /// book was last cleared, or if the book forgot that candidate for its cap.
    pub fn latest_of(&self, reward_address: Address) -> Option<&Candidate> {
        let block_hash = self.latest_by_address.get(&reward_address)?;
        Some(
            self.by_hash
                .get(block_hash)
                .expect("the latest candidate of an address is held"),
        )
    }

    /// Forgets every candidate, as a tip change does.
    pub fn clear(&mut self) {
        self.by_hash.clear();
        self.oldest_first.clear();
        self.latest_by_address.clear();
    }
}

#[cfg(test)]
#[path = "candidate_book_test.rs"]
mod candidate_book_test;
