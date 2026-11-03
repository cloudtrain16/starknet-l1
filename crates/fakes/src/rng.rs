//! A deterministic byte stream for fake data: block `i`, counting from 0, is
//! `H("SNPQ/TESTKIT-RNG/v0", seed.to_le_bytes() || i.to_le_bytes())`, with the seed and the block
//! index each as 8 little-endian bytes. The stream is the blocks back to back.
//!
//! Not for secrets. It exists so fakes need no RNG dependency and reproduce exactly from a seed.

use ledger_core::{DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher};

const FAKE_RNG_TAG: DomainTag = DomainTag::new("SNPQ/TESTKIT-RNG/v0");

/// Deterministic pseudo-random bytes for fake data.
#[derive(Clone, Debug)]
pub struct FakeRng {
    seed: u64,
    block_index: u64,
    block: [u8; DIGEST_LEN],
    block_offset: usize,
}

impl FakeRng {
    /// A stream determined entirely by `seed`.
    pub fn from_seed(seed: u64) -> Self {
        Self {
            seed,
            block_index: 0,
            block: [0; DIGEST_LEN],
            block_offset: DIGEST_LEN,
        }
    }

    /// The next `num_bytes` bytes of the stream.
    pub fn bytes(&mut self, num_bytes: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(num_bytes);
        while out.len() < num_bytes {
            if self.block_offset == DIGEST_LEN {
                self.refill();
            }
            let take = (num_bytes - out.len()).min(DIGEST_LEN - self.block_offset);
            out.extend_from_slice(&self.block[self.block_offset..self.block_offset + take]);
            self.block_offset += take;
        }
        out
    }

    /// The next 32 bytes as a digest.
    pub fn digest(&mut self) -> Digest {
        Digest(
            self.bytes(DIGEST_LEN)
                .try_into()
                .expect("bytes(DIGEST_LEN) returns DIGEST_LEN bytes"),
        )
    }

    /// The next 8 bytes as a little-endian `u64`.
    pub fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes(8).try_into().expect("bytes(8) returns 8 bytes"))
    }

    /// A value in `0..bound`, as `next_u64() % bound`. The modulo bias is negligible for bounds far
    /// below `u64::MAX`, such as the generator's (at most 10,000). It grows with `bound`: above
    /// `2^63`, every value below `2^64 - bound` is twice as likely as the rest.
    ///
    /// # Panics
    ///
    /// If `bound` is zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "FakeRng::below needs a positive bound");
        self.next_u64() % bound
    }

    fn refill(&mut self) {
        let mut preimage = [0u8; 16];
        preimage[..8].copy_from_slice(&self.seed.to_le_bytes());
        preimage[8..].copy_from_slice(&self.block_index.to_le_bytes());
        self.block = LedgerHasher::hash(FAKE_RNG_TAG, &preimage).0;
        self.block_index += 1;
        self.block_offset = 0;
    }
}

#[cfg(test)]
#[path = "rng_test.rs"]
mod rng_test;
