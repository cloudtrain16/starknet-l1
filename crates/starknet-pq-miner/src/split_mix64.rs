//! SplitMix64 (Steele, Lea and Flood, "Fast splittable pseudorandom number generators", 2014;
//! the constants of Vigna's public-domain `splitmix64.c`): a small generator for choices that
//! must be spread evenly and repeatable from a seed, and need not be unpredictable.

/// A SplitMix64 generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next 64 bits.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number below `bound`, each equally likely: draws that would favour the low numbers are
    /// thrown away.
    ///
    /// # Panics
    ///
    /// If `bound` is zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "nothing is below zero");
        // The largest multiple of `bound` that fits: draws at or above it are the uneven tail.
        let even_range = u64::MAX - u64::MAX % bound;
        loop {
            let draw = self.next_u64();
            if draw < even_range {
                return draw % bound;
            }
        }
    }
}

#[cfg(test)]
#[path = "split_mix64_test.rs"]
mod split_mix64_test;
