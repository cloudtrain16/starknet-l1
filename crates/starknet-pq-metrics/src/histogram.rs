//! A histogram of durations in fixed buckets.

/// How many durations fell at or below each of a fixed list of bounds, with their sum: what a
/// monitoring system needs to estimate quantiles and a mean over any period. Durations are
/// whole milliseconds. Counts and the sum saturate instead of wrapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Histogram {
    /// The buckets' inclusive upper bounds in milliseconds, strictly increasing.
    upper_bounds_ms: &'static [u64],
    /// Durations per bucket: `bucket_counts[i]` counts those above bound `i - 1` and at most
    /// bound `i`, and the last entry those above every bound.
    bucket_counts: Vec<u64>,
    sum_ms: u64,
}

impl Histogram {
    /// An empty histogram with the buckets `upper_bounds_ms`: inclusive upper bounds in
    /// milliseconds. A duration above the last bound is counted in a bucket of its own.
    ///
    /// # Panics
    ///
    /// If `upper_bounds_ms` is empty or not strictly increasing.
    pub fn new(upper_bounds_ms: &'static [u64]) -> Self {
        assert!(!upper_bounds_ms.is_empty(), "a histogram has a bound");
        assert!(
            upper_bounds_ms.windows(2).all(|pair| pair[0] < pair[1]),
            "histogram bounds increase strictly"
        );
        Self {
            upper_bounds_ms,
            bucket_counts: vec![0; upper_bounds_ms.len() + 1],
            sum_ms: 0,
        }
    }

    /// Counts a duration of `duration_ms` milliseconds.
    pub fn observe_ms(&mut self, duration_ms: u64) {
        let bucket = self
            .upper_bounds_ms
            .partition_point(|upper_bound_ms| *upper_bound_ms < duration_ms);
        self.bucket_counts[bucket] = self.bucket_counts[bucket].saturating_add(1);
        self.sum_ms = self.sum_ms.saturating_add(duration_ms);
    }

    /// The number of durations counted.
    pub fn count(&self) -> u64 {
        self.bucket_counts
            .iter()
            .fold(0, |count, bucket_count| count.saturating_add(*bucket_count))
    }

    /// The sum of the durations counted, in milliseconds.
    pub const fn sum_ms(&self) -> u64 {
        self.sum_ms
    }

    /// Each bound in milliseconds with the number of durations at or below it, in increasing
    /// order of the bounds. The durations above the last bound are in [`Self::count`] only.
    pub fn cumulative_counts(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.upper_bounds_ms.iter().zip(&self.bucket_counts).scan(
            0u64,
            |cumulative_count, (upper_bound_ms, bucket_count)| {
                *cumulative_count = cumulative_count.saturating_add(*bucket_count);
                Some((*upper_bound_ms, *cumulative_count))
            },
        )
    }
}

#[cfg(test)]
#[path = "histogram_test.rs"]
mod histogram_test;
