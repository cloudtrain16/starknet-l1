//! Counters of the authorization proofs the service verified for its node (design §8.5), off
//! the service task.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The proofs verified so far, since the service started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProofCheckCounts {
    /// Those that verified.
    pub num_verified: u64,
    /// Those that did not.
    pub num_rejected: u64,
    /// Time spent verifying them all, in nanoseconds.
    pub verification_nanos: u64,
}

/// The counters behind [`ProofCheckCounts`]: written by the service, read by whoever reports
/// them.
#[derive(Default)]
pub struct ProofCheckStats {
    num_verified: AtomicU64,
    num_rejected: AtomicU64,
    verification_nanos: AtomicU64,
}

impl ProofCheckStats {
    /// A proof was verified in `elapsed`, and `verifies` says whether it holds.
    pub fn record(&self, verifies: bool, elapsed: Duration) {
        let verdicts = if verifies {
            &self.num_verified
        } else {
            &self.num_rejected
        };
        verdicts.fetch_add(1, Ordering::Relaxed);
        // A metric: a time past the counter's range counts as its largest value.
        self.verification_nanos.fetch_add(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// The figures now.
    pub fn snapshot(&self) -> ProofCheckCounts {
        ProofCheckCounts {
            num_verified: self.num_verified.load(Ordering::Relaxed),
            num_rejected: self.num_rejected.load(Ordering::Relaxed),
            verification_nanos: self.verification_nanos.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
#[path = "proof_check_stats_test.rs"]
mod proof_check_stats_test;
