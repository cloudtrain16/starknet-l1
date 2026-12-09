use std::time::Duration;

use super::{ProofCheckCounts, ProofCheckStats};

#[test]
fn each_verdict_is_counted_apart_and_the_time_of_both_is_summed() {
    let stats = ProofCheckStats::default();
    assert_eq!(stats.snapshot(), ProofCheckCounts::default());
    stats.record(true, Duration::from_millis(40));
    stats.record(true, Duration::from_millis(60));
    stats.record(false, Duration::from_nanos(7));
    assert_eq!(
        stats.snapshot(),
        ProofCheckCounts {
            num_verified: 2,
            num_rejected: 1,
            verification_nanos: 100_000_007,
        }
    );
}
