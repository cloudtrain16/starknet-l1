use std::time::Duration;

use crate::prover_metrics::{ProvenRange, ProverMetrics};

#[test]
fn test_ranges_are_counted_and_rendered() {
    let metrics = ProverMetrics::default();
    metrics.range_proven(ProvenRange {
        num_blocks: 3,
        num_txs: 5,
        num_proof_bytes: 173_300,
        proving_time: Duration::from_millis(4_500),
    });
    // An empty range: no proof bytes, and the last proof's size stays.
    metrics.range_proven(ProvenRange {
        num_blocks: 2,
        num_txs: 0,
        num_proof_bytes: 0,
        proving_time: Duration::ZERO,
    });
    metrics.range_abandoned();
    metrics.failure();
    metrics.failure();
    metrics.heights(5, 12);
    metrics.proof_end_off_chain(true);

    let figures = metrics.figures();
    assert_eq!(figures.ranges_proven, 2);
    assert_eq!(figures.blocks_proven, 5);
    assert_eq!(figures.txs_proven, 5);
    assert_eq!(figures.proof_bytes_total, 173_300);
    assert_eq!(figures.last_proof_bytes, 173_300);
    assert_eq!(figures.ranges_abandoned, 1);
    assert_eq!(figures.failures, 2);
    assert!(figures.proof_end_off_chain);
    assert_eq!(figures.proving_time.count(), 2);
    assert_eq!(figures.proving_time.sum_ms(), 4_500);

    let text = metrics.render();
    let samples: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        samples,
        [
            "spq_prover_ranges_proven_total 2",
            "spq_prover_blocks_proven_total 5",
            "spq_prover_txs_proven_total 5",
            "spq_prover_proof_bytes_total 173300",
            "spq_prover_proof_bytes 173300",
            "spq_prover_ranges_abandoned_total 1",
            "spq_prover_failures_total 2",
            "spq_prover_proven_height 5",
            "spq_prover_lag_blocks 7",
            "spq_prover_proof_end_off_chain 1",
            "spq_prover_proving_seconds_bucket{le=\"1\"} 1",
            "spq_prover_proving_seconds_bucket{le=\"2\"} 1",
            "spq_prover_proving_seconds_bucket{le=\"5\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"10\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"30\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"60\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"120\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"300\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"600\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"1200\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"3600\"} 2",
            "spq_prover_proving_seconds_bucket{le=\"+Inf\"} 2",
            "spq_prover_proving_seconds_sum 4.5",
            "spq_prover_proving_seconds_count 2",
        ]
    );
    // Every metric opens with its help and type lines.
    let num_types = text
        .lines()
        .filter(|line| line.starts_with("# TYPE "))
        .count();
    let num_helps = text
        .lines()
        .filter(|line| line.starts_with("# HELP "))
        .count();
    assert_eq!((num_types, num_helps), (11, 11));

    // A prover that proves on workers also says how many are connected.
    assert_eq!(metrics.figures().num_workers, None);
    metrics.workers(5);
    assert_eq!(metrics.figures().num_workers, Some(5));
    let text = metrics.render();
    assert!(
        text.contains("# TYPE spq_prover_workers gauge\nspq_prover_workers 5\n"),
        "{text}"
    );
}
