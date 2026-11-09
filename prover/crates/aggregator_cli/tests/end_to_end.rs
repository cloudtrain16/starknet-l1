//! The demo end to end, with real batch proofs: two transactions signed with SLH-BLAKE2s-128s, in
//! two batches whose circuit verifies every signature.

use aggregator::BatchSeq;
use aggregator_cli::{DemoConfig, run_demo};

#[test]
fn test_demo_signs_admits_batches_proves_and_publishes_every_transaction() {
    let config = DemoConfig {
        num_txs: 2,
        max_batch_txs: 1,
        seed: 7,
    };
    let mut log = Vec::new();
    let summary = run_demo(&config, &mut log).expect("the demo runs");

    assert_eq!(summary.num_admitted, 2);
    let batches: Vec<(BatchSeq, usize)> = summary
        .batches
        .iter()
        .map(|batch| (batch.batch_seq, batch.num_txs))
        .collect();
    assert_eq!(batches, [(BatchSeq(0), 1), (BatchSeq(1), 1)]);

    let log = String::from_utf8(log).expect("the log is UTF-8");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 8, "{log}");
    for (line, tx_index) in [(0, 0), (1, 1)] {
        assert!(
            lines[line].starts_with(&format!("transaction {tx_index}: ")),
            "{}",
            lines[line]
        );
        assert!(
            lines[line].ends_with("signed with a 7856-byte SLH-BLAKE2s-128s signature"),
            "{}",
            lines[line]
        );
    }
    assert_eq!(
        lines[2],
        "admitted 2 transactions paying at least the price of 100, each signature verified and \
         each sender's nonce and balance checked at the anchor"
    );
    for (line, batch) in [(3, &summary.batches[0]), (5, &summary.batches[1])] {
        assert_eq!(
            lines[line],
            format!(
                "batch {}: signed by the aggregator, proving {} {} ({}-byte output)",
                batch.batch_seq.0,
                batch.num_txs,
                if batch.num_txs == 1 {
                    "transaction"
                } else {
                    "transactions"
                },
                batch.output_bytes
            )
        );
        assert!(
            lines[line + 1].starts_with(&format!("batch {}: proven in ", batch.batch_seq.0)),
            "{}",
            lines[line + 1]
        );
        assert!(
            lines[line + 1].contains(&format!("({}-byte proof)", batch.proof_bytes)),
            "{}",
            lines[line + 1]
        );
    }
    assert_eq!(
        lines[7],
        "published 2 batches holding 2 transactions; the producer verified every batch proof with \
         the circuit verifier"
    );
}
