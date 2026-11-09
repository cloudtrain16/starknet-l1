//! The demo end to end, with real batch proofs: signed transactions in batches, under each
//! signature scheme.

use aggregator::BatchSeq;
use aggregator_cli::{DemoConfig, run_demo};
use ledger_core::SignatureScheme;

#[test]
fn test_demo_signs_admits_batches_proves_and_publishes_every_transaction() {
    let config = DemoConfig {
        num_txs: 2,
        max_batch_txs: 1,
        seed: 7,
        scheme: SignatureScheme::MlDsa44,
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
            lines[line].ends_with("signed with a 2420-byte ML-DSA-44 signature"),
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

#[test]
fn test_demo_runs_with_slh_dsa_signatures() {
    let config = DemoConfig {
        num_txs: 2,
        max_batch_txs: 2,
        seed: 7,
        scheme: SignatureScheme::SlhDsaSha2_128s,
    };
    let mut log = Vec::new();
    let summary = run_demo(&config, &mut log).expect("the demo runs");
    assert_eq!(summary.num_admitted, 2);
    let batches: Vec<(BatchSeq, usize)> = summary
        .batches
        .iter()
        .map(|batch| (batch.batch_seq, batch.num_txs))
        .collect();
    assert_eq!(batches, [(BatchSeq(0), 2)]);
    let log = String::from_utf8(log).expect("the log is UTF-8");
    let lines: Vec<&str> = log.lines().collect();
    for line in &lines[..2] {
        assert!(
            line.ends_with("signed with a 7856-byte SLH-DSA-SHA2-128s signature"),
            "{line}"
        );
    }
}
