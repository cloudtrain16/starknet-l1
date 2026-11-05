use std::error::Error as _;
use std::io::{self, Write};

use circuit_proofs::{MAX_CIRCUIT_TXS, TxProofSizeError};
use ledger_core::MAX_PROOF_BYTES;

use crate::demo::{DemoConfig, DemoError, DemoSummary, MAX_DEMO_TXS, noun, run_demo};

#[test]
fn test_log_nouns_are_singular_only_for_one() {
    assert_eq!(noun(1, "transaction", "transactions"), "transaction");
    assert_eq!(noun(0, "transaction", "transactions"), "transactions");
    assert_eq!(noun(2, "batch", "batches"), "batches");
}

#[test]
fn test_oversized_transaction_proof_error_names_the_cause() {
    let too_large = TxProofSizeError {
        proof_bytes: MAX_PROOF_BYTES + 1,
    };
    let error = DemoError::TxProof(too_large);
    assert_eq!(
        error.to_string(),
        format!("transaction not proven: {too_large}")
    );
    let source = error.source().expect("the oversized proof");
    assert_eq!(source.downcast_ref::<TxProofSizeError>(), Some(&too_large));
}

#[test]
fn test_demo_stops_with_an_io_error_when_the_log_cannot_be_written() {
    // With no transactions to prove, the first write comes before any proving.
    let config = DemoConfig {
        num_txs: 0,
        max_batch_txs: 1,
        seed: 7,
    };
    let error = run_demo(&config, &mut FailingLog).expect_err("the log refuses every write");
    let DemoError::Io(io_error) = &error else {
        panic!("expected an I/O error, got {error:?}");
    };
    assert_eq!(io_error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(error.to_string(), "cannot write the log: log closed");
    let source = error.source().expect("the I/O error is the source");
    assert_eq!(source.to_string(), "log closed");
    let source_kind = source
        .downcast_ref::<io::Error>()
        .map(io::Error::kind)
        .expect("the source is the I/O error");
    assert_eq!(source_kind, io::ErrorKind::BrokenPipe);
}

#[test]
fn test_empty_demo_publishes_nothing() {
    let config = DemoConfig {
        num_txs: 0,
        max_batch_txs: 1,
        seed: 7,
    };
    let mut log = Vec::new();
    let summary = run_demo(&config, &mut log).expect("nothing to fail");
    assert_eq!(
        summary,
        DemoSummary {
            num_admitted: 0,
            batches: Vec::new()
        }
    );
    assert_eq!(
        String::from_utf8(log).expect("the log is UTF-8"),
        "admitted 0 transactions paying at least the price of 100, each proof checked with the \
         circuit verifier\npublished 0 batches holding 0 transactions; the producer verified \
         every batch proof with the circuit verifier\n"
    );
}

#[test]
#[should_panic(expected = "num_txs must be at most MAX_DEMO_TXS")]
fn test_demo_over_the_transaction_guard_is_rejected() {
    let config = DemoConfig {
        num_txs: MAX_DEMO_TXS + 1,
        max_batch_txs: 1,
        seed: 7,
    };
    let _ = run_demo(&config, &mut Vec::new());
}

#[test]
#[should_panic(expected = "max_batch_txs must be at most MAX_CIRCUIT_TXS")]
fn test_demo_batches_larger_than_the_circuit_verifies_are_rejected() {
    let config = DemoConfig {
        num_txs: 1,
        max_batch_txs: MAX_CIRCUIT_TXS + 1,
        seed: 7,
    };
    let _ = run_demo(&config, &mut Vec::new());
}

/// A log whose every write fails.
struct FailingLog;

impl Write for FailingLog {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "log closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
