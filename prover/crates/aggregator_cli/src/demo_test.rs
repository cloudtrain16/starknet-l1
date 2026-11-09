use std::error::Error as _;
use std::io::{self, Write};

use aggregator::CloseError;
use ledger_core::output::MAX_BATCH_TXS;
use ledger_core::{DomainTag, LedgerHash, LedgerHasher, SignatureScheme, SigningError};

use crate::demo::{
    DemoConfig, DemoError, DemoSummary, MAX_DEMO_TXS, MAX_DERIVED_BYTES, derive, noun, run_demo,
};

#[test]
fn test_log_nouns_are_singular_only_for_one() {
    assert_eq!(noun(1, "transaction", "transactions"), "transaction");
    assert_eq!(noun(0, "transaction", "transactions"), "transactions");
    assert_eq!(noun(2, "batch", "batches"), "batches");
}

#[test]
fn test_signing_and_closing_errors_name_their_cause() {
    let error = DemoError::Signing(SigningError);
    assert_eq!(
        error.to_string(),
        "transaction not signed: signing found no signature"
    );
    let source = error.source().expect("the signing error");
    assert_eq!(source.downcast_ref::<SigningError>(), Some(&SigningError));
    let error = DemoError::Close(CloseError::SequenceExhausted);
    assert_eq!(
        error.to_string(),
        "batch not closed: batch sequence numbers exhausted"
    );
}

#[test]
fn test_seed_derivations_are_tagged_hash_blocks_of_the_seed_index_and_purpose() {
    let block = |index: u8| {
        let mut preimage = 7u64.to_le_bytes().to_vec();
        preimage.push(index);
        preimage.extend_from_slice(b"aggregator key");
        LedgerHasher::hash(DomainTag::new("SNPQ/DEMO-SEED/v0"), &preimage).0
    };
    assert_eq!(derive(7, b"aggregator key", 32), block(0).to_vec());
    // An SLH-DSA seed takes a second block's first half.
    assert_eq!(
        derive(7, b"aggregator key", 48),
        [block(0).as_slice(), &block(1)[..16]].concat()
    );
}

#[test]
fn test_derive_gives_up_to_256_blocks() {
    assert_eq!(MAX_DERIVED_BYTES, 8_192);
    let longest = derive(7, b"x", MAX_DERIVED_BYTES);
    assert_eq!(longest.len(), 8_192);
    // The last block has index 255.
    let mut preimage = 7u64.to_le_bytes().to_vec();
    preimage.push(255);
    preimage.extend_from_slice(b"x");
    assert_eq!(
        &longest[8_160..],
        LedgerHasher::hash(DomainTag::new("SNPQ/DEMO-SEED/v0"), &preimage)
            .0
            .as_slice()
    );
}

#[test]
#[should_panic(expected = "derive gives at most MAX_DERIVED_BYTES")]
fn test_derive_past_256_blocks_panics() {
    let _ = derive(7, b"x", MAX_DERIVED_BYTES + 1);
}

#[test]
fn test_demo_stops_with_an_io_error_when_the_log_cannot_be_written() {
    // With no transactions to prove, the first write comes before any proving.
    let config = DemoConfig {
        num_txs: 0,
        max_batch_txs: 1,
        seed: 7,
        scheme: SignatureScheme::MlDsa44,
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
        scheme: SignatureScheme::MlDsa44,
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
        "admitted 0 transactions paying at least the price of 100, each signature verified and \
         each sender's nonce and balance checked at the anchor\npublished 0 batches holding 0 \
         transactions; the producer verified every batch proof with the circuit verifier\n"
    );
}

#[test]
#[should_panic(expected = "num_txs must be at most MAX_DEMO_TXS")]
fn test_demo_over_the_transaction_guard_is_rejected() {
    let config = DemoConfig {
        num_txs: MAX_DEMO_TXS + 1,
        max_batch_txs: 1,
        seed: 7,
        scheme: SignatureScheme::MlDsa44,
    };
    let _ = run_demo(&config, &mut Vec::new());
}

#[test]
#[should_panic(expected = "max_batch_txs must be between 1 and MAX_BATCH_TXS")]
fn test_demo_batches_larger_than_a_batch_output_holds_are_rejected() {
    let config = DemoConfig {
        num_txs: 1,
        max_batch_txs: MAX_BATCH_TXS + 1,
        seed: 7,
        scheme: SignatureScheme::MlDsa44,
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
