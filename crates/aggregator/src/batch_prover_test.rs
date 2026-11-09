use std::error::Error;

use crate::batch_prover::ProveError;
use crate::batch_statement::StatementDefect;

#[test]
fn test_prove_error_messages() {
    assert_eq!(
        ProveError::FalseStatement(StatementDefect::NonceMismatch { tx_index: 2 }).to_string(),
        "batch statement is false: the sender's nonce does not match transaction 2"
    );
    assert_eq!(
        ProveError::OutputTooLarge {
            output_bytes: 300,
            max_output_bytes: 256
        }
        .to_string(),
        "batch output of 300 bytes is over the prover's limit of 256"
    );
    assert_eq!(
        ProveError::TooManyTxs {
            num_txs: 5,
            max_txs: 4
        }
        .to_string(),
        "batch of 5 transactions is over the prover's limit of 4"
    );
    assert_eq!(
        ProveError::ProvingFailed.to_string(),
        "the proving backend failed"
    );
    assert_eq!(
        ProveError::ProofTooLarge {
            proof_bytes: 1_048_577
        }
        .to_string(),
        "proof of 1048577 bytes is over the proof cap of 1048576 bytes"
    );
    assert_eq!(
        ProveError::UnsupportedScheme {
            scheme: ledger_core::SignatureScheme::MlDsa44
        }
        .to_string(),
        "the prover does not prove ML-DSA-44 signatures"
    );
}

#[test]
fn test_a_false_statement_exposes_its_defect_as_source() {
    let defect = StatementDefect::DuplicateSender { tx_index: 1 };
    assert_eq!(
        ProveError::FalseStatement(defect)
            .source()
            .and_then(|source| source.downcast_ref::<StatementDefect>()),
        Some(&defect)
    );
    assert!(ProveError::ProvingFailed.source().is_none());
}
