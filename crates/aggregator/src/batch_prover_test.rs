use crate::batch_prover::ProveError;

#[test]
fn test_prove_error_messages() {
    assert_eq!(
        ProveError::FalseStatement { tx_index: Some(2) }.to_string(),
        "transaction 2 has no valid proof"
    );
    assert_eq!(
        ProveError::FalseStatement { tx_index: None }.to_string(),
        "batch statement is false"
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
}
