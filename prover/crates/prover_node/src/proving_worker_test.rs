//! The worker proves the live range's blocks, skips those of abandoned ranges, and fails a
//! range with a transaction it cannot prove rather than prove the range without it; under the
//! insecure test format, so it proves in seconds on a laptop.

use circuit_proofs::{AuthorizationVerifier, ProveError, TxSender};
use fakes::FakeTxGenerator;
use ledger_core::{Authorization, AuthorizationError, Signature, SignatureScheme, Transaction};

use crate::proof_format::ProofFormat;
use crate::proving_worker::{FinishedProof, ProvingWorker, RangeId, WorkerStopped};
use crate::range_prover::NotProven;

/// The answer to `range`'s finish, once the thread gives it.
async fn finish(
    worker: &ProvingWorker,
    range: RangeId,
) -> Result<Result<FinishedProof, NotProven>, WorkerStopped> {
    let mut proof = worker.finish(range).await.expect("the thread runs");
    proof.wait().await;
    proof.take_if_made().expect("made, after the wait")
}

#[tokio::test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
async fn test_the_worker_proves_the_live_range_only() {
    let config = ProofFormat::InsecureTest.config();
    let verifier = AuthorizationVerifier::new(&config).expect("the format's config builds");
    let mut worker = ProvingWorker::start(config).expect("the format's config builds");
    let mut generator = FakeTxGenerator::with_scheme(22, SignatureScheme::SlhBlake2s128s);
    let [abandoned, first, second]: [Transaction; 3] =
        std::array::from_fn(|_| generator.transaction().expect("signs").transaction);

    // A range opened, then given up for the next one: its block is skipped.
    let gone = worker.open_range();
    worker
        .push(gone, vec![abandoned.clone()])
        .await
        .expect("the thread runs");
    worker.abandon_open_ranges();
    let live = worker.open_range();
    worker
        .push(live, vec![first.clone()])
        .await
        .expect("the thread runs");
    worker.push(live, vec![]).await.expect("the thread runs");
    worker
        .push(live, vec![second.clone()])
        .await
        .expect("the thread runs");
    let finished = finish(&worker, live)
        .await
        .expect("the thread runs")
        .expect("both are authorized");
    let pairs: Vec<TxSender> = [&first, &second]
        .map(|transaction| TxSender {
            tx_hash: transaction.tx_hash(),
            sender: transaction.body.sender,
        })
        .to_vec();
    assert_eq!(verifier.verify(&finished.proof_bytes, &pairs), Ok(()));
    assert!(finished.proving_time.as_millis() > 0);

    // A range of empty blocks: no proof, nothing proven.
    let empty = worker.open_range();
    worker.push(empty, vec![]).await.expect("the thread runs");
    let finished = finish(&worker, empty)
        .await
        .expect("the thread runs")
        .expect("nothing to prove");
    assert_eq!(finished.proof_bytes, Vec::<u8>::new());

    // A transaction its authorization does not authorize, among authorized ones: the range
    // cannot be proven, though the others could be.
    let mut tampered = abandoned;
    let mut signature_bytes = tampered.authorization.signature().as_bytes().to_vec();
    signature_bytes[100] ^= 1;
    tampered.authorization = Authorization::new(
        tampered.authorization.public_key().clone(),
        Signature::new(SignatureScheme::SlhBlake2s128s, &signature_bytes).expect("same length"),
    )
    .expect("same scheme");
    let failing = worker.open_range();
    worker
        .push(failing, vec![first, tampered])
        .await
        .expect("the thread runs");
    worker
        .push(failing, vec![second])
        .await
        .expect("the thread runs");
    assert_eq!(
        finish(&worker, failing).await.expect("the thread runs"),
        Err(NotProven::Thread(ProveError::Unauthorized {
            tx_index: 1,
            error: AuthorizationError::InvalidSignature,
        }))
    );

    // A range given up with no range opened after it: the thread drops it, so its finish gets
    // no answer, and the next range is proven as usual.
    let given_up = worker.open_range();
    worker
        .push(given_up, vec![])
        .await
        .expect("the thread runs");
    worker.abandon_open_ranges();
    assert_eq!(finish(&worker, given_up).await, Err(WorkerStopped));
    let next = worker.open_range();
    worker.push(next, vec![]).await.expect("the thread runs");
    let finished = finish(&worker, next)
        .await
        .expect("the thread runs")
        .expect("nothing to prove");
    assert_eq!(finished.proof_bytes, Vec::<u8>::new());
}

#[test]
fn test_a_setup_failure_reads_as_its_cause() {
    let error =
        crate::proving_worker::StartError::Setup(circuit_proofs::SetupError::NoLeafSignatures);
    assert_eq!(
        error.to_string(),
        "the proof circuits did not build: a leaf must verify at least one signature"
    );
    let error =
        crate::prover_process::ProverError::Verifier(circuit_proofs::SetupError::NoLeafSignatures);
    assert_eq!(
        error.to_string(),
        "the verifier did not build: a leaf must verify at least one signature"
    );
}
