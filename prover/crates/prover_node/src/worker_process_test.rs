//! A proving worker against a prover played by the test over localhost: it proves the range it
//! is given, stops a range that is cancelled, proves a range given to it again after its
//! connection ended, and leaves a prover that gives it two ranges at once; under the insecure
//! test format, so it proves in seconds on a laptop. And one connection's serving against a
//! proving thread played by the test: the end of the connection cancels the job it carried
//! and takes no answer for it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use circuit_proofs::{AuthorizationVerifier, TxSender};
use fakes::FakeTxGenerator;
use ledger_core::{SignatureScheme, Transaction};
use tokio::net::{TcpListener, TcpStream};

use crate::proof_format::ProofFormat;
use crate::worker_process::{Job, JobWork, ServeEnded, WorkerConfig, run_worker, serve};
use crate::worker_protocol::{
    JobId, MAX_WORKER_MESSAGE_BYTES, NotProvenReason, ProverMessage, WorkerMessage, read_message,
    write_message,
};

const FORMAT: ProofFormat = ProofFormat::InsecureTest;
const WAIT: Duration = Duration::from_secs(300);

fn transactions(count: usize) -> Vec<Transaction> {
    let mut generator = FakeTxGenerator::with_scheme(31, SignatureScheme::SlhBlake2s128s);
    (0..count)
        .map(|_| generator.transaction().expect("a fake signs").transaction)
        .collect()
}

/// The worker's next connection, past its greeting.
async fn accept(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .expect("the worker dials within the wait")
        .expect("accepted");
    assert_eq!(
        next_message(&mut stream).await,
        WorkerMessage::Hello {
            format: FORMAT.tag()
        }
    );
    stream
}

async fn next_message(stream: &mut TcpStream) -> WorkerMessage {
    tokio::time::timeout(WAIT, read_message(stream, MAX_WORKER_MESSAGE_BYTES))
        .await
        .expect("a message within the wait")
        .expect("a well-formed message")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
async fn test_a_worker_proves_one_range_at_a_time_cancels_and_proves_a_lost_range_again() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("a free port");
    let config = WorkerConfig {
        prover: listener.local_addr().expect("bound").to_string(),
        format: FORMAT,
        redial_interval: Duration::from_millis(50),
    };
    let worker = tokio::spawn(async move { run_worker(&config).await });
    let verifier = tokio::task::spawn_blocking(|| AuthorizationVerifier::new(&FORMAT.config()))
        .await
        .expect("no panic")
        .expect("the format's config builds");
    let range = transactions(2);
    let pairs: Vec<TxSender> = range
        .iter()
        .map(|transaction| TxSender {
            tx_hash: transaction.tx_hash(),
            sender: transaction.body.sender,
        })
        .collect();
    let prove = |job| ProverMessage::Prove {
        job,
        transactions: range.clone(),
    };

    // Job 0 on the first connection, which ends before the worker answers.
    let mut prover = accept(&listener).await;
    write_message(&mut prover, &prove(JobId(0)))
        .await
        .expect("written");
    drop(prover);

    // The same range under the same number on the next connection, as a prover that gives a
    // lost range to this worker again, or one that restarted and counts from 0: it is proven.
    let mut prover = accept(&listener).await;
    write_message(&mut prover, &prove(JobId(0)))
        .await
        .expect("written");
    match next_message(&mut prover).await {
        WorkerMessage::Proven {
            job, proof_bytes, ..
        } => {
            assert_eq!(job, JobId(0));
            assert_eq!(verifier.verify(&proof_bytes, &pairs), Ok(()));
        }
        other => panic!("expected the proof of job 0, got {other:?}"),
    }

    // A job cancelled at once is answered as cancelled, and the job after it is proven.
    write_message(&mut prover, &prove(JobId(1)))
        .await
        .expect("written");
    write_message(&mut prover, &ProverMessage::Cancel { job: JobId(1) })
        .await
        .expect("written");
    assert_eq!(
        next_message(&mut prover).await,
        WorkerMessage::NotProven {
            job: JobId(1),
            reason: NotProvenReason::Cancelled
        }
    );
    // A cancel of a job that is answered already changes nothing for the next one.
    write_message(&mut prover, &ProverMessage::Cancel { job: JobId(1) })
        .await
        .expect("written");
    write_message(&mut prover, &prove(JobId(2)))
        .await
        .expect("written");
    match next_message(&mut prover).await {
        WorkerMessage::Proven {
            job, proof_bytes, ..
        } => {
            assert_eq!(job, JobId(2));
            assert_eq!(verifier.verify(&proof_bytes, &pairs), Ok(()));
        }
        other => panic!("expected the proof of job 2, got {other:?}"),
    }

    // A prover that gives a second range before the first is answered: the worker ends the
    // connection instead of holding both, answers neither, and works on after a redial.
    write_message(&mut prover, &prove(JobId(3)))
        .await
        .expect("written");
    write_message(&mut prover, &prove(JobId(4)))
        .await
        .expect("written");
    let ended = tokio::time::timeout(
        WAIT,
        read_message::<_, WorkerMessage>(&mut prover, MAX_WORKER_MESSAGE_BYTES),
    )
    .await
    .expect("ended within the wait");
    assert!(ended.is_err(), "{ended:?}");
    let mut prover = accept(&listener).await;
    write_message(&mut prover, &prove(JobId(5)))
        .await
        .expect("written");
    match next_message(&mut prover).await {
        WorkerMessage::Proven { job, .. } => assert_eq!(job, JobId(5)),
        other => panic!("expected the proof of job 5, got {other:?}"),
    }
    worker.abort();
}

/// The job `serve` hands to the proving thread, which the test plays.
async fn handed_job(queued: &std::sync::mpsc::Receiver<Job>) -> Job {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(job) = queued.try_recv() {
                return job;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the job is handed over within the wait")
}

#[tokio::test]
async fn test_a_connection_end_cancels_the_job_it_carried() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("a free port");
    let addr = listener.local_addr().expect("bound");
    let (jobs, queued) = std::sync::mpsc::sync_channel::<Job>(1);
    let serving = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.expect("the test listens");
        serve(stream, FORMAT, &jobs).await
    });
    let mut prover = accept(&listener).await;
    // Any transactions do: nothing proves them here.
    let mut generator = FakeTxGenerator::with_scheme(32, SignatureScheme::MlDsa44);
    let range = vec![generator.transaction().expect("a fake signs").transaction];
    let prove = ProverMessage::Prove {
        job: JobId(7),
        transactions: range.clone(),
    };
    write_message(&mut prover, &prove).await.expect("written");
    let job = handed_job(&queued).await;
    let JobWork::Range(transactions) = &job.work else {
        panic!("a range was given");
    };
    assert_eq!((job.id, transactions), (JobId(7), &range));
    assert!(!job.is_cancelled.load(Ordering::Acquire));

    // The proving thread, which answers that a job is cancelled as soon as it sees so: at
    // that moment the connection's writer must be gone already, or the answer would go out on
    // a connection that ended.
    let is_cancelled = Arc::clone(&job.is_cancelled);
    let answers = job.answers.clone();
    let closed_when_cancelled = std::thread::spawn(move || {
        while !is_cancelled.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }
        answers.is_closed()
    });

    // The prover goes away while the job is being proven: the job is cancelled, so the
    // proving thread stops at its next transaction and does not prove for nobody.
    drop(prover);
    let ended = tokio::time::timeout(WAIT, serving)
        .await
        .expect("the serving ends within the wait")
        .expect("no panic");
    assert!(matches!(ended, ServeEnded::Connection(_)));
    assert!(job.is_cancelled.load(Ordering::Acquire));
    assert!(
        closed_when_cancelled.join().expect("no panic"),
        "the job was cancelled while its connection's writer still took answers"
    );
}
