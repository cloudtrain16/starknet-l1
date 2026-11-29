//! The thread that proves: it owns the [`AuthorizationProver`] and the proof of the open range,
//! and proves each block's transactions as they are pushed (design §8.7, "proving while the
//! range grows"), so that a range's proof is ready soon after it closes.

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use circuit_proofs::{
    AuthorizationProofConfig, AuthorizationProver, ProofInProgress, ProveError, SetupError,
};
use ledger_core::Transaction;
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

use crate::range_prover::{NotProven, PendingProof, combine_in_order};
use crate::worker_protocol::ProofToCombine;

/// Blocks pushed and not yet proven before [`ProvingWorker::push`] waits: the worker falls
/// behind the chain by at most this many blocks' transactions in memory.
pub const MAX_QUEUED_BLOCKS: usize = 16;

/// A range of the worker, numbered in the order the caller opened them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeId(pub(crate) u64);

/// A range's finished proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedProof {
    /// The root proof's bytes; empty for a range without transactions.
    pub proof_bytes: Vec<u8>,
    /// Time the worker spent proving the range's leaves and folds, the native checks of its
    /// signatures included; not the time it waited for blocks.
    pub proving_time: Duration,
}

/// The worker's thread is gone: it panicked, which is a fault of the prover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkerStopped;

impl fmt::Display for WorkerStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the proving thread stopped")
    }
}

impl std::error::Error for WorkerStopped {}

enum WorkerCommand {
    Push {
        range: RangeId,
        transactions: Vec<Transaction>,
    },
    Finish {
        range: RangeId,
        reply: oneshot::Sender<Result<FinishedProof, NotProven>>,
    },
    /// Combine proofs into one (design §8.2), between two blocks of the open range.
    Combine {
        first: ProofToCombine,
        next: Vec<ProofToCombine>,
        reply: oneshot::Sender<Result<FinishedProof, NotProven>>,
    },
}

/// Queues proofs to combine on the proving thread, for a task other than the one that gives
/// it ranges.
#[derive(Clone)]
pub struct ThreadCombiner {
    commands: mpsc::Sender<WorkerCommand>,
}

impl ThreadCombiner {
    /// Asks the thread to combine `first`, then each of `next` onto the result, once the
    /// blocks queued before are proven.
    ///
    /// # Errors
    ///
    /// [`WorkerStopped`] if the thread is gone.
    pub async fn combine(
        &self,
        first: ProofToCombine,
        next: Vec<ProofToCombine>,
    ) -> Result<PendingProof, WorkerStopped> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(WorkerCommand::Combine { first, next, reply })
            .await
            .map_err(|_| WorkerStopped)?;
        Ok(PendingProof::new(answer))
    }
}

/// The handle of the proving thread. Dropping it stops the thread once the leaf or fold it is
/// proving is done.
pub struct ProvingWorker {
    commands: mpsc::Sender<WorkerCommand>,
    /// Ranges numbered below this are abandoned: the thread skips their blocks.
    first_live_range: Arc<AtomicU64>,
    next_range: u64,
}

impl ProvingWorker {
    /// Starts the thread, which builds and commits to `config`'s circuits before this returns:
    /// seconds, and the prover's memory from then on (about 13 GB under
    /// [`AuthorizationProofConfig::STANDARD`]).
    ///
    /// # Errors
    ///
    /// The config does not build a tree, or the thread could not be started.
    pub fn start(config: AuthorizationProofConfig) -> Result<Self, StartError> {
        let (commands, receiver) = mpsc::channel(MAX_QUEUED_BLOCKS);
        let (ready, ready_receiver) = std::sync::mpsc::sync_channel(1);
        let first_live_range = Arc::new(AtomicU64::new(0));
        let thread_first_live_range = Arc::clone(&first_live_range);
        thread::Builder::new()
            .name("spq-prover".to_string())
            .spawn(move || match AuthorizationProver::new(&config) {
                Ok(prover) => {
                    // The caller waits for this message; it cannot have gone.
                    let _ = ready.send(Ok(()));
                    work(&prover, receiver, &thread_first_live_range);
                }
                Err(error) => {
                    let _ = ready.send(Err(error));
                }
            })
            .map_err(StartError::Thread)?;
        match ready_receiver.recv() {
            Ok(Ok(())) => Ok(Self {
                commands,
                first_live_range,
                next_range: 0,
            }),
            Ok(Err(error)) => Err(StartError::Setup(error)),
            Err(_) => Err(StartError::Thread(std::io::Error::other(
                "the proving thread stopped during setup",
            ))),
        }
    }

    /// A handle that queues proofs to combine on this thread.
    pub fn combiner(&self) -> ThreadCombiner {
        ThreadCombiner {
            commands: self.commands.clone(),
        }
    }

    /// Opens the next range. The range before must be finished or abandoned: the thread
    /// proves one range at a time, in the order of their commands.
    pub fn open_range(&mut self) -> RangeId {
        let range = self.next_range;
        self.next_range += 1;
        RangeId(range)
    }

    /// Abandons every range opened so far, finished or not: the thread skips their queued
    /// blocks and drops their proofs, so it does not prove blocks nobody will use.
    pub fn abandon_open_ranges(&self) {
        self.first_live_range
            .store(self.next_range, Ordering::Release);
    }

    /// Hands the thread the transactions of `range`'s next block, in block order. Waits while
    /// [`MAX_QUEUED_BLOCKS`] blocks are queued.
    ///
    /// # Errors
    ///
    /// [`WorkerStopped`] if the thread is gone.
    pub async fn push(
        &self,
        range: RangeId,
        transactions: Vec<Transaction>,
    ) -> Result<(), WorkerStopped> {
        self.commands
            .send(WorkerCommand::Push {
                range,
                transactions,
            })
            .await
            .map_err(|_| WorkerStopped)
    }

    /// Asks for `range`'s proof over every transaction pushed to it, which the thread makes
    /// once the blocks queued before are proven. `range` must be the last one opened. The
    /// answer is the proof, or the [`ProveError`] of the first transaction of the range that
    /// could not be proven or of a failed leaf or fold; it reports the thread gone if `range`
    /// is abandoned meanwhile.
    ///
    /// # Errors
    ///
    /// [`WorkerStopped`] if the thread is gone.
    pub async fn finish(&self, range: RangeId) -> Result<PendingProof, WorkerStopped> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(WorkerCommand::Finish { range, reply })
            .await
            .map_err(|_| WorkerStopped)?;
        Ok(PendingProof::new(answer))
    }
}

/// Why the proving thread did not start.
#[derive(Debug)]
pub enum StartError {
    Setup(SetupError),
    Thread(std::io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(error) => write!(formatter, "the proof circuits did not build: {error}"),
            Self::Thread(error) => write!(formatter, "the proving thread did not start: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// The open range on the thread: its proof so far, or the error that ended it.
struct OpenProof<'prover> {
    range: RangeId,
    proof: Result<ProofInProgress<'prover>, ProveError>,
    proving_time: Duration,
}

/// The thread's loop: proves the pushed blocks of the live range, and answers its finish.
fn work(
    prover: &AuthorizationProver,
    mut commands: mpsc::Receiver<WorkerCommand>,
    first_live_range: &AtomicU64,
) {
    let mut open: Option<OpenProof<'_>> = None;
    while let Some(command) = commands.blocking_recv() {
        let range = match command {
            WorkerCommand::Push { range, .. } | WorkerCommand::Finish { range, .. } => range,
            // No range's: the open range's proof stays as it is.
            WorkerCommand::Combine { first, next, reply } => {
                let started = Instant::now();
                let combined = combine_in_order(prover, &first, &next);
                // The caller may have stopped waiting; then the proof is not needed.
                let _ = reply.send(
                    combined
                        .map(|proof_bytes| FinishedProof {
                            proof_bytes,
                            proving_time: started.elapsed(),
                        })
                        .map_err(NotProven::Thread),
                );
                continue;
            }
        };
        // Commands come in the order they were sent, so those of an abandoned range all come
        // before the live range's. A finish of an abandoned range is dropped unanswered.
        if range.0 < first_live_range.load(Ordering::Acquire) {
            continue;
        }
        let current = match &mut open {
            Some(current) if current.range == range => current,
            _ => open.insert(OpenProof {
                range,
                proof: Ok(prover.start()),
                proving_time: Duration::ZERO,
            }),
        };
        match command {
            WorkerCommand::Push { transactions, .. } => {
                if let Ok(proof) = &mut current.proof {
                    let started = Instant::now();
                    for transaction in &transactions {
                        if let Err(error) = proof.push(transaction) {
                            // The proof must cover every transaction of the range's blocks, so
                            // one that cannot be proven ends the range: a proof without it would
                            // be of another list, which the node refuses.
                            warn!(target: "prover", ?error, "a range cannot be proven");
                            current.proof = Err(error);
                            break;
                        }
                    }
                    current.proving_time += started.elapsed();
                }
            }
            WorkerCommand::Combine { .. } => unreachable!("answered above"),
            WorkerCommand::Finish { reply, .. } => {
                let finished = open.take().expect("opened above");
                let started = Instant::now();
                let proof_bytes = finished.proof.and_then(|proof| {
                    if proof.num_transactions() == 0 {
                        Ok(Vec::new())
                    } else {
                        proof.finish()
                    }
                });
                // The caller may have stopped waiting; then the proof is not needed.
                let _ = reply.send(
                    proof_bytes
                        .map(|proof_bytes| FinishedProof {
                            proof_bytes,
                            proving_time: finished.proving_time + started.elapsed(),
                        })
                        .map_err(NotProven::Thread),
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "proving_worker_test.rs"]
mod proving_worker_test;
