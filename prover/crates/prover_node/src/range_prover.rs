//! What proves a prover's ranges: the proving thread of its own process, or the proving
//! workers connected to it (design §8.7). The prover loop opens a range, pushes its blocks'
//! transactions in order and finishes it, the same way for both; what differs is where the
//! proving happens and how many finished ranges may wait for their proofs at once.

use core::fmt;

use circuit_proofs::ProveError;
use ledger_core::Transaction;
use tokio::sync::oneshot;

use crate::proving_worker::{FinishedProof, ProvingWorker, RangeId, WorkerStopped};
use crate::worker_pool::WorkerPool;
use crate::worker_protocol::{JobId, NotProvenReason};

/// Why a range has no proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotProven {
    /// The proving thread of this process could not prove it.
    Thread(ProveError),
    /// A proving worker could not prove it.
    Worker(NotProvenReason),
}

impl fmt::Display for NotProven {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Thread(error) => write!(formatter, "{error}"),
            Self::Worker(NotProvenReason::CannotBeProven) => write!(
                formatter,
                "a proving worker found a transaction that the circuit cannot prove authorized"
            ),
            Self::Worker(NotProvenReason::ProvingFailed) => {
                write!(formatter, "a proving worker's proving backend failed")
            }
            Self::Worker(NotProvenReason::Cancelled) => {
                write!(formatter, "a proving worker cancelled the range")
            }
        }
    }
}

impl std::error::Error for NotProven {}

/// The proof of a finished range, once it is made.
pub struct PendingProof {
    answer: oneshot::Receiver<Result<FinishedProof, NotProven>>,
    /// The answer, from the moment [`Self::wait`] saw it until [`Self::take_if_made`] takes it.
    made: Option<Result<Result<FinishedProof, NotProven>, WorkerStopped>>,
}

impl PendingProof {
    pub(crate) const fn new(answer: oneshot::Receiver<Result<FinishedProof, NotProven>>) -> Self {
        Self { answer, made: None }
    }

    /// Returns once the proof is made, or cannot be.
    pub async fn wait(&mut self) {
        if self.made.is_none() {
            self.made = Some((&mut self.answer).await.map_err(|_| WorkerStopped));
        }
    }

    /// The proof if it is made, or why the range has none; `None` while it is being proven.
    /// Call it once: after an answer it has nothing more to give.
    ///
    /// # Errors
    ///
    /// [`WorkerStopped`] if whatever was proving the range is gone.
    pub fn take_if_made(
        &mut self,
    ) -> Option<Result<Result<FinishedProof, NotProven>, WorkerStopped>> {
        if let Some(made) = self.made.take() {
            return Some(made);
        }
        match self.answer.try_recv() {
            Ok(answer) => Some(Ok(answer)),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(WorkerStopped)),
        }
    }
}

/// The open range of a prover whose workers prove: its transactions so far, which go to a
/// worker when the range is finished.
struct WorkerRanges {
    pool: WorkerPool,
    next_range: u64,
    open: Option<(RangeId, Vec<Transaction>)>,
    max_ranges_in_flight: usize,
}

/// Proves the ranges a prover loop gives it.
pub struct RangeProver(Backend);

enum Backend {
    Thread(ProvingWorker),
    Workers(WorkerRanges),
}

impl RangeProver {
    /// Proves on `worker`, the proving thread of this process, each block as it is pushed.
    pub const fn on_thread(worker: ProvingWorker) -> Self {
        Self(Backend::Thread(worker))
    }

    /// Proves on the workers connected to `pool`, each range once it is finished, with up to
    /// `max_ranges_in_flight` finished ranges waiting for their proofs at once (at least 1).
    pub fn on_workers(pool: WorkerPool, max_ranges_in_flight: usize) -> Self {
        Self(Backend::Workers(WorkerRanges {
            pool,
            next_range: 0,
            open: None,
            max_ranges_in_flight: max_ranges_in_flight.max(1),
        }))
    }

    /// Finished ranges that may wait for their proofs at once. The proving thread proves one
    /// range at a time, so 1 there: the loop takes no block of the next range before the
    /// proof of the one before is in.
    pub const fn max_ranges_in_flight(&self) -> usize {
        match &self.0 {
            Backend::Thread(_) => 1,
            Backend::Workers(ranges) => ranges.max_ranges_in_flight,
        }
    }

    /// Proving workers connected now; `None` for a prover that proves on its own thread.
    pub fn num_workers(&self) -> Option<usize> {
        match &self.0 {
            Backend::Thread(_) => None,
            Backend::Workers(ranges) => Some(ranges.pool.num_workers()),
        }
    }

    /// Opens the next range. The ranges opened before stay as they are.
    pub fn open_range(&mut self) -> RangeId {
        match &mut self.0 {
            Backend::Thread(worker) => worker.open_range(),
            Backend::Workers(ranges) => {
                let range = RangeId(ranges.next_range);
                ranges.next_range += 1;
                ranges.open = Some((range, Vec::new()));
                range
            }
        }
    }

    /// Abandons every range opened so far, finished or not: their blocks are not proven, or
    /// no further, and their proofs are never answered.
    pub fn abandon_open_ranges(&mut self) {
        match &mut self.0 {
            Backend::Thread(worker) => worker.abandon_open_ranges(),
            Backend::Workers(ranges) => {
                ranges.open = None;
                ranges.pool.abandon_before(JobId(ranges.next_range));
            }
        }
    }

    /// Adds the transactions of `range`'s next block, in block order. `range` must be the last
    /// one opened. On the proving thread this waits while too many blocks are queued.
    ///
    /// # Errors
    ///
    /// [`WorkerStopped`] if the proving thread is gone.
    pub async fn push(
        &mut self,
        range: RangeId,
        transactions: Vec<Transaction>,
    ) -> Result<(), WorkerStopped> {
        match &mut self.0 {
            Backend::Thread(worker) => worker.push(range, transactions).await,
            Backend::Workers(ranges) => {
                if let Some((open, pushed)) = &mut ranges.open
                    && *open == range
                {
                    pushed.extend(transactions);
                }
                Ok(())
            }
        }
    }

    /// Finishes `range`, which must be the last one opened: its proof covers every transaction
    /// pushed to it, and is empty for a range without transactions.
    ///
    /// # Errors
    ///
    /// [`WorkerStopped`] if the proving thread is gone.
    pub async fn finish(&mut self, range: RangeId) -> Result<PendingProof, WorkerStopped> {
        match &mut self.0 {
            Backend::Thread(worker) => worker.finish(range).await,
            Backend::Workers(ranges) => {
                let transactions = match ranges.open.take() {
                    Some((open, pushed)) if open == range => pushed,
                    _ => Vec::new(),
                };
                if transactions.is_empty() {
                    let (reply, answer) = oneshot::channel();
                    let _ = reply.send(Ok(FinishedProof {
                        proof_bytes: Vec::new(),
                        proving_time: std::time::Duration::ZERO,
                    }));
                    return Ok(PendingProof::new(answer));
                }
                Ok(PendingProof::new(
                    ranges.pool.submit(JobId(range.0), transactions),
                ))
            }
        }
    }
}
