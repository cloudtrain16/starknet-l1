//! The prover's loop (design §8.7): it follows the node's chain, hands each block that is deep
//! enough to the proving worker as it gets there, closes ranges by the [`RangePolicy`], and
//! gives each finished proof to the node, which checks it like any other, stores it and serves
//! it.

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use starknet_pq_net::service::{NodeHandle, ServiceStopped};
use starknet_pq_p2p::authorization_proof::{AuthorizationProof, ProofBytes, TxSender};
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::node::OwnProofRefused;
use starknet_pq_p2p::units::Height;
use tracing::{error, info};

use crate::proof_format::ProofFormat;
use crate::prover_metrics::{ProvenRange, ProverMetrics};
use crate::proving_worker::{ProvingWorker, RangeId, WorkerStopped};
use crate::range_policy::{NextBlock, RangePolicy};

/// How often a prover looks at its node's chain when it does not say.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long a prover waits after a range failed before it starts it again when it does not say.
pub const DEFAULT_FAILURE_BACKOFF: Duration = Duration::from_secs(30);

/// A prover on a node: what [`ProverLoop::run`] needs.
pub struct ProverLoop {
    /// The node's handle. The node must have a verifier of `format`'s proofs: it checks the
    /// prover's own proofs before it keeps them.
    pub handle: NodeHandle,
    pub worker: ProvingWorker,
    pub policy: RangePolicy,
    pub format: ProofFormat,
    pub metrics: Arc<ProverMetrics>,
    /// The time between two looks at the chain.
    pub poll_interval: Duration,
    /// The wait after a range that could not be proven, or whose proof the node refused,
    /// before it is started again: such a failure is a fault, and proving again at once would
    /// keep the machine busy for nothing.
    pub failure_backoff: Duration,
}

/// Why [`ProverLoop::run`] returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopStopped {
    /// The node stopped.
    ServiceStopped,
    /// The proving thread stopped.
    WorkerStopped,
    /// The node has no verifier, so it keeps no proofs.
    NoVerifier,
}

impl fmt::Display for LoopStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceStopped => write!(formatter, "the node stopped"),
            Self::WorkerStopped => write!(formatter, "{WorkerStopped}"),
            Self::NoVerifier => write!(formatter, "the node has no proof verifier"),
        }
    }
}

impl std::error::Error for LoopStopped {}

impl From<ServiceStopped> for LoopStopped {
    fn from(_: ServiceStopped) -> Self {
        Self::ServiceStopped
    }
}

impl From<WorkerStopped> for LoopStopped {
    fn from(_: WorkerStopped) -> Self {
        Self::WorkerStopped
    }
}

/// The range being proven: its blocks so far, each already pushed to the worker.
struct OpenRange {
    id: RangeId,
    after: BlockHash,
    after_height: Height,
    /// The range's last block; `after` while it has none.
    last: BlockHash,
    blocks: Vec<Vec<TxSender>>,
    num_txs: usize,
}

impl OpenRange {
    fn last_height(&self) -> Height {
        let num_blocks = u64::try_from(self.blocks.len())
            .expect("a range holds at most `MAX_AUTHORIZATION_PROOF_BLOCKS` blocks");
        Height(self.after_height.0 + num_blocks)
    }
}

/// Where the node's chain of proofs ends, as the loop found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProofsEnd {
    /// On the node's current chain: the next range extends it.
    OnChain { hash: BlockHash, height: Height },
    /// Not on the node's current chain: ahead of its tip while it syncs a peer's proofs, or on
    /// a branch it did not take. The node keeps only a proof that extends its chain of proofs
    /// and covers blocks of its current chain, so no range can extend this end: the loop waits
    /// until the chain reaches it or the node drops it (design §8.5).
    OffChain { hash: BlockHash, height: Height },
}

/// Where the chain of proofs of `handle`'s node ends.
///
/// # Errors
///
/// [`LoopStopped::ServiceStopped`] if the node stopped; [`LoopStopped::NoVerifier`] if it has
/// no verifier.
async fn proofs_end(handle: &NodeHandle) -> Result<ProofsEnd, LoopStopped> {
    let (hash, height) = handle
        .authorization_proofs_end()
        .await?
        .ok_or(LoopStopped::NoVerifier)?;
    Ok(if handle.main_chain_at(height).await? == Some(hash) {
        ProofsEnd::OnChain { hash, height }
    } else {
        ProofsEnd::OffChain { hash, height }
    })
}

/// What the loop does after a step.
enum Pace {
    /// Looks again after the poll interval.
    Poll,
    /// Waits out the failure backoff first.
    Backoff,
}

/// What became of a closed range.
enum Closed {
    /// The node kept its proof; the next range, opened after it.
    Kept(OpenRange),
    /// The chain moved under it: a reorg, or another prover's proof the node took first.
    Abandoned,
    Failed,
}

impl ProverLoop {
    /// Proves ranges until the node or the proving thread stops.
    pub async fn run(mut self) -> LoopStopped {
        let mut open = None;
        // The off-chain end the loop last reported, so that it reports each once.
        let mut reported_end = None;
        loop {
            let pace = match self.step(&mut open, &mut reported_end).await {
                Ok(pace) => pace,
                Err(stopped) => return stopped,
            };
            tokio::time::sleep(match pace {
                Pace::Poll => self.poll_interval,
                Pace::Backoff => self.failure_backoff,
            })
            .await;
        }
    }

    /// Takes every block now deep enough into ranges, closing those the policy closes. While
    /// the node's chain of proofs ends off its current chain, it waits instead, reporting each
    /// such end once in the log and while it lasts in the metrics.
    async fn step(
        &mut self,
        open: &mut Option<OpenRange>,
        reported_end: &mut Option<BlockHash>,
    ) -> Result<Pace, LoopStopped> {
        let tip = self.handle.tip().await?;
        let (end_hash, end_height) = match proofs_end(&self.handle).await? {
            ProofsEnd::OnChain { hash, height } => {
                *reported_end = None;
                self.metrics.proof_end_off_chain(false);
                (hash, height)
            }
            ProofsEnd::OffChain { hash, height } => {
                self.metrics.heights(height.0, tip.height.0);
                self.metrics.proof_end_off_chain(true);
                if let Some(range) = open.take() {
                    self.abandon(&range);
                }
                if *reported_end != Some(hash) {
                    *reported_end = Some(hash);
                    info!(
                        target: "prover",
                        end_height = height.0,
                        %hash,
                        tip_height = tip.height.0,
                        "the node's chain of proofs ends off its current chain; waiting until the \
                         chain reaches that end or the node drops it"
                    );
                }
                return Ok(Pace::Poll);
            }
        };
        self.metrics.heights(end_height.0, tip.height.0);
        // The open range goes on only from the end of the node's chain of proofs and on the
        // current chain: a peer's proof, or a reorg that dropped proofs or blocks, starts it
        // again from that end.
        let mut range = match open.take() {
            Some(range) if range.after == end_hash && self.is_on_chain(&range).await? => range,
            Some(range) => {
                self.abandon(&range);
                self.open_range(end_hash, end_height)
            }
            None => self.open_range(end_hash, end_height),
        };
        let deep_height = tip.height.0.saturating_sub(self.policy.depth);
        loop {
            let next_height = Height(range.last_height().0 + 1);
            if next_height.0 > deep_height {
                *open = Some(range);
                return Ok(Pace::Poll);
            }
            let Some(block_hash) = self.handle.main_chain_at(next_height).await? else {
                *open = Some(range);
                return Ok(Pace::Poll);
            };
            let Some(stored) = self.handle.header(block_hash).await? else {
                *open = Some(range);
                return Ok(Pace::Poll);
            };
            if stored.header.parent_hash != range.last {
                // A reorg since the range's last block was read; the next step starts again.
                self.abandon(&range);
                return Ok(Pace::Poll);
            }
            let Some(transactions) = self.handle.block_transactions(block_hash).await? else {
                *open = Some(range);
                return Ok(Pace::Poll);
            };
            let close =
                match self
                    .policy
                    .next_block(range.blocks.len(), range.num_txs, transactions.len())
                {
                    NextBlock::CloseBefore => {
                        // The block is taken again, by the next range.
                        match self.close(range).await? {
                            Closed::Kept(next) => {
                                range = next;
                                continue;
                            }
                            Closed::Abandoned => return Ok(Pace::Poll),
                            Closed::Failed => return Ok(Pace::Backoff),
                        }
                    }
                    NextBlock::Add { close } => close,
                };
            range.blocks.push(
                transactions
                    .iter()
                    .map(|transaction| TxSender {
                        tx_id: transaction.tx_hash(),
                        sender: transaction.body.sender,
                    })
                    .collect(),
            );
            range.num_txs += transactions.len();
            range.last = block_hash;
            self.worker.push(range.id, transactions).await?;
            if close {
                match self.close(range).await? {
                    Closed::Kept(next) => range = next,
                    Closed::Abandoned => return Ok(Pace::Poll),
                    Closed::Failed => return Ok(Pace::Backoff),
                }
            }
        }
    }

    fn open_range(&mut self, after: BlockHash, after_height: Height) -> OpenRange {
        OpenRange {
            id: self.worker.open_range(),
            after,
            after_height,
            last: after,
            blocks: Vec::new(),
            num_txs: 0,
        }
    }

    /// Whether the range's last block is still on the current chain, and with it the rest.
    async fn is_on_chain(&self, range: &OpenRange) -> Result<bool, ServiceStopped> {
        if range.blocks.is_empty() {
            return Ok(true);
        }
        Ok(self.handle.main_chain_at(range.last_height()).await? == Some(range.last))
    }

    /// Gives up `range`: the proving thread skips its queued blocks at once, also when no next
    /// range opens until later (a wait for the chain to reach the end of the proofs).
    fn abandon(&self, range: &OpenRange) {
        self.worker.abandon_open_ranges();
        if !range.blocks.is_empty() {
            info!(
                target: "prover",
                from_height = range.after_height.0 + 1,
                num_blocks = range.blocks.len(),
                "the chain moved under the open range; starting it again"
            );
            self.metrics.range_abandoned();
        }
    }

    /// Finishes the range's proof and gives it to the node.
    async fn close(&mut self, range: OpenRange) -> Result<Closed, LoopStopped> {
        let last_height = range.last_height();
        let (num_blocks, num_txs) = (range.blocks.len(), range.num_txs);
        let finished = match self.worker.finish(range.id).await? {
            Ok(finished) => finished,
            Err(error) => {
                error!(
                    target: "prover",
                    %error,
                    from_height = range.after_height.0 + 1,
                    to_height = last_height.0,
                    "a range could not be proven"
                );
                self.metrics.failure();
                return Ok(Closed::Failed);
            }
        };
        let num_proof_bytes = finished.proof_bytes.len();
        let Ok(proof_bytes) = ProofBytes::new(finished.proof_bytes) else {
            error!(target: "prover", num_proof_bytes, "a proof longer than the wire allows");
            self.metrics.failure();
            return Ok(Closed::Failed);
        };
        let (after, last) = (range.after, range.last);
        let proof = AuthorizationProof {
            format: self.format.tag(),
            after,
            last,
            blocks: range.blocks,
            proof: proof_bytes,
        };
        match self.handle.add_authorization_proof(proof).await? {
            Ok(()) => {
                info!(
                    target: "prover",
                    to_height = last_height.0,
                    num_blocks,
                    num_txs,
                    num_proof_bytes,
                    proving_ms = u64::try_from(finished.proving_time.as_millis()).unwrap_or(u64::MAX),
                    "range proven"
                );
                self.metrics.range_proven(ProvenRange {
                    num_blocks,
                    num_txs,
                    num_proof_bytes,
                    proving_time: finished.proving_time,
                });
                Ok(Closed::Kept(self.open_range(last, last_height)))
            }
            Err(OwnProofRefused::NotExtending | OwnProofRefused::NotOnChain) => {
                info!(
                    target: "prover",
                    to_height = last_height.0,
                    "the chain moved before the range's proof was ready"
                );
                self.metrics.range_abandoned();
                Ok(Closed::Abandoned)
            }
            Err(refused) => {
                error!(target: "prover", ?refused, "the node refused the prover's own proof");
                self.metrics.failure();
                Ok(Closed::Failed)
            }
        }
    }
}

#[cfg(test)]
#[path = "prover_loop_test.rs"]
mod prover_loop_test;
