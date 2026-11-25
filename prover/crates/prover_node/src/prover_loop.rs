//! The prover's loop (design §8.7): it follows the node's chain, hands each block that is deep
//! enough to the [`RangeProver`] as it gets there, closes ranges by the [`RangePolicy`], and
//! gives each finished proof to the node, which checks it like any other, stores it and serves
//! it.
//!
//! A closed range waits for its proof while the loop goes on with the ranges after it, up to
//! the prover's [`RangeProver::max_ranges_in_flight`]. Proofs reach the node in chain order,
//! whatever order they are made in: each must start where the node's chain of proofs ends.

use core::fmt;
use std::collections::VecDeque;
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
use crate::proving_worker::{FinishedProof, RangeId, WorkerStopped};
use crate::range_policy::{NextBlock, RangePolicy};
use crate::range_prover::{NotProven, PendingProof, RangeProver};

/// How often a prover looks at its node's chain when it does not say.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How long a prover waits after a range failed before it starts it again when it does not say.
pub const DEFAULT_FAILURE_BACKOFF: Duration = Duration::from_secs(30);

/// A prover on a node: what [`ProverLoop::run`] needs.
pub struct ProverLoop {
    /// The node's handle. The node must have a verifier of `format`'s proofs: it checks the
    /// prover's own proofs before it keeps them.
    pub handle: NodeHandle,
    pub prover: RangeProver,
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
    /// The proving thread stopped, or a range's proof was lost.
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

/// The range being filled: its blocks so far, each already pushed to the prover.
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

/// A range whose last block is in, waiting for its proof.
struct ClosedRange {
    range: OpenRange,
    proof: PendingProof,
}

/// The ranges the loop works on, in chain order: each starts where the one before ends, and
/// the first where the node's chain of proofs ends.
#[derive(Default)]
struct Ranges {
    closed: VecDeque<ClosedRange>,
    open: Option<OpenRange>,
}

impl Ranges {
    /// The block the first range starts after; `None` without ranges.
    fn starts_after(&self) -> Option<BlockHash> {
        self.closed
            .front()
            .map(|closed| &closed.range)
            .or(self.open.as_ref())
            .map(|range| range.after)
    }

    /// The last block any range holds, with its height; `None` if none holds a block.
    fn last_block(&self) -> Option<(BlockHash, Height)> {
        self.open
            .iter()
            .chain(self.closed.iter().rev().map(|closed| &closed.range))
            .find(|range| !range.blocks.is_empty())
            .map(|range| (range.last, range.last_height()))
    }

    /// Where the next range starts: after the last closed range, or after `end`, the end of
    /// the node's chain of proofs, without one.
    fn next_start(&self, end: (BlockHash, Height)) -> (BlockHash, Height) {
        self.closed.back().map_or(end, |closed| {
            (closed.range.last, closed.range.last_height())
        })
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

/// What became of a closed range whose proving ended.
enum Delivered {
    /// The node kept its proof.
    Kept,
    /// The chain moved under it: a reorg, or another prover's proof the node took first.
    Abandoned,
    Failed,
}

impl ProverLoop {
    /// Proves ranges until the node stops or the proving fails.
    pub async fn run(mut self) -> LoopStopped {
        let mut ranges = Ranges::default();
        // The off-chain end the loop last reported, so that it reports each once.
        let mut reported_end = None;
        loop {
            let pace = match self.step(&mut ranges, &mut reported_end).await {
                Ok(pace) => pace,
                Err(stopped) => return stopped,
            };
            match (pace, ranges.closed.front_mut()) {
                // The first proof due can arrive before the next look at the chain.
                (Pace::Poll, Some(first)) => {
                    tokio::select! {
                        () = first.proof.wait() => {}
                        () = tokio::time::sleep(self.poll_interval) => {}
                    }
                }
                (Pace::Poll, None) => tokio::time::sleep(self.poll_interval).await,
                (Pace::Backoff, _) => tokio::time::sleep(self.failure_backoff).await,
            }
        }
    }

    /// Gives the node the proofs that are made, in chain order, then takes every block now
    /// deep enough into ranges, closing those the policy closes, while fewer ranges wait for
    /// their proofs than the prover takes. While the node's chain of proofs ends off its
    /// current chain, it waits instead, reporting each such end once in the log and while it
    /// lasts in the metrics.
    async fn step(
        &mut self,
        ranges: &mut Ranges,
        reported_end: &mut Option<BlockHash>,
    ) -> Result<Pace, LoopStopped> {
        let tip = self.handle.tip().await?;
        if let Some(num_workers) = self.prover.num_workers() {
            self.metrics.workers(num_workers);
        }
        let mut end = match proofs_end(&self.handle).await? {
            ProofsEnd::OnChain { hash, height } => {
                *reported_end = None;
                self.metrics.proof_end_off_chain(false);
                (hash, height)
            }
            ProofsEnd::OffChain { hash, height } => {
                self.metrics.heights(height.0, tip.height.0);
                self.metrics.proof_end_off_chain(true);
                self.abandon(ranges);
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
        self.metrics.heights(end.1.0, tip.height.0);
        // The ranges go on only from the end of the node's chain of proofs and on the current
        // chain: a peer's proof, or a reorg that dropped proofs or blocks, starts them again
        // from that end.
        if ranges.starts_after().is_some_and(|after| after != end.0)
            || !self.is_on_chain(ranges).await?
        {
            self.abandon(ranges);
        }
        while let Some(first) = ranges.closed.front_mut() {
            let Some(made) = first.proof.take_if_made() else {
                break;
            };
            let closed = ranges
                .closed
                .pop_front()
                .expect("the range whose proof was just taken");
            let range_end = (closed.range.last, closed.range.last_height());
            match self.deliver(closed.range, made?).await? {
                Delivered::Kept => end = range_end,
                Delivered::Abandoned => {
                    self.abandon(ranges);
                    return Ok(Pace::Poll);
                }
                Delivered::Failed => {
                    self.abandon(ranges);
                    return Ok(Pace::Backoff);
                }
            }
        }
        let mut range = match ranges.open.take() {
            Some(range) => range,
            None => self.open_range(ranges.next_start(end)),
        };
        let deep_height = tip.height.0.saturating_sub(self.policy.depth);
        loop {
            if ranges.closed.len() >= self.prover.max_ranges_in_flight() {
                ranges.open = Some(range);
                return Ok(Pace::Poll);
            }
            let next_height = Height(range.last_height().0 + 1);
            if next_height.0 > deep_height {
                ranges.open = Some(range);
                return Ok(Pace::Poll);
            }
            let Some(block_hash) = self.handle.main_chain_at(next_height).await? else {
                ranges.open = Some(range);
                return Ok(Pace::Poll);
            };
            let Some(stored) = self.handle.header(block_hash).await? else {
                ranges.open = Some(range);
                return Ok(Pace::Poll);
            };
            if stored.header.parent_hash != range.last {
                // A reorg since the range's last block was read; the next step starts again.
                ranges.open = Some(range);
                self.abandon(ranges);
                return Ok(Pace::Poll);
            }
            let Some(transactions) = self.handle.block_transactions(block_hash).await? else {
                ranges.open = Some(range);
                return Ok(Pace::Poll);
            };
            let close =
                match self
                    .policy
                    .next_block(range.blocks.len(), range.num_txs, transactions.len())
                {
                    NextBlock::CloseBefore => {
                        // The block is taken again, by the next range.
                        range = self.close(ranges, range).await?;
                        continue;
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
            self.prover.push(range.id, transactions).await?;
            if close {
                range = self.close(ranges, range).await?;
            }
        }
    }

    fn open_range(&mut self, (after, after_height): (BlockHash, Height)) -> OpenRange {
        OpenRange {
            id: self.prover.open_range(),
            after,
            after_height,
            last: after,
            blocks: Vec::new(),
            num_txs: 0,
        }
    }

    /// Whether the last block of the ranges is still on the current chain, and with it the
    /// rest: each range starts where the one before ends.
    async fn is_on_chain(&self, ranges: &Ranges) -> Result<bool, ServiceStopped> {
        let Some((last, last_height)) = ranges.last_block() else {
            return Ok(true);
        };
        Ok(self.handle.main_chain_at(last_height).await? == Some(last))
    }

    /// Gives up every range: the prover stops proving them at once, also when no next range
    /// opens until later (a wait for the chain to reach the end of the proofs).
    fn abandon(&mut self, ranges: &mut Ranges) {
        let abandoned = std::mem::take(ranges);
        if abandoned.closed.is_empty() && abandoned.open.is_none() {
            return;
        }
        self.prover.abandon_open_ranges();
        let with_blocks = abandoned
            .closed
            .iter()
            .map(|closed| &closed.range)
            .chain(&abandoned.open)
            .filter(|range| !range.blocks.is_empty());
        for range in with_blocks {
            info!(
                target: "prover",
                from_height = range.after_height.0 + 1,
                num_blocks = range.blocks.len(),
                "the chain moved under a range; starting it again"
            );
            self.metrics.range_abandoned();
        }
    }

    /// Asks for the range's proof and opens the range after it.
    async fn close(
        &mut self,
        ranges: &mut Ranges,
        range: OpenRange,
    ) -> Result<OpenRange, LoopStopped> {
        let proof = self.prover.finish(range.id).await?;
        let next_start = (range.last, range.last_height());
        ranges.closed.push_back(ClosedRange { range, proof });
        Ok(self.open_range(next_start))
    }

    /// Gives the node the proof of `range`, the first range, whose proving ended with `made`.
    async fn deliver(
        &self,
        range: OpenRange,
        made: Result<FinishedProof, NotProven>,
    ) -> Result<Delivered, LoopStopped> {
        let last_height = range.last_height();
        let (num_blocks, num_txs) = (range.blocks.len(), range.num_txs);
        let finished = match made {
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
                return Ok(Delivered::Failed);
            }
        };
        let num_proof_bytes = finished.proof_bytes.len();
        let Ok(proof_bytes) = ProofBytes::new(finished.proof_bytes) else {
            error!(target: "prover", num_proof_bytes, "a proof longer than the wire allows");
            self.metrics.failure();
            return Ok(Delivered::Failed);
        };
        let proof = AuthorizationProof {
            format: self.format.tag(),
            after: range.after,
            last: range.last,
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
                Ok(Delivered::Kept)
            }
            Err(OwnProofRefused::NotExtending | OwnProofRefused::NotOnChain) => {
                info!(
                    target: "prover",
                    to_height = last_height.0,
                    "the chain moved before the range's proof was ready"
                );
                self.metrics.range_abandoned();
                Ok(Delivered::Abandoned)
            }
            Err(refused) => {
                error!(target: "prover", ?refused, "the node refused the prover's own proof");
                self.metrics.failure();
                Ok(Delivered::Failed)
            }
        }
    }
}

#[cfg(test)]
#[path = "prover_loop_test.rs"]
mod prover_loop_test;
