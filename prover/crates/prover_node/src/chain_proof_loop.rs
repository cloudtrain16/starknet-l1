//! Keeps the node's chain proof up to its last proven range (design §8.2, §8.7): whenever the
//! node holds a range's proof past the end of its chain proof, combines that proof onto the
//! chain proof and hands the result to the node, which checks it against its ranges and keeps
//! it in place of the one before. The node then drops the proofs of the ranges the chain proof
//! covers (§8.6), so the loop stays `depth` blocks below the tip: a reorg that reaches under the
//! chain proof costs every range it covers its proof.
//!
//! It runs beside the [`crate::prover_loop::ProverLoop`], which makes the ranges' proofs, and
//! asks the node what to combine each time, so a reorg that drops ranges or the chain proof
//! needs nothing here: the next step is computed from what the node holds then.

use std::sync::Arc;
use std::time::Duration;

use starknet_pq_net::service::NodeHandle;
use starknet_pq_p2p::authorization_proof::{ChainProof, ProofBytes, ProofOutput};
use starknet_pq_p2p::node::ChainProofStep;
use starknet_pq_p2p::units::Height;
use tracing::{info, warn};

use crate::proof_format::ProofFormat;
use crate::prover_loop::LoopStopped;
use crate::prover_metrics::ProverMetrics;
use crate::range_prover::Combiner;
use crate::worker_protocol::{MAX_PROOFS_PER_COMBINE, ProofToCombine};

/// Everything the loop takes.
pub struct ChainProofLoop {
    pub handle: NodeHandle,
    pub combiner: Combiner,
    pub format: ProofFormat,
    pub metrics: Arc<ProverMetrics>,
    /// The blocks above a range's last block before the range is combined onto the chain
    /// proof: a range ending at height `h` is taken once the tip is at `h + depth` or above.
    pub depth: u64,
    /// The time between two looks at the node when there is nothing to combine.
    pub poll_interval: Duration,
    /// The wait after a combine that failed, or whose proof the node refused, before the next
    /// look.
    pub failure_backoff: Duration,
}

/// The greatest height a range may end at to be combined while the tip is at `tip_height`: the
/// one with `depth` blocks above it. `None` while the chain is shorter than `depth`: no block
/// is deep enough.
fn deepest_height_to_combine(tip_height: Height, depth: u64) -> Option<Height> {
    tip_height.0.checked_sub(depth).map(Height)
}

/// What became of one step.
enum Stepped {
    /// The chain proof reaches the node's last range with transactions.
    NothingToDo,
    /// The node kept a chain proof one range further.
    Extended,
    /// The combine failed, or the node refused its proof.
    Failed,
}

impl ChainProofLoop {
    /// Extends the chain proof until the node stops or the proving thread is gone.
    pub async fn run(self) -> LoopStopped {
        loop {
            match self.step().await {
                // Another range may wait already: look again at once.
                Ok(Stepped::Extended) => {}
                Ok(Stepped::NothingToDo) => tokio::time::sleep(self.poll_interval).await,
                Ok(Stepped::Failed) => tokio::time::sleep(self.failure_backoff).await,
                Err(stopped) => return stopped,
            }
        }
    }

    async fn step(&self) -> Result<Stepped, LoopStopped> {
        // What the node holds now, whoever changed it: a restart restores a chain proof, and a
        // reorg drops one, without a step of this loop.
        let held_height = self.handle.chain_proof_height().await?;
        self.metrics
            .chain_proof_height(held_height.map_or(0, |height| height.0));
        // As many ranges as one combine takes: a prover that is behind catches up by that
        // many per job.
        let max_ranges = MAX_PROOFS_PER_COMBINE;
        let tip_height = self.handle.tip().await?.height;
        let Some(max_height) = deepest_height_to_combine(tip_height, self.depth) else {
            return Ok(Stepped::NothingToDo);
        };
        let Some(step) = self
            .handle
            .next_chain_proof_step(max_ranges, max_height)
            .await?
        else {
            return Ok(Stepped::NothingToDo);
        };
        let ChainProofStep { chain, ranges } = step;
        let end = ranges.last().expect("a step holds a range");
        let (last, last_height) = (end.last, end.last_height);
        let to_combine = |proof: &ProofBytes, output: ProofOutput| ProofToCombine {
            proof_bytes: proof.as_slice().to_vec(),
            output: output.0,
        };
        // Onto the chain proof, or onto the first range's own proof while the node holds none:
        // the chain proof up to the first range is that range's proof.
        let (first, next): (ProofToCombine, Vec<ProofToCombine>) = {
            let mut proofs = ranges
                .iter()
                .map(|range| to_combine(&range.proof, range.output));
            match &chain {
                Some((chain_proof, chain_output)) => {
                    (to_combine(chain_proof, *chain_output), proofs.collect())
                }
                None => {
                    let first = proofs.next().expect("a step holds a range");
                    (first, proofs.collect())
                }
            }
        };
        let num_folds = next.len();
        let (proof, combining_time) = if next.is_empty() {
            // One range and no chain proof: nothing to prove.
            (ranges[0].proof.clone(), Duration::ZERO)
        } else {
            let mut pending = self.combiner.combine(first, next).await?;
            pending.wait().await;
            let combined = pending
                .take_if_made()
                .expect("waited for just above")
                .map_err(|_| LoopStopped::WorkerStopped)?;
            let combined = match combined {
                Ok(combined) => combined,
                Err(error) => {
                    // The chain may have moved under the proofs; the next step is computed
                    // again from what the node holds.
                    warn!(target: "prover", %error, "the chain proof was not extended");
                    self.metrics.chain_proof_failure();
                    return Ok(Stepped::Failed);
                }
            };
            let Ok(proof) = ProofBytes::new(combined.proof_bytes) else {
                warn!(target: "prover", "a combined proof over the size the protocol carries");
                self.metrics.chain_proof_failure();
                return Ok(Stepped::Failed);
            };
            (proof, combined.proving_time)
        };
        let chain_proof = ChainProof {
            format: self.format.tag(),
            last,
            proof,
        };
        match self.handle.add_chain_proof(chain_proof).await? {
            Ok(()) => {
                let height = last_height.0;
                self.metrics
                    .chain_proof_extended(height, num_folds, combining_time);
                info!(
                    target: "prover",
                    %last,
                    height,
                    num_folds,
                    combining_ms = combining_time.as_millis(),
                    "chain proof extended"
                );
                Ok(Stepped::Extended)
            }
            Err(refused) => {
                // A reorg between the step and its proof, most likely.
                warn!(target: "prover", %refused, %last, "the node refused the chain proof");
                self.metrics.chain_proof_failure();
                Ok(Stepped::Failed)
            }
        }
    }
}

#[cfg(test)]
#[path = "chain_proof_loop_test.rs"]
mod chain_proof_loop_test;
