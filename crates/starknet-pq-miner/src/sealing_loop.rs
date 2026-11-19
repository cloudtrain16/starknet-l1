//! The miner's work on a running node: a dedicated thread runs a [`Sealer`] on the node's block
//! candidates, and a task feeds it the candidates and sends each seal it finds to the peer the
//! candidate came from.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, channel};
use std::time::{Duration, Instant};
use std::{io, thread};

use starknet_pq_net::service::{NodeEvent, NodeHandle};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::units::PeerId;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::sealer::{FoundSeal, Sealer};

/// Nonces tried before the thread looks for new candidates and at the clock.
pub const NONCES_PER_CHUNK: u32 = 4_096;

/// What a miner seals with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealingConfig {
    /// The address every seal names: the node's `MinerConfig::miner_address`.
    pub miner_address: Address,
    /// A candidate is drawn again this long after the last draw, so that a miner does not stay
    /// on one producer's candidate while the tip stands.
    pub job_refresh: Duration,
    /// The seed of the draws.
    pub seed: u64,
}

/// Counters the miner keeps for the status line.
#[derive(Debug, Default)]
pub struct MinerStats {
    /// PoW hashes computed.
    pub hashes: AtomicU64,
    /// Seals found and sent to the candidate's peer.
    pub seals_sent: AtomicU64,
    /// Seals found for a candidate the node no longer held: the tip had changed, or the peer
    /// had replaced its candidate or left.
    pub seals_stale: AtomicU64,
    /// Jobs started: draws of a candidate.
    pub jobs_started: AtomicU64,
}

/// Starts sealing for the miner node behind `handle`. Both the thread and the returned task
/// end when the service stops.
///
/// # Errors
///
/// The operating system refused the thread.
pub fn spawn(
    handle: NodeHandle,
    config: SealingConfig,
    stats: Arc<MinerStats>,
) -> io::Result<JoinHandle<()>> {
    let (candidates_tx, candidates_rx) = channel::<Vec<(PeerId, BlockHeader)>>();
    let (found_tx, mut found_rx) = unbounded_channel::<FoundSeal>();
    let thread_stats = Arc::clone(&stats);
    thread::Builder::new()
        .name("miner".to_string())
        .spawn(move || sealing_thread(config, &candidates_rx, &found_tx, &thread_stats))?;
    let mut events = handle.subscribe();
    Ok(tokio::spawn(async move {
        // The node may hold candidates from before the subscription.
        let Ok(candidates) = handle.block_candidates().await else {
            return;
        };
        if candidates_tx.send(candidates).is_err() {
            return;
        }
        loop {
            tokio::select! {
                event = events.recv() => {
                    let candidates = match event {
                        Ok(NodeEvent::BlockCandidates(candidates)) => candidates,
                        Ok(_) => continue,
                        Err(RecvError::Lagged(_)) => match handle.block_candidates().await {
                            Ok(candidates) => candidates,
                            Err(_) => break,
                        },
                        Err(RecvError::Closed) => break,
                    };
                    if candidates_tx.send(candidates).is_err() {
                        break;
                    }
                }
                found = found_rx.recv() => {
                    let Some(FoundSeal { peer, block_hash, seal }) = found else { break };
                    match handle.submit_seal(peer, block_hash, seal).await {
                        Ok(true) => {
                            stats.seals_sent.fetch_add(1, Ordering::Relaxed);
                            info!(target: "miner::sealing", %block_hash, %peer, "sealed a candidate");
                        }
                        Ok(false) => {
                            stats.seals_stale.fetch_add(1, Ordering::Relaxed);
                            debug!(target: "miner::sealing", %block_hash, %peer, "seal found too late");
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        info!(target: "miner::sealing", "miner stopped");
    }))
}

/// Runs a sealer on the newest candidates received, a chunk of nonces at a time, until the
/// channel closes. Without a job it sleeps until candidates arrive or the refresh is due.
fn sealing_thread(
    config: SealingConfig,
    candidates: &Receiver<Vec<(PeerId, BlockHeader)>>,
    found: &UnboundedSender<FoundSeal>,
    stats: &MinerStats,
) {
    let mut sealer = Sealer::new(config.miner_address, config.seed);
    let mut last_draw = Instant::now();
    loop {
        let mut newest = None;
        if sealer.job().is_none() {
            let until_refresh = config.job_refresh.saturating_sub(last_draw.elapsed());
            match candidates.recv_timeout(until_refresh) {
                Ok(received) => newest = Some(received),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
        loop {
            match candidates.try_recv() {
                Ok(received) => newest = Some(received),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        if let Some(received) = newest {
            sealer.set_candidates(received);
            last_draw = Instant::now();
        } else if last_draw.elapsed() >= config.job_refresh {
            sealer.refresh();
            last_draw = Instant::now();
        }
        stats
            .jobs_started
            .store(sealer.jobs_started(), Ordering::Relaxed);
        let step = sealer.grind(NONCES_PER_CHUNK);
        stats.hashes.fetch_add(step.num_hashes, Ordering::Relaxed);
        if let Some(found_seal) = step.found
            && found.send(found_seal).is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
#[path = "sealing_loop_test.rs"]
mod sealing_loop_test;
