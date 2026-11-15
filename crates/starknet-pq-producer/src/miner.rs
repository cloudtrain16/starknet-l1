//! The nonce search (design §6.5): a dedicated thread grinds the producer's current template and
//! the headers it finds go back to the producer as own blocks. Every new template restarts the
//! search from nonce 0; the search is memoryless, so nothing is lost.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::{io, thread};

use starknet_pq_net::service::{NodeEvent, NodeHandle};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::producer::Template;
use starknet_pq_p2p::rules::ConsensusRules;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use tracing::{debug, info};

/// Nonces tried before the search checks for a newer template.
pub const NONCES_PER_CHUNK: u64 = 4_096;

/// Counters the miner keeps for the status line.
#[derive(Debug, Default)]
pub struct MinerStats {
    /// Headers the producer accepted as its own blocks.
    pub blocks_found: AtomicU64,
    /// Headers found for a template the producer had already replaced.
    pub blocks_stale: AtomicU64,
    /// PoW hashes computed.
    pub hashes: AtomicU64,
}

/// What one call to [`grind`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrindResult {
    /// The first header tried that meets the template's target, if any did.
    pub header: Option<BlockHeader>,
    /// Hashes computed: up to and including the hit, or the whole range.
    pub num_hashes: u64,
}

/// Tries `max_nonces` nonces from `first_nonce` on (wrapping) on `template`'s header and
/// stops at the first whose PoW hash under `rules` meets the header's target.
pub fn grind<R: ConsensusRules>(
    rules: &R,
    template: &Template,
    first_nonce: u64,
    max_nonces: u64,
) -> GrindResult {
    let mut header = template.header;
    let target = header.difficulty_target;
    for offset in 0..max_nonces {
        header.nonce = first_nonce.wrapping_add(offset);
        if target.is_met_by(&rules.pow_hash(&header)) {
            return GrindResult {
                header: Some(header),
                num_hashes: offset + 1,
            };
        }
    }
    GrindResult {
        header: None,
        num_hashes: max_nonces,
    }
}

/// Starts mining for the producer behind `handle`: a thread follows the producer's templates, and a
/// task hands the headers it finds back as own blocks. Both end when the service stops.
///
/// # Errors
///
/// The operating system refused the thread.
pub fn spawn<R>(handle: NodeHandle, rules: R, stats: Arc<MinerStats>) -> io::Result<JoinHandle<()>>
where
    R: ConsensusRules + Send + 'static,
{
    let (template_tx, template_rx) = channel::<Option<Template>>();
    let (found_tx, mut found_rx) = unbounded_channel::<BlockHeader>();
    let thread_stats = Arc::clone(&stats);
    thread::Builder::new()
        .name("miner".to_string())
        .spawn(move || search_thread(&rules, &template_rx, &found_tx, &thread_stats))?;
    let mut events = handle.subscribe();
    Ok(tokio::spawn(async move {
        // The producer may have emitted its first template before the subscription.
        let Ok(template) = handle.template().await else {
            return;
        };
        if template_tx.send(template).is_err() {
            return;
        }
        loop {
            tokio::select! {
                event = events.recv() => {
                    let template = match event {
                        Ok(NodeEvent::Template(template)) => template,
                        Ok(_) => continue,
                        Err(RecvError::Lagged(_)) => match handle.template().await {
                            Ok(template) => template,
                            Err(_) => break,
                        },
                        Err(RecvError::Closed) => break,
                    };
                    if template_tx.send(template).is_err() {
                        break;
                    }
                }
                found = found_rx.recv() => {
                    let Some(header) = found else { break };
                    match handle.own_block_found(header).await {
                        Ok(Ok(block_hash)) => {
                            stats.blocks_found.fetch_add(1, Ordering::Relaxed);
                            // The tip line that follows says the block is this producer's.
                            debug!(target: "producer::miner", %block_hash, nonce = header.nonce, "mined block");
                        }
                        Ok(Err(error)) => {
                            stats.blocks_stale.fetch_add(1, Ordering::Relaxed);
                            debug!(target: "producer::miner", ?error, "found block refused");
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        info!(target: "producer::miner", "miner stopped");
    }))
}

/// Grinds the newest template received, a chunk at a time, until the channel closes.
fn search_thread<R: ConsensusRules>(
    rules: &R,
    templates: &Receiver<Option<Template>>,
    found: &UnboundedSender<BlockHeader>,
    stats: &MinerStats,
) {
    let mut current: Option<Template> = None;
    let mut next_nonce = 0;
    loop {
        let newest = if current.is_none() {
            match templates.recv() {
                Ok(template) => Some(template),
                Err(_) => return,
            }
        } else {
            let mut newest = None;
            loop {
                match templates.try_recv() {
                    Ok(template) => newest = Some(template),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
            newest
        };
        if let Some(template) = newest {
            current = template;
            next_nonce = 0;
        }
        let Some(template) = &current else {
            continue;
        };
        let result = grind(rules, template, next_nonce, NONCES_PER_CHUNK);
        stats.hashes.fetch_add(result.num_hashes, Ordering::Relaxed);
        next_nonce = next_nonce.wrapping_add(result.num_hashes);
        if let Some(header) = result.header {
            if found.send(header).is_err() {
                return;
            }
            // The producer replies with the template on top of this block, or with the one that
            // superseded it; either way the next search starts from a fresh template.
            current = None;
        }
    }
}

#[cfg(test)]
#[path = "miner_test.rs"]
mod miner_test;
