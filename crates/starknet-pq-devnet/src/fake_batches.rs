//! Fabricated batches for a development network, standing in for the batch network that no
//! aggregator publishes into yet. The batches carry mock proofs and no transactions behind their
//! summaries: they exercise the pool, templates and relay, nothing else. The `MAX_FAKE_*`
//! bounds shape the fabricated batches and sit inside the devnet's real limits
//! ([`crate::chain_params`]); they are not protocol values.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use starknet_pq_net::service::NodeHandle;
use starknet_pq_p2p::hash::{Digest, StateRoot};
use starknet_pq_p2p::mock_proof_verifier::MockProofVerifier;
use starknet_pq_p2p::types::{Batch, BatchOutput, TransactionSummary};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Transactions per fabricated batch, at most.
pub const MAX_FAKE_TXS: u64 = 8;
pub const MIN_FAKE_GAS: u64 = 1_000;
/// At most the devnet's [`crate::chain_params::GAS_MAX`], so that every batch is includable.
pub const MAX_FAKE_GAS: u64 = 50_000;
/// Prices are drawn from `1..=MAX_FAKE_PRICE`; the base price is 1, so all pay.
pub const MAX_FAKE_PRICE: u64 = 20;
/// Batches per minute, at most: one every 10 ms.
pub const MAX_BATCHES_PER_MINUTE: u64 = 6_000;

/// Counters the injector keeps for the status line.
#[derive(Debug, Default)]
pub struct InjectorStats {
    /// Batches the producer admitted to its pool.
    pub admitted: AtomicU64,
    /// Batches the producer refused (pool full, priced out, or a duplicate).
    pub refused: AtomicU64,
}

/// A deterministic stream of fabricated batches, all anchored at one state root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeBatches {
    generator: SplitMix64,
    anchor: StateRoot,
    aggregator: Digest,
    next_index: u64,
}

impl FakeBatches {
    /// Batches from `seed`, anchored at `anchor`; the aggregator address derives from the seed.
    pub fn new(seed: u64, anchor: StateRoot) -> Self {
        let mut aggregator = [0; 32];
        aggregator[24..].copy_from_slice(&seed.to_be_bytes());
        Self {
            generator: SplitMix64(seed),
            anchor,
            aggregator: Digest(aggregator),
            next_index: 0,
        }
    }

    /// The next batch: 1 to [`MAX_FAKE_TXS`] transactions with random gas and price, and the
    /// batch's index as its bodies, so that no two batches of one stream collide.
    pub fn next_batch(&mut self) -> Batch {
        let num_txs = self.generator.in_range(1, MAX_FAKE_TXS);
        let transactions = (0..num_txs)
            .map(|_| TransactionSummary {
                gas: self.generator.in_range(MIN_FAKE_GAS, MAX_FAKE_GAS),
                price: self.generator.in_range(1, MAX_FAKE_PRICE),
            })
            .collect();
        let output = BatchOutput::new(self.aggregator, self.anchor, transactions)
            .expect("1 to MAX_FAKE_TXS transactions is within the batch limits")
            .with_bodies(self.next_index.to_be_bytes().to_vec())
            .expect("8 bytes of bodies is within the limit");
        self.next_index += 1;
        let proof = MockProofVerifier::prove(&output);
        Batch::new(output, proof).expect("a mock proof is within the proof size limit")
    }
}

/// Submits a batch from `batches` to the producer behind `handle` every `60 / batches_per_minute`
/// seconds (at least 1, at most [`MAX_BATCHES_PER_MINUTE`]) until the service stops.
pub fn spawn(
    handle: NodeHandle,
    mut batches: FakeBatches,
    batches_per_minute: u64,
    stats: Arc<InjectorStats>,
) -> JoinHandle<()> {
    let batches_per_minute = batches_per_minute.clamp(1, MAX_BATCHES_PER_MINUTE);
    let interval = Duration::from_millis(60_000 / batches_per_minute);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let batch = batches.next_batch();
            let batch_hash = batch.hash();
            match handle.submit_batch(batch).await {
                Ok(true) => {
                    stats.admitted.fetch_add(1, Ordering::Relaxed);
                    debug!(target: "producer::injector", %batch_hash, "batch admitted");
                }
                Ok(false) => {
                    stats.refused.fetch_add(1, Ordering::Relaxed);
                    debug!(target: "producer::injector", %batch_hash, "batch refused");
                }
                Err(_) => break,
            }
        }
        warn!(target: "producer::injector", "injector stopped");
    })
}

/// SplitMix64, the generator of Steele, Lea and Flood (2014); its output is uniform enough
/// for fabricated gas and price values.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// A value in `min..=max`, with a slight bias towards low values that does not matter
    /// here.
    fn in_range(&mut self, min: u64, max: u64) -> u64 {
        min + self.next_u64() % (max - min + 1)
    }
}

#[cfg(test)]
#[path = "fake_batches_test.rs"]
mod fake_batches_test;
