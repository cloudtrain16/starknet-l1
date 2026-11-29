//! A prover's figures, as the lines it adds to the devnet's metrics endpoint: ranges proven,
//! proving time and proof size (design §8.7).

use std::sync::Mutex;
use std::time::Duration;

use starknet_pq_devnet::metrics_endpoint::Exposition;
use starknet_pq_metrics::histogram::Histogram;

/// Bucket bounds of the proving time per range, in milliseconds: a range of a few transactions
/// under the insecure test format takes seconds, one of a hundred under the standard format a
/// few minutes.
pub const PROVING_TIME_BOUNDS_MS: &[u64] = &[
    1_000, 2_000, 5_000, 10_000, 30_000, 60_000, 120_000, 300_000, 600_000, 1_200_000, 3_600_000,
];

/// The prover's figures since the process started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProverFigures {
    /// Ranges whose proof the node kept, empty ranges included.
    pub ranges_proven: u64,
    /// Blocks of those ranges.
    pub blocks_proven: u64,
    /// Transactions of those ranges.
    pub txs_proven: u64,
    /// Proof bytes of those ranges; an empty range has none.
    pub proof_bytes_total: u64,
    /// Bytes of the last proof of a range with transactions; 0 before the first.
    pub last_proof_bytes: u64,
    /// Ranges given up before their proof was kept: a reorg, or another prover's proof that
    /// the node took first.
    pub ranges_abandoned: u64,
    /// Ranges that could not be proven, or whose proof the node refused: a fault, logged.
    pub failures: u64,
    /// The height of the end of the node's chain of proofs.
    pub proven_height: u64,
    /// The height of the node's tip when the prover last looked.
    pub tip_height: u64,
    /// Whether the end of the node's chain of proofs was off its current chain when the prover
    /// last looked, so that the prover waits instead of proving.
    pub proof_end_off_chain: bool,
    /// Proving workers connected when the prover last looked; `None` for a prover that proves
    /// in its own process.
    pub num_workers: Option<u64>,
    /// The proving time per range kept.
    pub proving_time: Histogram,
    /// The height the node's chain proof reaches, when the prover last looked; 0 while it
    /// holds none.
    pub chain_proof_height: u64,
    /// Times a range's proof was combined onto the chain proof and the node kept the result.
    pub chain_proofs_combined: u64,
    /// Milliseconds spent combining them.
    pub chain_proof_combining_ms: u64,
    /// Combines that failed, or chain proofs the node refused.
    pub chain_proof_failures: u64,
}

impl Default for ProverFigures {
    fn default() -> Self {
        Self {
            ranges_proven: 0,
            blocks_proven: 0,
            txs_proven: 0,
            proof_bytes_total: 0,
            last_proof_bytes: 0,
            ranges_abandoned: 0,
            failures: 0,
            proven_height: 0,
            tip_height: 0,
            proof_end_off_chain: false,
            num_workers: None,
            proving_time: Histogram::new(PROVING_TIME_BOUNDS_MS),
            chain_proof_height: 0,
            chain_proofs_combined: 0,
            chain_proof_combining_ms: 0,
            chain_proof_failures: 0,
        }
    }
}

/// [`ProverFigures`] shared by the prover loop, which updates them, and the metrics endpoint,
/// which reads them.
#[derive(Default)]
pub struct ProverMetrics {
    figures: Mutex<ProverFigures>,
}

/// A kept range, as [`ProverMetrics::range_proven`] counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenRange {
    pub num_blocks: usize,
    pub num_txs: usize,
    pub num_proof_bytes: usize,
    pub proving_time: Duration,
}

impl ProverMetrics {
    /// The figures now.
    pub fn figures(&self) -> ProverFigures {
        self.lock().clone()
    }

    pub fn range_proven(&self, range: ProvenRange) {
        let mut figures = self.lock();
        figures.ranges_proven += 1;
        figures.blocks_proven += count(range.num_blocks);
        figures.txs_proven += count(range.num_txs);
        figures.proof_bytes_total += count(range.num_proof_bytes);
        if range.num_proof_bytes > 0 {
            figures.last_proof_bytes = count(range.num_proof_bytes);
        }
        let proving_time_ms = u64::try_from(range.proving_time.as_millis()).unwrap_or(u64::MAX);
        figures.proving_time.observe_ms(proving_time_ms);
    }

    pub fn range_abandoned(&self) {
        self.lock().ranges_abandoned += 1;
    }

    pub fn failure(&self) {
        self.lock().failures += 1;
    }

    /// Records where the chain of proofs ends and where the tip is.
    pub fn heights(&self, proven_height: u64, tip_height: u64) {
        let mut figures = self.lock();
        figures.proven_height = proven_height;
        figures.tip_height = tip_height;
    }

    /// Records whether the end of the node's chain of proofs is off its current chain.
    pub fn proof_end_off_chain(&self, off_chain: bool) {
        self.lock().proof_end_off_chain = off_chain;
    }

    /// Records how many proving workers are connected.
    pub fn workers(&self, num_workers: usize) {
        self.lock().num_workers = Some(count(num_workers));
    }

    /// Records that the node kept a chain proof up to `height`, made of `num_folds` proofs
    /// combined onto the one before in `combining_time`; 0 folds for the chain proof up to the
    /// first range, which is that range's own proof.
    pub fn chain_proof_extended(&self, height: u64, num_folds: usize, combining_time: Duration) {
        let mut figures = self.lock();
        figures.chain_proof_height = height;
        figures.chain_proofs_combined += count(num_folds);
        figures.chain_proof_combining_ms = figures
            .chain_proof_combining_ms
            .saturating_add(u64::try_from(combining_time.as_millis()).unwrap_or(u64::MAX));
    }

    /// Records the height the node's chain proof reaches now; 0 while it holds none.
    pub fn chain_proof_height(&self, height: u64) {
        self.lock().chain_proof_height = height;
    }

    pub fn chain_proof_failure(&self) {
        self.lock().chain_proof_failures += 1;
    }

    /// The figures in the Prometheus text format, each line with its `# HELP` and `# TYPE`.
    pub fn render(&self) -> String {
        let figures = self.figures();
        let mut out = Exposition::new();
        out.counter(
            "spq_prover_ranges_proven_total",
            "Ranges whose authorization proof the node kept, empty ranges included.",
            figures.ranges_proven,
        );
        out.counter(
            "spq_prover_blocks_proven_total",
            "Blocks of the ranges proven.",
            figures.blocks_proven,
        );
        out.counter(
            "spq_prover_txs_proven_total",
            "Transactions of the ranges proven.",
            figures.txs_proven,
        );
        out.counter(
            "spq_prover_proof_bytes_total",
            "Bytes of the proofs of the ranges proven.",
            figures.proof_bytes_total,
        );
        out.gauge(
            "spq_prover_proof_bytes",
            "Bytes of the last proof of a range with transactions.",
            figures.last_proof_bytes,
        );
        out.counter(
            "spq_prover_ranges_abandoned_total",
            "Ranges given up before their proof was kept, after a reorg or another prover's proof.",
            figures.ranges_abandoned,
        );
        out.counter(
            "spq_prover_failures_total",
            "Ranges that could not be proven or whose proof the node refused.",
            figures.failures,
        );
        out.gauge(
            "spq_prover_proven_height",
            "Height of the end of the node's chain of authorization proofs.",
            figures.proven_height,
        );
        out.gauge(
            "spq_prover_lag_blocks",
            "Blocks between the end of the chain of proofs and the tip.",
            figures.tip_height.saturating_sub(figures.proven_height),
        );
        out.gauge(
            "spq_prover_proof_end_off_chain",
            "1 while the end of the node's chain of proofs is off its current chain, so the prover waits.",
            u64::from(figures.proof_end_off_chain),
        );
        if let Some(num_workers) = figures.num_workers {
            out.gauge(
                "spq_prover_workers",
                "Proving workers connected to the prover, which proves on them.",
                num_workers,
            );
        }
        out.gauge(
            "spq_prover_chain_proof_height",
            "Height the node's chain proof reaches: one proof for every range up to it.",
            figures.chain_proof_height,
        );
        out.counter(
            "spq_prover_chain_proofs_combined_total",
            "Times a range's proof was combined onto the chain proof and the node kept it.",
            figures.chain_proofs_combined,
        );
        out.counter(
            "spq_prover_chain_proof_combining_ms_total",
            "Milliseconds spent combining ranges' proofs onto the chain proof.",
            figures.chain_proof_combining_ms,
        );
        out.counter(
            "spq_prover_chain_proof_failures_total",
            "Combines that failed, and chain proofs the node refused.",
            figures.chain_proof_failures,
        );
        out.histogram(
            "spq_prover_proving_seconds",
            "Time the prover spent proving each range kept, not counting waits for blocks.",
            &figures.proving_time,
        );
        out.into_text()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ProverFigures> {
        // A panic while the lock is held leaves figures that are still whole numbers.
        self.figures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// `value` as a figure; a `usize` beyond `u64` cannot occur on the platforms this runs on.
fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "prover_metrics_test.rs"]
mod prover_metrics_test;
