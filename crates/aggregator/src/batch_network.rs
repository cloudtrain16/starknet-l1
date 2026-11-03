//! The batch network that carries batches to block producers.

use core::fmt;

use ledger_core::Batch;

/// Why a batch did not reach producers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkError {
    /// The producers ban this aggregator: it once sent an invalid proof.
    Banned,
}

impl fmt::Display for NetworkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Banned => write!(formatter, "banned by producers for an invalid proof"),
        }
    }
}

impl std::error::Error for NetworkError {}

/// Publishes batches to block producers. Publishing the same valid batch again is harmless:
/// producers deduplicate by batch hash. A batch whose proof fails gets the sender banned on every
/// attempt, which is why the aggregator checks its own proof first.
pub trait BatchNetwork {
    /// Sends `batch` to producers.
    fn publish(&mut self, batch: &Batch) -> Result<(), NetworkError>;
}
