//! What the service's connections carried and what handling it cost, per kind of message.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use starknet_pq_p2p::message::Message;

/// The number of kinds of message.
pub const NUM_MESSAGE_KINDS: usize = Message::KIND_NAMES.len();

/// The figures of one kind of message since the service started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MessageKindStats {
    /// Messages read from peers.
    pub num_received: u64,
    /// Bytes of the frames of the messages read, length prefixes included.
    pub received_bytes: u64,
    /// Messages written to peers.
    pub num_sent: u64,
    /// Bytes of the frames of the messages written, length prefixes included.
    pub sent_bytes: u64,
    /// Time the node took to handle the messages read, in nanoseconds: for a transaction
    /// payload its signature verifications, for a block its validation and execution.
    pub handling_nanos: u64,
}

#[derive(Default)]
struct KindCounters {
    num_received: AtomicU64,
    received_bytes: AtomicU64,
    num_sent: AtomicU64,
    sent_bytes: AtomicU64,
    handling_nanos: AtomicU64,
}

/// Counters per kind of message, written by the connections' tasks and the service loop and
/// read by whoever reports them. A kind is a [`Message::kind`].
#[derive(Default)]
pub struct MessageStats {
    kinds: [KindCounters; NUM_MESSAGE_KINDS],
}

/// `num_bytes` as a counter increment.
fn bytes_u64(num_bytes: usize) -> u64 {
    u64::try_from(num_bytes).unwrap_or(u64::MAX)
}

impl MessageStats {
    /// A message of `kind` was read in a frame of `frame_bytes` bytes.
    ///
    /// # Panics
    ///
    /// If `kind` is not a [`Message::kind`].
    pub fn record_received(&self, kind: usize, frame_bytes: usize) {
        let counters = &self.kinds[kind];
        counters.num_received.fetch_add(1, Ordering::Relaxed);
        counters
            .received_bytes
            .fetch_add(bytes_u64(frame_bytes), Ordering::Relaxed);
    }

    /// A message of `kind` was written in a frame of `frame_bytes` bytes.
    ///
    /// # Panics
    ///
    /// If `kind` is not a [`Message::kind`].
    pub fn record_sent(&self, kind: usize, frame_bytes: usize) {
        let counters = &self.kinds[kind];
        counters.num_sent.fetch_add(1, Ordering::Relaxed);
        counters
            .sent_bytes
            .fetch_add(bytes_u64(frame_bytes), Ordering::Relaxed);
    }

    /// The node took `elapsed` to handle a message of `kind`.
    ///
    /// # Panics
    ///
    /// If `kind` is not a [`Message::kind`].
    pub fn record_handling(&self, kind: usize, elapsed: Duration) {
        self.kinds[kind].handling_nanos.fetch_add(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// The figures now, at each kind's [`Message::kind`]; its name is at the same index of
    /// [`Message::KIND_NAMES`].
    pub fn snapshot(&self) -> [MessageKindStats; NUM_MESSAGE_KINDS] {
        core::array::from_fn(|kind| {
            let counters = &self.kinds[kind];
            MessageKindStats {
                num_received: counters.num_received.load(Ordering::Relaxed),
                received_bytes: counters.received_bytes.load(Ordering::Relaxed),
                num_sent: counters.num_sent.load(Ordering::Relaxed),
                sent_bytes: counters.sent_bytes.load(Ordering::Relaxed),
                handling_nanos: counters.handling_nanos.load(Ordering::Relaxed),
            }
        })
    }
}

#[cfg(test)]
#[path = "message_stats_test.rs"]
mod message_stats_test;
