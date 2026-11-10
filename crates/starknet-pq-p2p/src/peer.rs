//! What the node remembers about each connected peer, and the batch requests in flight
//! (design §5.2: `in_flight`, `known_inventory`; §3.5: per-peer sync state).

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;

use crate::hash::{BlockHash, Digest};
use crate::recent::RecentSet;
use crate::types::{PeerId, ProtocolVersion, Role, Work};

/// Who opened the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// A connected peer.
#[derive(Debug)]
pub struct Peer {
    pub ip: IpAddr,
    pub direction: Direction,
    /// Set by the peer's `Handshake`; `None` until then.
    pub role: Option<Role>,
    /// The protocol version agreed with the peer.
    pub version: Option<ProtocolVersion>,
    pub claimed_tip: Option<BlockHash>,
    /// The total work the peer claimed in its `Handshake`.
    pub claimed_work: Work,
    /// Batch and block hashes the peer has, or was sent.
    pub known_inventory: RecentSet<Digest>,
    /// A `GetHeaders` awaits its reply.
    pub headers_in_flight: bool,
    /// The next headers page waits for pending blocks from this peer to drain (design §3.8).
    pub headers_paused: bool,
    /// The last `Headers` reply was shorter than the maximum: its tip is known.
    pub headers_synced: bool,
    /// The most work any header received from this peer represents.
    pub best_header_work: Work,
    /// The last header received from this peer, where a paused header sync resumes.
    pub last_header: Option<BlockHash>,
    /// Pending blocks from this peer's headers whose batches are still to be requested, in
    /// chain order (design §3.5 step 4).
    pub sync_queue: VecDeque<BlockHash>,
    /// Blocks from `sync_queue` whose batches were requested.
    pub sync_in_flight: BTreeSet<BlockHash>,
}

impl Peer {
    pub fn new(ip: IpAddr, direction: Direction, inventory_capacity: usize) -> Self {
        Self {
            ip,
            direction,
            role: None,
            version: None,
            claimed_tip: None,
            claimed_work: Work::ZERO,
            known_inventory: RecentSet::new(inventory_capacity),
            headers_in_flight: false,
            headers_paused: false,
            headers_synced: false,
            best_header_work: Work::ZERO,
            last_header: None,
            sync_queue: VecDeque::new(),
            sync_in_flight: BTreeSet::new(),
        }
    }

    /// Whether the peer's `Handshake` was received.
    pub const fn is_handshaken(&self) -> bool {
        self.role.is_some()
    }

    /// Whether a header sync or a block-by-block download from this peer is under way.
    pub fn is_syncing(&self) -> bool {
        self.headers_in_flight
            || self.headers_paused
            || !self.sync_queue.is_empty()
            || !self.sync_in_flight.is_empty()
    }
}

/// A batch requested from a peer, with the other announcers to fall back on (design §5.3 E10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightRequest {
    pub asked: PeerId,
    pub fallbacks: VecDeque<PeerId>,
    /// Seconds since the Unix epoch after which the request is considered lost.
    pub deadline: u64,
}

impl InFlightRequest {
    pub fn new(asked: PeerId, deadline: u64) -> Self {
        Self {
            asked,
            fallbacks: VecDeque::new(),
            deadline,
        }
    }

    /// Adds a fallback source, unless it is the asked peer or already listed.
    pub fn add_fallback(&mut self, peer: PeerId) {
        if peer != self.asked && !self.fallbacks.contains(&peer) {
            self.fallbacks.push_back(peer);
        }
    }

    /// Drops a peer from the fallbacks, e.g. because it disconnected.
    pub fn forget(&mut self, peer: PeerId) {
        self.fallbacks.retain(|fallback| *fallback != peer);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn peer_starts_unhandshaken_and_idle() {
        let peer = Peer::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Direction::Inbound, 4);
        assert!(!peer.is_handshaken());
        assert!(!peer.is_syncing());
        assert_eq!(peer.claimed_work, Work::ZERO);
    }

    #[test]
    fn syncing_covers_every_phase() {
        let mut peer = Peer::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Direction::Outbound, 4);
        peer.headers_in_flight = true;
        assert!(peer.is_syncing());
        peer.headers_in_flight = false;
        peer.sync_queue.push_back(BlockHash::default());
        assert!(peer.is_syncing());
        peer.sync_queue.clear();
        peer.sync_in_flight.insert(BlockHash::default());
        assert!(peer.is_syncing());
        peer.sync_in_flight.clear();
        peer.headers_paused = true;
        assert!(peer.is_syncing());
        peer.headers_paused = false;
        assert!(!peer.is_syncing());
    }

    #[test]
    fn fallbacks_exclude_the_asked_peer_and_duplicates() {
        let mut request = InFlightRequest::new(PeerId(1), 100);
        request.add_fallback(PeerId(1));
        request.add_fallback(PeerId(2));
        request.add_fallback(PeerId(2));
        request.add_fallback(PeerId(3));
        assert_eq!(request.fallbacks, VecDeque::from([PeerId(2), PeerId(3)]));
        request.forget(PeerId(2));
        assert_eq!(request.fallbacks, VecDeque::from([PeerId(3)]));
    }
}
