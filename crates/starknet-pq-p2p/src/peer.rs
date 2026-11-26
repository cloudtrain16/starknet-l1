//! What the node remembers about each connected peer, and the transaction requests in flight
//! (design §5.2: `in_flight`, `known_inventory`; §3.5: per-peer sync state).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;

use crate::block::BlockHeader;
use crate::hash::{BlockHash, Digest};
use crate::recent::RecentSet;
use crate::seal::Seal;
use crate::storage::StoredHeader;
use crate::units::{PeerId, ProtocolVersion, Work};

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
    /// Whether the peer wants transaction announcements (a pool peer). Set by its `Handshake`;
    /// `None` until then.
    pub relay_txs: Option<bool>,
    /// Whether the peer is a miner: it is sent this node's block candidates. Set by its
    /// `Handshake`.
    pub seals_candidates: bool,
    /// The newest block candidate the peer sent that extends this node's tip. Kept only by a
    /// miner.
    pub candidate: Option<BlockHeader>,
    /// The protocol version agreed with the peer.
    pub version: Option<ProtocolVersion>,
    pub claimed_tip: Option<BlockHash>,
    /// The total work the peer claimed in its `Handshake`.
    pub claimed_work: Work,
    /// Transaction and block hashes the peer has, or was sent.
    pub known_inventory: RecentSet<Digest>,
    /// A `GetHeaders` awaits its reply.
    pub headers_in_flight: bool,
    /// Seconds since the Unix epoch by which the `GetHeaders` in flight must be answered.
    /// Read only while `headers_in_flight`.
    pub headers_deadline: u64,
    /// The next headers page waits for pending blocks from this peer to drain (design §3.8).
    pub headers_paused: bool,
    /// The last `Headers` reply was shorter than the maximum: its tip is known.
    pub headers_synced: bool,
    /// The most work any header received from this peer represents.
    pub best_header_work: Work,
    /// The last header received from this peer, with its height and work: where a header
    /// sync resumes, and the parent the next page must link to.
    pub last_header: Option<StoredHeader>,
    /// Headers from this peer's header sync, checked for links and proof of work (design §3.5
    /// step 1), whose transaction-ID lists are still to be requested, in chain order (step 4).
    pub header_queue: VecDeque<StoredHeader>,
    /// Headers whose transaction-ID lists were requested with `GetBlockTxIds`, in chain order.
    pub tx_ids_in_flight: VecDeque<StoredHeader>,
    /// The seals of the headers in `header_queue` and `tx_ids_in_flight`, by block hash: a
    /// queued header becomes a block with the seal it came with.
    pub queued_seals: HashMap<BlockHash, Seal>,
    /// Seconds since the Unix epoch by which the `GetBlockTxIds` in flight must be answered.
    /// Read only while `tx_ids_in_flight` is not empty.
    pub tx_ids_deadline: u64,
    /// Pending blocks from this peer's sync whose transactions are still to be requested, in
    /// chain order.
    pub sync_queue: VecDeque<BlockHash>,
    /// Blocks from `sync_queue` whose transactions were requested.
    pub sync_in_flight: BTreeSet<BlockHash>,
    /// The `GetHeaders` in flight was asked before the peer's sync ended (design §3.5 step
    /// 4): a reply that continues from the old position and does not link is dropped, with no
    /// fault of the peer's.
    pub excuse_unlinked_headers: bool,
}

impl Peer {
    pub fn new(ip: IpAddr, direction: Direction, inventory_capacity: usize) -> Self {
        Self {
            ip,
            direction,
            relay_txs: None,
            seals_candidates: false,
            candidate: None,
            version: None,
            claimed_tip: None,
            claimed_work: Work::ZERO,
            known_inventory: RecentSet::new(inventory_capacity),
            headers_in_flight: false,
            headers_deadline: 0,
            headers_paused: false,
            headers_synced: false,
            best_header_work: Work::ZERO,
            last_header: None,
            header_queue: VecDeque::new(),
            tx_ids_in_flight: VecDeque::new(),
            queued_seals: HashMap::new(),
            tx_ids_deadline: 0,
            sync_queue: VecDeque::new(),
            sync_in_flight: BTreeSet::new(),
            excuse_unlinked_headers: false,
        }
    }

    /// Whether the peer's `Handshake` was received.
    pub const fn is_handshaken(&self) -> bool {
        self.relay_txs.is_some()
    }

    /// Whether the peer keeps a transaction pool: it gets transaction announcements, and blocks
    /// right after the cheap header checks (design §2.0).
    pub fn is_pool_peer(&self) -> bool {
        self.relay_txs == Some(true)
    }

    /// Whether the peer owes a `Headers` or a `BlockTxIds` reply whose deadline is `now` or
    /// earlier. A node waits for these replies before it produces blocks again, so a peer must not be
    /// able to withhold one forever.
    pub fn is_sync_reply_overdue(&self, now: u64) -> bool {
        (self.headers_in_flight && self.headers_deadline <= now)
            || (!self.tx_ids_in_flight.is_empty() && self.tx_ids_deadline <= now)
    }

    /// Whether a header sync or a block-by-block download from this peer is under way.
    pub fn is_syncing(&self) -> bool {
        self.headers_in_flight
            || self.headers_paused
            || !self.header_queue.is_empty()
            || !self.tx_ids_in_flight.is_empty()
            || !self.sync_queue.is_empty()
            || !self.sync_in_flight.is_empty()
    }
}

/// A transaction requested from a peer, with the other announcers to fall back on (design
/// §5.3 E10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightRequest {
    pub asked: PeerId,
    pub fallbacks: VecDeque<PeerId>,
    /// Seconds since the Unix epoch after which the request is considered lost.
    pub deadline: u64,
    /// The request is a `GetBodies`: a verified proof names the transaction's pair, so its body
    /// is asked for without its authorization (design §8.8). Otherwise a `GetTxs`.
    pub body_only: bool,
}

impl InFlightRequest {
    pub fn new(asked: PeerId, deadline: u64, body_only: bool) -> Self {
        Self {
            asked,
            fallbacks: VecDeque::new(),
            deadline,
            body_only,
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
#[path = "peer_test.rs"]
mod tests;
