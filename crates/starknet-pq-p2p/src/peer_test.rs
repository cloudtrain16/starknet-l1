use std::net::Ipv4Addr;

use super::*;
use crate::block::test_support::header;
use crate::storage::BlockStatus;
use crate::units::Height;

#[test]
fn peer_starts_unhandshaken_and_idle() {
    let peer = Peer::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Direction::Inbound, 4);
    assert!(!peer.is_handshaken());
    assert!(!peer.is_syncing());
    assert_eq!(peer.claimed_work, Work::ZERO);
}

#[test]
fn a_sync_reply_is_overdue_from_its_deadline_and_only_while_awaited() {
    let mut peer = Peer::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Direction::Outbound, 4);
    // Nothing is awaited: no deadline counts, whatever the fields hold.
    peer.headers_deadline = 10;
    peer.tx_ids_deadline = 10;
    assert!(!peer.is_sync_reply_overdue(u64::MAX));

    peer.headers_in_flight = true;
    assert!(!peer.is_sync_reply_overdue(9));
    assert!(peer.is_sync_reply_overdue(10));
    assert!(peer.is_sync_reply_overdue(11));
    peer.headers_in_flight = false;
    assert!(!peer.is_sync_reply_overdue(11));

    peer.tx_ids_in_flight.push_back(StoredHeader {
        header: header(BlockHash::default(), 0),
        height: Height(1),
        total_work: Work(2),
        status: BlockStatus::Stored,
    });
    peer.tx_ids_deadline = 20;
    assert!(!peer.is_sync_reply_overdue(19));
    assert!(peer.is_sync_reply_overdue(20));
    // Either reply being late is enough.
    peer.headers_in_flight = true;
    peer.headers_deadline = 30;
    assert!(peer.is_sync_reply_overdue(20));
    peer.tx_ids_in_flight.clear();
    assert!(!peer.is_sync_reply_overdue(29));
    assert!(peer.is_sync_reply_overdue(30));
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
    peer.header_queue.push_back(StoredHeader {
        header: header(BlockHash::default(), 0),
        height: Height(1),
        total_work: Work(2),
        status: BlockStatus::Stored,
    });
    assert!(peer.is_syncing());
    let queued = peer.header_queue.pop_front().unwrap();
    peer.tx_ids_in_flight.push_back(queued);
    assert!(peer.is_syncing());
    peer.tx_ids_in_flight.clear();
    assert!(!peer.is_syncing());
    assert!(!peer.is_pool_peer());
    peer.relay_txs = Some(false);
    assert!(peer.is_handshaken() && !peer.is_pool_peer());
    peer.relay_txs = Some(true);
    assert!(peer.is_pool_peer());
}

#[test]
fn fallbacks_exclude_the_asked_peer_and_duplicates() {
    let mut request = InFlightRequest::new(PeerId(1), 100, false);
    request.add_fallback(PeerId(1));
    request.add_fallback(PeerId(2));
    request.add_fallback(PeerId(2));
    request.add_fallback(PeerId(3));
    assert_eq!(request.fallbacks, VecDeque::from([PeerId(2), PeerId(3)]));
    request.forget(PeerId(2));
    assert_eq!(request.fallbacks, VecDeque::from([PeerId(3)]));
}
