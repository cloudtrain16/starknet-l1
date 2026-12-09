//! The connection manager (design §1.2): which discovered nodes to dial, slot refill, backoff
//! after failed dials and disconnects, caps on inbound connections, and bans. The design is reth's
//! `PeersManager`, reduced to what Starknet L1 needs; without I/O, the service drives it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};

/// How long to wait before dialing an address again after a failed dial, by number of
/// failures: the first failure waits `low`, the second `medium`, the third `high`, then `max`.
/// All in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackoffDurations {
    pub low: u64,
    pub medium: u64,
    pub high: u64,
    pub max: u64,
}

impl Default for BackoffDurations {
    fn default() -> Self {
        Self {
            low: 30,
            medium: 3 * 60,
            high: 15 * 60,
            max: 60 * 60,
        }
    }
}

impl BackoffDurations {
    /// The wait after the `failures`-th consecutive failure.
    pub const fn for_failures(&self, failures: u32) -> u64 {
        match failures {
            0 | 1 => self.low,
            2 => self.medium,
            3 => self.high,
            _ => self.max,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerManagerConfig {
    /// Outbound connections to keep: the design's "~8".
    pub max_outbound: usize,
    /// Inbound connections accepted at once (design §1.2, open: the value).
    pub max_inbound: usize,
    /// Inbound connections accepted at once from one IP address. A loopback address is exempt,
    /// so that a network on one machine is not held to it.
    pub max_inbound_per_ip: usize,
    pub backoff: BackoffDurations,
    /// Seconds before dialing a peer again after a disconnect (design §4.7,
    /// `reconnect_backoff`).
    pub reconnect_backoff_secs: u64,
    /// Consecutive failed dials after which a candidate is forgotten.
    pub max_dial_failures: u32,
    /// Seconds before dialing a static peer again after a failed dial or a disconnect.
    pub static_retry_secs: u64,
}

impl Default for PeerManagerConfig {
    fn default() -> Self {
        Self {
            max_outbound: 8,
            max_inbound: 32,
            max_inbound_per_ip: 4,
            backoff: BackoffDurations::default(),
            reconnect_backoff_secs: 60,
            max_dial_failures: 8,
            static_retry_secs: 5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    failures: u32,
    /// Seconds since the Unix epoch before which the candidate is not dialed.
    retry_at: u64,
}

/// Tracks candidates, dials and connections by address.
#[derive(Debug)]
pub struct PeerManager {
    config: PeerManagerConfig,
    candidates: BTreeMap<SocketAddr, Candidate>,
    /// Addresses the operator named. They are dialed again at a short fixed interval for as
    /// long as they are not connected, and never forgotten: the operator knows the peer
    /// exists, and it may simply not be up yet.
    static_peers: BTreeSet<SocketAddr>,
    /// Static peers taken back while they were being dialed or connected: when the dial fails
    /// or the connection closes, the address is forgotten, not offered again.
    taken_back: BTreeSet<SocketAddr>,
    dialing: BTreeSet<SocketAddr>,
    outbound: BTreeSet<SocketAddr>,
    inbound: BTreeSet<SocketAddr>,
    /// IP → the first second since the Unix epoch at which it is no longer banned.
    bans: HashMap<IpAddr, u64>,
}

impl PeerManager {
    pub fn new(config: PeerManagerConfig) -> Self {
        Self {
            config,
            candidates: BTreeMap::new(),
            static_peers: BTreeSet::new(),
            taken_back: BTreeSet::new(),
            dialing: BTreeSet::new(),
            outbound: BTreeSet::new(),
            inbound: BTreeSet::new(),
            bans: HashMap::new(),
        }
    }

    pub fn num_outbound(&self) -> usize {
        self.outbound.len()
    }

    pub fn num_inbound(&self) -> usize {
        self.inbound.len()
    }

    pub fn num_candidates(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_connected(&self, addr: SocketAddr) -> bool {
        self.outbound.contains(&addr) || self.inbound.contains(&addr)
    }

    /// Takes back [`Self::add_static_peer`]: the address is not dialed again. A dial under
    /// way runs to its end and a connection stays until it closes; neither makes the address
    /// a candidate again.
    pub fn remove_static_peer(&mut self, addr: SocketAddr) {
        if self.static_peers.remove(&addr) {
            self.candidates.remove(&addr);
            if self.dialing.contains(&addr) || self.outbound.contains(&addr) {
                self.taken_back.insert(addr);
            }
        }
    }

    /// Whether the operator named `addr` ([`Self::add_static_peer`]).
    pub fn is_static_peer(&self, addr: SocketAddr) -> bool {
        self.static_peers.contains(&addr)
    }

    /// Whether `ip` is banned at `now`.
    pub fn is_banned(&self, ip: IpAddr, now: u64) -> bool {
        self.bans.get(&ip).is_some_and(|until| *until > now)
    }

    /// Offers a discovered address. Known, connected, dialing or banned addresses are ignored.
    pub fn add_candidate(&mut self, addr: SocketAddr, now: u64) {
        if !self.is_banned(addr.ip(), now) {
            self.insert_candidate(addr);
        }
    }

    /// Makes `addr` a candidate to dial now, unless it is one already, is connected or is
    /// being dialed.
    fn insert_candidate(&mut self, addr: SocketAddr) {
        if self.is_connected(addr)
            || self.dialing.contains(&addr)
            || self.candidates.contains_key(&addr)
        {
            return;
        }
        self.candidates.insert(
            addr,
            Candidate {
                failures: 0,
                retry_at: 0,
            },
        );
    }

    /// Names a static peer: dialed now, unless it is connected or being dialed, even if it was
    /// waiting out a backoff as a discovered address. One whose IP is banned is kept and
    /// dialed when the ban ends: [`Self::next_dials`] passes over it until then.
    pub fn add_static_peer(&mut self, addr: SocketAddr) {
        self.static_peers.insert(addr);
        self.taken_back.remove(&addr);
        self.candidates.remove(&addr);
        self.insert_candidate(addr);
    }

    /// Addresses to dial now to fill the outbound slots; each is marked dialing until
    /// [`Self::dial_succeeded`] or [`Self::dial_failed`].
    /// Each address comes with the failures recorded against it so far, which a failed dial
    /// passes back to [`Self::dial_failed`] to continue the backoff ladder.
    pub fn next_dials(&mut self, now: u64) -> Vec<(SocketAddr, u32)> {
        let mut dials = Vec::new();
        let free = self
            .config
            .max_outbound
            .saturating_sub(self.outbound.len() + self.dialing.len());
        for (addr, candidate) in &self.candidates {
            if dials.len() >= free {
                break;
            }
            if candidate.retry_at <= now && !self.is_banned(addr.ip(), now) {
                dials.push((*addr, candidate.failures));
            }
        }
        for (addr, _) in &dials {
            self.candidates.remove(addr);
            self.dialing.insert(*addr);
        }
        dials
    }

    /// A dial completed: the address holds an outbound slot.
    pub fn dial_succeeded(&mut self, addr: SocketAddr) {
        self.dialing.remove(&addr);
        self.outbound.insert(addr);
    }

    /// A dial failed: back off, or forget the address after too many failures. `failures`
    /// counts this one. A static peer is dialed again after the static interval, whatever the
    /// count.
    pub fn dial_failed(&mut self, addr: SocketAddr, now: u64, failures: u32) {
        self.dialing.remove(&addr);
        if self.taken_back.remove(&addr) {
            return;
        }
        let wait = if self.static_peers.contains(&addr) {
            self.config.static_retry_secs
        } else if failures >= self.config.max_dial_failures {
            return;
        } else {
            self.config.backoff.for_failures(failures)
        };
        let retry_at = now.saturating_add(wait);
        self.candidates
            .insert(addr, Candidate { failures, retry_at });
    }

    /// Whether an inbound connection from `addr` may be kept: its IP is not banned, and the
    /// caps on all inbound connections and on those of one IP leave room. Asked as soon as the
    /// connection is accepted, before anything is read from it, and the connection counts from
    /// then until [`Self::disconnected`], whether or not it ever completes its preamble.
    pub fn accept_inbound(&mut self, addr: SocketAddr, now: u64) -> bool {
        if self.is_banned(addr.ip(), now) || self.inbound.len() >= self.config.max_inbound {
            return false;
        }
        if !addr.ip().is_loopback() {
            let from_ip = self.inbound.iter().filter(|other| other.ip() == addr.ip());
            if from_ip.count() >= self.config.max_inbound_per_ip {
                return false;
            }
        }
        self.candidates.remove(&addr);
        self.inbound.insert(addr);
        true
    }

    /// A connection closed. An outbound peer becomes a candidate again after the reconnect
    /// backoff, a static one after the static interval; an inbound one is forgotten (it may
    /// connect in again).
    pub fn disconnected(&mut self, addr: SocketAddr, now: u64) {
        if self.outbound.remove(&addr) && !self.taken_back.remove(&addr) {
            let wait = if self.static_peers.contains(&addr) {
                self.config.static_retry_secs
            } else {
                self.config.reconnect_backoff_secs
            };
            self.candidates.insert(
                addr,
                Candidate {
                    failures: 0,
                    retry_at: now.saturating_add(wait),
                },
            );
        }
        self.inbound.remove(&addr);
    }

    /// Bans `ip` until `until`, in seconds since the Unix epoch and exclusive: the IP is
    /// banned at every time before `until` and may be dialed and accepted at `until` itself.
    /// Drops its discovered candidates. A static peer on that IP stays a candidate, so that it is dialed again
    /// when the ban ends: nothing else would offer it again.
    pub fn ban(&mut self, ip: IpAddr, until: u64) {
        self.bans.insert(ip, until);
        let static_peers = &self.static_peers;
        self.candidates
            .retain(|addr, _| addr.ip() != ip || static_peers.contains(addr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dial_addrs(manager: &mut PeerManager, now: u64) -> Vec<SocketAddr> {
        manager
            .next_dials(now)
            .into_iter()
            .map(|(addr, _)| addr)
            .collect()
    }

    #[test]
    fn dial_failures_climb_the_backoff_ladder_until_the_candidate_is_forgotten() {
        let mut manager = PeerManager::new(PeerManagerConfig {
            max_dial_failures: 3,
            ..PeerManagerConfig::default()
        });
        manager.add_candidate(addr(1, 1), 0);
        assert_eq!(manager.next_dials(0), vec![(addr(1, 1), 0)]);
        manager.dial_failed(addr(1, 1), 0, 1);
        assert_eq!(manager.next_dials(29), vec![]);
        assert_eq!(manager.next_dials(30), vec![(addr(1, 1), 1)]);
        manager.dial_failed(addr(1, 1), 30, 2);
        assert_eq!(manager.next_dials(209), vec![]);
        assert_eq!(manager.next_dials(210), vec![(addr(1, 1), 2)]);
        manager.dial_failed(addr(1, 1), 210, 3);
        assert_eq!(manager.num_candidates(), 0);
        assert_eq!(manager.next_dials(10_000), vec![]);
    }

    fn addr(last: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, last], port))
    }

    fn manager(max_outbound: usize, max_inbound: usize) -> PeerManager {
        PeerManager::new(PeerManagerConfig {
            max_outbound,
            max_inbound,
            ..PeerManagerConfig::default()
        })
    }

    #[test]
    fn a_static_peer_is_dialed_again_at_a_short_interval_and_never_forgotten() {
        let mut manager = manager(8, 8);
        manager.add_static_peer(addr(1, 1));
        assert_eq!(manager.next_dials(0), vec![(addr(1, 1), 0)]);
        // Far more failures than forget a discovered address.
        for failures in 1..=20 {
            let now = u64::from(failures - 1) * 5;
            manager.dial_failed(addr(1, 1), now, failures);
            assert_eq!(manager.next_dials(now + 4), vec![]);
            assert_eq!(manager.next_dials(now + 5), vec![(addr(1, 1), failures)]);
        }
        manager.dial_succeeded(addr(1, 1));
        // After a disconnect too, where a discovered address waits 60 s.
        manager.disconnected(addr(1, 1), 1_000);
        assert_eq!(manager.next_dials(1_004), vec![]);
        assert_eq!(manager.next_dials(1_005), vec![(addr(1, 1), 0)]);
    }

    #[test]
    fn a_removed_static_peer_is_not_dialed_again() {
        let mut manager = manager(8, 8);
        manager.add_static_peer(addr(1, 1));
        manager.add_static_peer(addr(2, 1));
        manager.remove_static_peer(addr(1, 1));
        assert!(!manager.is_static_peer(addr(1, 1)));
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(2, 1)]);
        // Removed while it is being dialed: the failed dial, its first, is the last one.
        manager.remove_static_peer(addr(2, 1));
        manager.dial_failed(addr(2, 1), 0, 1);
        assert_eq!(manager.num_candidates(), 0);
        assert_eq!(dial_addrs(&mut manager, 10_000), vec![]);
        // An address that was never named is left alone.
        manager.add_candidate(addr(3, 1), 0);
        manager.remove_static_peer(addr(3, 1));
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(3, 1)]);
    }

    #[test]
    fn a_static_peer_removed_while_connected_is_forgotten_when_the_connection_closes() {
        let mut manager = manager(8, 8);
        manager.add_static_peer(addr(1, 1));
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(1, 1)]);
        // Removed during the dial, which then succeeds: the connection stays.
        manager.remove_static_peer(addr(1, 1));
        manager.dial_succeeded(addr(1, 1));
        assert!(manager.is_connected(addr(1, 1)));
        manager.disconnected(addr(1, 1), 100);
        assert_eq!(manager.num_candidates(), 0);
        assert_eq!(dial_addrs(&mut manager, 10_000), vec![]);

        // Removed while connected, the same.
        manager.add_static_peer(addr(2, 1));
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(2, 1)]);
        manager.dial_succeeded(addr(2, 1));
        manager.remove_static_peer(addr(2, 1));
        manager.disconnected(addr(2, 1), 100);
        assert_eq!(dial_addrs(&mut manager, 10_000), vec![]);

        // Named again before the connection closes: it is a static peer again and redialed.
        manager.add_static_peer(addr(3, 1));
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(3, 1)]);
        manager.dial_succeeded(addr(3, 1));
        manager.remove_static_peer(addr(3, 1));
        manager.add_static_peer(addr(3, 1));
        manager.disconnected(addr(3, 1), 100);
        assert_eq!(dial_addrs(&mut manager, 104), vec![]);
        assert_eq!(dial_addrs(&mut manager, 105), vec![addr(3, 1)]);
    }

    #[test]
    fn naming_a_backed_off_address_as_static_dials_it_now() {
        let mut manager = manager(8, 8);
        manager.add_candidate(addr(1, 1), 0);
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(1, 1)]);
        manager.dial_failed(addr(1, 1), 0, 1);
        assert_eq!(dial_addrs(&mut manager, 1), vec![]);
        manager.add_static_peer(addr(1, 1));
        assert_eq!(dial_addrs(&mut manager, 1), vec![addr(1, 1)]);
        // Named again while it is being dialed, or connected: nothing more to dial.
        manager.add_static_peer(addr(1, 1));
        assert_eq!(dial_addrs(&mut manager, 1), vec![]);
        manager.dial_succeeded(addr(1, 1));
        manager.add_static_peer(addr(1, 1));
        assert_eq!(dial_addrs(&mut manager, 1), vec![]);
    }

    #[test]
    fn backoff_ladder() {
        let backoff = BackoffDurations::default();
        assert_eq!(backoff.for_failures(0), 30);
        assert_eq!(backoff.for_failures(1), 30);
        assert_eq!(backoff.for_failures(2), 180);
        assert_eq!(backoff.for_failures(3), 900);
        assert_eq!(backoff.for_failures(4), 3_600);
        assert_eq!(backoff.for_failures(99), 3_600);
    }

    #[test]
    fn dials_fill_free_outbound_slots_in_address_order() {
        let mut manager = manager(2, 8);
        for last in [3, 1, 2] {
            manager.add_candidate(addr(last, 1), 0);
        }
        assert_eq!(manager.num_candidates(), 3);
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(1, 1), addr(2, 1)]);
        assert_eq!(dial_addrs(&mut manager, 0), vec![]);
        manager.dial_succeeded(addr(1, 1));
        manager.dial_failed(addr(2, 1), 0, 1);
        assert_eq!(manager.num_outbound(), 1);
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(3, 1)]);
        // The failed address waits out its backoff (30 s), then is dialed again.
        manager.dial_failed(addr(3, 1), 0, 1);
        assert_eq!(dial_addrs(&mut manager, 29), vec![]);
        assert_eq!(dial_addrs(&mut manager, 30), vec![addr(2, 1)]);
    }

    #[test]
    fn too_many_failures_forget_the_candidate() {
        let mut manager = manager(8, 8);
        manager.add_candidate(addr(1, 1), 0);
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(1, 1)]);
        manager.dial_failed(addr(1, 1), 0, 8);
        assert_eq!(manager.num_candidates(), 0);
        assert_eq!(manager.next_dials(10_000), vec![]);
    }

    #[test]
    fn known_addresses_are_not_added_twice() {
        let mut manager = manager(8, 8);
        manager.add_candidate(addr(1, 1), 0);
        manager.add_candidate(addr(1, 1), 0);
        assert_eq!(manager.num_candidates(), 1);
        assert_eq!(dial_addrs(&mut manager, 0), vec![addr(1, 1)]);
        manager.add_candidate(addr(1, 1), 0);
        assert_eq!(manager.num_candidates(), 0);
        manager.dial_succeeded(addr(1, 1));
        manager.add_candidate(addr(1, 1), 0);
        assert_eq!(manager.num_candidates(), 0);
        assert!(manager.is_connected(addr(1, 1)));
    }

    #[test]
    fn inbound_connections_of_one_ip_are_capped_unless_it_is_loopback() {
        let mut manager = PeerManager::new(PeerManagerConfig {
            max_inbound: 32,
            max_inbound_per_ip: 2,
            ..PeerManagerConfig::default()
        });
        assert!(manager.accept_inbound(addr(1, 1), 0));
        assert!(manager.accept_inbound(addr(1, 2), 0));
        assert!(!manager.accept_inbound(addr(1, 3), 0));
        // Another IP is not held to it, and a closed connection frees a place.
        assert!(manager.accept_inbound(addr(2, 1), 0));
        manager.disconnected(addr(1, 1), 0);
        assert!(manager.accept_inbound(addr(1, 3), 0));
        // The total cap still applies to the others, and loopback is exempt from the per-IP cap
        // only.
        let loopback = |port| SocketAddr::from(([127, 0, 0, 1], port));
        for port in 0..10 {
            assert!(manager.accept_inbound(loopback(port), 0));
        }
        assert_eq!(manager.num_inbound(), 3 + 10);
        let mut small = PeerManager::new(PeerManagerConfig {
            max_inbound: 2,
            ..PeerManagerConfig::default()
        });
        assert!(small.accept_inbound(loopback(1), 0));
        assert!(small.accept_inbound(loopback(2), 0));
        assert!(!small.accept_inbound(loopback(3), 0));
    }

    #[test]
    fn inbound_cap_and_bans() {
        let mut manager = manager(8, 1);
        assert!(manager.accept_inbound(addr(1, 1), 0));
        assert!(!manager.accept_inbound(addr(2, 1), 0));
        assert_eq!(manager.num_inbound(), 1);
        manager.disconnected(addr(1, 1), 0);
        assert_eq!(manager.num_inbound(), 0);
        assert_eq!(manager.num_candidates(), 0);

        manager.ban(addr(2, 1).ip(), 100);
        assert!(manager.is_banned(addr(2, 1).ip(), 99));
        assert!(!manager.is_banned(addr(2, 1).ip(), 100));
        assert!(!manager.accept_inbound(addr(2, 1), 50));
        assert!(manager.accept_inbound(addr(2, 1), 100));
        manager.add_candidate(addr(2, 2), 50);
        assert_eq!(manager.num_candidates(), 0);
        manager.add_candidate(addr(3, 1), 50);
        manager.ban(addr(3, 1).ip(), 100);
        assert_eq!(manager.num_candidates(), 0);
    }

    #[test]
    fn a_static_peer_named_while_its_ip_is_banned_is_dialed_when_the_ban_ends() {
        let mut manager = manager(8, 8);
        // As after a restart: the ban is known before the configured peers are named.
        manager.ban(addr(1, 1).ip(), 100);
        manager.add_static_peer(addr(1, 1));
        assert_eq!(dial_addrs(&mut manager, 0), vec![]);
        assert_eq!(dial_addrs(&mut manager, 99), vec![]);
        assert_eq!(dial_addrs(&mut manager, 100), vec![addr(1, 1)]);
    }

    #[test]
    fn a_ban_drops_the_discovered_candidates_of_the_ip_and_keeps_its_static_peer() {
        let mut manager = manager(8, 8);
        manager.add_static_peer(addr(1, 1));
        manager.add_candidate(addr(1, 2), 0);
        manager.add_candidate(addr(2, 1), 0);
        manager.ban(addr(1, 1).ip(), 100);
        assert_eq!(manager.num_candidates(), 2);
        // The other IP is dialed at once, the static peer when the ban ends, and the
        // discovered address of the banned IP never.
        assert_eq!(dial_addrs(&mut manager, 99), vec![addr(2, 1)]);
        assert_eq!(dial_addrs(&mut manager, 100), vec![addr(1, 1)]);
        assert_eq!(dial_addrs(&mut manager, 10_000), vec![]);
    }

    #[test]
    fn disconnected_outbound_peer_is_redialed_after_the_reconnect_backoff() {
        let mut manager = manager(8, 8);
        manager.add_candidate(addr(1, 1), 0);
        dial_addrs(&mut manager, 0);
        manager.dial_succeeded(addr(1, 1));
        manager.disconnected(addr(1, 1), 1_000);
        assert_eq!(manager.num_outbound(), 0);
        assert_eq!(dial_addrs(&mut manager, 1_059), vec![]);
        assert_eq!(dial_addrs(&mut manager, 1_060), vec![addr(1, 1)]);
    }
}
