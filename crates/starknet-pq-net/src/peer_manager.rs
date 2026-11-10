//! The connection manager (design §1.2): which discovered nodes to dial, slot refill, backoff
//! after failed dials and disconnects, an inbound cap, and bans. The design is reth's
//! `PeersManager`, reduced to what StarknetPQ needs; without I/O, the service drives it.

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
    pub backoff: BackoffDurations,
    /// Seconds before dialing a peer again after a disconnect (design §4.7,
    /// `reconnect_backoff`).
    pub reconnect_backoff_secs: u64,
    /// Consecutive failed dials after which a candidate is forgotten.
    pub max_dial_failures: u32,
}

impl Default for PeerManagerConfig {
    fn default() -> Self {
        Self {
            max_outbound: 8,
            max_inbound: 32,
            backoff: BackoffDurations::default(),
            reconnect_backoff_secs: 60,
            max_dial_failures: 8,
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
    dialing: BTreeSet<SocketAddr>,
    outbound: BTreeSet<SocketAddr>,
    inbound: BTreeSet<SocketAddr>,
    /// IP → seconds since the Unix epoch until which it is banned.
    bans: HashMap<IpAddr, u64>,
}

impl PeerManager {
    pub fn new(config: PeerManagerConfig) -> Self {
        Self {
            config,
            candidates: BTreeMap::new(),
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

    /// Whether `ip` is banned at `now`.
    pub fn is_banned(&self, ip: IpAddr, now: u64) -> bool {
        self.bans.get(&ip).is_some_and(|until| *until > now)
    }

    /// Offers a discovered address. Known, connected, dialing or banned addresses are ignored.
    pub fn add_candidate(&mut self, addr: SocketAddr, now: u64) {
        if self.is_connected(addr)
            || self.dialing.contains(&addr)
            || self.is_banned(addr.ip(), now)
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
    /// counts this one.
    pub fn dial_failed(&mut self, addr: SocketAddr, now: u64, failures: u32) {
        self.dialing.remove(&addr);
        if failures >= self.config.max_dial_failures {
            return;
        }
        let retry_at = now.saturating_add(self.config.backoff.for_failures(failures));
        self.candidates
            .insert(addr, Candidate { failures, retry_at });
    }

    /// Whether an inbound connection from `addr` may be kept: not banned and under the cap.
    pub fn accept_inbound(&mut self, addr: SocketAddr, now: u64) -> bool {
        if self.is_banned(addr.ip(), now) || self.inbound.len() >= self.config.max_inbound {
            return false;
        }
        self.candidates.remove(&addr);
        self.inbound.insert(addr);
        true
    }

    /// A connection closed. An outbound peer becomes a candidate again after the reconnect
    /// backoff; an inbound one is forgotten (it may connect in again).
    pub fn disconnected(&mut self, addr: SocketAddr, now: u64) {
        if self.outbound.remove(&addr) {
            self.candidates.insert(
                addr,
                Candidate {
                    failures: 0,
                    retry_at: now.saturating_add(self.config.reconnect_backoff_secs),
                },
            );
        }
        self.inbound.remove(&addr);
    }

    /// Bans `ip` until `until` (seconds since the Unix epoch) and drops its candidates.
    pub fn ban(&mut self, ip: IpAddr, until: u64) {
        self.bans.insert(ip, until);
        self.candidates.retain(|addr, _| addr.ip() != ip);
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
