//! StarknetPQ peer discovery: a wrapper around [`discv5::Discv5`] (Ethereum's Discovery v5).
//!
//! Nodes publish a signed node record ([`Enr`](discv5::Enr)) with their IP address, discovery
//! (UDP) port, transport (TCP) port and StarknetPQ [`NetworkId`], and find each other through a
//! Kademlia routing table. New nodes start from boot nodes given as signed ENRs. A discovered peer
//! is passed up as a [`DiscoveredPeer`]: its ENR and the transport socket to dial.
//!
//! See [`network_id`] for how StarknetPQ discovery is kept apart from Ethereum's and how
//! StarknetPQ networks are kept apart from each other.
//!
//! # Origin
//!
//! Adapted from reth's `reth-discv5` crate (<https://github.com/paradigmxyz/reth>,
//! `crates/net/discv5`, MIT OR Apache-2.0). `SOURCE.md` next to this crate's `Cargo.toml` records
//! the upstream commit, every change made here, and how to merge later reth updates.
//!
//! # Disclaimer: discovery is not post-quantum secure
//!
//! This crate uses classical cryptography only. A large quantum computer breaks all of it:
//!
//! - **Node records** are signed with secp256k1 (EIP-778; the `enr` crate also encodes Ed25519
//!   records, but discv5 sessions need secp256k1, so this node only uses secp256k1). An attacker
//!   able to forge these signatures can publish records under any node id, for example pointing
//!   other nodes at its own IP addresses.
//! - **Node ids** are derived from those classical public keys.
//! - **Discovery sessions** derive their keys from an elliptic-curve Diffie-Hellman exchange, so
//!   their authentication is classical too.
//!
//! Why this is accepted, for now:
//!
//! - **Safety does not depend on discovery.** Everything nodes relay to each other is
//!   self-verifying: block headers by proof of work, batches by STARK proofs (original design §7.1, §7.2).
//!   A peer found through forged records still can't make a node accept an invalid block or batch.
//!   The original design's post-quantum requirements (§7) do not cover the network layer.
//! - **Discovery carries only public data**: IP addresses, ports, public keys and the network id.
//!   Recording it now and decrypting it later reveals nothing.
//! - **The worst case is liveness.** By forging records, a quantum attacker can try to eclipse a
//!   node (surround it with attacker-controlled peers) to delay or hide blocks from it. It can't
//!   forge blocks or batches, steal funds, or break transaction privacy.
//! - **It can't be fixed inside standard discv5.** An ENR is at most 300 bytes (EIP-778), while an
//!   ML-DSA-44 public key is 1,312 bytes and its signature 2,420 bytes. Post-quantum node records
//!   would mean leaving the standard protocol, against the decision to reuse established
//!   discovery code.
//!
//! Planned, not implemented here: peers authenticate each other on the transport connection
//! (not in discovery) with a hybrid post-quantum + classical signature bound to the TLS session,
//! and the ENR carries a 32-byte hash of the post-quantum public key.
//!
//! Status: accepted for testnet; to be reviewed before mainnet.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]

use std::{
    collections::HashSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use alloy_rlp::Bytes;
use enr::{CombinedKey, NodeId};
use itertools::Itertools;
use rand::{Rng, RngExt};
use tokio::{sync::mpsc, task};
use tracing::{debug, error, trace};

pub mod config;
pub mod error;
pub mod filter;
pub mod metrics;
pub mod network_id;

pub use discv5::{self, IpMode};

pub use config::{
    BootNode, Config, ConfigBuilder, DEFAULT_COUNT_BOOTSTRAP_LOOKUPS, DEFAULT_DISCOVERY_V5_ADDR,
    DEFAULT_DISCOVERY_V5_ADDR_IPV6, DEFAULT_DISCOVERY_V5_LISTEN_CONFIG, DEFAULT_DISCOVERY_V5_PORT,
    DEFAULT_SECONDS_BOOTSTRAP_LOOKUP_INTERVAL, DEFAULT_SECONDS_LOOKUP_INTERVAL,
};
pub use error::Error;
pub use filter::{FilterOutcome, MustNotIncludeKeys, NetworkIdFilter};
pub use network_id::{NetworkId, NETWORK_ID_KEY, PROTOCOL_IDENTITY};

use metrics::{DiscoveredPeersMetrics, Discv5Metrics};

/// Max kbucket index is 255.
///
/// This is the max log2distance for 32 byte [`NodeId`] - 1. See <https://github.com/sigp/discv5/blob/e9e0d4f93ec35591832a9a8d937b4161127da87b/src/kbucket.rs#L586-L587>.
pub const MAX_KBUCKET_INDEX: usize = 255;

/// Default lowest kbucket index to attempt filling, in periodic look up query to populate kbuckets.
///
/// The peer at the 0th kbucket index is at log2distance 1 from the local node ID. See <https://github.com/sigp/discv5/blob/e9e0d4f93ec35591832a9a8d937b4161127da87b/src/kbucket.rs#L586-L587>.
///
/// Default is 0th index.
pub const DEFAULT_MIN_TARGET_KBUCKET_INDEX: usize = 0;

/// Transparent wrapper around [`discv5::Discv5`].
#[derive(Clone)]
pub struct Discv5 {
    /// sigp/discv5 node.
    discv5: Arc<discv5::Discv5>,
    /// [`IpMode`] of the transport TCP socket.
    transport_ip_mode: IpMode,
    /// Filter applied to a discovered peers before passing it up to app.
    discovered_peer_filter: MustNotIncludeKeys,
    /// Drops discovered peers of other StarknetPQ networks, before [`Self::discovered_peer_filter`].
    network_id_filter: NetworkIdFilter,
    /// Metrics for underlying [`discv5::Discv5`] node and filtered discovered peers.
    metrics: Discv5Metrics,
    /// The _local_ discovery (UDP) socket this service was started with.
    // Note: we must track this separately because the `discv5::Discv5` does not necessarily
    // provide this via its [`local_enr`](discv5::Discv5::local_enr()). This is intended for
    // obtaining the port this service was launched at
    local_discovery_socket: SocketAddr,
}

impl Discv5 {
    ////////////////////////////////////////////////////////////////////////////////////////////////
    // Minimal interface with the node's network layer
    ////////////////////////////////////////////////////////////////////////////////////////////////

    /// Adds the node to the table, if it is not already present. A record of another StarknetPQ
    /// network, or without a network id, is refused with [`Error::OtherNetwork`]: discv5's own
    /// table filter checks only that an `spq` entry exists, not its value.
    pub fn add_node(&self, enr: discv5::Enr) -> Result<(), Error> {
        if let FilterOutcome::Ignore { reason } = self.network_id_filter.filter(&enr) {
            return Err(Error::OtherNetwork(reason));
        }
        self.discv5.add_enr(enr).map_err(Error::AddNodeFailed)
    }

    /// Sets the pair in the EIP-868 [`Enr`](discv5::Enr) of the node.
    ///
    /// If the key already exists, this will update it.
    ///
    /// CAUTION: The value **must** be rlp encoded
    pub fn set_eip868_in_local_enr(&self, key: Vec<u8>, rlp: Bytes) {
        let Ok(key_str) = std::str::from_utf8(&key) else {
            error!(target: "net::discv5",
                err="key not utf-8",
                "failed to update local enr"
            );
            return;
        };
        if let Err(err) = self.discv5.enr_insert(key_str, &rlp) {
            error!(target: "net::discv5",
                %err,
                "failed to update local enr"
            );
        }
    }

    /// Sets the pair in the EIP-868 [`Enr`](discv5::Enr) of the node.
    ///
    /// If the key already exists, this will update it.
    pub fn encode_and_set_eip868_in_local_enr(
        &self,
        key: Vec<u8>,
        value: impl alloy_rlp::Encodable,
    ) {
        let mut buf = Vec::new();
        value.encode(&mut buf);
        self.set_eip868_in_local_enr(key, buf.into())
    }

    /// Adds the node id and ip to the ban list.
    ///
    /// This will prevent any future inclusion in the table
    pub fn ban(&self, node_id: NodeId, ip: IpAddr) {
        self.discv5.ban_node(&node_id, None);
        self.ban_ip(ip);
    }

    /// Adds the ip to the ban list.
    ///
    /// This will prevent any future inclusion in the table
    pub fn ban_ip(&self, ip: IpAddr) {
        self.discv5.ban_ip(ip, None);
    }

    /// Returns the local [`Enr`](discv5::Enr) of the service.
    pub fn local_enr(&self) -> discv5::Enr {
        self.discv5.local_enr()
    }

    /// The port the discv5 service is listening on.
    pub const fn local_port(&self) -> u16 {
        self.local_discovery_socket.port()
    }

    /// Spawns [`discv5::Discv5`]. Returns the wrapper [`Discv5`] and a receiver of
    /// [`discv5::Event`]s from the underlying node.
    ///
    /// `key` is the node's identity key. It signs the local [`Enr`](discv5::Enr), and the node id
    /// is derived from its public key. It must be secp256k1: sigp/discv5 derives session keys with
    /// secp256k1 ECDH and signs handshakes with ECDSA, so an Ed25519 key, which the `enr` crate
    /// accepts for records, is refused with [`Error::UnsupportedNodeKey`] rather than producing a
    /// node that can never open a session.
    pub async fn start(
        key: CombinedKey,
        discv5_config: Config,
    ) -> Result<(Self, mpsc::Receiver<discv5::Event>), Error> {
        let CombinedKey::Secp256k1(_) = &key else {
            return Err(Error::UnsupportedNodeKey);
        };

        //
        // 1. make local enr from listen config
        //
        let (enr, local_discovery_socket, transport_ip_mode) =
            build_local_enr(&key, &discv5_config)?;

        trace!(target: "net::discv5", ?enr, "local ENR");

        //
        // 2. start discv5
        //
        let Config {
            discv5_config,
            bootstrap_nodes,
            network_id,
            lookup_interval,
            bootstrap_lookup_interval,
            bootstrap_lookup_countdown,
            discovered_peer_filter,
            ..
        } = discv5_config;

        let mut discv5 = match discv5::Discv5::new(enr, key, discv5_config) {
            Ok(discv5) => discv5,
            Err(err) => return Err(Error::InitFailure(err)),
        };
        discv5.start().await.map_err(Error::Discv5Error)?;

        // start discv5 updates stream
        let discv5_updates = discv5.event_stream().await.map_err(Error::Discv5Error)?;

        let discv5 = Arc::new(discv5);

        //
        // 3. add boot nodes
        //
        bootstrap(bootstrap_nodes, &discv5, network_id)?;

        let metrics = Discv5Metrics::default();

        //
        // 4. start bg kbuckets maintenance
        //
        spawn_populate_kbuckets_bg(
            lookup_interval,
            bootstrap_lookup_interval,
            bootstrap_lookup_countdown,
            metrics.clone(),
            Arc::downgrade(&discv5),
        );

        Ok((
            Self {
                discv5,
                transport_ip_mode,
                discovered_peer_filter,
                network_id_filter: NetworkIdFilter::new(network_id),
                metrics,
                local_discovery_socket,
            },
            discv5_updates,
        ))
    }

    /// Process an event from the underlying [`discv5::Discv5`] node.
    pub fn on_discv5_update(&self, update: discv5::Event) -> Option<DiscoveredPeer> {
        match update {
            discv5::Event::SocketUpdated(_) | discv5::Event::TalkRequest(_) |
            // `Discovered` not unique discovered peers
            discv5::Event::Discovered(_) |
            // Unrecognized frames are handled separately by the discovery layer
            discv5::Event::UnrecognizedFrame(_) => None,
            discv5::Event::NodeInserted { .. } => {

                // node has been inserted into kbuckets

                self.metrics.discovered_peers.increment_kbucket_insertions(1);

                None
            }
            discv5::Event::SessionEstablished(enr, remote_socket) => {
                // peer has been discovered as part of query, or, by incoming session (peer has
                // discovered us)

                self.metrics.discovered_peers.increment_established_sessions_raw(1);

                self.on_discovered_peer(&enr, remote_socket)
            }
            discv5::Event::UnverifiableEnr {
                enr,
                socket,
                node_id: _,
            } => {
                // peer has been discovered as part of query, or, by an outgoing session (but peer
                // is behind NAT and responds from a different socket)

                // NOTE: `discv5::Discv5` won't initiate a session with any peer with an
                // unverifiable node record, for example one that advertises a reserved LAN IP
                // address on a WAN network. This is in order to prevent DoS attacks, where some
                // malicious peers may advertise a victim's socket. They are still passed up, so
                // the transport layer can dial the socket they actually connected from (decided
                // for StarknetPQ, as in reth): this keeps peers behind NAT reachable, and it can't
                // be used to aim our connections at a victim, because the address dialed is the one
                // the peer itself sent from, not the one it advertises (see `try_into_reachable`).

                trace!(target: "net::discv5",
                    ?enr,
                    %socket,
                    "discovered unverifiable enr, source socket doesn't match socket advertised in ENR"
                );

                self.metrics.discovered_peers.increment_unverifiable_enrs_raw_total(1);

                self.on_discovered_peer(&enr, socket)
            }
            _ => None
        }
    }

    /// Processes a discovered peer. Returns `true` if peer is added to
    pub fn on_discovered_peer(
        &self,
        enr: &discv5::Enr,
        socket: SocketAddr,
    ) -> Option<DiscoveredPeer> {
        let transport_socket = match self.try_into_reachable(enr, socket) {
            Ok(transport_socket) => transport_socket,
            Err(err) => {
                trace!(target: "net::discv5",
                    %err,
                    ?enr,
                    "discovered peer is unreachable"
                );

                self.metrics.discovered_peers.increment_established_sessions_unreachable_enr(1);

                return None;
            }
        };
        if let FilterOutcome::Ignore { reason } = self.filter_discovered_peer(enr) {
            trace!(target: "net::discv5",
                ?enr,
                reason,
                "filtered out discovered peer"
            );

            self.metrics.discovered_peers.increment_established_sessions_filtered(1);

            return None;
        }

        trace!(target: "net::discv5",
            ?enr,
            "discovered peer"
        );

        Some(DiscoveredPeer { enr: enr.clone(), transport_socket })
    }

    /// Returns the socket on which to dial the transport of a peer discovered over a discovery
    /// session from `socket`: the session's IP address, paired with the TCP port the peer's
    /// [`Enr`](discv5::Enr) advertises for that address family.
    ///
    /// The session's address is used rather than the one in the ENR, so that it also works for
    /// peers received via [`discv5::Event::UnverifiableEnr`] (e.g. behind NAT), and so that
    /// discovery IP bans match source sockets.
    ///
    /// Returns [`Error::TransportPortMissing`] if the ENR advertises no TCP port for that family.
    pub fn try_into_reachable(
        &self,
        enr: &discv5::Enr,
        socket: SocketAddr,
    ) -> Result<SocketAddr, Error> {
        // Use the sender's address as received so discovery IP bans match source sockets.
        let address = socket.ip();

        // The port must pair with the session socket's address, so select the
        // ENR field by the socket's address family, not by the local node's
        // transport listen family: an IPv4 session dials the `tcp` port, an IPv6
        // session the `tcp6` port (falling back to `tcp`).
        // Mapped IPv4 sessions use `tcp`, while the result retains the original socket address.
        let tcp_port = (match address.to_canonical() {
            IpAddr::V4(_) => enr.tcp4(),
            IpAddr::V6(_) => enr.tcp6().or_else(|| enr.tcp4()),
        })
        .ok_or(Error::TransportPortMissing)?;

        Ok(SocketAddr::new(address, tcp_port))
    }

    /// Applies filtering rules on an ENR. Returns [`Ok`](FilterOutcome::Ok) if peer should be
    /// passed up to app, and [`Ignore`](FilterOutcome::Ignore) if peer should instead be dropped.
    ///
    /// The peer must first belong to the local StarknetPQ network ([`NetworkIdFilter`]), then
    /// pass the configured [`MustNotIncludeKeys`].
    pub fn filter_discovered_peer(&self, enr: &discv5::Enr) -> FilterOutcome {
        match self.network_id_filter.filter(enr) {
            FilterOutcome::Ok => self.discovered_peer_filter.filter(enr),
            ignore => ignore,
        }
    }

    ////////////////////////////////////////////////////////////////////////////////////////////////
    // Interface with sigp/discv5
    ////////////////////////////////////////////////////////////////////////////////////////////////

    /// Exposes API of [`discv5::Discv5`].
    pub fn with_discv5<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&discv5::Discv5) -> R,
    {
        f(&self.discv5)
    }

    ////////////////////////////////////////////////////////////////////////////////////////////////
    // Complementary
    ////////////////////////////////////////////////////////////////////////////////////////////////

    /// Returns the transport [`IpMode`] of the local node.
    pub const fn ip_mode(&self) -> IpMode {
        self.transport_ip_mode
    }
}

impl fmt::Debug for Discv5 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        "{ .. }".fmt(f)
    }
}

/// Result of successfully processing a peer discovered by [`discv5::Discv5`].
#[derive(Debug)]
pub struct DiscoveredPeer {
    /// The peer's signed node record.
    pub enr: discv5::Enr,
    /// Socket on which to dial the peer's transport. See [`Discv5::try_into_reachable`].
    pub transport_socket: SocketAddr,
}

/// Builds the local ENR with the supplied key. Returns the ENR, the local discovery (UDP) socket
/// and the transport [`IpMode`].
///
/// Returns [`Error::LocalEnr`] if the record can't be built, e.g. because the configured kv-pairs
/// exceed the 300-byte ENR limit (EIP-778).
pub fn build_local_enr(
    key: &CombinedKey,
    config: &Config,
) -> Result<(discv5::Enr, SocketAddr, IpMode), Error> {
    let mut builder = enr::Enr::builder();

    let Config {
        discv5_config,
        network_id,
        tcp_socket,
        advertised_ipv4,
        advertised_ipv6,
        other_enr_kv_pairs,
        ..
    } = config;

    let socket = {
        let v4 = crate::config::ipv4(&discv5_config.listen_config);
        let v6 = crate::config::ipv6(&discv5_config.listen_config);

        // Prefer an explicit advertised IP for ENR IP fields. Listen sockets still supply UDP
        // ports and determine which address-family fields are emitted.
        if let Some(addr) = v4 {
            if let Some(ip) = advertised_ipv4 {
                builder.ip4(*ip);
            } else if *addr.ip() != Ipv4Addr::UNSPECIFIED {
                builder.ip4(*addr.ip());
            }
            builder.udp4(addr.port());
        }
        if let Some(addr) = v6 {
            if let Some(ip) = advertised_ipv6 {
                builder.ip6(*ip);
            } else if *addr.ip() != Ipv6Addr::UNSPECIFIED {
                builder.ip6(*addr.ip());
            }
            builder.udp6(addr.port());
        }
        // Advertise tcp4 when v4 is configured, else tcp6.
        if v4.is_some() {
            builder.tcp4(tcp_socket.port());
        } else if v6.is_some() {
            builder.tcp6(tcp_socket.port());
        }

        // Prefer v6 when both are configured
        v6.map(SocketAddr::V6)
            .or_else(|| v4.map(SocketAddr::V4))
            .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
    };

    let transport_ip_mode = if tcp_socket.is_ipv4() { IpMode::Ip4 } else { IpMode::Ip6 };

    // identifies which StarknetPQ network the node is on
    builder.add_value_rlp(NETWORK_ID_KEY, alloy_rlp::encode(network_id.0).into());

    // add other data
    for (key, value) in other_enr_kv_pairs {
        builder.add_value_rlp(key, value.clone());
    }

    // enr v4 not to get confused with discv4, independent versioning enr and
    // discovery
    let enr = builder.build(key).map_err(Error::LocalEnr)?;

    Ok((enr, socket, transport_ip_mode))
}

/// Bootstraps underlying [`discv5::Discv5`] node with configured peers.
///
/// Boot nodes are signed ENRs and are added to the kbuckets right away. A boot node of another
/// StarknetPQ network, or without a network id, fails the start with [`Error::OtherNetwork`]: it
/// would answer `FINDNODE` with records of its own network and fill the table with them.
pub fn bootstrap(
    bootstrap_nodes: HashSet<BootNode>,
    discv5: &Arc<discv5::Discv5>,
    network_id: NetworkId,
) -> Result<(), Error> {
    trace!(target: "net::discv5",
        ?bootstrap_nodes,
        "adding bootstrap nodes .."
    );

    let network_id_filter = NetworkIdFilter::new(network_id);
    for node in bootstrap_nodes {
        let BootNode::Enr(node) = node;
        if let FilterOutcome::Ignore { reason } = network_id_filter.filter(&node) {
            return Err(Error::OtherNetwork(reason));
        }
        if let Err(err) = discv5.add_enr(node) {
            return Err(Error::AddNodeFailed(err));
        }
    }

    Ok(())
}

/// Backgrounds regular look up queries, in order to keep kbuckets populated.
pub fn spawn_populate_kbuckets_bg(
    lookup_interval: u64,
    bootstrap_lookup_interval: u64,
    bootstrap_lookup_countdown: u64,
    metrics: Discv5Metrics,
    discv5: std::sync::Weak<discv5::Discv5>,
) {
    let lookup_interval = Duration::from_secs(lookup_interval);
    let metrics = metrics.discovered_peers;
    let mut kbucket_index = MAX_KBUCKET_INDEX;
    let pulse_lookup_interval = Duration::from_secs(bootstrap_lookup_interval);
    task::spawn(async move {
        let Some(discv5_handle) = discv5.upgrade() else {
            return;
        };
        let local_node_id = discv5_handle.local_enr().node_id();
        drop(discv5_handle);

        // make many fast lookup queries at bootstrap, trying to fill kbuckets at furthest
        // log2distance from local node
        for i in (0..bootstrap_lookup_countdown).rev() {
            let target = enr::NodeId::random();

            trace!(target: "net::discv5",
                %target,
                bootstrap_boost_runs_countdown=i,
                lookup_interval=format!("{:#?}", pulse_lookup_interval),
                "starting bootstrap boost lookup query"
            );

            {
                let Some(discv5_handle) = discv5.upgrade() else {
                    return;
                };
                lookup(target, &discv5_handle, &metrics).await;
            }

            tokio::time::sleep(pulse_lookup_interval).await;
        }

        // initiate regular lookups to populate kbuckets
        loop {
            // make sure node is connected to each subtree in the network by target
            // selection (ref kademlia)
            let target = get_lookup_target(kbucket_index, local_node_id);

            trace!(target: "net::discv5",
                %target,
                lookup_interval=format!("{:#?}", lookup_interval),
                "starting periodic lookup query"
            );

            {
                let Some(discv5_handle) = discv5.upgrade() else {
                    return;
                };
                lookup(target, &discv5_handle, &metrics).await;
            }

            if kbucket_index > DEFAULT_MIN_TARGET_KBUCKET_INDEX {
                // try to populate bucket one step closer
                kbucket_index -= 1
            } else {
                // start over with bucket furthest away
                kbucket_index = MAX_KBUCKET_INDEX
            }

            tokio::time::sleep(lookup_interval).await;
        }
    });
}

/// Gets the next lookup target, based on which bucket is currently being targeted.
pub fn get_lookup_target(kbucket_index: usize, local_node_id: enr::NodeId) -> enr::NodeId {
    // init target
    let mut target = local_node_id.raw();

    // make sure target has a 'log2distance'-long suffix that differs from local node id
    let bit_offset = MAX_KBUCKET_INDEX.saturating_sub(kbucket_index);
    let (byte, bit) = (bit_offset / 8, bit_offset % 8);
    // Flip the target bit.
    target[byte] ^= 1 << (7 - bit);

    // Randomize the bits after the target.
    let mut rng = rand::rng();
    // Randomize remaining bits in the byte we modified.
    if bit < 7 {
        // Compute the mask of the bits that need to be randomized.
        let bits_to_randomize = 0xff >> (bit + 1);
        // Clear.
        target[byte] &= !bits_to_randomize;
        // Randomize.
        target[byte] |= rng.random::<u8>() & bits_to_randomize;
    }
    // Randomize remaining bytes.
    rng.fill_bytes(&mut target[byte + 1..]);

    target.into()
}

/// Runs a [`discv5::Discv5`] lookup query.
pub async fn lookup(
    target: enr::NodeId,
    discv5: &discv5::Discv5,
    metrics: &DiscoveredPeersMetrics,
) {
    metrics.set_total_sessions(discv5::Discv5::metrics().active_sessions);
    metrics.set_total_kbucket_peers(
        discv5.with_kbuckets(|kbuckets| kbuckets.read().iter_ref().count()),
    );

    match discv5.find_node(target).await {
        Err(err) => trace!(target: "net::discv5",
            %err,
            "lookup query failed"
        ),
        Ok(peers) => trace!(target: "net::discv5",
            target=format!("{:#?}", target),
            peers_count=peers.len(),
            peers=format!("[{:#}]", peers.iter()
                .map(|enr| enr.node_id()
            ).format(", ")),
            "peers returned by lookup query"
        ),
    }

    // `Discv5::connected_peers` can be subset of sessions, not all peers make it
    // into kbuckets, e.g. incoming sessions from peers with
    // unreachable enrs
    debug!(target: "net::discv5",
        connected_peers=discv5.connected_peers(),
        "connected peers in routing table"
    );
}

#[cfg(test)]
mod test {
    #![allow(deprecated)]
    use super::*;
    use discv5::ListenConfig;
    use enr::{CombinedKey, EnrKey};
    use std::{
        net::UdpSocket,
        time::{Duration, Instant},
    };
    use tracing::trace;

    const TEST_NETWORK_ID: NetworkId = NetworkId(1);

    /// Encoded [`NetworkId`] entry value, to put under [`NETWORK_ID_KEY`] in a test ENR.
    fn network_id_entry(network_id: NetworkId) -> Bytes {
        alloy_rlp::encode(network_id.0).into()
    }

    fn discv5_noop() -> Discv5 {
        let sk = CombinedKey::generate_secp256k1();
        Discv5 {
            discv5: Arc::new(
                discv5::Discv5::new(
                    discv5::Enr::empty(&sk).unwrap(),
                    sk,
                    discv5::ConfigBuilder::new(DEFAULT_DISCOVERY_V5_LISTEN_CONFIG).build(),
                )
                .unwrap(),
            ),
            transport_ip_mode: IpMode::Ip4,
            discovered_peer_filter: MustNotIncludeKeys::default(),
            network_id_filter: NetworkIdFilter::new(TEST_NETWORK_ID),
            metrics: Discv5Metrics::default(),
            local_discovery_socket: (Ipv4Addr::LOCALHOST, 30303).into(),
        }
    }

    async fn start_discovery_node(udp_port_discv5: u16) -> (Discv5, mpsc::Receiver<discv5::Event>) {
        start_discovery_node_with_key(CombinedKey::generate_secp256k1(), udp_port_discv5)
            .await
            .expect("should build discv5")
    }

    async fn start_discovery_node_with_key(
        key: CombinedKey,
        udp_port_discv5: u16,
    ) -> Result<(Discv5, mpsc::Receiver<discv5::Event>), Error> {
        let discv5_addr: SocketAddr = format!("127.0.0.1:{udp_port_discv5}").parse().unwrap();
        let tcp_addr: SocketAddr = "127.0.0.1:30303".parse().unwrap();

        let discv5_listen_config = ListenConfig::from(discv5_addr);
        let discv5_config = Config::builder(tcp_addr, TEST_NETWORK_ID)
            .discv5_config(discv5::ConfigBuilder::new(discv5_listen_config).build())
            .build();

        Discv5::start(key, discv5_config).await
    }

    fn unused_udp_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    async fn wait_for_udp_port_release(port: u16, timeout: Duration) {
        let deadline = Instant::now() + timeout;

        loop {
            match UdpSocket::bind(("127.0.0.1", port)) {
                Ok(socket) => {
                    drop(socket);
                    return;
                }
                Err(err) if Instant::now() < deadline => {
                    trace!(target: "net::discv5::test", %port, %err, "waiting for discv5 port release");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => panic!("discv5 did not release port {port} before timeout: {err}"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn discv5_releases_port_on_drop() {
        let secret_key_bytes: [u8; 32] = rand::random();
        let port = unused_udp_port();

        let key = CombinedKey::secp256k1_from_bytes(&mut secret_key_bytes.clone()).unwrap();
        let (node, updates) =
            start_discovery_node_with_key(key, port).await.expect("should start discv5");
        drop(updates);
        drop(node);

        wait_for_udp_port_release(port, Duration::from_secs(1)).await;

        let key = CombinedKey::secp256k1_from_bytes(&mut secret_key_bytes.clone()).unwrap();
        let restarted = start_discovery_node_with_key(key, port).await;
        assert!(restarted.is_ok(), "discv5 failed to rebind dropped port: {restarted:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn discv5() {
        // rig test

        // rig node_1
        let (node_1, mut stream_1) = start_discovery_node(unused_udp_port()).await;
        let node_1_enr = node_1.with_discv5(|discv5| discv5.local_enr());

        // rig node_2
        let (node_2, mut stream_2) = start_discovery_node(unused_udp_port()).await;
        let node_2_enr = node_2.with_discv5(|discv5| discv5.local_enr());

        trace!(target: "net::discv5::test",
            node_1_node_id=format!("{:#}", node_1_enr.node_id()),
            node_2_node_id=format!("{:#}", node_2_enr.node_id()),
            "started nodes"
        );

        // test

        // add node_2 to discovery handle of node_1 (should add node to discv5 kbuckets)
        node_1.add_node(node_2_enr.clone()).unwrap();

        // verify node_2 is in KBuckets of node_1:discv5
        assert!(
            node_1.with_discv5(|discv5| discv5.table_entries_id().contains(&node_2_enr.node_id()))
        );

        // manually trigger connection from node_1 to node_2
        node_1.with_discv5(|discv5| discv5.send_ping(node_2_enr.clone())).await.unwrap();

        // verify node_1:discv5 is connected to node_2:discv5 and vv
        let event_1_v5 = stream_1.recv().await.unwrap();

        assert!(matches!(
            event_1_v5,
            discv5::Event::SessionEstablished(node, socket) if node == node_2_enr && socket == node_2_enr.udp4_socket().unwrap().into()
        ));

        // verify node_1 is in KBuckets of node_2:discv5
        let event_2_v5 = stream_2.recv().await.unwrap();
        assert!(matches!(
            event_2_v5,
            discv5::Event::NodeInserted { node_id, replaced } if node_id == node_1_enr.node_id() && replaced.is_none()
        ));
    }

    #[test]
    fn discovered_enr_disc_socket_missing() {
        // rig test
        const REMOTE_TCP_PORT: u16 = 30303;
        let remote_socket: SocketAddr = "104.28.44.25:9000".parse().unwrap();
        let remote_key = CombinedKey::generate_secp256k1();
        let remote_enr = discv5::Enr::builder()
            .tcp4(REMOTE_TCP_PORT)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(TEST_NETWORK_ID))
            .build(&remote_key)
            .unwrap();

        let discv5 = discv5_noop();

        // test
        let discovered_peer = discv5.on_discovered_peer(&remote_enr, remote_socket).unwrap();

        assert_eq!(
            SocketAddr::new(remote_socket.ip(), REMOTE_TCP_PORT),
            discovered_peer.transport_socket
        );
        assert_eq!(remote_enr, discovered_peer.enr);
    }

    #[test]
    fn reachable_tcp_port_follows_session_address_family() {
        // Regression test for https://github.com/paradigmxyz/reth/issues/27734:
        // the TCP port paired with the session socket's IP must come from the
        // ENR field of the *session's* address family, not the local node's
        // transport listen family.
        const TCP4_PORT: u16 = 30304;
        const TCP6_PORT: u16 = 30306;
        let remote_key = CombinedKey::generate_secp256k1();
        let remote_enr =
            discv5::Enr::builder().tcp4(TCP4_PORT).tcp6(TCP6_PORT).build(&remote_key).unwrap();

        let v4_socket: SocketAddr = "127.0.0.1:30305".parse().unwrap();
        let v6_socket: SocketAddr = "[::1]:30307".parse().unwrap();

        for local_mode in [IpMode::Ip4, IpMode::Ip6] {
            let mut discv5 = discv5_noop();
            discv5.transport_ip_mode = local_mode;

            let transport_socket = discv5.try_into_reachable(&remote_enr, v4_socket).unwrap();
            assert_eq!(
                transport_socket,
                SocketAddr::new(v4_socket.ip(), TCP4_PORT),
                "v4 session with local mode {local_mode:?} must dial the tcp4 port"
            );

            let transport_socket = discv5.try_into_reachable(&remote_enr, v6_socket).unwrap();
            assert_eq!(
                transport_socket,
                SocketAddr::new(v6_socket.ip(), TCP6_PORT),
                "v6 session with local mode {local_mode:?} must dial the tcp6 port"
            );
        }
    }

    #[test]
    fn reachable_ipv4_mapped_session_uses_tcp4() {
        const TCP4_PORT: u16 = 30304;
        const TCP6_PORT: u16 = 30306;
        let remote_key = CombinedKey::generate_secp256k1();
        let mapped_socket: SocketAddr = "[::ffff:104.28.44.25]:9000".parse().unwrap();
        let remote_enr = discv5::Enr::builder()
            .tcp4(TCP4_PORT)
            .tcp6(TCP6_PORT)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(TEST_NETWORK_ID))
            .build(&remote_key)
            .unwrap();

        for local_mode in [IpMode::Ip4, IpMode::Ip6] {
            let mut discv5 = discv5_noop();
            discv5.transport_ip_mode = local_mode;

            let transport_socket = discv5.try_into_reachable(&remote_enr, mapped_socket).unwrap();
            assert_eq!(transport_socket, SocketAddr::new(mapped_socket.ip(), TCP4_PORT));

            let peer = discv5.on_discovered_peer(&remote_enr, mapped_socket).unwrap();
            assert_eq!(peer.transport_socket, transport_socket);
        }
    }

    #[test]
    fn reachable_tcp_port_v6_session_falls_back_to_tcp4() {
        // A v6 session whose ENR carries only a `tcp` (v4) port uses that port.
        const TCP4_PORT: u16 = 30304;
        let remote_key = CombinedKey::generate_secp256k1();
        let remote_enr = discv5::Enr::builder().tcp4(TCP4_PORT).build(&remote_key).unwrap();

        let v6_socket: SocketAddr = "[::1]:30307".parse().unwrap();

        let mut discv5 = discv5_noop();
        discv5.transport_ip_mode = IpMode::Ip6;
        let transport_socket = discv5.try_into_reachable(&remote_enr, v6_socket).unwrap();
        assert_eq!(transport_socket, SocketAddr::new(v6_socket.ip(), TCP4_PORT));
    }

    #[test]
    fn reachable_tcp_port_missing_is_unreachable() {
        // No TCP port in the ENR at all: there is no transport socket to dial, for either
        // session family, and the peer is not passed up.
        let remote_key = CombinedKey::generate_secp256k1();
        let remote_enr = discv5::Enr::builder().build(&remote_key).unwrap();

        let discv5 = discv5_noop();
        for session_socket in ["127.0.0.1:30305", "[::1]:30307"] {
            let session_socket: SocketAddr = session_socket.parse().unwrap();
            assert!(matches!(
                discv5.try_into_reachable(&remote_enr, session_socket),
                Err(Error::TransportPortMissing)
            ));
            assert!(discv5.on_discovered_peer(&remote_enr, session_socket).is_none());
        }
    }

    #[test]
    fn select_lookup_target() {
        for bucket_index in 0..=MAX_KBUCKET_INDEX {
            let sk = CombinedKey::generate_secp256k1();
            let local_node_id = enr::NodeId::from(sk.public());
            let target = get_lookup_target(bucket_index, local_node_id);

            let local_node_id = discv5::Key::from(local_node_id);
            let target = discv5::Key::from(target);

            assert_eq!(local_node_id.log2_distance(&target), Some(bucket_index as u64 + 1));
        }
    }

    #[test]
    fn build_enr_from_config() {
        const TCP_PORT: u16 = 30303;

        let config =
            Config::builder((Ipv4Addr::UNSPECIFIED, TCP_PORT).into(), TEST_NETWORK_ID).build();

        let key = CombinedKey::generate_secp256k1();
        let (enr, _, _) = build_local_enr(&key, &config).unwrap();

        assert_eq!(TCP_PORT, enr.tcp4().unwrap()); // listen config is defaulting to ip mode ipv4
        assert_eq!(enr.get_decodable::<u64>(NETWORK_ID_KEY).unwrap().unwrap(), TEST_NETWORK_ID.0);
    }

    #[test]
    fn discovered_peer_of_other_network_is_dropped() {
        const TCP_PORT: u16 = 30303;
        let remote_socket: SocketAddr = "104.28.44.25:9000".parse().unwrap();
        let discv5 = discv5_noop();

        let other_network_key = CombinedKey::generate_secp256k1();
        let other_network_enr = discv5::Enr::builder()
            .tcp4(TCP_PORT)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(NetworkId(TEST_NETWORK_ID.0 + 1)))
            .build(&other_network_key)
            .unwrap();
        assert_eq!(
            discv5.filter_discovered_peer(&other_network_enr),
            FilterOutcome::Ignore { reason: "network id 2, expected 1".to_string() }
        );
        assert!(discv5.on_discovered_peer(&other_network_enr, remote_socket).is_none());

        let no_network_key = CombinedKey::generate_secp256k1();
        let no_network_enr = discv5::Enr::builder().tcp4(TCP_PORT).build(&no_network_key).unwrap();
        assert!(discv5.on_discovered_peer(&no_network_enr, remote_socket).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn isolated_from_upstream_protocol_identity() {
        // A StarknetPQ node and a stock sigp/discv5 node (protocol id `discv5`) drop each other's
        // packets, so neither can establish a session with the other.
        let (node, _updates) = start_discovery_node(unused_udp_port()).await;
        let node_enr = node.local_enr();

        let upstream_key = CombinedKey::generate_secp256k1();
        let upstream_port = unused_udp_port();
        let upstream_enr = discv5::Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(upstream_port)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(TEST_NETWORK_ID))
            .build(&upstream_key)
            .unwrap();
        let mut upstream_config = discv5::ConfigBuilder::new(ListenConfig::from(SocketAddr::from(
            (Ipv4Addr::LOCALHOST, upstream_port),
        )));
        upstream_config.request_timeout(Duration::from_millis(200)).request_retries(0);
        let mut upstream =
            discv5::Discv5::new(upstream_enr.clone(), upstream_key, upstream_config.build())
                .unwrap();
        upstream.start().await.unwrap();

        node.add_node(upstream_enr.clone()).unwrap();
        let ping_from_node = node.with_discv5(|discv5| discv5.send_ping(upstream_enr)).await;
        assert!(ping_from_node.is_err(), "upstream node answered: {ping_from_node:?}");

        let ping_from_upstream = upstream.send_ping(node_enr).await;
        assert!(ping_from_upstream.is_err(), "StarknetPQ node answered: {ping_from_upstream:?}");
    }

    #[tokio::test]
    async fn ed25519_node_key_is_refused() {
        // sigp/discv5 sessions use secp256k1 ECDH and ECDSA, so an Ed25519 node would never open a
        // session; refusing it at start is better than a node that discovers nobody.
        let result =
            start_discovery_node_with_key(CombinedKey::generate_ed25519(), unused_udp_port()).await;
        assert!(matches!(result, Err(Error::UnsupportedNodeKey)), "{result:?}");
    }

    #[test]
    fn add_node_checks_the_network_id_value() {
        let discv5 = discv5_noop();
        let other_network_enr = discv5::Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(30304)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(NetworkId(TEST_NETWORK_ID.0 + 1)))
            .build(&CombinedKey::generate_secp256k1())
            .unwrap();
        assert!(matches!(
            discv5.add_node(other_network_enr),
            Err(Error::OtherNetwork(reason)) if reason == "network id 2, expected 1"
        ));
        let no_network_enr = discv5::Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(30304)
            .build(&CombinedKey::generate_secp256k1())
            .unwrap();
        assert!(matches!(
            discv5.add_node(no_network_enr),
            Err(Error::OtherNetwork(reason)) if reason == "network id missing"
        ));
        let same_network_enr = discv5::Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(30304)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(TEST_NETWORK_ID))
            .build(&CombinedKey::generate_secp256k1())
            .unwrap();
        discv5.add_node(same_network_enr).unwrap();
    }

    #[test]
    fn boot_node_of_other_network_fails_bootstrap() {
        let discv5 = discv5_noop();
        let other_network_enr = discv5::Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(30305)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(NetworkId(TEST_NETWORK_ID.0 + 1)))
            .build(&CombinedKey::generate_secp256k1())
            .unwrap();
        let result = bootstrap(
            HashSet::from([BootNode::Enr(other_network_enr)]),
            &discv5.discv5,
            TEST_NETWORK_ID,
        );
        assert!(matches!(
            result,
            Err(Error::OtherNetwork(reason)) if reason == "network id 2, expected 1"
        ));
        let same_network_enr = discv5::Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(30305)
            .add_value_rlp(NETWORK_ID_KEY, network_id_entry(TEST_NETWORK_ID))
            .build(&CombinedKey::generate_secp256k1())
            .unwrap();
        bootstrap(
            HashSet::from([BootNode::Enr(same_network_enr)]),
            &discv5.discv5,
            TEST_NETWORK_ID,
        )
        .unwrap();
    }

    #[test]
    fn build_enr_over_size_limit_fails() {
        // ENRs are capped at 300 bytes (EIP-778).
        let config = Config::builder((Ipv4Addr::UNSPECIFIED, 30303).into(), TEST_NETWORK_ID)
            .add_enr_kv_pair(b"big", alloy_rlp::encode(vec![0u8; 300]).into())
            .build();

        let key = CombinedKey::generate_secp256k1();
        assert!(matches!(build_local_enr(&key, &config), Err(Error::LocalEnr(_))));
    }
}
