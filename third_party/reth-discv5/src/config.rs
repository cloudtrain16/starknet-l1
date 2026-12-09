//! Wrapper around [`discv5::Config`].

use std::{
    collections::HashSet,
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use alloy_rlp::Bytes;
use derive_more::Display;
use discv5::ListenConfig;
use tracing::debug;

use crate::{
    filter::MustNotIncludeKeys,
    network_id::{has_network_id_entry, NetworkId, PROTOCOL_IDENTITY},
};

/// The default address for discv5 via UDP is IPv4.
///
/// Default is 0.0.0.0, all interfaces. See [`discv5::ListenConfig`] default.
pub const DEFAULT_DISCOVERY_V5_ADDR: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// The default IPv6 address for discv5 via UDP.
///
/// Default is ::, all interfaces.
pub const DEFAULT_DISCOVERY_V5_ADDR_IPV6: Ipv6Addr = Ipv6Addr::UNSPECIFIED;

/// The default port for discv5 via UDP.
///
/// Default is port 9200.
pub const DEFAULT_DISCOVERY_V5_PORT: u16 = 9200;

/// The default [`discv5::ListenConfig`].
///
/// This is different from the upstream default.
pub const DEFAULT_DISCOVERY_V5_LISTEN_CONFIG: ListenConfig =
    ListenConfig::Ipv4 { ip: DEFAULT_DISCOVERY_V5_ADDR, port: DEFAULT_DISCOVERY_V5_PORT };

/// Default interval in seconds at which to run a lookup up query.
///
/// Default is 20 seconds.
pub const DEFAULT_SECONDS_LOOKUP_INTERVAL: u64 = 20;

/// Default number of times to do pulse lookup queries, at bootstrap (pulse intervals, defaulting
/// to 5 seconds).
///
/// Default is 200 counts.
pub const DEFAULT_COUNT_BOOTSTRAP_LOOKUPS: u64 = 200;

/// Default duration of the pulse lookup interval at bootstrap.
///
/// Default is 5 seconds.
pub const DEFAULT_SECONDS_BOOTSTRAP_LOOKUP_INTERVAL: u64 = 5;

/// Builds a [`Config`].
#[derive(Debug)]
pub struct ConfigBuilder {
    /// Config used by [`discv5::Discv5`]. Contains the discovery listen socket.
    discv5_config: Option<discv5::Config>,
    /// Nodes to boot from.
    bootstrap_nodes: HashSet<BootNode>,
    /// Starknet L1 network the node belongs to, advertised in the local node record.
    network_id: NetworkId,
    /// Transport TCP socket to advertise.
    ///
    /// NOTE: IP address of the transport socket overwrites IP address of same IP version in
    /// [`discv5::ListenConfig`].
    tcp_socket: SocketAddr,
    /// IPv4 address to advertise in the local ENR instead of the listen socket address.
    ///
    /// This is separate from [`discv5::ListenConfig`] because the listen address describes where
    /// discv5 binds its UDP socket. Nodes commonly bind to an unspecified address like `0.0.0.0`
    /// while advertising an externally reachable address from NAT configuration.
    advertised_ipv4: Option<Ipv4Addr>,
    /// IPv6 address to advertise in the local ENR instead of the listen socket address. See
    /// [`Self::advertised_ipv4`].
    advertised_ipv6: Option<Ipv6Addr>,
    /// List of `(key, rlp-encoded-value)` tuples that should be advertised in local node record
    /// (in addition to tcp port and udp port).
    other_enr_kv_pairs: Vec<(&'static [u8], Bytes)>,
    /// Interval in seconds at which to run a lookup up query to populate kbuckets.
    lookup_interval: Option<u64>,
    /// Interval in seconds at which to run pulse lookup queries at bootstrap to boost kbucket
    /// population.
    bootstrap_lookup_interval: Option<u64>,
    /// Number of times to run boost lookup queries at start up.
    bootstrap_lookup_countdown: Option<u64>,
    /// Custom filter rules to apply to a discovered peer in order to determine if it should be
    /// passed up to the transport layer or dropped.
    discovered_peer_filter: Option<MustNotIncludeKeys>,
}

impl ConfigBuilder {
    /// Returns a new builder, with all fields set like given instance.
    pub fn new_from(discv5_config: Config) -> Self {
        let Config {
            discv5_config,
            bootstrap_nodes,
            network_id,
            tcp_socket,
            advertised_ipv4,
            advertised_ipv6,
            other_enr_kv_pairs,
            lookup_interval,
            bootstrap_lookup_interval,
            bootstrap_lookup_countdown,
            discovered_peer_filter,
        } = discv5_config;

        Self {
            discv5_config: Some(discv5_config),
            bootstrap_nodes,
            network_id,
            tcp_socket,
            advertised_ipv4,
            advertised_ipv6,
            other_enr_kv_pairs,
            lookup_interval: Some(lookup_interval),
            bootstrap_lookup_interval: Some(bootstrap_lookup_interval),
            bootstrap_lookup_countdown: Some(bootstrap_lookup_countdown),
            discovered_peer_filter: Some(discovered_peer_filter),
        }
    }

    /// Set [`discv5::Config`], which contains the [`discv5::Discv5`] listen socket.
    pub fn discv5_config(mut self, discv5_config: discv5::Config) -> Self {
        self.discv5_config = Some(discv5_config);
        self
    }

    /// Adds multiple boot nodes from a list of [`Enr`](discv5::Enr)s.
    pub fn add_signed_boot_nodes(mut self, nodes: impl IntoIterator<Item = discv5::Enr>) -> Self {
        self.bootstrap_nodes.extend(nodes.into_iter().map(BootNode::Enr));
        self
    }

    /// Parses a comma-separated list of serialized [`Enr`](discv5::Enr)s, signed node records, and
    /// adds any successfully deserialized records to boot nodes. Note: this type is serialized in
    /// CL format since [`discv5`] is originally a CL library.
    pub fn add_cl_serialized_signed_boot_nodes(mut self, enrs: &str) -> Self {
        let bootstrap_nodes = &mut self.bootstrap_nodes;
        for node in enrs.split(&[',']).flat_map(|record| record.trim().parse::<discv5::Enr>()) {
            bootstrap_nodes.insert(BootNode::Enr(node));
        }
        self
    }

    /// Sets the tcp socket to advertise in the local [`Enr`](enr::Enr). The IP address of
    /// this socket will overwrite the discovery address of the same IP version, if one is
    /// configured.
    pub const fn tcp_socket(mut self, socket: SocketAddr) -> Self {
        self.tcp_socket = socket;
        self
    }

    /// Sets the IP address to advertise in the local [`Enr`](enr::Enr), without changing
    /// the discv5 listen socket.
    ///
    /// Routed to the matching address family, so calling this once per family yields a dual-stack
    /// advertisement.
    pub const fn advertised_ip(mut self, ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => self.advertised_ipv4 = Some(ip),
            IpAddr::V6(ip) => self.advertised_ipv6 = Some(ip),
        }
        self
    }

    /// Adds an additional kv-pair to include in the local [`Enr`](enr::Enr). Takes the key
    /// to use for the kv-pair and the rlp encoded value. The whole record must stay within the
    /// 300-byte ENR limit (EIP-778), or [`Discv5::start`](crate::Discv5::start) fails.
    pub fn add_enr_kv_pair(mut self, key: &'static [u8], value: Bytes) -> Self {
        self.other_enr_kv_pairs.push((key, value));
        self
    }

    /// Sets the interval at which to run lookup queries, in order to fill kbuckets. Lookup queries
    /// are done periodically at the given interval for the whole run of the program.
    pub const fn lookup_interval(mut self, seconds: u64) -> Self {
        self.lookup_interval = Some(seconds);
        self
    }

    /// Sets the interval at which to run boost lookup queries at start up. Queries will be started
    /// at this interval for the configured number of times after start up.
    pub const fn bootstrap_lookup_interval(mut self, seconds: u64) -> Self {
        self.bootstrap_lookup_interval = Some(seconds);
        self
    }

    /// Sets the number of times at which to run boost lookup queries to bootstrap the node.
    pub const fn bootstrap_lookup_countdown(mut self, counts: u64) -> Self {
        self.bootstrap_lookup_countdown = Some(counts);
        self
    }

    /// Adds keys to disallow when filtering a discovered peer, to determine whether or not it
    /// should be passed to the transport layer. The discovered node record is scanned for any
    /// kv-pairs where the key matches the disallowed keys. If not explicitly set, no key is
    /// disallowed.
    pub fn must_not_include_keys(mut self, not_keys: &[&'static [u8]]) -> Self {
        let mut filter = self.discovered_peer_filter.unwrap_or_default();
        filter.add_disallowed_keys(not_keys);
        self.discovered_peer_filter = Some(filter);
        self
    }

    /// Returns a new [`Config`].
    pub fn build(self) -> Config {
        let Self {
            discv5_config,
            bootstrap_nodes,
            network_id,
            tcp_socket,
            advertised_ipv4,
            advertised_ipv6,
            other_enr_kv_pairs,
            lookup_interval,
            bootstrap_lookup_interval,
            bootstrap_lookup_countdown,
            discovered_peer_filter,
        } = self;

        let mut discv5_config = discv5_config.unwrap_or_else(|| {
            discv5::ConfigBuilder::new(DEFAULT_DISCOVERY_V5_LISTEN_CONFIG).build()
        });

        discv5_config.listen_config =
            amend_listen_config_wrt_tcp(&discv5_config.listen_config, tcp_socket.ip());
        // Starknet L1 identity, overriding any value set on the given `discv5_config`: only
        // packets with the Starknet L1 protocol id are accepted, and only nodes advertising a
        // network id enter the kbuckets. See `crate::network_id`.
        discv5_config.protocol_identity = PROTOCOL_IDENTITY;
        discv5_config.table_filter = has_network_id_entry;
        if advertised_ipv4.is_some() || advertised_ipv6.is_some() {
            // The upstream discv5 service can update local ENR IP fields from peer-observed
            // socket addresses. When the operator configured a NAT address, that address is
            // intentional advertisement state and must not be replaced by peer observations.
            discv5_config.enr_update = false;
        }

        let lookup_interval = lookup_interval.unwrap_or(DEFAULT_SECONDS_LOOKUP_INTERVAL);
        let bootstrap_lookup_interval =
            bootstrap_lookup_interval.unwrap_or(DEFAULT_SECONDS_BOOTSTRAP_LOOKUP_INTERVAL);
        let bootstrap_lookup_countdown =
            bootstrap_lookup_countdown.unwrap_or(DEFAULT_COUNT_BOOTSTRAP_LOOKUPS);

        let discovered_peer_filter = discovered_peer_filter.unwrap_or_default();

        Config {
            discv5_config,
            bootstrap_nodes,
            network_id,
            tcp_socket,
            advertised_ipv4,
            advertised_ipv6,
            other_enr_kv_pairs,
            lookup_interval,
            bootstrap_lookup_interval,
            bootstrap_lookup_countdown,
            discovered_peer_filter,
        }
    }
}

/// Config used to bootstrap [`discv5::Discv5`].
#[derive(Clone, Debug)]
pub struct Config {
    /// Config used by [`discv5::Discv5`]. Contains the [`ListenConfig`], with the discovery listen
    /// socket.
    pub(super) discv5_config: discv5::Config,
    /// Nodes to boot from.
    pub(super) bootstrap_nodes: HashSet<BootNode>,
    /// Starknet L1 network the node belongs to, advertised in the local node record.
    pub(super) network_id: NetworkId,
    /// Transport TCP socket to advertise.
    ///
    /// NOTE: IP address of the transport socket overwrites IP address of same IP version in
    /// [`discv5::ListenConfig`].
    pub(super) tcp_socket: SocketAddr,
    /// IPv4 address to advertise in the local ENR instead of the listen socket address.
    pub(super) advertised_ipv4: Option<Ipv4Addr>,
    /// IPv6 address to advertise in the local ENR instead of the listen socket address.
    pub(super) advertised_ipv6: Option<Ipv6Addr>,
    /// Additional kv-pairs (besides tcp port and udp port) that should be advertised to
    /// peers by including in local node record.
    pub(super) other_enr_kv_pairs: Vec<(&'static [u8], Bytes)>,
    /// Interval in seconds at which to run a lookup up query with to populate kbuckets.
    pub(super) lookup_interval: u64,
    /// Interval in seconds at which to run pulse lookup queries at bootstrap to boost kbucket
    /// population.
    pub(super) bootstrap_lookup_interval: u64,
    /// Number of times to run boost lookup queries at start up.
    pub(super) bootstrap_lookup_countdown: u64,
    /// Custom filter rules to apply to a discovered peer in order to determine if it should be
    /// passed up to the transport layer or dropped.
    pub(super) discovered_peer_filter: MustNotIncludeKeys,
}

impl Config {
    /// Returns a new [`ConfigBuilder`] for a node of Starknet L1 network `network_id`, with the
    /// transport TCP port and IP version configured w.r.t. the given socket.
    pub fn builder(tcp_socket: SocketAddr, network_id: NetworkId) -> ConfigBuilder {
        ConfigBuilder {
            discv5_config: None,
            bootstrap_nodes: HashSet::default(),
            network_id,
            tcp_socket,
            advertised_ipv4: None,
            advertised_ipv6: None,
            other_enr_kv_pairs: Vec::new(),
            lookup_interval: None,
            bootstrap_lookup_interval: None,
            bootstrap_lookup_countdown: None,
            discovered_peer_filter: None,
        }
    }

    /// Returns a mutable reference to the inner [`discv5::Config`]. This allows overriding
    /// the listen config after the config has been built.
    pub const fn discv5_config_mut(&mut self) -> &mut discv5::Config {
        &mut self.discv5_config
    }

    /// Returns `true` if any socket in the discv5 listen config matches the given address.
    pub fn has_matching_socket(&self, addr: SocketAddr) -> bool {
        ipv4(&self.discv5_config.listen_config).is_some_and(|v4| SocketAddr::V4(v4) == addr)
            || ipv6(&self.discv5_config.listen_config).is_some_and(|v6| SocketAddr::V6(v6) == addr)
    }

    /// Inserts a new boot node to the list of boot nodes.
    pub fn insert_boot_node(&mut self, boot_node: BootNode) {
        self.bootstrap_nodes.insert(boot_node);
    }

    /// Returns the discovery (UDP) socket contained in the [`discv5::Config`]. Returns the IPv6
    /// socket, if both IPv4 and v6 are configured. This socket will be advertised to peers in the
    /// local [`Enr`](enr::Enr).
    pub fn discovery_socket(&self) -> SocketAddr {
        // Prefer v6 when both are configured (matches original `DualStack` behavior).
        ipv6(&self.discv5_config.listen_config)
            .map(SocketAddr::V6)
            .or_else(|| ipv4(&self.discv5_config.listen_config).map(SocketAddr::V4))
            .unwrap_or_else(|| SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)))
    }

    /// Returns the Starknet L1 network the node belongs to.
    pub const fn network_id(&self) -> NetworkId {
        self.network_id
    }

    /// Returns the transport (TCP) socket contained in the [`discv5::Config`]. This socket will be
    /// advertised to peers in the local [`Enr`](enr::Enr).
    pub const fn tcp_socket(&self) -> &SocketAddr {
        &self.tcp_socket
    }

    /// Sets the port of the transport TCP socket to advertise. This allows advertising the
    /// actually bound listener port when the configured port was 0 (OS-assigned).
    pub const fn set_tcp_port(&mut self, port: u16) {
        self.tcp_socket.set_port(port);
    }
}

/// Returns the IPv4 discovery socket if one is configured.
pub fn ipv4(listen_config: &ListenConfig) -> Option<SocketAddrV4> {
    match listen_config {
        ListenConfig::Ipv4 { ip, port }
        | ListenConfig::DualStack { ipv4: ip, ipv4_port: port, .. } => {
            Some(SocketAddrV4::new(*ip, *port))
        }
        ListenConfig::FromSockets { ipv4: Some(s), .. } => match s.local_addr().ok()? {
            SocketAddr::V4(addr) => Some(addr),
            SocketAddr::V6(_) => None,
        },
        _ => None,
    }
}

/// Returns the IPv6 discovery socket if one is configured.
pub fn ipv6(listen_config: &ListenConfig) -> Option<SocketAddrV6> {
    match listen_config {
        ListenConfig::Ipv6 { ip, port }
        | ListenConfig::DualStack { ipv6: ip, ipv6_port: port, .. } => {
            Some(SocketAddrV6::new(*ip, *port, 0, 0))
        }
        ListenConfig::FromSockets { ipv6: Some(s), .. } => match s.local_addr().ok()? {
            SocketAddr::V6(addr) => Some(addr),
            SocketAddr::V4(_) => None,
        },
        _ => None,
    }
}

/// Returns the amended [`discv5::ListenConfig`] based on the transport TCP IP address. The ENR is
/// limited to one IP address per IP version (atm, may become spec'd how to advertise different
/// addresses). The transport address overwrites the discv5 address w.r.t. IP version.
pub fn amend_listen_config_wrt_tcp(listen_config: &ListenConfig, tcp_addr: IpAddr) -> ListenConfig {
    let discv5_socket_ipv4 = ipv4(listen_config);
    let discv5_socket_ipv6 = ipv6(listen_config);

    let discv5_port_ipv4 =
        discv5_socket_ipv4.map(|socket| socket.port()).unwrap_or(DEFAULT_DISCOVERY_V5_PORT);
    let discv5_addr_ipv4 = discv5_socket_ipv4.map(|socket| *socket.ip());
    let discv5_port_ipv6 =
        discv5_socket_ipv6.map(|socket| socket.port()).unwrap_or(DEFAULT_DISCOVERY_V5_PORT);
    let discv5_addr_ipv6 = discv5_socket_ipv6.map(|socket| *socket.ip());

    let (discv5_socket_ipv4, discv5_socket_ipv6) = discv5_sockets_wrt_tcp_addr(
        tcp_addr,
        discv5_addr_ipv4,
        discv5_port_ipv4,
        discv5_addr_ipv6,
        discv5_port_ipv6,
    );

    ListenConfig::from_two_sockets(discv5_socket_ipv4, discv5_socket_ipv6)
}

/// Returns the sockets that can be used for discv5 with respect to the transport TCP address. ENR
/// specs only acknowledge one address per IP version.
pub fn discv5_sockets_wrt_tcp_addr(
    tcp_addr: IpAddr,
    discv5_addr_ipv4: Option<Ipv4Addr>,
    discv5_port_ipv4: u16,
    discv5_addr_ipv6: Option<Ipv6Addr>,
    discv5_port_ipv6: u16,
) -> (Option<SocketAddrV4>, Option<SocketAddrV6>) {
    match tcp_addr {
        IpAddr::V4(tcp_addr) => {
            let discv5_socket_ipv6 =
                discv5_addr_ipv6.map(|ip| SocketAddrV6::new(ip, discv5_port_ipv6, 0, 0));

            if let Some(discv5_addr) = discv5_addr_ipv4
                && discv5_addr != tcp_addr
            {
                debug!(target: "net::discv5",
                    %discv5_addr,
                    %tcp_addr,
                    "Overwriting discv5 IPv4 address with transport IPv4 address, limited to one advertised IP address per IP version"
                );
            }

            // overwrite discv5 ipv4 addr with the transport address. this is since there is no
            // spec'd way to advertise a different address for the transport and discovery in the
            // ENR.
            (Some(SocketAddrV4::new(tcp_addr, discv5_port_ipv4)), discv5_socket_ipv6)
        }
        IpAddr::V6(tcp_addr) => {
            let discv5_socket_ipv4 =
                discv5_addr_ipv4.map(|ip| SocketAddrV4::new(ip, discv5_port_ipv4));

            if let Some(discv5_addr) = discv5_addr_ipv6
                && discv5_addr != tcp_addr
            {
                debug!(target: "net::discv5",
                    %discv5_addr,
                    %tcp_addr,
                    "Overwriting discv5 IPv6 address with transport IPv6 address, limited to one advertised IP address per IP version"
                );
            }

            // overwrite discv5 ipv6 addr with the transport address. this is since there is no
            // spec'd way to advertise a different address for the transport and discovery in the
            // ENR.
            (discv5_socket_ipv4, Some(SocketAddrV6::new(tcp_addr, discv5_port_ipv6, 0, 0)))
        }
    }
}

/// A boot node, given as a signed node record ([`Enr`](discv5::Enr)).
///
/// Unsigned 'enode' boot nodes (discv4 / `RLPx` legacy) are not supported.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Display)]
pub enum BootNode {
    /// A signed node record.
    #[display("{_0:?}")]
    Enr(discv5::Enr),
}

#[cfg(test)]
mod test {
    use super::*;
    use std::net::SocketAddrV4;

    #[test]
    fn parse_boot_nodes() {
        const OP_SEPOLIA_CL_BOOTNODES: &str = "enr:-J64QBwRIWAco7lv6jImSOjPU_W266lHXzpAS5YOh7WmgTyBZkgLgOwo_mxKJq3wz2XRbsoBItbv1dCyjIoNq67mFguGAYrTxM42gmlkgnY0gmlwhBLSsHKHb3BzdGFja4S0lAUAiXNlY3AyNTZrMaEDmoWSi8hcsRpQf2eJsNUx-sqv6fH4btmo2HsAzZFAKnKDdGNwgiQGg3VkcIIkBg,enr:-J64QFa3qMsONLGphfjEkeYyF6Jkil_jCuJmm7_a42ckZeUQGLVzrzstZNb1dgBp1GGx9bzImq5VxJLP-BaptZThGiWGAYrTytOvgmlkgnY0gmlwhGsV-zeHb3BzdGFja4S0lAUAiXNlY3AyNTZrMaEDahfSECTIS_cXyZ8IyNf4leANlZnrsMEWTkEYxf4GMCmDdGNwgiQGg3VkcIIkBg";

        let config = Config::builder((Ipv4Addr::UNSPECIFIED, 30303).into(), NetworkId(1))
            .add_cl_serialized_signed_boot_nodes(OP_SEPOLIA_CL_BOOTNODES)
            .build();

        let socket_1 = "18.210.176.114:9222".parse::<SocketAddrV4>().unwrap();
        let socket_2 = "107.21.251.55:9222".parse::<SocketAddrV4>().unwrap();

        for node in config.bootstrap_nodes {
            let BootNode::Enr(node) = node;
            assert!(
                socket_1 == node.udp4_socket().unwrap() && socket_1 == node.tcp4_socket().unwrap()
                    || socket_2 == node.udp4_socket().unwrap()
                        && socket_2 == node.tcp4_socket().unwrap()
            );
            assert_eq!(&[0x84, 0xb4, 0x94, 0x05, 0x00][..], node.get_raw_rlp("opstack").unwrap());
        }
    }

    #[test]
    fn overwrite_ipv4_addr() {
        let tcp_addr: Ipv4Addr = "192.168.0.1".parse().unwrap();

        let listen_config = DEFAULT_DISCOVERY_V5_LISTEN_CONFIG;

        let amended_config = amend_listen_config_wrt_tcp(&listen_config, tcp_addr.into());

        let config_socket_ipv4 = ipv4(&amended_config).unwrap();

        assert_eq!(*config_socket_ipv4.ip(), tcp_addr);
        assert_eq!(config_socket_ipv4.port(), DEFAULT_DISCOVERY_V5_PORT);
        assert_eq!(ipv6(&amended_config), ipv6(&listen_config));
    }

    #[test]
    fn overwrite_ipv6_addr() {
        let tcp_addr: Ipv6Addr = "fe80::1".parse().unwrap();

        let listen_config = DEFAULT_DISCOVERY_V5_LISTEN_CONFIG;

        let amended_config = amend_listen_config_wrt_tcp(&listen_config, tcp_addr.into());

        let config_socket_ipv6 = ipv6(&amended_config).unwrap();

        assert_eq!(*config_socket_ipv6.ip(), tcp_addr);
        assert_eq!(config_socket_ipv6.port(), DEFAULT_DISCOVERY_V5_PORT);
        assert_eq!(ipv4(&amended_config), ipv4(&listen_config));
    }

    #[test]
    fn build_sets_starknet_pq_identity() {
        let upstream_discv5_config =
            discv5::ConfigBuilder::new(DEFAULT_DISCOVERY_V5_LISTEN_CONFIG).build();
        assert_eq!(upstream_discv5_config.protocol_identity, discv5::ProtocolIdentity::default());

        let config = Config::builder((Ipv4Addr::UNSPECIFIED, 30303).into(), NetworkId(1))
            .discv5_config(upstream_discv5_config)
            .build();

        assert_eq!(config.network_id(), NetworkId(1));
        assert_eq!(config.discv5_config.protocol_identity, PROTOCOL_IDENTITY);
        assert!(std::ptr::fn_addr_eq(
            config.discv5_config.table_filter,
            has_network_id_entry as fn(&discv5::Enr) -> bool
        ));
    }
}
