//! Errors interfacing with [`discv5::Discv5`].

/// Errors interfacing with [`discv5::Discv5`].
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// Failure adding node to [`discv5::Discv5`].
    #[error("failed adding node to discv5, {0}")]
    AddNodeFailed(&'static str),
    /// The discovered node record advertises no TCP port for the session's address family, so
    /// there is no transport socket to dial.
    #[error("node record advertises no tcp port")]
    TransportPortMissing,
    /// The local node record could not be built or signed, e.g. it exceeds the 300-byte ENR limit
    /// (EIP-778).
    #[error("failed to build local enr, {0}")]
    LocalEnr(enr::Error),
    /// Peer is unreachable over discovery.
    #[error("discovery socket missing")]
    UnreachableDiscovery,
    /// Failed to initialize [`discv5::Discv5`].
    #[error("init failed, {0}")]
    InitFailure(&'static str),
    /// An error from underlying [`discv5::Discv5`] node.
    #[error("sigp/discv5 error, {0}")]
    Discv5Error(discv5::Error),
    /// The [`ListenConfig`](discv5::ListenConfig) has been misconfigured.
    #[error("misconfigured listen config, transport TCP address must also be supported by discv5")]
    ListenConfigMisconfigured,
    /// The node key is not secp256k1. sigp/discv5 derives session keys with secp256k1 ECDH and
    /// signs handshakes with ECDSA, so an Ed25519 key can sign a node record but never open a
    /// session: the node would discover nobody.
    #[error("node key must be secp256k1, discv5 sessions do not support Ed25519")]
    UnsupportedNodeKey,
    /// A boot node, or a node added by hand, advertises another Starknet L1 network or no network
    /// id. The reason is the [`NetworkIdFilter`](crate::filter::NetworkIdFilter)'s.
    #[error("node record is not on this network, {0}")]
    OtherNetwork(String),
}
