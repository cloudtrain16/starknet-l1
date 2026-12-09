//! Starknet L1 identity on the discovery network.
//!
//! Two layers keep Starknet L1 discovery apart from other networks:
//!
//! 1. **Protocol identity** ([`PROTOCOL_IDENTITY`]). Every discv5 packet header carries a 6-byte
//!    protocol id and a 2-byte version. sigp/discv5 drops packets whose protocol id or version
//!    differs from its own, so Starknet L1 nodes never exchange discovery traffic with Ethereum or
//!    any other discv5 network (whose protocol id is `discv5`).
//! 2. **Network id** ([`NetworkId`]). Starknet L1 networks (e.g. a testnet and mainnet) share the
//!    protocol identity. Each node advertises its network id in its ENR under
//!    [`NETWORK_ID_KEY`], and peers of another network are not passed up to the transport layer
//!    (see [`NetworkIdFilter`](crate::filter::NetworkIdFilter)).

use discv5::ProtocolIdentity;

/// Protocol identity of Starknet L1 discovery, in the header of every discv5 packet.
///
/// `protocol_id` reads "spqdv5": `spq`, the prefix the project's binaries also keep (`spq-devnet`),
/// and `dv5` for discovery v5. `protocol_version` is 1, as in upstream discv5. Any 6 bytes other
/// than upstream's `discv5` would isolate the network; this value is the decided Starknet L1 one.
/// Changing it splits the network: nodes with different values can't talk.
pub const PROTOCOL_IDENTITY: ProtocolIdentity =
    ProtocolIdentity { protocol_id: *b"spqdv5", protocol_version: 1u16.to_be_bytes() };

/// ENR key under which a node advertises its [`NetworkId`]: `spq`, the same prefix as in
/// [`PROTOCOL_IDENTITY`]. The value is the RLP encoding of the id as an unsigned integer.
pub const NETWORK_ID_KEY: &[u8] = b"spq";

/// Identifies which Starknet L1 network (e.g. a testnet or mainnet) a node belongs to.
///
/// A plain `u64`, encoded as an RLP integer (at most 9 bytes in the 300-byte ENR). Values are
/// assigned per network by the deployment; none are predefined here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkId(pub u64);

impl std::fmt::Display for NetworkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Returns `true` if `enr` advertises a value under [`NETWORK_ID_KEY`], whatever the value.
///
/// Used as the discv5 table filter: only such nodes enter the kbuckets. It can't check the value
/// itself, because discv5 takes the table filter as a plain `fn` pointer, which can't capture the
/// local network id. The value is checked before a peer is passed up, by
/// [`NetworkIdFilter`](crate::filter::NetworkIdFilter).
pub fn has_network_id_entry(enr: &discv5::Enr) -> bool {
    enr.get_raw_rlp(NETWORK_ID_KEY).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use enr::CombinedKey;

    #[test]
    fn protocol_identity_differs_from_upstream_discv5() {
        assert_eq!(PROTOCOL_IDENTITY.protocol_id, *b"spqdv5");
        assert_eq!(PROTOCOL_IDENTITY.protocol_version, [0, 1]);
        assert_ne!(PROTOCOL_IDENTITY.protocol_id, ProtocolIdentity::default().protocol_id);
    }

    #[test]
    fn table_filter_requires_network_id_entry() {
        let key = CombinedKey::generate_secp256k1();
        let without_entry = discv5::Enr::builder().build(&key).unwrap();
        let with_entry = discv5::Enr::builder()
            .add_value_rlp(NETWORK_ID_KEY, alloy_rlp::encode(7u64).into())
            .build(&key)
            .unwrap();

        assert!(!has_network_id_entry(&without_entry));
        assert!(has_network_id_entry(&with_entry));
    }
}
