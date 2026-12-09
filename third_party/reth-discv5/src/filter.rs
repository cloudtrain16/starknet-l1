//! Predicates to constrain peer lookups.

use std::collections::HashSet;

use itertools::Itertools;

use crate::network_id::{NetworkId, NETWORK_ID_KEY};

/// Outcome of applying filtering rules on node record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterOutcome {
    /// ENR passes filter rules.
    Ok,
    /// ENR doesn't pass filter rules, for the given reason.
    Ignore {
        /// Reason for filtering out node record.
        reason: String,
    },
}

impl FilterOutcome {
    /// Returns `true` for [`FilterOutcome::Ok`].
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }
}

/// Filter requiring that peers advertise that they belong to some fork of a certain key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MustIncludeKey {
    /// Kv-pair key which node record must advertise.
    key: &'static [u8],
}

impl MustIncludeKey {
    /// Returns a new filter requiring the given kv-pair `key`.
    pub const fn new(key: &'static [u8]) -> Self {
        Self { key }
    }

    /// Returns [`FilterOutcome::Ok`] if [`Enr`](discv5::Enr) contains the configured kv-pair key.
    pub fn filter(&self, enr: &discv5::Enr) -> FilterOutcome {
        if enr.get_raw_rlp(self.key).is_none() {
            return FilterOutcome::Ignore {
                reason: format!("{} fork required", String::from_utf8_lossy(self.key)),
            };
        }
        FilterOutcome::Ok
    }
}

/// Filter requiring that peers not advertise kv-pairs using certain keys, e.g. b"eth2".
#[derive(Debug, Clone, Default)]
pub struct MustNotIncludeKeys {
    keys: HashSet<MustIncludeKey>,
}

impl MustNotIncludeKeys {
    /// Returns a new instance that disallows node records with a kv-pair that has any of the given
    /// keys.
    pub fn new(disallow_keys: &[&'static [u8]]) -> Self {
        let mut keys = HashSet::with_capacity(disallow_keys.len());
        for key in disallow_keys {
            _ = keys.insert(MustIncludeKey::new(key));
        }

        Self { keys }
    }
}

impl MustNotIncludeKeys {
    /// Returns `true` if [`Enr`](discv5::Enr) passes filtering rules.
    pub fn filter(&self, enr: &discv5::Enr) -> FilterOutcome {
        for key in &self.keys {
            if key.filter(enr).is_ok() {
                return FilterOutcome::Ignore {
                    reason: format!(
                        "{} forks not allowed",
                        self.keys.iter().map(|key| String::from_utf8_lossy(key.key)).format(",")
                    ),
                };
            }
        }

        FilterOutcome::Ok
    }

    /// Adds a key that must not be present for any kv-pair in a node record.
    pub fn add_disallowed_keys(&mut self, keys: &[&'static [u8]]) {
        for key in keys {
            self.keys.insert(MustIncludeKey::new(key));
        }
    }
}

/// Filter requiring that peers belong to the local Starknet L1 network: their ENR must carry a
/// [`NetworkId`] under [`NETWORK_ID_KEY`], canonically RLP-encoded and equal to the local one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkIdFilter {
    network_id: NetworkId,
}

impl NetworkIdFilter {
    /// Returns a filter that accepts only node records advertising `network_id`.
    pub const fn new(network_id: NetworkId) -> Self {
        Self { network_id }
    }

    /// Returns [`FilterOutcome::Ok`] if [`Enr`](discv5::Enr) advertises the configured network id.
    /// A missing, malformed or non-canonical entry is [`FilterOutcome::Ignore`].
    pub fn filter(&self, enr: &discv5::Enr) -> FilterOutcome {
        match enr.get_decodable::<u64>(NETWORK_ID_KEY) {
            None => FilterOutcome::Ignore { reason: "network id missing".to_string() },
            Some(Err(err)) => {
                FilterOutcome::Ignore { reason: format!("network id malformed, {err}") }
            }
            Some(Ok(peer_network_id)) if peer_network_id != self.network_id.0 => {
                FilterOutcome::Ignore {
                    reason: format!("network id {peer_network_id}, expected {}", self.network_id),
                }
            }
            Some(Ok(_)) => FilterOutcome::Ok,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rlp::Bytes;
    use enr::{CombinedKey, Enr};

    const ETH: &[u8] = b"eth";
    const ETH2: &[u8] = b"eth2";

    fn enr_with_network_id_entry(raw_rlp_value: Bytes) -> discv5::Enr {
        let key = CombinedKey::generate_secp256k1();
        Enr::builder().add_value_rlp(NETWORK_ID_KEY, raw_rlp_value).build(&key).unwrap()
    }

    #[test]
    fn network_id_filter_accepts_same_network() {
        let filter = NetworkIdFilter::new(NetworkId(7));
        let enr = enr_with_network_id_entry(alloy_rlp::encode(7u64).into());
        assert_eq!(filter.filter(&enr), FilterOutcome::Ok);
    }

    #[test]
    fn network_id_filter_rejects_other_network() {
        let filter = NetworkIdFilter::new(NetworkId(7));
        let enr = enr_with_network_id_entry(alloy_rlp::encode(8u64).into());
        assert_eq!(
            filter.filter(&enr),
            FilterOutcome::Ignore { reason: "network id 8, expected 7".to_string() }
        );
    }

    #[test]
    fn network_id_filter_rejects_missing_entry() {
        let filter = NetworkIdFilter::new(NetworkId(7));
        let key = CombinedKey::generate_secp256k1();
        let enr = Enr::builder().build(&key).unwrap();
        assert_eq!(
            filter.filter(&enr),
            FilterOutcome::Ignore { reason: "network id missing".to_string() }
        );
    }

    #[test]
    fn network_id_filter_rejects_malformed_entries() {
        let filter = NetworkIdFilter::new(NetworkId(7));
        let malformed_values: [&[u8]; 2] = [
            // A list instead of an integer.
            &[0xc1, 0x07],
            // An integer wider than u64.
            &[0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0],
        ];
        for malformed_value in malformed_values {
            let enr = enr_with_network_id_entry(Bytes::copy_from_slice(malformed_value));
            assert!(
                matches!(
                    filter.filter(&enr),
                    FilterOutcome::Ignore { reason } if reason.starts_with("network id malformed")
                ),
                "value {malformed_value:02x?} must be rejected"
            );
        }
    }

    #[test]
    fn must_not_include_key_filter() {
        // rig test

        let filter = MustNotIncludeKeys::new(&[ETH, ETH2]);

        // enr_1 advertises a fork from one of the keys configured in filter
        let sk = CombinedKey::generate_secp256k1();
        let enr_1 = Enr::builder().add_value_rlp(ETH, Bytes::from("cancun")).build(&sk).unwrap();

        // enr_2 advertises a fork from one the other key configured in filter
        let sk = CombinedKey::generate_secp256k1();
        let enr_2 = Enr::builder().add_value_rlp(ETH2, Bytes::from("deneb")).build(&sk).unwrap();

        // test

        assert!(matches!(filter.filter(&enr_1), FilterOutcome::Ignore { .. }));
        assert!(matches!(filter.filter(&enr_2), FilterOutcome::Ignore { .. }));
    }

    #[test]
    fn non_canonical_network_id_entry_is_rejected_by_enr() {
        // A single byte below 0x80 must not be string-prefixed. The enr crate rejects such a
        // value when a record is built or decoded, so it never reaches `NetworkIdFilter`.
        let key = CombinedKey::generate_secp256k1();
        let non_canonical_value = Bytes::from_static(&[0x81, 0x07]);
        assert!(matches!(
            Enr::builder().add_value_rlp(NETWORK_ID_KEY, non_canonical_value).build(&key),
            Err(enr::Error::InvalidRlpData(alloy_rlp::Error::NonCanonicalSingleByte))
        ));
    }
}
