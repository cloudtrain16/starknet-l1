//! Node configuration: the network's rules and the policies the design marks *policy*.

use core::fmt;

use crate::hash::Digest;
use crate::message::{MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES};
use crate::pool::{AnchorWindow, PoolLimits};
use crate::types::{BlockHeader, MAX_BATCHES_PER_BLOCK_WIRE, NetworkId, ProtocolVersion, Role};

/// Block-production settings; `None` for a node that does not mine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProducerConfig {
    /// The account the block reward is minted into, named in every header this producer mines
    /// (original design §5.5; design §6.4).
    pub reward_address: Digest,
    /// A batch is mature, and so goes into a template, this many seconds after it arrived
    /// (original design §5.3; the exact rule is open, design §5.4).
    pub maturity_secs: u64,
    /// Templates are rebuilt for new batches at most once per this many seconds, and the
    /// timestamp is refreshed at least this often (design §6.5, §6.6).
    pub rebuild_interval_secs: u64,
}

/// Everything a node needs besides its store and rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    pub network: NetworkId,
    pub role: Role,
    /// The lowest and highest protocol versions this node speaks.
    pub min_version: ProtocolVersion,
    pub max_version: ProtocolVersion,
    /// The genesis header; its `lagged_state_root` is the initial state's root, which every
    /// block at height at most `lag` carries.
    pub genesis: BlockHeader,
    /// `L` of original design §5.1 (the Lag rule): a header commits to the state root and paid gas of
    /// the block `lag` back. The original design requires `lag < d_min`.
    pub lag: u64,
    /// `d_min` and `d_max` of original design §3.2 (the Anchor rule of §5.1).
    pub anchor_window: AnchorWindow,
    pub block_gas_limit: u64,
    /// `gas_max` of original design §4.2: the most gas one transaction may have (the Gas rule of §5.1);
    /// at most `block_gas_limit`.
    pub gas_max: u64,
    /// At most this many batches per block (design §6.6); at most
    /// [`MAX_BATCHES_PER_BLOCK_WIRE`].
    pub max_batches_per_block: usize,
    /// Headers per `Headers` reply (design §3.3); at most [`MAX_HEADERS_PER_MESSAGE`].
    pub max_headers_per_reply: usize,
    /// Pending blocks accepted from one peer's header sync before the next page is requested
    /// (design §3.8, testnet candidate).
    pub max_pending_headers_per_peer: usize,
    /// Blocks whose batches are requested at once from a syncing peer (design §3.5).
    pub max_blocks_in_flight_per_peer: usize,
    /// Pending blocks first announced by one peer (design §4.8).
    pub max_pending_blocks_per_peer: usize,
    /// The expected block interval, for the pending-block and unknown-expiry timeouts.
    pub block_interval_secs: u64,
    /// `N` of design §4.3 step 8: a pending block is forgotten after this many intervals.
    pub pending_forget_intervals: u64,
    pub pool_limits: PoolLimits,
    /// How long a ban for an invalid proof lasts (design §1.2, §4.7).
    pub ban_duration_secs: u64,
    /// After this long without a reply, a batch request moves to the next announcer.
    pub request_timeout_secs: u64,
    /// Capacity of the `invalid_proofs` and `invalid_blocks` caches.
    pub invalid_cache_size: usize,
    /// Capacity of each peer's `known_inventory`.
    pub known_inventory_size: usize,
    pub producer: Option<ProducerConfig>,
}

/// A configuration the node cannot run with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `max_batches_per_block` is above [`MAX_BATCHES_PER_BLOCK_WIRE`] or zero.
    BatchesPerBlock { value: usize },
    /// `max_headers_per_reply` is above [`MAX_HEADERS_PER_MESSAGE`] or zero.
    HeadersPerReply { value: usize },
    /// `min_version` is above `max_version`.
    VersionRange,
    /// `d_min` is not below `d_max`.
    AnchorWindow,
    /// `gas_max` is zero or above `block_gas_limit`.
    GasMax { value: u64 },
    /// A value that must be positive is zero (`what` names it).
    Zero { what: &'static str },
    /// `lag` plus `d_max` leaves no room in the locator cap: unreachable in practice, listed
    /// for completeness.
    LocatorCap,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatchesPerBlock { value } => write!(
                formatter,
                "max_batches_per_block {value} must be 1..={MAX_BATCHES_PER_BLOCK_WIRE}"
            ),
            Self::HeadersPerReply { value } => {
                write!(
                    formatter,
                    "max_headers_per_reply {value} must be 1..={MAX_HEADERS_PER_MESSAGE}"
                )
            }
            Self::VersionRange => write!(formatter, "min_version is above max_version"),
            Self::AnchorWindow => write!(formatter, "d_min must be below d_max"),
            Self::GasMax { value } => {
                write!(formatter, "gas_max {value} must be 1..=block_gas_limit")
            }
            Self::Zero { what } => write!(formatter, "{what} must be positive"),
            Self::LocatorCap => write!(formatter, "locator cap {MAX_LOCATOR_HASHES} too small"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl NodeConfig {
    /// Checks the bounds the node relies on.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_batches_per_block == 0
            || self.max_batches_per_block > MAX_BATCHES_PER_BLOCK_WIRE
        {
            return Err(ConfigError::BatchesPerBlock {
                value: self.max_batches_per_block,
            });
        }
        if self.max_headers_per_reply == 0 || self.max_headers_per_reply > MAX_HEADERS_PER_MESSAGE {
            return Err(ConfigError::HeadersPerReply {
                value: self.max_headers_per_reply,
            });
        }
        if self.min_version > self.max_version {
            return Err(ConfigError::VersionRange);
        }
        if self.anchor_window.d_min >= self.anchor_window.d_max {
            return Err(ConfigError::AnchorWindow);
        }
        if self.gas_max == 0 || self.gas_max > self.block_gas_limit {
            return Err(ConfigError::GasMax {
                value: self.gas_max,
            });
        }
        let positives = [
            (self.block_interval_secs, "block_interval_secs"),
            (self.pending_forget_intervals, "pending_forget_intervals"),
            (self.request_timeout_secs, "request_timeout_secs"),
            (
                self.max_pending_headers_per_peer as u64,
                "max_pending_headers_per_peer",
            ),
            (
                self.max_blocks_in_flight_per_peer as u64,
                "max_blocks_in_flight_per_peer",
            ),
            (
                self.max_pending_blocks_per_peer as u64,
                "max_pending_blocks_per_peer",
            ),
            (
                self.pool_limits.max_batches as u64,
                "pool_limits.max_batches",
            ),
            (self.pool_limits.max_bytes as u64, "pool_limits.max_bytes"),
            (self.block_gas_limit, "block_gas_limit"),
        ];
        if let Some((_, what)) = positives.iter().find(|(value, _)| *value == 0) {
            return Err(ConfigError::Zero { what });
        }
        if let Some(producer) = &self.producer
            && producer.rebuild_interval_secs == 0
        {
            return Err(ConfigError::Zero {
                what: "producer.rebuild_interval_secs",
            });
        }
        Ok(())
    }

    /// The headers walked back from a tip to know every anchor height still in the window
    /// (design §5.2, `anchor_heights`): `d_max + lag`.
    pub const fn anchor_heights_window(&self) -> u64 {
        self.anchor_window.d_max.saturating_add(self.lag)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::types::Target;
    use crate::types::test_support::header;

    /// A config for tests: role `BatchNode`, no producer, easiest target, `lag` 1_000 so that
    /// no executor root is needed below that height.
    pub fn config() -> NodeConfig {
        NodeConfig {
            network: NetworkId(1),
            role: Role::BatchNode,
            min_version: ProtocolVersion::V1,
            max_version: ProtocolVersion::V1,
            genesis: BlockHeader {
                difficulty_target: Target::EASIEST,
                ..header(Default::default(), 0)
            },
            lag: 1_000,
            anchor_window: AnchorWindow {
                d_min: 0,
                d_max: 10,
            },
            block_gas_limit: 1_000,
            gas_max: 1_000,
            max_batches_per_block: 4,
            max_headers_per_reply: 3,
            max_pending_headers_per_peer: 6,
            max_blocks_in_flight_per_peer: 2,
            max_pending_blocks_per_peer: 8,
            block_interval_secs: 10,
            pending_forget_intervals: 3,
            pool_limits: PoolLimits {
                max_batches: 8,
                max_bytes: 1 << 20,
            },
            ban_duration_secs: 3_600,
            request_timeout_secs: 5,
            invalid_cache_size: 16,
            known_inventory_size: 64,
            producer: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::config;
    use super::*;

    #[test]
    fn default_test_config_is_valid() {
        assert_eq!(config().validate(), Ok(()));
        assert_eq!(config().anchor_heights_window(), 1_010);
    }

    #[test]
    fn invalid_configs_are_named() {
        let mut too_many = config();
        too_many.max_batches_per_block = MAX_BATCHES_PER_BLOCK_WIRE + 1;
        assert_eq!(
            too_many.validate(),
            Err(ConfigError::BatchesPerBlock {
                value: MAX_BATCHES_PER_BLOCK_WIRE + 1
            })
        );
        let mut no_headers = config();
        no_headers.max_headers_per_reply = 0;
        assert_eq!(
            no_headers.validate(),
            Err(ConfigError::HeadersPerReply { value: 0 })
        );
        let mut versions = config();
        versions.min_version = ProtocolVersion(2);
        assert_eq!(versions.validate(), Err(ConfigError::VersionRange));
        let mut window = config();
        window.anchor_window = AnchorWindow { d_min: 5, d_max: 5 };
        assert_eq!(window.validate(), Err(ConfigError::AnchorWindow));
        let mut gas_max = config();
        gas_max.gas_max = 1_001;
        assert_eq!(
            gas_max.validate(),
            Err(ConfigError::GasMax { value: 1_001 })
        );
        let mut zero = config();
        zero.request_timeout_secs = 0;
        assert_eq!(
            zero.validate(),
            Err(ConfigError::Zero {
                what: "request_timeout_secs"
            })
        );
        let mut producer = config();
        producer.producer = Some(ProducerConfig {
            reward_address: Digest::default(),
            maturity_secs: 0,
            rebuild_interval_secs: 0,
        });
        assert_eq!(
            producer.validate(),
            Err(ConfigError::Zero {
                what: "producer.rebuild_interval_secs"
            })
        );
        assert_eq!(
            ConfigError::VersionRange.to_string(),
            "min_version is above max_version"
        );
    }
}
