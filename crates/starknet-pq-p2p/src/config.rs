//! Node configuration: the network's rules, and every constant the design leaves as *policy*
//! or open. The numbers a network picks are provisional (design, "For the implementation").

use core::fmt;

use ledger_core::DelayParams;

use crate::block::{BlockHeader, MAX_TXS_PER_BLOCK_WIRE};
use crate::candidate_book::{CandidateCap, CandidateRefreshSecs};
use crate::hash::Address;
use crate::message::MAX_HEADERS_PER_MESSAGE;
use crate::pool::PoolLimits;
use crate::transaction::SignatureScheme;
use crate::tx_execution::ExecutionParams;
use crate::units::{NetworkId, ProtocolVersion};
use crate::waiting::WaitingLimits;

/// Block-production settings; `None` for a node that produces no blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProducerConfig {
    /// The account the block reward is minted into, named in every header this producer builds
    /// (design §6.4).
    pub reward_address: Address,
    /// A transaction is mature, and so goes into a template, this many seconds after it
    /// entered the pool (design §6.2).
    pub maturity_secs: u64,
    /// Templates are rebuilt for new transactions at most once per this many seconds, and the
    /// timestamp is refreshed at least this often (design §6.5).
    pub rebuild_interval_secs: u64,
    /// How long the candidate of a reward address stands before new transactions give the
    /// address a new one ([`crate::node::Node::candidate_for`], design §6.8).
    pub candidate_refresh: CandidateRefreshSecs,
    /// The most candidates remembered for reward addresses on one tip (design §6.8).
    pub candidate_cap: CandidateCap,
}

/// Everything a node needs besides its storage and rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    pub network: NetworkId,
    /// Whether this node keeps a transaction pool and wants transaction announcements (design
    /// §2.0, `relay_txs`). A producer sets it.
    pub relay_txs: bool,
    /// The lowest and highest protocol versions this node speaks.
    pub min_version: ProtocolVersion,
    pub max_version: ProtocolVersion,
    /// The genesis header (design §6.6): valid by definition, never reverted.
    pub genesis: BlockHeader,
    /// The state after genesis: `(address, balance)` pairs. Empty on a real network; a
    /// development network may fund accounts here.
    pub genesis_accounts: Vec<(Address, u128)>,
    /// The signature scheme of the network's accounts. A transaction signed under another
    /// scheme is never includable.
    pub signature_scheme: SignatureScheme,
    pub block_gas_limit: u64,
    /// The most gas one transaction may have (the Gas rule); at most `block_gas_limit`.
    pub gas_max: u64,
    /// What the network sets for delayed actions (design item 30): the bounds on the delays an
    /// account may set, and the delay of each alert level. Rules of the network, the same on every node. The executor's rules
    /// for the transaction kinds read them; the node does not call those rules yet.
    pub delay_params: DelayParams,
    /// At most this many transactions per block (design §4.5 step 3, size); at most
    /// [`MAX_TXS_PER_BLOCK_WIRE`].
    pub max_txs_per_block: usize,
    /// Headers per `Headers` reply (design §3.3); at most [`MAX_HEADERS_PER_MESSAGE`].
    pub max_headers_per_reply: usize,
    /// Headers and pending blocks held from one peer's header sync before the next page is
    /// requested (design §3.8, testnet candidate).
    pub max_pending_headers_per_peer: usize,
    /// Blocks whose transactions are requested at once from a syncing peer (design §3.5).
    pub max_blocks_in_flight_per_peer: usize,
    /// The most transactions one pass of a peer's sync asks for (design §3.5 step 4); the rest
    /// of the window follows as its blocks are stored. A block that alone lacks more is still
    /// asked for whole, in a pass of its own. It keeps the requests of one event well under
    /// what a peer's send queue holds, at 32 transactions a request.
    pub max_sync_txs_per_pass: usize,
    /// Pending blocks first announced by one peer (design §4.9).
    pub max_pending_blocks_per_peer: usize,
    /// The most bytes of transactions held for pending blocks alone (design §4.5 step 7,
    /// `held_for_pending`), as encoded. Past it pending blocks are forgotten, the deepest first,
    /// then the oldest (§4.5 step 8), a header sync's too. It should fit the transactions of
    /// what syncs fetch at once, `max_blocks_in_flight_per_peer` full blocks for each syncing
    /// peer, or their syncs lose their far ends and end early.
    pub max_held_bytes: usize,
    /// The expected block interval, for the pending-block timeout.
    pub block_interval_secs: u64,
    /// `F` of design §6.3: a block stamped more than this many seconds ahead of the local
    /// clock is not accepted yet. It bounds how far the chain's time runs ahead of real time,
    /// and so by how much a producer can shorten a delay measured in block timestamps.
    pub max_future_timestamp_secs: u64,
    /// `N` of design §4.5 step 8: a pending block is forgotten after this many intervals.
    pub pending_forget_intervals: u64,
    pub pool_limits: PoolLimits,
    /// A pool transaction is dropped this long after it entered the pool (`pool_tx_ttl`,
    /// design §5.3 E6). Housekeeping, not expiry.
    pub pool_tx_ttl_secs: u64,
    /// A transaction replaces the sender's pool transaction only if both its `price` and its
    /// `priority` are higher by at least this many percent (`replace_bump`, design §4.4 step 5).
    pub replace_bump_percent: u64,
    pub waiting_limits: WaitingLimits,
    /// Records the executor's account cache holds (design §5.2).
    pub account_cache_size: usize,
    /// How long a ban for an invalid authorization lasts (design §1.2, §4.8).
    pub ban_duration_secs: u64,
    /// After this long without a reply, a transaction request moves to the next announcer,
    /// and a peer that owes headers or transaction-ID lists is disconnected (design §3.7).
    pub request_timeout_secs: u64,
    /// How long after an inbound peer announced a transaction the node may first ask it for
    /// the transaction; an outbound peer is asked at once (design §2.2 step 3). Zero asks an
    /// inbound peer at once too.
    pub inbound_tx_request_delay_millis: u64,
    /// Capacity of the `invalid_signatures` and `invalid_blocks` caches.
    pub invalid_cache_size: usize,
    /// Capacity of each peer's `known_inventory`.
    pub known_inventory_size: usize,
    pub producer: Option<ProducerConfig>,
    /// Set on a miner: the node tells its peers so in its `Handshake`, and keeps the block
    /// candidates they send it. A node may be both a producer and a miner; its own candidates
    /// then still reach it only through another miner peer, never directly.
    pub seals_candidates: bool,
    /// Whether the node replaces the signatures of the transactions its proven chain covers
    /// with their records (design §8.7), after which it cannot serve them. Off on a prover's
    /// node, which proves from them.
    pub replace_proven_signatures: bool,
}

/// A configuration the node cannot run with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `max_txs_per_block` is above [`MAX_TXS_PER_BLOCK_WIRE`] or zero.
    TxsPerBlock { value: usize },
    /// `max_headers_per_reply` is above [`MAX_HEADERS_PER_MESSAGE`] or zero.
    HeadersPerReply { value: usize },
    /// `min_version` is above `max_version`.
    VersionRange,
    /// `gas_max` is zero or above `block_gas_limit`.
    GasMax { value: u64 },
    /// A value that must be positive is zero (`what` names it).
    Zero { what: &'static str },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TxsPerBlock { value } => write!(
                formatter,
                "max_txs_per_block {value} must be 1..={MAX_TXS_PER_BLOCK_WIRE}"
            ),
            Self::HeadersPerReply { value } => {
                write!(
                    formatter,
                    "max_headers_per_reply {value} must be 1..={MAX_HEADERS_PER_MESSAGE}"
                )
            }
            Self::VersionRange => write!(formatter, "min_version is above max_version"),
            Self::GasMax { value } => {
                write!(formatter, "gas_max {value} must be 1..=block_gas_limit")
            }
            Self::Zero { what } => write!(formatter, "{what} must be positive"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl NodeConfig {
    /// What the network fixes for the execution of a transaction: `network`, `gas_max` and
    /// `delay_params`.
    pub const fn execution_params(&self) -> ExecutionParams {
        ExecutionParams {
            network: self.network,
            gas_max: self.gas_max,
            delay_params: self.delay_params,
        }
    }

    /// Checks the bounds the node relies on.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_txs_per_block == 0 || self.max_txs_per_block > MAX_TXS_PER_BLOCK_WIRE {
            return Err(ConfigError::TxsPerBlock {
                value: self.max_txs_per_block,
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
            (self.max_sync_txs_per_pass as u64, "max_sync_txs_per_pass"),
            (
                self.max_pending_blocks_per_peer as u64,
                "max_pending_blocks_per_peer",
            ),
            (self.max_held_bytes as u64, "max_held_bytes"),
            (self.pool_limits.max_txs as u64, "pool_limits.max_txs"),
            (self.pool_limits.max_bytes as u64, "pool_limits.max_bytes"),
            (self.pool_tx_ttl_secs, "pool_tx_ttl_secs"),
            (self.waiting_limits.ttl_secs, "waiting_limits.ttl_secs"),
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
}

#[cfg(test)]
pub(crate) mod test_support {
    use ledger_core::{
        AlertDelays, Amount, BLOCK_GAS_LIMIT, DelayBounds, TipCaps, WatchtowerWhitelist,
    };

    use super::*;
    use crate::block::test_support::header;
    use crate::transaction::test_support::one_transfer_gas_creating;

    /// Delay parameters for tests: a transfer delay of a
    /// minute to 7 days with 365 days for the other two, the alert delays of the
    /// requirements (24 hours, 48 hours and 7 days), no watchtower, tips of at most 1,000 and
    /// a release limit of a full block.
    pub fn delay_params() -> DelayParams {
        let alert_delays = AlertDelays::new(&[86_400, 172_800, 604_800])
            .expect("each step is at least a second and longer than the one before");
        DelayParams::new(
            DelayBounds::new(60, 604_800, 31_536_000, 31_536_000, 60)
                .expect("the bounds are in order, and the grid is within the shortest delay"),
            alert_delays,
            WatchtowerWhitelist::EMPTY,
            TipCaps {
                max_config_change_tip: Amount(1_000),
                max_alert_tip: Amount(1_000),
            },
            BLOCK_GAS_LIMIT,
        )
        .expect("alert delays within the longest transfer delay, a full block")
    }

    /// A config for tests: a pool peer, no producer, the easiest target, an empty genesis
    /// state.
    pub fn config() -> NodeConfig {
        NodeConfig {
            network: NetworkId(1),
            relay_txs: true,
            min_version: ProtocolVersion::V9,
            max_version: ProtocolVersion::V9,
            // Stamped before the clock of the tests, so that a block stamped at it is valid.
            genesis: BlockHeader {
                timestamp: 1_600_000_000,
                ..header(Default::default(), 0)
            },
            genesis_accounts: Vec::new(),
            signature_scheme: crate::transaction::test_support::TEST_SCHEME,
            block_gas_limit: 8 * one_transfer_gas_creating(),
            gas_max: one_transfer_gas_creating(),
            delay_params: delay_params(),
            max_txs_per_block: 8,
            max_headers_per_reply: 3,
            max_pending_headers_per_peer: 6,
            max_blocks_in_flight_per_peer: 2,
            max_sync_txs_per_pass: 4_096,
            max_pending_blocks_per_peer: 8,
            max_held_bytes: 1 << 20,
            block_interval_secs: 10,
            max_future_timestamp_secs: 60,
            pending_forget_intervals: 3,
            pool_limits: PoolLimits {
                max_txs: 8,
                max_bytes: 1 << 20,
            },
            pool_tx_ttl_secs: 3_600,
            replace_bump_percent: 10,
            waiting_limits: WaitingLimits {
                max_txs: 16,
                ttl_secs: 30,
            },
            account_cache_size: 1_024,
            ban_duration_secs: 3_600,
            request_timeout_secs: 5,
            inbound_tx_request_delay_millis: 300,
            invalid_cache_size: 16,
            known_inventory_size: 64,
            producer: None,
            seals_candidates: false,
            replace_proven_signatures: false,
        }
    }
}

#[cfg(test)]
#[path = "config_test.rs"]
mod tests;
