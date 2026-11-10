//! What every producer of a development network agrees on, derived from two numbers: the genesis
//! header, the `NodeConfig` and the consensus rules.

use starknet_pq_p2p::config::{NodeConfig, ProducerConfig};
use starknet_pq_p2p::hash::{BlockHash, Digest, DomainTag, StateRoot, ledger_hash};
use starknet_pq_p2p::pool::{AnchorWindow, PoolLimits};
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::types::{BlockHeader, NetworkId, ProtocolVersion, Role, Target};

/// Domain tag of the genesis state root, `H(tag, network id)`, so that networks differ in
/// their genesis.
pub const GENESIS_ROOT_TAG: DomainTag = DomainTag::new("SNPQ/DEVNET-GENESIS/v0");

pub const BLOCK_GAS_LIMIT: u64 = 1_000_000;
pub const GAS_MAX: u64 = 100_000;
pub const BASE_PRICE: u64 = 1;
pub const MAX_BATCHES_PER_BLOCK: usize = 64;
/// The block interval the timeouts assume, in seconds; the difficulty decides the real one.
pub const BLOCK_INTERVAL_SECS: u64 = 10;
/// `L` of original design §5.1. There is no executor, so the lag is set beyond the heights a
/// development network reaches: every header carries the genesis root and zero paid gas,
/// and templates stop at height `LAG + 1`.
pub const LAG: u64 = 100_000;
/// `d_max` of original design §3.2: the genesis root, the only one headers carry, stays a valid anchor
/// up to this height.
pub const ANCHOR_D_MAX: u64 = 100_000;
pub const GENESIS_TIMESTAMP: u64 = 1_762_000_000;
/// The pool keeps this many fabricated batches at most.
pub const POOL_MAX_BATCHES: usize = 10_000;
pub const POOL_MAX_BYTES: usize = 1 << 26;
/// Batches enter a template as soon as they arrive.
pub const MATURITY_SECS: u64 = 0;
pub const REBUILD_INTERVAL_SECS: u64 = 1;

/// A development network: its id, and the expected number of hashes a block takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub network: NetworkId,
    /// Expected hashes per block, at least 1; `1` means every hash meets the target.
    pub difficulty: u64,
}

impl ChainParams {
    /// The fixed target: a hash meets it with probability `1 / difficulty`.
    pub const fn target(&self) -> Target {
        Target(u128::MAX / (self.difficulty as u128))
    }

    /// The initial state's root, which every header of the network carries.
    pub fn genesis_root(&self) -> StateRoot {
        StateRoot(ledger_hash(
            GENESIS_ROOT_TAG,
            &[&self.network.0.to_be_bytes()],
        ))
    }

    pub fn genesis(&self) -> BlockHeader {
        BlockHeader {
            parent_hash: BlockHash::default(),
            batch_list_commitment: Digest::default(),
            gas: 0,
            base_price: BASE_PRICE,
            lagged_state_root: self.genesis_root(),
            lagged_paid_gas: 0,
            reward_address: Digest::default(),
            timestamp: GENESIS_TIMESTAMP,
            difficulty_target: self.target(),
            nonce: 0,
        }
    }

    pub const fn rules(&self) -> FixedTargetRules {
        FixedTargetRules {
            target: self.target(),
            base_price: BasePriceRule::constant(BASE_PRICE),
        }
    }

    /// The configuration of a batch-network producer; a producer when `producer` is given.
    pub fn node_config(&self, producer: Option<ProducerConfig>) -> NodeConfig {
        NodeConfig {
            network: self.network,
            role: Role::BatchNode,
            min_version: ProtocolVersion::V1,
            max_version: ProtocolVersion::V1,
            genesis: self.genesis(),
            lag: LAG,
            anchor_window: AnchorWindow {
                d_min: 0,
                d_max: ANCHOR_D_MAX,
            },
            block_gas_limit: BLOCK_GAS_LIMIT,
            gas_max: GAS_MAX,
            max_batches_per_block: MAX_BATCHES_PER_BLOCK,
            max_headers_per_reply: 500,
            max_pending_headers_per_peer: 1_000,
            max_blocks_in_flight_per_peer: 16,
            max_pending_blocks_per_peer: 64,
            block_interval_secs: BLOCK_INTERVAL_SECS,
            pending_forget_intervals: 6,
            pool_limits: PoolLimits {
                max_batches: POOL_MAX_BATCHES,
                max_bytes: POOL_MAX_BYTES,
            },
            ban_duration_secs: 3_600,
            request_timeout_secs: 5,
            invalid_cache_size: 1_024,
            known_inventory_size: 4_096,
            producer,
        }
    }

    /// The producer settings of the producer rewarded at `reward_address`.
    pub const fn producer_config(reward_address: Digest) -> ProducerConfig {
        ProducerConfig {
            reward_address,
            maturity_secs: MATURITY_SECS,
            rebuild_interval_secs: REBUILD_INTERVAL_SECS,
        }
    }
}

/// The reward address of the producer numbered `producer_id`: the id in the last eight bytes,
/// big-endian, so that it reads off the hex.
pub fn reward_address(producer_id: u64) -> Digest {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&producer_id.to_be_bytes());
    Digest(bytes)
}

#[cfg(test)]
#[path = "chain_params_test.rs"]
mod chain_params_test;
