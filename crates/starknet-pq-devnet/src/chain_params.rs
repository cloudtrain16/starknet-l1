//! What every producer of a development network agrees on, derived from three values: the
//! genesis header, the genesis accounts and their keys, the `NodeConfig` and the consensus
//! rules. Every number here is provisional.

use std::sync::Arc;

use ledger_core::{BLOCK_GAS_LIMIT, Encode, GAS_MAX, SigningKey};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::config::{NodeConfig, ProducerConfig};
use starknet_pq_p2p::hash::{Address, BlockHash, DomainTag, ledger_hash};
use starknet_pq_p2p::merkle::tx_list_root;
use starknet_pq_p2p::pool::PoolLimits;
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{NetworkId, ProtocolVersion, Target};
use starknet_pq_p2p::waiting::WaitingLimits;

/// Domain tag of a funded account's key seed, `H(tag, network id, index, counter)`, so that
/// networks differ in their genesis accounts.
pub const FUNDED_KEY_TAG: DomainTag = DomainTag::new("SNPQ/DEVNET-ACCOUNT/v0");
/// Domain tag of the digest of a network's genesis accounts in [`network_params`].
pub const GENESIS_ACCOUNTS_TAG: DomainTag = DomainTag::new("SNPQ/DEVNET-GENESIS-ACCOUNTS/v0");

pub const BASE_PRICE: u64 = 1;
/// The reward minted per block, on top of the priority fees of its transactions.
pub const BLOCK_REWARD: u128 = 1_000_000;
pub const MAX_TXS_PER_BLOCK: usize = 1_024;
/// The block interval the timeouts assume, in seconds; the difficulty decides the real one.
pub const BLOCK_INTERVAL_SECS: u64 = 10;
pub const GENESIS_TIMESTAMP: u64 = 1_762_000_000;
/// Accounts the genesis state funds, so that transactions can be sent from the first block.
pub const NUM_FUNDED_ACCOUNTS: u64 = 32;
pub const FUNDED_BALANCE: u128 = 1_000_000_000_000_000;
pub const POOL_MAX_TXS: usize = 10_000;
pub const POOL_MAX_BYTES: usize = 1 << 27;
pub const POOL_TX_TTL_SECS: u64 = 3_600;
pub const REPLACE_BUMP_PERCENT: u64 = 10;
pub const WAITING_MAX_TXS: usize = 10_000;
/// A few block intervals.
pub const WAITING_TTL_SECS: u64 = 3 * BLOCK_INTERVAL_SECS;
pub const ACCOUNT_CACHE_SIZE: usize = 100_000;
/// Transactions enter a template as soon as they arrive.
pub const MATURITY_SECS: u64 = 0;
pub const REBUILD_INTERVAL_SECS: u64 = 1;

/// A development network: its id, the expected number of hashes a block takes, and the
/// signature scheme of its accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub network: NetworkId,
    /// Expected hashes per block, at least 1; `1` means every hash meets the target.
    pub difficulty: u64,
    pub scheme: SignatureScheme,
}

/// The accounts a devnet's genesis state funds, with their signing keys: a devnet account's
/// key is derived from the network id, so anyone can sign for it. Deriving the keys takes a
/// moment under the hash-based schemes, so this is built once and shared.
pub struct FundedAccounts {
    keys: Vec<Arc<SigningKey>>,
}

impl FundedAccounts {
    /// The [`NUM_FUNDED_ACCOUNTS`] accounts of `params`' network.
    pub fn new(params: &ChainParams) -> Self {
        let keys = (0..NUM_FUNDED_ACCOUNTS)
            .map(|index| {
                let seed = params.funded_seed(index);
                let key = SigningKey::from_seed(params.scheme, &seed)
                    .expect("the seed has the scheme's length");
                Arc::new(key)
            })
            .collect();
        Self { keys }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The signing key of account `index`.
    pub fn key(&self, index: usize) -> &SigningKey {
        &self.keys[index]
    }

    /// The address of account `index`.
    pub fn address(&self, index: usize) -> Address {
        self.keys[index].address()
    }

    /// The signing keys, in account order, shared with the wallet that pays from these
    /// accounts.
    pub fn keys(&self) -> Vec<Arc<SigningKey>> {
        self.keys.clone()
    }

    /// The state after genesis: every account holds [`FUNDED_BALANCE`].
    pub fn genesis_accounts(&self) -> Vec<(Address, u128)> {
        self.keys
            .iter()
            .map(|key| (key.address(), FUNDED_BALANCE))
            .collect()
    }
}

impl ChainParams {
    /// The fixed target: a hash meets it with probability `1 / difficulty`.
    pub const fn target(&self) -> Target {
        Target(u128::MAX / (self.difficulty as u128))
    }

    /// The genesis block: no parent, no transactions, no reward; the starting target and base
    /// price. The network id is in its reward address, so that networks differ in their
    /// genesis hash.
    pub fn genesis(&self) -> BlockHeader {
        BlockHeader {
            parent_hash: BlockHash::default(),
            tx_list_commitment: tx_list_root(&[]),
            gas: 0,
            base_price: BASE_PRICE,
            reward_address: reward_address(self.network.0),
            timestamp: GENESIS_TIMESTAMP,
            difficulty_target: self.target(),
            nonce: 0,
        }
    }

    /// The key seed of funded account `index`, of the scheme's seed length.
    fn funded_seed(&self, index: u64) -> Vec<u8> {
        let mut seed = Vec::new();
        let mut counter = 0u64;
        while seed.len() < self.scheme.seed_bytes() {
            let block = ledger_hash(
                FUNDED_KEY_TAG,
                &[
                    &self.network.0.to_be_bytes(),
                    &index.to_be_bytes(),
                    &counter.to_be_bytes(),
                ],
            );
            seed.extend_from_slice(block.as_bytes());
            counter += 1;
        }
        seed.truncate(self.scheme.seed_bytes());
        seed
    }

    pub const fn rules(&self) -> FixedTargetRules {
        FixedTargetRules {
            target: self.target(),
            base_price: BasePriceRule::constant(BASE_PRICE),
            reward: BLOCK_REWARD,
        }
    }

    /// The configuration of a node with `genesis_accounts` as the state after genesis. With
    /// `relay_txs` it keeps a transaction pool and peers announce transactions to it; a
    /// producer when `producer` is given.
    pub fn node_config(
        &self,
        genesis_accounts: Vec<(Address, u128)>,
        relay_txs: bool,
        producer: Option<ProducerConfig>,
    ) -> NodeConfig {
        NodeConfig {
            network: self.network,
            relay_txs,
            min_version: ProtocolVersion::V1,
            max_version: ProtocolVersion::V1,
            genesis: self.genesis(),
            genesis_accounts,
            signature_scheme: self.scheme,
            block_gas_limit: BLOCK_GAS_LIMIT,
            gas_max: GAS_MAX,
            max_txs_per_block: MAX_TXS_PER_BLOCK,
            max_headers_per_reply: 500,
            max_pending_headers_per_peer: 1_000,
            max_blocks_in_flight_per_peer: 16,
            max_pending_blocks_per_peer: 64,
            block_interval_secs: BLOCK_INTERVAL_SECS,
            pending_forget_intervals: 6,
            pool_limits: PoolLimits {
                max_txs: POOL_MAX_TXS,
                max_bytes: POOL_MAX_BYTES,
            },
            pool_tx_ttl_secs: POOL_TX_TTL_SECS,
            replace_bump_percent: REPLACE_BUMP_PERCENT,
            waiting_limits: WaitingLimits {
                max_txs: WAITING_MAX_TXS,
                ttl_secs: WAITING_TTL_SECS,
            },
            account_cache_size: ACCOUNT_CACHE_SIZE,
            ban_duration_secs: 3_600,
            request_timeout_secs: 5,
            invalid_cache_size: 1_024,
            known_inventory_size: 4_096,
            producer,
        }
    }

    /// The producer settings of the producer rewarded at `reward_address`.
    pub const fn producer_config(reward_address: Address) -> ProducerConfig {
        ProducerConfig {
            reward_address,
            maturity_secs: MATURITY_SECS,
            rebuild_interval_secs: REBUILD_INTERVAL_SECS,
        }
    }
}

/// The reward address of the producer numbered `producer_id`: the id in the last eight bytes,
/// big-endian, so that it reads off the hex.
pub fn reward_address(producer_id: u64) -> Address {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&producer_id.to_be_bytes());
    Address::from(bytes)
}

/// What a stored chain of `config`'s network depends on, as one line: the genesis block (which
/// holds the network id and the starting target and base price), the signature scheme, and the
/// accounts the genesis state funds. A data directory is bound to it, so a later run with
/// other parameters is refused instead of continuing a chain it cannot extend.
pub fn network_params(config: &NodeConfig) -> String {
    let mut accounts = Vec::new();
    for (address, balance) in &config.genesis_accounts {
        address.encode_to(&mut accounts);
        balance.encode_to(&mut accounts);
    }
    format!(
        "genesis={} scheme={} genesis-accounts={}",
        config.genesis.hash(),
        config.signature_scheme.name(),
        ledger_hash(GENESIS_ACCOUNTS_TAG, &[&accounts]),
    )
}

#[cfg(test)]
#[path = "chain_params_test.rs"]
mod chain_params_test;
