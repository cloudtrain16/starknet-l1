//! `spq-devnet`: one process of a StarknetPQ development network, a block producer, a miner or a
//! wallet.
//!
//! The real block producer is the `starknet-pq-producer` library. This crate is everything a development
//! network adds around it, none of which belongs in a real block producer:
//!
//! - [`chain_params`]: the genesis, `NodeConfig` and consensus rules every producer of a
//!   devnet derives from its network id, block interval, starting difficulty, signature
//!   scheme and number of funded accounts. Shortcuts: a constant base price; a genesis state
//!   that funds a set of accounts whose keys anyone can derive.
//! - [`difficulty_adjustment`]: the target set again once per period of blocks from the time
//!   the period took, as in Bitcoin, so that the network holds its block interval. A
//!   shortcut too: it trusts header timestamps, which no rule checks yet.
//! - [`devnet_rules`]: the consensus rules made of the above.
//! - [`fake_payments`]: fabricated payments between the funded accounts, which the devnet's
//!   wallet signs and sends in place of real users.
//! - [`devnet_producer`]: the block producer library composed with the above, or a miner's
//!   node or a wallet's (the `starknet-pq-miner` or the `starknet-pq-wallet` library on a node
//!   that produces no blocks), and the run loop of the binary.
//! - [`metrics_endpoint`]: the process's figures in the Prometheus text format, served over
//!   HTTP for a monitoring system.
//! - [`cli`]: the command line.
//!
//! Peers come from the command line and the storage is in memory; both are the block producer library's
//! current limits, not devnet choices.

pub mod chain_params;
pub mod cli;
pub mod devnet_producer;
pub mod devnet_rules;
pub mod difficulty_adjustment;
pub mod fake_payments;
pub mod metrics_endpoint;
