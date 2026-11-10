//! `spq-devnet`: one block producer of a StarknetPQ development network.
//!
//! The real block producer is the `starknet-pq-producer` library. This crate is everything a development
//! network adds around it, none of which belongs in a real block producer:
//!
//! - [`chain_params`]: the genesis, `NodeConfig` and consensus rules every producer of a
//!   devnet derives from its network id and difficulty. Shortcuts: a fixed difficulty target;
//!   no executor, so every header carries the genesis state root and the lag is set beyond
//!   the network's reach; constant base price.
//! - [`fake_batches`]: fabricated batches with mock proofs, fed to the producer's pool in place
//!   of the batch network.
//! - [`devnet_producer`]: the block producer library composed with the above and the mock proof verifier
//!   of `starknet-pq-p2p` (its `mock-proofs` feature), and the run loop of the binary.
//! - [`cli`]: the command line.
//!
//! Peers come from the command line and the store is in memory; both are the block producer library's
//! current limits, not devnet choices.

pub mod chain_params;
pub mod cli;
pub mod devnet_producer;
pub mod fake_batches;
