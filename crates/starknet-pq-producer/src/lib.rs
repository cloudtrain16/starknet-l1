//! One StarknetPQ block producer as a process, as a library.
//!
//! The producer is `starknet-pq-net`'s service around the `starknet-pq-p2p` state machine. What
//! this crate adds is the process around the service:
//!
//! - [`miner`]: the nonce search on the producer's templates.
//! - [`chain_watch`]: the producer's main chain as seen through its tip changes, for reorg depth
//!   and stale-block counts.
//! - [`runner`]: launching the service, the miner and the chain watch together, and the
//!   status they report.
//!
//! What the design leaves open comes from the caller: the proof verifier, the consensus rules
//! (PoW function, difficulty, base price), the genesis and the `NodeConfig`. This crate
//! links no mock or fake; a development network composes it with those in
//! `starknet-pq-devnet`, and a real network will compose it with the real ones.

pub mod chain_watch;
pub mod miner;
pub mod runner;
