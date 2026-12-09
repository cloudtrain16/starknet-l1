//! One Starknet L1 block producer as a process, as a library.
//!
//! The producer is `starknet-pq-net`'s service around the `starknet-pq-p2p` state machine. What
//! this crate adds is the process around the service:
//!
//! - [`chain_watch`]: the producer's main chain as seen through its tip changes, for reorg depth
//!   and stale-block counts.
//! - [`runner`]: launching the service and the chain watch together, and the status they
//!   report.
//!
//! A producer does no proof of work: the node sends its block candidates to the miners among
//! its peers, and a block exists once one of them sends back a seal (`starknet-pq-miner`).
//!
//! What the design leaves open comes from the caller: the consensus rules (chain ID,
//! difficulty, base price, reward), the genesis and the `NodeConfig`. This crate
//! links no mock or fake; a development network composes it with those in
//! `starknet-pq-devnet`, and a real network will compose it with the real ones.

pub mod chain_watch;
pub mod runner;
