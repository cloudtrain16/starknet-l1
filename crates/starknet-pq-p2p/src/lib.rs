//! StarknetPQ peer protocol, without I/O.
//!
//! Implements the P2P design (`docs/P2P_DESIGN.md`, sections 2–6 and 8): the messages peers
//! exchange, the transaction pool and the waiting cache, block relay with pending blocks,
//! headers-first sync with a block locator, the executor that holds the account state,
//! stateless validation of every block and state validation of the blocks that join the
//! current chain, fork choice by most work, block templates for a producer, and sync with
//! authorization proofs (section 8) for a node whose caller supplies a proof verifier. Discovery
//! (section 1) is the `starknet-pq-discv5` crate; sockets, the two TCP connections per peer
//! and the connection manager are the `starknet-pq-net` crate.
//!
//! The core is a state machine: [`node::Node`] takes events (a peer connected, a message
//! arrived, the clock ticked, a nonce was found) and emits [`node::Action`]s (send,
//! disconnect, ban, a new template to mine) for the transport to carry out. Everything the
//! design leaves out of scope (the PoW function, the difficulty, base-price and reward rules) is
//! a trait the caller provides. Transactions, their signatures, accounts and gas are the ledger
//! crate's (`ledger_core`).

pub mod authorization_proof;
pub mod block;
pub mod chain;
pub mod config;
pub mod executor;
pub mod hash;
pub mod merkle;
pub mod message;
pub mod node;
pub mod peer;
pub mod pending;
pub mod pool;
pub mod producer;
pub mod recent;
pub mod rules;
pub mod storage;
pub mod transaction;
pub mod units;
pub mod waiting;
