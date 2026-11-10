//! StarknetPQ peer protocol, without I/O.
//!
//! Implements the P2P design (`p2p-design.md`, sections 2–6): the messages peers exchange,
//! the batch pool and its storage, block relay with pending blocks, headers-first sync with a
//! block locator, fork choice by most work, and block templates for a producer. Discovery
//! (section 1) is the `starknet-pq-discv5` crate; sockets, the two TCP connections per peer
//! and the connection manager are the `starknet-pq-net` crate.
//!
//! The core is a state machine: [`node::Node`] takes events (a peer connected, a message
//! arrived, the clock ticked, the executor reported a state root, a nonce was found) and emits
//! [`node::Action`]s (send, disconnect, ban, a new template to mine) for the transport to carry
//! out. Everything the design leaves out of scope (proof verification, the PoW function, the
//! difficulty and base-price rules) is a trait the caller provides.

pub mod chain;
pub mod config;
pub mod encoding;
pub mod hash;
pub mod merkle;
pub mod message;
#[cfg(any(test, feature = "mock-proofs"))]
pub mod mock_proof_verifier;
pub mod node;
pub mod peer;
pub mod pending;
pub mod pool;
pub mod producer;
pub mod recent;
pub mod rules;
pub mod store;
pub mod types;
