//! Starknet L1 peer protocol, without I/O.
//!
//! Implements the P2P design (`docs/agents/WORKING_DESIGN.md`, sections 2–6): the messages peers
//! exchange, the transaction pool and the waiting cache, block relay with pending blocks,
//! headers-first sync with a block locator, the executor that holds the account state,
//! stateless validation of every block and state validation of the blocks that join the
//! current chain, fork choice by most work, block templates for a producer, the block
//! candidates and seals a producer and a miner exchange. Of fast sync (section 8) it has the
//! node's side: the proven chain a node keeps, extends, serves and asks its peers for, and
//! the sync of an interval of blocks from proofs. Discovery
//! (section 1) is the `starknet-pq-discv5` crate; sockets, the one TCP connection per peer
//! and the connection manager are the `starknet-pq-net` crate.
//!
//! The core is a state machine: [`node::Node`] takes events (a peer connected, a message
//! arrived, the clock ticked, a seal was found) and emits [`node::Action`]s (send,
//! disconnect, ban, a new template, a miner's candidates) for the transport to carry out. Everything the
//! design leaves out of scope (the difficulty, base-price and reward rules) is
//! a trait the caller provides. Transactions, their signatures, accounts and gas are the ledger
//! crate's (`ledger_core`).

pub mod authorization_proof;
pub mod authorization_record;
pub mod aux_pow;
pub mod bitcoin_job;
pub mod block;
mod block_state;
pub mod candidate_book;
pub mod chain;
pub mod chain_proof;
pub mod config;
mod delayed_queue_in_block;
pub mod executor;
pub mod hash;
pub mod interval_size;
pub mod merkle;
pub mod message;
pub mod node;
pub mod peer;
pub mod pending;
pub mod pool;
pub mod producer;
pub mod proof_verifier;
pub mod proven_range;
pub mod proven_ranges_reply;
pub mod recent;
pub mod release_outcome;
mod release_phase;
pub mod rules;
pub mod seal;
pub mod storage;
#[cfg(test)]
mod test_world;
pub mod transaction;
pub mod tx_execution;
pub mod tx_placement;
pub mod units;
pub mod waiting;
