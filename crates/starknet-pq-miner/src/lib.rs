//! A miner searches for seals on candidates supplied by connected block producers. It uses
//! simulated Bitcoin mining jobs. The block reward goes to the address in the producer's header.
//!
//! [`sealer`] selects a candidate and drives [`seal_search`]. [`sealing_loop`] runs the
//! search on a dedicated thread and sends each seal back to the peer that supplied the candidate.
//!
//! [`hashing_thread`] is one thread of a miner that is given its work instead: it hashes
//! batches of header nonces on extra nonces of its own. [`aux_block`] is the work a producer
//! hands such a miner, as the answer to `createauxblock` writes it. [`aux_rpc_endpoint`] and
//! [`aux_rpc_credentials`] say where a producer serves that work and what the miner
//! authenticates with, and [`aux_rpc_client`] is the client of the two calls: it asks for work
//! and hands in the proof.

pub mod aux_block;
pub mod aux_rpc_client;
pub mod aux_rpc_credentials;
pub mod aux_rpc_endpoint;
pub mod hashing_thread;
pub mod seal_search;
pub mod sealer;
pub mod sealing_loop;
pub mod split_mix64;
