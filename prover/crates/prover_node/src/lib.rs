//! `spq-prover`: what is built so far of the prover of a StarknetPQ development network
//! (design section 8), which is its proving on several machines.
//!
//! A prover follows the chain and proves the authorizations of ranges of it with the recursive
//! proofs of `circuit_proofs`. The part of it that follows a node's chain and keeps the chain
//! proof is not written yet. What is here builds on the stable workspace's crates by path, and
//! lives in this workspace because the proving stack needs its nightly toolchain.
//!
//! - [`proof_format`]: the proof formats, by their tag.
//! - [`range_policy`]: where a range closes.
//! - [`worker_protocol`], [`worker_pool`], [`worker_process`]: proving on several machines.
//!   What a prover and its proving workers say to each other, the prover's side, and the
//!   `spq-prover work` process.
//! - [`cli`]: the command line.

pub mod cli;
pub mod proof_format;
pub mod range_policy;
pub mod worker_pool;
pub mod worker_process;
pub mod worker_protocol;
