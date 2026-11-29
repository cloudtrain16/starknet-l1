//! `spq-prover`: a prover of a StarknetPQ development network, or a node that syncs with its
//! proofs (design section 8).
//!
//! A prover is a devnet node that does not mine. It follows the chain, proves the
//! authorizations of ranges of it with the recursive proofs of `circuit_proofs`, and gives each
//! proof to its node, which checks it, stores it and serves it like a proof a peer served. A
//! syncing node is a devnet node with the stwo verifier, so that it takes proven ranges
//! without verifying their signatures. Both build on the stable workspace's crates by path, and
//! live here because the proving stack needs this workspace's nightly toolchain.
//!
//! - [`proof_format`]: the proof formats, by their tag.
//! - [`stwo_verifier`]: the stwo verifier behind the peer protocol's verifier trait.
//! - [`range_policy`]: where a range closes.
//! - [`proving_worker`]: the thread that proves, block by block as a range grows.
//! - [`worker_protocol`], [`worker_pool`], [`worker_process`]: proving on several machines.
//!   What a prover and its proving workers say to each other, the prover's side, and the
//!   `spq-prover work` process.
//! - [`range_prover`]: what proves a prover's ranges, its own thread or its workers.
//! - [`prover_loop`]: follows the chain, feeds the range prover, and hands proofs to the node.
//! - [`chain_proof_loop`]: combines each range's proof onto the node's chain proof.
//! - [`prover_metrics`]: ranges proven, proving time and proof size.
//! - [`cli`]: the command line.
//! - [`prover_process`]: the process, on the devnet's run loop.

pub mod chain_proof_loop;
pub mod cli;
pub mod proof_format;
pub mod prover_loop;
pub mod prover_metrics;
pub mod prover_process;
pub mod proving_worker;
pub mod range_policy;
pub mod range_prover;
pub mod stwo_verifier;
pub mod worker_pool;
pub mod worker_process;
pub mod worker_protocol;
