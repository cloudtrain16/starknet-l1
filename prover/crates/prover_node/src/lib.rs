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
//! - [`prover_loop`]: follows the chain, feeds the worker, and hands proofs to the node.
//! - [`prover_metrics`]: ranges proven, proving time and proof size.
//! - [`cli`]: the command line.
//! - [`prover_process`]: the process, on the devnet's run loop.

pub mod cli;
pub mod proof_format;
pub mod prover_loop;
pub mod prover_metrics;
pub mod prover_process;
pub mod proving_worker;
pub mod range_policy;
pub mod stwo_verifier;
