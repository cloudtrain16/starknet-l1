//! A StarknetPQ miner, as a library.
//!
//! A miner is a node that does not produce blocks: `starknet-pq-net`'s service around the
//! `starknet-pq-p2p` state machine with a `MinerConfig`, which keeps the block candidates the
//! producers it is connected to send it. What this crate adds is the work:
//!
//! - [`seal_search`]: the search for a seal of one candidate, on a simulated Bitcoin mining
//!   job. No Bitcoin node or pool is involved.
//! - [`split_mix64`]: the generator the choice of a candidate draws from.
//! - [`sealer`]: which candidate is sealed: one drawn uniformly at random among those on the
//!   tip, drawn again when the candidates change and at every job refresh.
//! - [`sealing_loop`]: the thread that runs a sealer on a node's candidates, and the task that
//!   sends the seals it finds back to the peers the candidates came from.
//!
//! The protocol pays a miner nothing: the reward of a block goes to the address its producer
//! put in the header.

pub mod seal_search;
pub mod sealer;
pub mod sealing_loop;
pub mod split_mix64;
