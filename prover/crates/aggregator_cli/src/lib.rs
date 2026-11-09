//! The `pq-aggregator` binary's commands. The only one so far is `demo`, which runs the
//! aggregator end to end on signed fake transactions, with real batch proofs from the stwo circuit
//! prover.

mod cli;
mod demo;

pub use cli::{CliError, Command, USAGE, parse_args};
pub use demo::{BatchReport, DemoConfig, DemoError, DemoSummary, MAX_DEMO_TXS, run_demo};
