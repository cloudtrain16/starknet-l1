//! Command-line parsing of `spq-prover`.

use core::fmt;
use std::ffi::OsString;

use crate::worker_process::{DEFAULT_REDIAL_INTERVAL, WorkerConfig};
use starknet_pq_proof_verifier::ProofFormat;

/// The usage text.
pub const USAGE: &str = "\
usage: spq-prover work --prover HOST:PORT [--insecure-test-proofs]

`work` runs a proving worker (design section 8): a process without a node that connects to a
prover, proves the ranges it is given and sends the proofs back. It takes about 13 GB of
memory and every core. The connection is not authenticated or encrypted; whoever takes a
worker's proof verifies it.

  --prover HOST:PORT     the address of the prover to work for; the name is resolved at every
                         dial
  --insecure-test-proofs make proofs of the insecure test format: one signature per leaf, a
                         small trace and 4 queries, so no security at all, in about 3.5 GB.
                         For tests and local runs only. A prover and its workers must agree";

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverCommand {
    /// Run a proving worker.
    Work(WorkerConfig),
    /// Print the usage text.
    Help,
}

/// Why a command line was not understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverCliError {
    MissingCommand,
    /// The command is not `work`.
    UnknownCommand(String),
    /// A flag `work` does not take, given to it.
    NotForWork(String),
    /// `work` without `--prover`.
    MissingProver,
    /// `flag` is the last argument and takes a value.
    MissingValue {
        flag: String,
    },
    /// An argument is not UTF-8; `lossy` is its text with the invalid bytes replaced.
    NotUnicode {
        lossy: String,
    },
}

impl fmt::Display for ProverCliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => write!(formatter, "missing command"),
            Self::UnknownCommand(command) => write!(formatter, "unknown command `{command}`"),
            Self::NotForWork(flag) => write!(formatter, "`work` does not take `{flag}`"),
            Self::MissingProver => write!(formatter, "`work` needs `--prover HOST:PORT`"),
            Self::MissingValue { flag } => write!(formatter, "`{flag}` needs a value"),
            Self::NotUnicode { lossy } => write!(formatter, "`{lossy}` is not UTF-8"),
        }
    }
}

impl std::error::Error for ProverCliError {}

/// Parses the arguments after the program name, as the operating system passed them.
///
/// # Errors
///
/// The command is missing or unknown; or, for `work`, the first argument that is not UTF-8,
/// is not one of its flags or lacks its value, or `--prover` is not given.
pub fn parse_args(
    args: impl IntoIterator<Item = OsString>,
) -> Result<ProverCommand, ProverCliError> {
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Err(ProverCliError::MissingCommand);
    };
    match command.to_str() {
        Some("work") => parse_work_args(args),
        Some("help" | "--help" | "-h") => Ok(ProverCommand::Help),
        _ => Err(ProverCliError::UnknownCommand(
            command.to_string_lossy().into_owned(),
        )),
    }
}

/// Parses the arguments after `work`.
fn parse_work_args(
    mut args: impl Iterator<Item = OsString>,
) -> Result<ProverCommand, ProverCliError> {
    let mut format = ProofFormat::Standard;
    let mut prover = None;
    while let Some(arg) = args.next() {
        let flag = arg.to_string_lossy().into_owned();
        match flag.as_str() {
            "--insecure-test-proofs" => format = ProofFormat::InsecureTest,
            "--prover" => {
                let value = args
                    .next()
                    .ok_or_else(|| ProverCliError::MissingValue { flag: flag.clone() })?;
                let value = value.to_str().ok_or_else(|| ProverCliError::NotUnicode {
                    lossy: value.to_string_lossy().into_owned(),
                })?;
                prover = Some(value.to_string());
            }
            "help" | "--help" | "-h" => return Ok(ProverCommand::Help),
            _ => return Err(ProverCliError::NotForWork(flag)),
        }
    }
    Ok(ProverCommand::Work(WorkerConfig {
        prover: prover.ok_or(ProverCliError::MissingProver)?,
        format,
        redial_interval: DEFAULT_REDIAL_INTERVAL,
    }))
}

#[cfg(test)]
#[path = "cli_test.rs"]
mod cli_test;
