//! Command-line parsing: the prover's own flags, and the rest handed to `spq-devnet run`'s
//! parser, since a prover is a devnet node.

use core::fmt;
use std::ffi::OsString;

use starknet_pq_devnet::cli::{CliError, Command, parse_args as parse_devnet_args, parse_in_range};
use starknet_pq_devnet::devnet_producer::DevnetConfig;
use starknet_pq_p2p::authorization_proof::{
    MAX_AUTHORIZATION_PROOF_BLOCKS, MAX_AUTHORIZATION_PROOF_TXS,
};
use starknet_pq_p2p::transaction::SignatureScheme;

use crate::proof_format::ProofFormat;
use crate::range_policy::RangePolicy;

/// The deepest `--depth` a prover takes, in blocks.
pub const MAX_DEPTH: u64 = 10_000;

/// The usage text.
pub const USAGE: &str = "\
usage: spq-prover prove [--range-txs N] [--range-blocks K] [--depth D] [--insecure-test-proofs]
                        [spq-devnet run flags, without --producer]
       spq-prover sync [--insecure-test-proofs] [spq-devnet run flags]

`prove` runs a prover of a StarknetPQ development network (design section 8.7): a node that
does not mine, follows the chain, proves the authorizations of ranges of it and serves the
proofs to the nodes that sync. Proving takes about 13 GB of memory and every core, and a
syncing node about 2.2 GB.

`sync` runs a node that verifies the proofs it is served, so that it syncs the proven ranges
without verifying their signatures (design section 8.4); otherwise it is `spq-devnet run`.

Both need the network's scheme to be SLH-BLAKE2s-128s, the one the proofs cover, and every
prover and syncing node of a network must agree on --insecure-test-proofs.

  --range-txs N          (prove) close a range at the first block that brings it to N
                         transactions, 1 to 16384 (default 96)
  --range-blocks K       (prove) close a range at its Kth block, with or without
                         transactions, 1 to 1024 (default 360)
  --depth D              (prove) take a block into a range once D blocks are above it,
                         0 to 10000 (default 6)
  --insecure-test-proofs make and check proofs of the insecure test format: one signature per
                         leaf, a small trace and 4 queries, so no security at all, in about
                         3.5 GB. For tests and local runs only

The other flags are those of `spq-devnet run`; see `spq-devnet --help`.";

/// What a prover process runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Proves ranges of the chain and serves the proofs.
    Prove,
    /// Syncs with the proofs it is served.
    Sync,
}

/// Everything a prover process takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProverConfig {
    pub mode: Mode,
    pub format: ProofFormat,
    /// The ranges a prover closes; unused by `sync`.
    pub policy: RangePolicy,
    /// The node's configuration, from `spq-devnet run`'s flags.
    pub devnet: DevnetConfig,
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverCommand {
    Run(Box<ProverConfig>),
    /// Print the usage text.
    Help,
}

/// Why a command line was not understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverCliError {
    MissingCommand,
    /// The command is not `prove` or `sync`.
    UnknownCommand(String),
    /// A flag `sync` does not take, given to it.
    NotForSync(String),
    /// A prover does not mine.
    ProverMines,
    /// The proofs cover SLH-BLAKE2s-128s authorizations only.
    SchemeNotProven(SignatureScheme),
    /// A prover flag's value, or a flag handed to `spq-devnet run`'s parser.
    Flag(CliError),
}

impl fmt::Display for ProverCliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => write!(formatter, "missing command"),
            Self::UnknownCommand(command) => write!(formatter, "unknown command `{command}`"),
            Self::NotForSync(flag) => write!(formatter, "`sync` does not take `{flag}`"),
            Self::ProverMines => write!(formatter, "a prover does not mine: drop `--producer`"),
            Self::SchemeNotProven(scheme) => write!(
                formatter,
                "proofs cover SLH-BLAKE2s-128s authorizations only, not {}",
                scheme.name()
            ),
            Self::Flag(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ProverCliError {}

impl From<CliError> for ProverCliError {
    fn from(error: CliError) -> Self {
        Self::Flag(error)
    }
}

/// Parses the arguments after the program name, as the operating system passed them.
///
/// # Errors
///
/// The first argument that is not UTF-8, or the first that is missing, unknown, malformed or
/// out of range; a scheme other than SLH-BLAKE2s-128s; `--producer` for `prove`.
pub fn parse_args(
    args: impl IntoIterator<Item = OsString>,
) -> Result<ProverCommand, ProverCliError> {
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Err(ProverCliError::MissingCommand);
    };
    let mode = match command.to_str() {
        Some("prove") => Mode::Prove,
        Some("sync") => Mode::Sync,
        Some("help" | "--help" | "-h") => return Ok(ProverCommand::Help),
        _ => {
            return Err(ProverCliError::UnknownCommand(
                command.to_string_lossy().into_owned(),
            ));
        }
    };
    let mut format = ProofFormat::Standard;
    let mut policy = RangePolicy::DEFAULT;
    let mut devnet_args = vec![OsString::from("run")];
    while let Some(arg) = args.next() {
        let flag = arg.to_str().unwrap_or_default().to_string();
        match flag.as_str() {
            "--insecure-test-proofs" => format = ProofFormat::InsecureTest,
            "--range-txs" | "--range-blocks" | "--depth" => {
                if mode == Mode::Sync {
                    return Err(ProverCliError::NotForSync(flag));
                }
                let value = args
                    .next()
                    .ok_or_else(|| CliError::MissingValue { flag: flag.clone() })?;
                let value = value.to_str().ok_or_else(|| CliError::NotUnicode {
                    lossy: value.to_string_lossy().into_owned(),
                })?;
                match flag.as_str() {
                    "--range-txs" => {
                        policy.max_txs = parse_count(&flag, value, MAX_AUTHORIZATION_PROOF_TXS)?;
                    }
                    "--range-blocks" => {
                        policy.max_blocks =
                            parse_count(&flag, value, MAX_AUTHORIZATION_PROOF_BLOCKS)?;
                    }
                    _ => policy.depth = parse_in_range(&flag, value, 0, MAX_DEPTH)?,
                }
            }
            _ => devnet_args.push(arg),
        }
    }
    let mut devnet = match parse_devnet_args(devnet_args)? {
        Command::Help => return Ok(ProverCommand::Help),
        Command::Run(devnet) => *devnet,
    };
    if devnet.params.scheme != SignatureScheme::SlhBlake2s128s {
        return Err(ProverCliError::SchemeNotProven(devnet.params.scheme));
    }
    if mode == Mode::Prove {
        if devnet.producer_id.is_some() {
            return Err(ProverCliError::ProverMines);
        }
        // A prover keeps no pool: it proves blocks, not the transactions waiting for one.
        devnet.relay_txs = false;
    }
    Ok(ProverCommand::Run(Box::new(ProverConfig {
        mode,
        format,
        policy,
        devnet,
    })))
}

/// `value` as a count in `1..=max`, by the devnet's parser of whole numbers.
fn parse_count(flag: &str, value: &str, max: usize) -> Result<usize, CliError> {
    let count = parse_in_range(flag, value, 1, u64::try_from(max).unwrap_or(u64::MAX))?;
    Ok(usize::try_from(count).expect("at most `max`, which is a `usize`"))
}

#[cfg(test)]
#[path = "cli_test.rs"]
mod cli_test;
