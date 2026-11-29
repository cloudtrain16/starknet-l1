//! Command-line parsing: the prover's own flags, and the rest handed to `spq-devnet run`'s
//! parser, since a prover is a devnet node.

use core::fmt;
use std::ffi::OsString;
use std::net::SocketAddr;

use starknet_pq_devnet::cli::{CliError, Command, parse_args as parse_devnet_args, parse_in_range};
use starknet_pq_devnet::devnet_producer::DevnetConfig;
use starknet_pq_p2p::authorization_proof::{
    MAX_AUTHORIZATION_PROOF_BLOCKS, MAX_AUTHORIZATION_PROOF_TXS,
};
use starknet_pq_p2p::transaction::SignatureScheme;

use crate::proof_format::ProofFormat;
use crate::range_policy::RangePolicy;
use crate::worker_process::{DEFAULT_REDIAL_INTERVAL, WorkerConfig};

/// The deepest `--depth` a prover takes, in blocks.
pub const MAX_DEPTH: u64 = 10_000;

/// The usage text.
pub const USAGE: &str = "\
usage: spq-prover prove [--range-txs N] [--range-blocks K] [--depth D] [--insecure-test-proofs]
                        [--workers-listen ADDR [--ranges-in-flight N]]
                        [spq-devnet run flags, without --producer]
       spq-prover work --prover HOST:PORT [--insecure-test-proofs]
       spq-prover sync [--insecure-test-proofs] [spq-devnet run flags]

`prove` runs a prover of a StarknetPQ development network (design section 8.7): a node that
does not mine, follows the chain, proves the authorizations of ranges of it and serves the
proofs to the nodes that sync. Proving takes about 13 GB of memory and every core, and a
syncing node about 2.2 GB.

`work` runs a proving worker (design section 8.7): a process without a node that connects to
a prover started with --workers-listen, proves the ranges it is given and sends the proofs
back. It takes about 13 GB of memory and every core. The connection is not authenticated or
encrypted; the prover's node verifies every proof.

`sync` runs a node that verifies the proofs it is served, so that it syncs the proven ranges
without verifying their signatures (design section 8.4); otherwise it is `spq-devnet run`.

`prove` and `sync` need the network's scheme to be SLH-BLAKE2s-128s, the one the proofs cover,
and every prover, proving worker and syncing node of a network must agree on
--insecure-test-proofs.

  --range-txs N          (prove) close a range at the first block that brings it to N
                         transactions, 1 to 16384 (default 96)
  --range-blocks K       (prove) close a range at its Kth block, with or without
                         transactions, 1 to 1024 (default 360)
  --depth D              (prove) take a block into a range once D blocks are above it,
                         0 to 10000 (default 6)
  --chain-proof-depth D  (prove) combine a range onto the chain proof, and drop the range's own
                         proof, once D blocks are above its last block, 0 to 10000
                         (default 100)
  --workers-listen ADDR  (prove) prove on the proving workers that connect to ADDR, not in
                         this process, which then needs no memory for proving. Without a
                         worker nothing is proven
  --ranges-in-flight N   (prove, with --workers-listen) closed ranges that wait for their
                         proofs at once, 1 to 1024 (default 16): at least the number of workers
  --prover HOST:PORT     (work) the --workers-listen address of the prover to work for; the
                         name is resolved at every dial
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
    /// The blocks above a range's last block before a prover combines the range onto its
    /// chain proof; unused by `sync`.
    pub chain_proof_depth: u64,
    /// Where a prover's proving workers connect, and how many ranges it keeps with them;
    /// `None` for a prover that proves in its own process, and for `sync`.
    pub workers: Option<WorkersConfig>,
    /// The node's configuration, from `spq-devnet run`'s flags.
    pub devnet: DevnetConfig,
}

/// A prover's proving on workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkersConfig {
    /// The address proving workers connect to.
    pub listen: SocketAddr,
    /// Closed ranges that wait for their proofs at once, at least 1.
    pub max_ranges_in_flight: usize,
}

/// `--chain-proof-depth` when it is not given: the delay the design asks for (§8.7).
pub const DEFAULT_CHAIN_PROOF_DEPTH: u64 = 100;

/// The most `--ranges-in-flight` takes.
pub const MAX_RANGES_IN_FLIGHT: usize = 1_024;
/// `--ranges-in-flight` when it is not given.
pub const DEFAULT_RANGES_IN_FLIGHT: usize = 16;

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverCommand {
    Run(Box<ProverConfig>),
    /// Run a proving worker.
    Work(WorkerConfig),
    /// Print the usage text.
    Help,
}

/// Why a command line was not understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverCliError {
    MissingCommand,
    /// The command is not `prove`, `work` or `sync`.
    UnknownCommand(String),
    /// A flag `sync` does not take, given to it.
    NotForSync(String),
    /// A flag `work` does not take, given to it.
    NotForWork(String),
    /// `work` without `--prover`.
    MissingProver,
    /// `--ranges-in-flight` without `--workers-listen`.
    RangesInFlightWithoutWorkers,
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
            Self::NotForWork(flag) => write!(formatter, "`work` does not take `{flag}`"),
            Self::MissingProver => write!(formatter, "`work` needs `--prover HOST:PORT`"),
            Self::RangesInFlightWithoutWorkers => write!(
                formatter,
                "`--ranges-in-flight` is for a prover with `--workers-listen`"
            ),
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
        Some("work") => return parse_work_args(args),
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
    let mut chain_proof_depth = DEFAULT_CHAIN_PROOF_DEPTH;
    let mut workers_listen = None;
    let mut max_ranges_in_flight = None;
    while let Some(arg) = args.next() {
        let flag = arg.to_str().unwrap_or_default().to_string();
        match flag.as_str() {
            "--insecure-test-proofs" => format = ProofFormat::InsecureTest,
            "--range-txs"
            | "--range-blocks"
            | "--depth"
            | "--chain-proof-depth"
            | "--workers-listen"
            | "--ranges-in-flight" => {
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
                    "--depth" => policy.depth = parse_in_range(&flag, value, 0, MAX_DEPTH)?,
                    "--chain-proof-depth" => {
                        chain_proof_depth = parse_in_range(&flag, value, 0, MAX_DEPTH)?;
                    }
                    "--workers-listen" => {
                        workers_listen =
                            Some(value.parse().map_err(|_| CliError::NotAnAddress {
                                flag: flag.clone(),
                                value: value.to_string(),
                            })?);
                    }
                    _ => {
                        max_ranges_in_flight =
                            Some(parse_count(&flag, value, MAX_RANGES_IN_FLIGHT)?);
                    }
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
    let workers = match (workers_listen, max_ranges_in_flight) {
        (Some(listen), max_ranges_in_flight) => Some(WorkersConfig {
            listen,
            max_ranges_in_flight: max_ranges_in_flight.unwrap_or(DEFAULT_RANGES_IN_FLIGHT),
        }),
        (None, Some(_)) => return Err(ProverCliError::RangesInFlightWithoutWorkers),
        (None, None) => None,
    };
    Ok(ProverCommand::Run(Box::new(ProverConfig {
        mode,
        format,
        policy,
        chain_proof_depth,
        workers,
        devnet,
    })))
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
                    .ok_or_else(|| CliError::MissingValue { flag: flag.clone() })?;
                let value = value.to_str().ok_or_else(|| CliError::NotUnicode {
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

/// `value` as a count in `1..=max`, by the devnet's parser of whole numbers.
fn parse_count(flag: &str, value: &str, max: usize) -> Result<usize, CliError> {
    let count = parse_in_range(flag, value, 1, u64::try_from(max).unwrap_or(u64::MAX))?;
    Ok(usize::try_from(count).expect("at most `max`, which is a `usize`"))
}

#[cfg(test)]
#[path = "cli_test.rs"]
mod cli_test;
