//! Command-line parsing.

use core::fmt;
use core::num::IntErrorKind;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;
use starknet_pq_proof_verifier::ProofFormat;

use crate::chain_params::{
    ChainParams, DEFAULT_BLOCK_INTERVAL_SECS, DEFAULT_NUM_FUNDED_ACCOUNTS,
    DIFFICULTY_PERIOD_BLOCKS, MAX_BLOCK_INTERVAL_SECS, MAX_FUNDED_ACCOUNTS, MIN_FUNDED_ACCOUNTS,
};
use crate::devnet_producer::DevnetConfig;
use crate::fake_payments::MIN_PAYMENT_INTERVAL;

/// Expected hashes per block at the start when `--difficulty` is not given: about 10 seconds
/// for one miner of 9 million SHA-256d hashes per second (one optimized thread, measured on
/// 2026-11-19). Producers do not hash, so their number does not count.
pub const DEFAULT_DIFFICULTY: u64 = 90_000_000;
pub const DEFAULT_NETWORK: NetworkId = NetworkId(1);
/// Hash-based, like the rest of the design.
pub const DEFAULT_SCHEME: SignatureScheme = SignatureScheme::SlhBlake2s128s;
pub const DEFAULT_SEED: u64 = 2026;
pub const DEFAULT_STATUS_SECS: u64 = 5;
pub const MAX_STATUS_SECS: u64 = 3_600;
/// Half the default block interval: a miner changes candidate about once more per block than
/// the candidates themselves make it.
pub const DEFAULT_JOB_REFRESH_SECS: u64 = 5;
pub const MAX_JOB_REFRESH_SECS: u64 = 3_600;

/// Payments a wallet sends per block interval when `--txs-per-block` is not given.
pub const DEFAULT_WALLET_TXS_PER_BLOCK: u64 = 5;

/// The usage text.
pub const USAGE: &str = "\
usage: spq-devnet run [--listen ADDR] [--peer ADDR]... [--producer N] [--data-dir DIR]
                      [--block-interval-secs N] [--difficulty N] [--fixed-difficulty]
                      [--scheme NAME] [--network N] [--funded-accounts N]
                      [--metrics-listen ADDR] [--api-listen ADDR] [--status-secs N]
                      [--run-secs N] [--verbose] [--insecure-test-proofs | --no-proofs]
                      [--replace-signatures]
       spq-devnet wallet [--listen ADDR] [--peer ADDR]... [--txs-per-block N] [--seed N]
                      [--split-accounts] [--wallet-accounts N] [--data-dir DIR]
                      [--block-interval-secs N] [--difficulty N] [--fixed-difficulty]
                      [--scheme NAME] [--network N] [--funded-accounts N]
                      [--metrics-listen ADDR] [--api-listen ADDR] [--status-secs N]
                      [--run-secs N] [--verbose] [--insecure-test-proofs | --no-proofs]
                      [--replace-signatures]
       spq-devnet miner [--listen ADDR] [--peer ADDR]... [--job-refresh-secs N]
                      [--seed N] [--data-dir DIR] [--block-interval-secs N] [--difficulty N]
                      [--fixed-difficulty] [--scheme NAME] [--network N] [--funded-accounts N]
                      [--metrics-listen ADDR] [--api-listen ADDR] [--status-secs N]
                      [--run-secs N] [--verbose]

`run` runs one block producer of a StarknetPQ development network: the real producer (relay,
sync, templates, signature verification, execution) with the devnet's parameters. A producer
does no proof of work: it sends its block candidates to the miners it is connected to, and has
a block once one of them sends back a seal. A network without a miner makes no blocks.

`miner` runs a miner: a node that follows the chain, takes the block candidates of the
producers it is connected to, and seals one of them at a time, drawn at random, with SHA-256d
work on a simulated Bitcoin block header. It is paid nothing. Connect it to every producer:
candidates are not relayed.

`wallet` runs the network's wallet: a node that follows the chain without producing blocks,
holds the keys of the accounts the genesis state funds, sends signed payments between them to
the producers it is connected to, and tracks their balances and nonces. Run one per network.

Every process of a network must be started with the same --network, --block-interval-secs,
--difficulty, --fixed-difficulty, --scheme and --funded-accounts.
Logs go to stderr, status lines to stdout. Ctrl-C or SIGTERM stops the process.

  --listen ADDR         address to accept peers on (default 127.0.0.1:0, a port the OS picks)
  --peer ADDR           a peer to dial, as ip:port or as host:port (a name is resolved again
                        every few seconds, so a peer whose address changes is found again);
                        repeatable. A peer that is not up yet is dialed again until it is
  --producer N          (run) produce blocks, with the reward address made from N (1 or more);
                        without it the process only relays
  --job-refresh-secs N  (miner) seconds after which the candidate to seal is drawn again while
                        the candidates stand, 1 to 3600 (default 5)
  --txs-per-block N     (wallet) payments to send per block interval, 1 to 1024 (default 5),
                        spread evenly over it and at most 6000 a minute. A block holds at
                        most one payment per funded account, and about 565 by its gas
  --split-accounts      (wallet) announce each account's payments to one producer only, the
                        accounts dealt out over the connected producers; the other producers
                        learn them from that one. Without it, to all connected producers
  --wallet-accounts N   (wallet) pay only between the first N funded accounts, 2 to
                        --funded-accounts (default: all of them). The others are left to
                        people: the wallet neither spends from them nor pays them, so their
                        nonces and balances move only by what their users send
  --seed N              (wallet) seed of the fabricated payments; (miner) seed of the draws
                        (default 2026)
  --data-dir DIR        keep the chain, the state and the pool in DIR and continue from them
                        on the next run; without it they are in memory and every run starts
                        from genesis. One directory per process
  --block-interval-secs N
                        the block interval, 1 to 86400 (default 10). Every 60 blocks the
                        difficulty is set again from the time they took, so as to hold it,
                        and the timeouts are multiples of it
  --difficulty N        expected hashes per block at the start, 1 or more (default 90000000).
                        The adjustment corrects it; a value near miners x hash rate x block
                        interval starts at the right pace
  --fixed-difficulty    keep the difficulty at --difficulty: no adjustment. The block interval
                        is then what the hash rate gives, and --block-interval-secs should
                        be set to it
  --scheme NAME         signature scheme of the network's accounts: SLH-DSA-SHA2-128s or
                        SLH-BLAKE2s-128s (default SLH-BLAKE2s-128s)
  --network N           network id (default 1)
  --funded-accounts N   accounts the genesis state funds and the wallet pays from, 2 to 1024
                        (default 256). Every process derives their keys when it starts
  --metrics-listen ADDR answer GET /metrics on ADDR (ip:port) with the process's figures in
                        the Prometheus text format; without it there is no metrics endpoint.
                        Not authenticated: keep it inside the deployment
  --api-listen ADDR     serve the JSON-RPC API for wallets on ADDR (ip:port): POST /v0, and
                        GET /health for a load balancer; without it there is no API. Not
                        authenticated, and any web page may call it: give it a public
                        address only behind a load balancer that ends TLS and limits clients
  --status-secs N       seconds between status lines, 1 to 3600 (default 5)
  --run-secs N          stop after N seconds; 0 runs until Ctrl-C (default 0)
  --verbose             log at debug level
  --insecure-test-proofs
                        (run, wallet) take proofs of the insecure test format in place of the
                        standard one: no security at all, for tests and local runs with a
                        prover started the same way. Every node of a network must agree
  --no-proofs           (run, wallet) give the node no proof verifier: it accepts no proof and
                        asks its peers for none. By default a node verifies proofs of the
                        standard format and asks its peers for proven ranges (design
                        section 8)
  --replace-signatures  (run, wallet) drop the signatures of the transactions a verified chain
                        proof covers, about 7.9 KB each, and keep their records (design
                        section 8.7). The node then cannot serve them to a node that syncs by
                        signatures, such as a miner. Not with --no-proofs";

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Run a block producer, a miner or a wallet.
    Run(Box<DevnetConfig>),
    /// Print the usage text.
    Help,
}

/// Why a command line was not understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    /// No command was given.
    MissingCommand,
    /// The command is not one this binary has.
    UnknownCommand(String),
    /// The flag is not one the command takes.
    UnknownFlag(String),
    /// The flag is the last argument, with no value after it.
    MissingValue { flag: String },
    /// The flag's value is not a whole number.
    NotAWholeNumber { flag: String, value: String },
    /// The flag's value, `value` as given, is a whole number outside `min..=max`, possibly
    /// one too large for a `u64`.
    OutOfRange {
        flag: String,
        min: u64,
        max: u64,
        value: String,
    },
    /// The flag's value is not an `ip:port` socket address, nor, for `--peer`, a `host:port`
    /// name.
    NotAnAddress { flag: String, value: String },
    /// The value of `--scheme` names no signature scheme.
    UnknownScheme(String),
    /// `--wallet-accounts` names more accounts than the network funds (`--funded-accounts`,
    /// or its default).
    WalletAccountsAboveFunded {
        wallet_accounts: u64,
        funded_accounts: u64,
    },
    /// `--replace-signatures` with `--no-proofs`: the node would verify no proof to replace a
    /// signature by.
    ReplaceSignaturesWithoutProofs,
    /// An argument is not valid UTF-8; `lossy` shows it with replacement characters.
    NotUnicode { lossy: String },
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => write!(formatter, "missing command"),
            Self::UnknownCommand(command) => write!(formatter, "unknown command `{command}`"),
            Self::UnknownFlag(flag) => write!(formatter, "unknown flag `{flag}`"),
            Self::MissingValue { flag } => write!(formatter, "`{flag}` needs a value"),
            Self::NotAWholeNumber { flag, value } => {
                write!(formatter, "`{flag}` needs a whole number, got `{value}`")
            }
            Self::OutOfRange {
                flag,
                min,
                max,
                value,
            } => write!(
                formatter,
                "`{flag}` must be between {min} and {max}, got {value}"
            ),
            Self::NotAnAddress { flag, value } => {
                let forms = if flag == "--peer" {
                    "ip:port or host:port"
                } else {
                    "ip:port"
                };
                write!(
                    formatter,
                    "`{flag}` needs an {forms} address, got `{value}`"
                )
            }
            Self::UnknownScheme(name) => write!(
                formatter,
                "unknown signature scheme `{name}`: SLH-DSA-SHA2-128s or SLH-BLAKE2s-128s"
            ),
            Self::WalletAccountsAboveFunded {
                wallet_accounts,
                funded_accounts,
            } => write!(
                formatter,
                "`--wallet-accounts` is {wallet_accounts}, above the {funded_accounts} accounts \
                 the network funds"
            ),
            Self::ReplaceSignaturesWithoutProofs => write!(
                formatter,
                "`--replace-signatures` needs a proof verifier, and `--no-proofs` gives none"
            ),
            Self::NotUnicode { lossy } => write!(formatter, "argument `{lossy}` is not UTF-8"),
        }
    }
}

impl std::error::Error for CliError {}

/// The configuration `run` starts from before its flags apply.
pub fn default_config() -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers: Vec::new(),
        peer_names: Vec::new(),
        params: ChainParams {
            network: DEFAULT_NETWORK,
            difficulty: DEFAULT_DIFFICULTY,
            scheme: DEFAULT_SCHEME,
            num_funded_accounts: DEFAULT_NUM_FUNDED_ACCOUNTS,
            block_interval_secs: DEFAULT_BLOCK_INTERVAL_SECS,
            difficulty_period_blocks: Some(DIFFICULTY_PERIOD_BLOCKS),
        },
        relay_txs: true,
        producer_id: None,
        miner: false,
        job_refresh: Duration::from_secs(DEFAULT_JOB_REFRESH_SECS),
        payment_interval: None,
        split_accounts: false,
        seed: DEFAULT_SEED,
        data_dir: None,
        metrics_listen: None,
        api_listen: None,
        wallet_accounts: None,
        status_interval: Duration::from_secs(DEFAULT_STATUS_SECS),
        run_for: None,
        verbose: false,
        proof_format: Some(ProofFormat::Standard),
        replace_proven_signatures: false,
    }
}

/// Parses the arguments after the program name, as the operating system passed them.
///
/// # Errors
///
/// The first argument that is not UTF-8, or the first that is missing, unknown, malformed or
/// out of range.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, CliError> {
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| {
            arg.into_string().map_err(|arg| CliError::NotUnicode {
                lossy: arg.to_string_lossy().into_owned(),
            })
        })
        .collect::<Result<_, _>>()?;
    let Some((command, flags)) = args.split_first() else {
        return Err(CliError::MissingCommand);
    };
    let process = match command.as_str() {
        "run" => Process::Producer,
        "wallet" => Process::Wallet,
        "miner" => Process::Miner,
        "help" | "--help" | "-h" => return Ok(Command::Help),
        other => return Err(CliError::UnknownCommand(other.to_string())),
    };
    let (wallet, miner) = (process == Process::Wallet, process == Process::Miner);
    let mut config = default_config();
    if wallet || miner {
        // Neither a wallet's node nor a miner's keeps a pool of other people's transactions.
        config.relay_txs = false;
    }
    if miner {
        config.miner = true;
        config.proof_format = None;
    }
    let mut txs_per_block = DEFAULT_WALLET_TXS_PER_BLOCK;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        if flag == "--help" || flag == "-h" {
            return Ok(Command::Help);
        }
        if flag == "--verbose" {
            config.verbose = true;
            continue;
        }
        if !miner && flag == "--insecure-test-proofs" {
            config.proof_format = Some(ProofFormat::InsecureTest);
            continue;
        }
        if !miner && flag == "--no-proofs" {
            config.proof_format = None;
            continue;
        }
        if !miner && flag == "--replace-signatures" {
            config.replace_proven_signatures = true;
            continue;
        }
        if wallet && flag == "--split-accounts" {
            config.split_accounts = true;
            continue;
        }
        if flag == "--fixed-difficulty" {
            config.params.difficulty_period_blocks = None;
            continue;
        }
        // The flag is recognized before its value is read, so a stray word or an unknown
        // flag in the last position is reported as unknown, not as missing a value.
        let run_flag = match flag.as_str() {
            "--listen" => RunFlag::Listen,
            "--peer" => RunFlag::Peer,
            "--producer" if process == Process::Producer => RunFlag::Producer,
            "--job-refresh-secs" if miner => RunFlag::JobRefreshSecs,
            "--data-dir" => RunFlag::DataDir,
            "--difficulty" => RunFlag::Difficulty,
            "--scheme" => RunFlag::Scheme,
            "--txs-per-block" if wallet => RunFlag::TxsPerBlock,
            "--wallet-accounts" if wallet => RunFlag::WalletAccounts,
            "--api-listen" => RunFlag::ApiListen,
            "--network" => RunFlag::Network,
            "--funded-accounts" => RunFlag::FundedAccounts,
            "--block-interval-secs" => RunFlag::BlockIntervalSecs,
            "--seed" if wallet || miner => RunFlag::Seed,
            "--metrics-listen" => RunFlag::MetricsListen,
            "--status-secs" => RunFlag::StatusSecs,
            "--run-secs" => RunFlag::RunSecs,
            other => return Err(CliError::UnknownFlag(other.to_string())),
        };
        let value = flags.next().ok_or_else(|| CliError::MissingValue {
            flag: flag.to_string(),
        })?;
        match run_flag {
            RunFlag::Listen => config.listen = parse_addr(flag, value)?,
            RunFlag::Peer => match parse_addr(flag, value) {
                Ok(addr) => config.peers.push(addr),
                Err(_) if is_host_and_port(value) => config.peer_names.push(value.to_string()),
                Err(error) => return Err(error),
            },
            RunFlag::Producer => {
                config.producer_id = Some(parse_in_range(flag, value, 1, u64::MAX)?)
            }
            RunFlag::JobRefreshSecs => {
                config.job_refresh =
                    Duration::from_secs(parse_in_range(flag, value, 1, MAX_JOB_REFRESH_SECS)?);
            }
            RunFlag::DataDir => config.data_dir = Some(PathBuf::from(value)),
            RunFlag::Difficulty => {
                config.params.difficulty = parse_in_range(flag, value, 1, u64::MAX)?;
            }
            RunFlag::Scheme => {
                config.params.scheme = SignatureScheme::ALL
                    .into_iter()
                    .find(|scheme| scheme.name().eq_ignore_ascii_case(value))
                    .ok_or_else(|| CliError::UnknownScheme(value.to_string()))?;
            }
            RunFlag::TxsPerBlock => {
                txs_per_block = parse_in_range(flag, value, 1, MAX_FUNDED_ACCOUNTS)?;
            }
            RunFlag::WalletAccounts => {
                config.wallet_accounts = Some(parse_in_range(
                    flag,
                    value,
                    MIN_FUNDED_ACCOUNTS,
                    MAX_FUNDED_ACCOUNTS,
                )?);
            }
            RunFlag::ApiListen => config.api_listen = Some(parse_addr(flag, value)?),
            RunFlag::FundedAccounts => {
                config.params.num_funded_accounts =
                    parse_in_range(flag, value, MIN_FUNDED_ACCOUNTS, MAX_FUNDED_ACCOUNTS)?;
            }
            RunFlag::BlockIntervalSecs => {
                config.params.block_interval_secs =
                    parse_in_range(flag, value, 1, MAX_BLOCK_INTERVAL_SECS)?;
            }
            RunFlag::Network => {
                config.params.network = NetworkId(parse_in_range(flag, value, 0, u64::MAX)?);
            }
            RunFlag::Seed => config.seed = parse_in_range(flag, value, 0, u64::MAX)?,
            RunFlag::MetricsListen => config.metrics_listen = Some(parse_addr(flag, value)?),
            RunFlag::StatusSecs => {
                config.status_interval =
                    Duration::from_secs(parse_in_range(flag, value, 1, MAX_STATUS_SECS)?);
            }
            RunFlag::RunSecs => {
                let run_secs = parse_in_range(flag, value, 0, u64::MAX)?;
                config.run_for = (run_secs > 0).then(|| Duration::from_secs(run_secs));
            }
        }
    }
    // After every flag: `--no-proofs` may follow on the command line.
    if config.replace_proven_signatures && config.proof_format.is_none() {
        return Err(CliError::ReplaceSignaturesWithoutProofs);
    }
    // After every flag: the number of funded accounts may follow on the command line.
    if let Some(wallet_accounts) = config.wallet_accounts
        && wallet_accounts > config.params.num_funded_accounts
    {
        return Err(CliError::WalletAccountsAboveFunded {
            wallet_accounts,
            funded_accounts: config.params.num_funded_accounts,
        });
    }
    if wallet {
        // After every flag: the block interval may follow the payments on the command line.
        config.payment_interval = Some(payment_interval(
            txs_per_block,
            config.params.block_interval_secs,
        ));
    }
    Ok(Command::Run(Box::new(config)))
}

/// The time between two payments that makes `txs_per_block` of them per block interval of
/// `block_interval_secs` seconds, to the millisecond below and [`MIN_PAYMENT_INTERVAL`] at
/// least.
///
/// # Panics
///
/// If `txs_per_block` is zero.
pub fn payment_interval(txs_per_block: u64, block_interval_secs: u64) -> Duration {
    Duration::from_millis(block_interval_secs.saturating_mul(1_000) / txs_per_block)
        .max(MIN_PAYMENT_INTERVAL)
}

/// What a command runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Process {
    Producer,
    Wallet,
    Miner,
}

/// The flags the commands take with a value.
enum RunFlag {
    Listen,
    Peer,
    Producer,
    JobRefreshSecs,
    DataDir,
    Difficulty,
    Scheme,
    TxsPerBlock,
    WalletAccounts,
    ApiListen,
    Network,
    FundedAccounts,
    BlockIntervalSecs,
    Seed,
    MetricsListen,
    StatusSecs,
    RunSecs,
}

fn parse_addr(flag: &str, value: &str) -> Result<SocketAddr, CliError> {
    value.parse().map_err(|_| CliError::NotAnAddress {
        flag: flag.to_string(),
        value: value.to_string(),
    })
}

/// Whether `value` is a `host:port` name: a host without spaces or colons, and a port.
fn is_host_and_port(value: &str) -> bool {
    value.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && !host.contains([':', ' ', '/'])
            && port.parse::<u16>().is_ok_and(|port| port > 0)
    })
}

/// Parses `value`, the value of `flag`, as a whole number in `min..=max`. A whole number too
/// large for a `u64` is out of range, not malformed. Public for the parsers of processes built
/// on the devnet, such as a prover's, so that their flags fail as the devnet's do.
///
/// # Errors
///
/// [`CliError::NotAWholeNumber`] for a value that is not a whole number;
/// [`CliError::OutOfRange`] for one outside `min..=max`.
pub fn parse_in_range(flag: &str, value: &str, min: u64, max: u64) -> Result<u64, CliError> {
    let out_of_range = || CliError::OutOfRange {
        flag: flag.to_string(),
        min,
        max,
        value: value.to_string(),
    };
    let number = value.parse::<u64>().map_err(|error| match error.kind() {
        IntErrorKind::PosOverflow => out_of_range(),
        _ => CliError::NotAWholeNumber {
            flag: flag.to_string(),
            value: value.to_string(),
        },
    })?;
    if !(min..=max).contains(&number) {
        return Err(out_of_range());
    }
    Ok(number)
}

#[cfg(test)]
#[path = "cli_test.rs"]
mod cli_test;
