//! Command-line parsing.

use core::fmt;
use core::num::IntErrorKind;
use std::ffi::OsString;

use ledger_core::SignatureScheme;
use ledger_core::output::MAX_BATCH_TXS;

use crate::demo::{DemoConfig, MAX_DEMO_TXS};

/// The usage text.
pub const USAGE: &str = "\
usage: pq-aggregator demo [--txs N] [--batch-size N] [--seed N] [--scheme NAME]

Runs the aggregator end to end on fake transactions, each signed by a fresh fake account funded in
an in-memory state: admission verifies each signature and checks each sender's
nonce and balance at the anchor; each batch is signed by the aggregator, proven with the stwo
circuit prover, checked by the aggregator, and verified by a producer with the circuit verifier.
The batch circuit is a placeholder that proves only the batch hash; the prover checks the batch
statement natively first. A batch of a few transactions proves in seconds; time and memory grow
with the batch's bytes.

  --txs N         transactions to submit, 1 to 10000 (default 4)
  --batch-size N  most transactions per batch, 1 to 4096 (default 2); a batch also closes before
                  its output passes 256 KiB
  --seed N        seed for the fake accounts, the aggregator's key and the anchor (default 2026)
  --scheme NAME   signature scheme of the accounts and the aggregator, and the only one it
                  accepts: ml-dsa-44 (default) or slh-dsa-sha2-128s, which signs in about 0.1 s";

/// A parsed command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Run the demo.
    Demo(DemoConfig),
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
    /// The flag's value, `value` as given, is a whole number outside `min..=max`, possibly one too
    /// large for a `u64`.
    OutOfRange {
        flag: String,
        min: u64,
        max: u64,
        value: String,
    },
    /// An argument is not valid UTF-8; `lossy` shows it with replacement characters.
    NotUnicode { lossy: String },
    /// The `--scheme` value names no signature scheme.
    UnknownScheme { value: String },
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
            Self::NotUnicode { lossy } => write!(formatter, "argument `{lossy}` is not UTF-8"),
            Self::UnknownScheme { value } => write!(
                formatter,
                "`--scheme` must be ml-dsa-44 or slh-dsa-sha2-128s, got `{value}`"
            ),
        }
    }
}

impl std::error::Error for CliError {}

/// Parses the arguments after the program name, as the operating system passed them.
///
/// # Errors
///
/// The first argument that is not UTF-8, or the first that is missing, unknown, not a whole number
/// or out of range.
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
    match command.as_str() {
        "demo" => {}
        "help" | "--help" | "-h" => return Ok(Command::Help),
        other => return Err(CliError::UnknownCommand(other.to_string())),
    }
    let mut config = DemoConfig::default();
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        if flag == "--help" || flag == "-h" {
            return Ok(Command::Help);
        }
        // The flag is recognized before its value is read, so a stray word or an unknown flag in
        // the last position is reported as unknown, not as missing a value.
        let demo_flag = match flag.as_str() {
            "--txs" => DemoFlag::Txs,
            "--batch-size" => DemoFlag::BatchSize,
            "--seed" => DemoFlag::Seed,
            "--scheme" => DemoFlag::Scheme,
            other => return Err(CliError::UnknownFlag(other.to_string())),
        };
        let value = flags.next().ok_or_else(|| CliError::MissingValue {
            flag: flag.to_string(),
        })?;
        match demo_flag {
            DemoFlag::Txs => config.num_txs = parse_count(flag, value, 1, MAX_DEMO_TXS)?,
            DemoFlag::BatchSize => {
                config.max_batch_txs = parse_count(flag, value, 1, MAX_BATCH_TXS)?;
            }
            DemoFlag::Seed => config.seed = parse_in_range(flag, value, 0, u64::MAX)?,
            DemoFlag::Scheme => config.scheme = parse_scheme(value)?,
        }
    }
    Ok(Command::Demo(config))
}

/// The flags `demo` takes, each followed by a value.
enum DemoFlag {
    Txs,
    BatchSize,
    Seed,
    Scheme,
}

/// The scheme whose standard name is `value`, in any case: `ml-dsa-44` or `slh-dsa-sha2-128s`.
fn parse_scheme(value: &str) -> Result<SignatureScheme, CliError> {
    SignatureScheme::ALL
        .into_iter()
        .find(|scheme| scheme.name().eq_ignore_ascii_case(value))
        .ok_or_else(|| CliError::UnknownScheme {
            value: value.to_string(),
        })
}

/// Parses `value` as a count in `min..=max`.
fn parse_count(flag: &str, value: &str, min: usize, max: usize) -> Result<usize, CliError> {
    let widen = |bound: usize| u64::try_from(bound).unwrap_or(u64::MAX);
    let count = parse_in_range(flag, value, widen(min), widen(max))?;
    Ok(usize::try_from(count).expect("count is at most max, which fits in a usize"))
}

/// Parses `value` as a whole number in `min..=max`. A whole number too large for a `u64` is out of
/// range, not malformed.
fn parse_in_range(flag: &str, value: &str, min: u64, max: u64) -> Result<u64, CliError> {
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
