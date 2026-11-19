use std::ffi::OsString;
use std::net::SocketAddr;

use starknet_pq_devnet::cli::CliError;
use starknet_pq_p2p::transaction::SignatureScheme;

use crate::cli::{Mode, ProverCliError, ProverCommand, ProverConfig, parse_args};
use crate::proof_format::ProofFormat;
use crate::range_policy::RangePolicy;

fn parse(args: &[&str]) -> Result<ProverCommand, ProverCliError> {
    parse_args(args.iter().map(OsString::from))
}

fn config(args: &[&str]) -> ProverConfig {
    match parse(args) {
        Ok(ProverCommand::Run(config)) => *config,
        other => panic!("{args:?} gave {other:?}"),
    }
}

#[test]
fn test_prove_takes_the_default_policy_and_keeps_no_pool() {
    let config = config(&["prove"]);
    assert_eq!(config.mode, Mode::Prove);
    assert_eq!(config.format, ProofFormat::Standard);
    assert_eq!(config.policy, RangePolicy::DEFAULT);
    assert!(!config.devnet.relay_txs);
    assert_eq!(config.devnet.producer_id, None);
    assert_eq!(config.devnet.params.scheme, SignatureScheme::SlhBlake2s128s);
}

#[test]
fn test_prover_flags_are_read_and_the_rest_go_to_the_devnet_parser() {
    let config = config(&[
        "prove",
        "--range-txs",
        "10",
        "--listen",
        "127.0.0.1:9000",
        "--range-blocks",
        "5",
        "--depth",
        "0",
        "--insecure-test-proofs",
        "--peer",
        "127.0.0.1:9001",
    ]);
    assert_eq!(config.format, ProofFormat::InsecureTest);
    assert_eq!(
        config.policy,
        RangePolicy {
            max_txs: 10,
            max_blocks: 5,
            depth: 0,
        }
    );
    assert_eq!(
        config.devnet.listen,
        SocketAddr::from(([127, 0, 0, 1], 9000))
    );
    assert_eq!(
        config.devnet.peers,
        vec![SocketAddr::from(([127, 0, 0, 1], 9001))]
    );
}

#[test]
fn test_sync_is_a_devnet_node_that_may_mine_and_takes_no_policy() {
    let config = config(&["sync", "--insecure-test-proofs", "--producer", "2"]);
    assert_eq!(config.mode, Mode::Sync);
    assert_eq!(config.format, ProofFormat::InsecureTest);
    assert_eq!(config.devnet.producer_id, Some(2));
    assert!(config.devnet.relay_txs);
    for flag in ["--range-txs", "--range-blocks", "--depth"] {
        assert_eq!(
            parse(&["sync", flag, "1"]),
            Err(ProverCliError::NotForSync(flag.to_string()))
        );
    }
}

#[test]
fn test_a_prover_does_not_mine_and_proofs_cover_one_scheme() {
    assert_eq!(
        parse(&["prove", "--producer", "1"]),
        Err(ProverCliError::ProverMines)
    );
    for mode in ["prove", "sync"] {
        assert_eq!(
            parse(&[mode, "--scheme", "ML-DSA-44"]),
            Err(ProverCliError::SchemeNotProven(SignatureScheme::MlDsa44))
        );
    }
}

#[test]
fn test_policy_values_out_of_range_or_malformed_are_refused() {
    let out_of_range = |flag: &str, min: u64, max: u64, value: &str| {
        Err(ProverCliError::Flag(CliError::OutOfRange {
            flag: flag.to_string(),
            min,
            max,
            value: value.to_string(),
        }))
    };
    assert_eq!(
        parse(&["prove", "--range-txs", "0"]),
        out_of_range("--range-txs", 1, 16_384, "0")
    );
    assert_eq!(
        parse(&["prove", "--range-txs", "16385"]),
        out_of_range("--range-txs", 1, 16_384, "16385")
    );
    assert_eq!(
        parse(&["prove", "--range-blocks", "1025"]),
        out_of_range("--range-blocks", 1, 1_024, "1025")
    );
    assert_eq!(
        parse(&["prove", "--depth", "99999999999999999999999"]),
        out_of_range("--depth", 0, 10_000, "99999999999999999999999")
    );
    // A signed whole number too large for a `u64` is out of range, as for the devnet's flags.
    assert_eq!(
        parse(&["prove", "--range-txs", "+99999999999999999999999"]),
        out_of_range("--range-txs", 1, 16_384, "+99999999999999999999999")
    );
    assert_eq!(
        parse(&["prove", "--difficulty", "+99999999999999999999999"]),
        out_of_range("--difficulty", 1, u64::MAX, "+99999999999999999999999")
    );
    assert_eq!(
        parse(&["prove", "--depth", "-1"]),
        Err(ProverCliError::Flag(CliError::NotAWholeNumber {
            flag: "--depth".to_string(),
            value: "-1".to_string(),
        }))
    );
    assert_eq!(
        parse(&["prove", "--depth"]),
        Err(ProverCliError::Flag(CliError::MissingValue {
            flag: "--depth".to_string(),
        }))
    );
}

#[test]
fn test_commands_help_and_devnet_errors() {
    assert_eq!(parse(&[]), Err(ProverCliError::MissingCommand));
    assert_eq!(
        parse(&["run"]),
        Err(ProverCliError::UnknownCommand("run".to_string()))
    );
    for args in [&["help"][..], &["--help"], &["-h"], &["prove", "--help"]] {
        assert_eq!(parse(args), Ok(ProverCommand::Help), "{args:?}");
    }
    assert_eq!(
        parse(&["prove", "--txs-per-block", "3"]),
        Err(ProverCliError::Flag(CliError::UnknownFlag(
            "--txs-per-block".to_string()
        )))
    );
}
