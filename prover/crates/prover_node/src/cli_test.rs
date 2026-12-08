use std::ffi::OsString;

use starknet_pq_devnet::cli::{CliError, default_config};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;
use starknet_pq_proof_verifier::ProofFormat;

use crate::chain_prover::{DEFAULT_RANGES_IN_FLIGHT, DEFAULT_REORG_DEPTH};
use crate::cli::{ProverCliError, ProverCommand, parse_args};
use crate::prover_process::ProveConfig;
use crate::range_policy::RangePolicy;
use crate::worker_process::{DEFAULT_REDIAL_INTERVAL, WorkerConfig};

fn parse(args: &[&str]) -> Result<ProverCommand, ProverCliError> {
    parse_args(args.iter().map(OsString::from))
}

#[test]
fn test_commands_and_help() {
    assert_eq!(parse(&[]), Err(ProverCliError::MissingCommand));
    // A node that is not a prover is `spq-devnet`'s to run.
    for command in ["run", "sync"] {
        assert_eq!(
            parse(&[command]),
            Err(ProverCliError::UnknownCommand(command.to_string()))
        );
    }
    for args in [&["help"][..], &["--help"], &["-h"], &["work", "--help"]] {
        assert_eq!(parse(args), Ok(ProverCommand::Help), "{args:?}");
    }
}

#[test]
fn test_a_worker_takes_its_prover_and_the_proof_format_and_nothing_else() {
    assert_eq!(
        parse(&["work", "--prover", "prover-0.provers:9100"]),
        Ok(ProverCommand::Work(WorkerConfig {
            prover: "prover-0.provers:9100".to_string(),
            format: ProofFormat::Standard,
            redial_interval: DEFAULT_REDIAL_INTERVAL,
        }))
    );
    assert_eq!(
        parse(&[
            "work",
            "--insecure-test-proofs",
            "--prover",
            "127.0.0.1:9100"
        ]),
        Ok(ProverCommand::Work(WorkerConfig {
            prover: "127.0.0.1:9100".to_string(),
            format: ProofFormat::InsecureTest,
            redial_interval: DEFAULT_REDIAL_INTERVAL,
        }))
    );
    assert_eq!(parse(&["work"]), Err(ProverCliError::MissingProver));
    assert_eq!(
        parse(&["work", "--prover"]),
        Err(ProverCliError::Flag(CliError::MissingValue {
            flag: "--prover".to_string()
        }))
    );
    // A worker is not a node: it takes none of a node's flags.
    assert_eq!(
        parse(&[
            "work",
            "--prover",
            "127.0.0.1:9100",
            "--listen",
            "0.0.0.0:9000"
        ]),
        Err(ProverCliError::NotForWork("--listen".to_string()))
    );
}

#[cfg(unix)]
#[test]
fn test_a_prover_address_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStringExt;

    let args = [
        OsString::from("work"),
        OsString::from("--prover"),
        OsString::from_vec(vec![0x66, 0xff]),
    ];
    assert_eq!(
        parse_args(args),
        Err(ProverCliError::Flag(CliError::NotUnicode {
            lossy: "f\u{fffd}".to_string()
        }))
    );
}

/// The config `prove` gives with `--workers-listen 127.0.0.1:9100` and nothing else.
fn default_prove_config() -> ProveConfig {
    let mut devnet = default_config();
    // A prover keeps no pool.
    devnet.relay_txs = false;
    assert_eq!(devnet.proof_format, Some(ProofFormat::Standard));
    ProveConfig {
        format: ProofFormat::Standard,
        policy: RangePolicy::DEFAULT,
        workers_listen: "127.0.0.1:9100".parse().unwrap(),
        max_ranges_in_flight: DEFAULT_RANGES_IN_FLIGHT,
        reorg_depth: DEFAULT_REORG_DEPTH,
        devnet,
    }
}

#[test]
fn test_a_prover_takes_its_own_flags_and_gives_the_rest_to_its_node() {
    assert_eq!(
        parse(&["prove", "--workers-listen", "127.0.0.1:9100"]),
        Ok(ProverCommand::Prove(Box::new(default_prove_config())))
    );
    let mut expected = default_prove_config();
    expected.format = ProofFormat::InsecureTest;
    expected.devnet.proof_format = Some(ProofFormat::InsecureTest);
    expected.policy = RangePolicy {
        max_signatures: 16_384,
        max_blocks: 1_024,
        depth: 0,
    };
    expected.max_ranges_in_flight = 1;
    expected.reorg_depth = 10_000;
    expected.devnet.params.network = NetworkId(7);
    expected.devnet.peers = vec!["127.0.0.1:9000".parse().unwrap()];
    assert_eq!(
        parse(&[
            "prove",
            "--network",
            "7",
            "--range-signatures",
            "16384",
            "--insecure-test-proofs",
            "--range-blocks",
            "1024",
            "--peer",
            "127.0.0.1:9000",
            "--range-depth",
            "0",
            "--ranges-in-flight",
            "1",
            "--reorg-depth",
            "10000",
            "--workers-listen",
            "127.0.0.1:9100",
        ]),
        Ok(ProverCommand::Prove(Box::new(expected)))
    );
    assert_eq!(parse(&["prove", "--help"]), Ok(ProverCommand::Help));
}

#[test]
fn test_a_prover_s_flags_are_held_to_their_ranges() {
    let listen = ["--workers-listen", "127.0.0.1:9100"];
    let out_of_range = |flag: &str, value: &str, min: u64, max: u64| {
        let args = [&["prove"][..], &listen, &[flag, value]].concat();
        assert_eq!(
            parse(&args),
            Err(ProverCliError::Flag(CliError::OutOfRange {
                flag: flag.to_string(),
                value: value.to_string(),
                min,
                max,
            })),
            "{flag} {value}"
        );
    };
    out_of_range("--range-signatures", "0", 1, 16_384);
    out_of_range("--range-signatures", "16385", 1, 16_384);
    out_of_range("--range-blocks", "0", 1, 1_024);
    out_of_range("--range-blocks", "1025", 1, 1_024);
    out_of_range("--range-depth", "10001", 0, 10_000);
    out_of_range("--reorg-depth", "10001", 0, 10_000);
    out_of_range("--ranges-in-flight", "0", 1, 1_024);
    out_of_range("--ranges-in-flight", "1025", 1, 1_024);

    assert_eq!(
        parse(&["prove", "--workers-listen"]),
        Err(ProverCliError::Flag(CliError::MissingValue {
            flag: "--workers-listen".to_string()
        }))
    );
    assert_eq!(
        parse(&["prove", "--workers-listen", "nowhere"]),
        Err(ProverCliError::Flag(CliError::NotAnAddress {
            flag: "--workers-listen".to_string(),
            value: "nowhere".to_string()
        }))
    );
    assert_eq!(parse(&["prove"]), Err(ProverCliError::MissingWorkersListen));
}

#[test]
fn test_a_prover_does_not_mine_and_needs_the_scheme_the_proofs_cover() {
    let listen = ["--workers-listen", "127.0.0.1:9100"];
    assert_eq!(
        parse(&[&["prove"][..], &listen, &["--producer", "1"]].concat()),
        Err(ProverCliError::ProverMines)
    );
    assert_eq!(
        parse(&[&["prove"][..], &listen, &["--scheme", "slh-dsa-sha2-128s"]].concat()),
        Err(ProverCliError::SchemeNotProven(
            SignatureScheme::SlhDsaSha2_128s
        ))
    );
    // The node's flag for no verifier is not a prover's: its node verifies its listings.
    assert_eq!(
        parse(&[&["prove"][..], &listen, &["--no-proofs"]].concat()),
        Err(ProverCliError::NotForProve("--no-proofs".to_string()))
    );
    // Nor is the one that drops signatures a proof covers: the prover proves from them.
    assert_eq!(
        parse(&[&["prove"][..], &listen, &["--replace-signatures"]].concat()),
        Err(ProverCliError::NotForProve(
            "--replace-signatures".to_string()
        ))
    );
    // A flag the node does not know is the node's parser's to refuse.
    assert!(matches!(
        parse(&[&["prove"][..], &listen, &["--no-such-flag"]].concat()),
        Err(ProverCliError::Flag(_))
    ));
}
