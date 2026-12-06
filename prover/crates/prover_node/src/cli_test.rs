use std::ffi::OsString;

use crate::cli::{ProverCliError, ProverCommand, parse_args};
use crate::worker_process::{DEFAULT_REDIAL_INTERVAL, WorkerConfig};
use starknet_pq_proof_verifier::ProofFormat;

fn parse(args: &[&str]) -> Result<ProverCommand, ProverCliError> {
    parse_args(args.iter().map(OsString::from))
}

#[test]
fn test_commands_and_help() {
    assert_eq!(parse(&[]), Err(ProverCliError::MissingCommand));
    // A prover's node and a node that syncs with proofs are no longer commands.
    for command in ["run", "prove", "sync"] {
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
        Err(ProverCliError::MissingValue {
            flag: "--prover".to_string()
        })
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
        Err(ProverCliError::NotUnicode {
            lossy: "f\u{fffd}".to_string()
        })
    );
}
