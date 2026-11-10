use super::*;

fn parse(args: &[&str]) -> Result<Command, CliError> {
    parse_args(args.iter().map(OsString::from))
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn run_without_flags_is_the_default_relay_node() {
    assert_eq!(parse(&["run"]), Ok(Command::Run(default_config())));
    let config = default_config();
    assert_eq!(config.listen, addr("127.0.0.1:0"));
    assert_eq!(config.producer_id, None);
    assert_eq!(config.params.difficulty, DEFAULT_DIFFICULTY);
    assert_eq!(config.params.network, DEFAULT_NETWORK);
    assert_eq!(config.batches_per_minute, 0);
    assert_eq!(config.run_for, None);
    assert!(!config.verbose);
}

#[test]
fn every_flag_applies() {
    let parsed = parse(&[
        "run",
        "--listen",
        "127.0.0.1:9000",
        "--peer",
        "127.0.0.1:9001",
        "--peer",
        "[::1]:9002",
        "--producer",
        "3",
        "--difficulty",
        "1000",
        "--inject-batches",
        "30",
        "--network",
        "42",
        "--seed",
        "7",
        "--status-secs",
        "2",
        "--run-secs",
        "60",
        "--verbose",
    ]);
    assert_eq!(
        parsed,
        Ok(Command::Run(DevnetConfig {
            listen: addr("127.0.0.1:9000"),
            peers: vec![addr("127.0.0.1:9001"), addr("[::1]:9002")],
            params: ChainParams {
                network: NetworkId(42),
                difficulty: 1000,
            },
            producer_id: Some(3),
            batches_per_minute: 30,
            seed: 7,
            status_interval: Duration::from_secs(2),
            run_for: Some(Duration::from_secs(60)),
            verbose: true,
        }))
    );
}

#[test]
fn help_wins_anywhere() {
    assert_eq!(parse(&["help"]), Ok(Command::Help));
    assert_eq!(parse(&["--help"]), Ok(Command::Help));
    assert_eq!(parse(&["-h"]), Ok(Command::Help));
    assert_eq!(
        parse(&["run", "--producer", "1", "--help"]),
        Ok(Command::Help)
    );
}

#[test]
fn run_secs_zero_means_until_interrupted() {
    let Ok(Command::Run(config)) = parse(&["run", "--run-secs", "0"]) else {
        panic!("not a run");
    };
    assert_eq!(config.run_for, None);
}

#[test]
fn missing_unknown_and_valueless_arguments_are_rejected() {
    assert_eq!(parse(&[]), Err(CliError::MissingCommand));
    assert_eq!(
        parse(&["mine"]),
        Err(CliError::UnknownCommand("mine".to_string()))
    );
    assert_eq!(
        parse(&["run", "--port", "9000"]),
        Err(CliError::UnknownFlag("--port".to_string()))
    );
    assert_eq!(
        parse(&["run", "--peer"]),
        Err(CliError::MissingValue {
            flag: "--peer".to_string()
        })
    );
    assert_eq!(
        parse(&["run", "--producer", "1", "extra"]),
        Err(CliError::UnknownFlag("extra".to_string()))
    );
}

#[test]
fn numbers_are_checked_for_shape_and_range() {
    assert_eq!(
        parse(&["run", "--producer", "0"]),
        Err(CliError::OutOfRange {
            flag: "--producer".to_string(),
            min: 1,
            max: u64::MAX,
            value: "0".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--difficulty", "many"]),
        Err(CliError::NotAWholeNumber {
            flag: "--difficulty".to_string(),
            value: "many".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--difficulty", "99999999999999999999999"]),
        Err(CliError::OutOfRange {
            flag: "--difficulty".to_string(),
            min: 1,
            max: u64::MAX,
            value: "99999999999999999999999".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--inject-batches", "6001"]),
        Err(CliError::OutOfRange {
            flag: "--inject-batches".to_string(),
            min: 0,
            max: MAX_BATCHES_PER_MINUTE,
            value: "6001".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--status-secs", "0"]),
        Err(CliError::OutOfRange {
            flag: "--status-secs".to_string(),
            min: 1,
            max: MAX_STATUS_SECS,
            value: "0".to_string(),
        })
    );
}

#[test]
fn addresses_need_a_port() {
    assert_eq!(
        parse(&["run", "--listen", "127.0.0.1"]),
        Err(CliError::NotAnAddress {
            flag: "--listen".to_string(),
            value: "127.0.0.1".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--peer", "localhost:9000"]),
        Err(CliError::NotAnAddress {
            flag: "--peer".to_string(),
            value: "localhost:9000".to_string(),
        })
    );
}

#[test]
fn non_unicode_arguments_are_rejected() {
    use std::os::unix::ffi::OsStringExt;

    let bad = OsString::from_vec(vec![b'r', b'u', b'n', 0xff]);
    assert_eq!(
        parse_args([bad]),
        Err(CliError::NotUnicode {
            lossy: "run\u{fffd}".to_string()
        })
    );
}

#[test]
fn errors_display_their_cause() {
    assert_eq!(
        CliError::NotAnAddress {
            flag: "--peer".to_string(),
            value: "x".to_string(),
        }
        .to_string(),
        "`--peer` needs an ip:port address, got `x`"
    );
    assert_eq!(
        CliError::OutOfRange {
            flag: "--producer".to_string(),
            min: 1,
            max: 9,
            value: "0".to_string(),
        }
        .to_string(),
        "`--producer` must be between 1 and 9, got 0"
    );
}

#[test]
fn usage_names_the_default_difficulty() {
    assert!(USAGE.contains(&format!("(default {DEFAULT_DIFFICULTY})")));
    assert!(USAGE.contains(&format!("up to {MAX_BATCHES_PER_MINUTE}")));
}
