use std::ffi::OsString;

use circuit_proofs::MAX_PROVABLE_OUTPUT_BYTES;
use ledger_core::SignatureScheme;
use ledger_core::output::MAX_BATCH_TXS;

use crate::cli::{CliError, Command, USAGE, parse_args};
use crate::demo::{DemoConfig, MAX_DEMO_TXS};

#[test]
fn test_demo_alone_uses_the_defaults() {
    assert_eq!(
        parse_args(args(&["demo"])),
        Ok(Command::Demo(DemoConfig {
            num_txs: 4,
            max_batch_txs: 2,
            seed: 2026,
            scheme: SignatureScheme::MlDsa44,
        }))
    );
}

#[test]
fn test_every_flag_sets_its_field() {
    assert_eq!(
        parse_args(args(&[
            "demo",
            "--seed",
            "7",
            "--txs",
            "3",
            "--batch-size",
            "2"
        ])),
        Ok(Command::Demo(DemoConfig {
            num_txs: 3,
            max_batch_txs: 2,
            seed: 7,
            scheme: SignatureScheme::MlDsa44,
        }))
    );
}

#[test]
fn test_counts_at_their_bounds_are_accepted() {
    assert_eq!(
        parse_args(args(&["demo", "--txs", "10000", "--batch-size", "4096"])),
        Ok(Command::Demo(DemoConfig {
            num_txs: MAX_DEMO_TXS,
            max_batch_txs: MAX_BATCH_TXS,
            seed: 2026,
            scheme: SignatureScheme::MlDsa44,
        }))
    );
}

#[test]
fn test_help_is_recognized_as_a_command_and_as_a_flag() {
    for line in [
        &["--help"][..],
        &["help"],
        &["-h"],
        &["demo", "--txs", "3", "--help"],
    ] {
        assert_eq!(parse_args(args(line)), Ok(Command::Help), "{line:?}");
    }
}

#[test]
fn test_bad_command_lines_name_the_problem() {
    let out_of_range = |flag: &str, max: usize, value: &str| CliError::OutOfRange {
        flag: flag.to_string(),
        min: 1,
        max: u64::try_from(max).expect("the caps fit in a u64"),
        value: value.to_string(),
    };
    let cases: [(&[&str], CliError, &str); 12] = [
        (&[], CliError::MissingCommand, "missing command"),
        (
            &["prove"],
            CliError::UnknownCommand("prove".to_string()),
            "unknown command `prove`",
        ),
        (
            &["demo", "--txs"],
            CliError::MissingValue {
                flag: "--txs".to_string(),
            },
            "`--txs` needs a value",
        ),
        (
            &["demo", "--txs", "many"],
            CliError::NotAWholeNumber {
                flag: "--txs".to_string(),
                value: "many".to_string(),
            },
            "`--txs` needs a whole number, got `many`",
        ),
        (
            &["demo", "--txs", "0"],
            out_of_range("--txs", MAX_DEMO_TXS, "0"),
            "`--txs` must be between 1 and 10000, got 0",
        ),
        (
            &["demo", "--txs", "10001"],
            out_of_range("--txs", MAX_DEMO_TXS, "10001"),
            "`--txs` must be between 1 and 10000, got 10001",
        ),
        (
            &["demo", "--batch-size", "0"],
            out_of_range("--batch-size", MAX_BATCH_TXS, "0"),
            "`--batch-size` must be between 1 and 4096, got 0",
        ),
        (
            &["demo", "--batch-size", "4097"],
            out_of_range("--batch-size", MAX_BATCH_TXS, "4097"),
            "`--batch-size` must be between 1 and 4096, got 4097",
        ),
        (
            &["demo", "--fast", "1"],
            CliError::UnknownFlag("--fast".to_string()),
            "unknown flag `--fast`",
        ),
        (
            &["demo", "--fast"],
            CliError::UnknownFlag("--fast".to_string()),
            "unknown flag `--fast`",
        ),
        (
            &["demo", "--txs", "3", "extra"],
            CliError::UnknownFlag("extra".to_string()),
            "unknown flag `extra`",
        ),
        (
            &["demo", "--seed", "-1"],
            CliError::NotAWholeNumber {
                flag: "--seed".to_string(),
                value: "-1".to_string(),
            },
            "`--seed` needs a whole number, got `-1`",
        ),
    ];
    for (line, error, message) in cases {
        assert_eq!(parse_args(args(line)), Err(error.clone()), "{line:?}");
        assert_eq!(error.to_string(), message, "{line:?}");
    }
}

#[test]
fn test_numbers_too_large_for_a_u64_are_out_of_range() {
    let cases = [
        (
            "--txs",
            "18446744073709551616",
            1,
            10_000,
            "`--txs` must be between 1 and 10000, got 18446744073709551616",
        ),
        (
            "--batch-size",
            "99999999999999999999",
            1,
            4096,
            "`--batch-size` must be between 1 and 4096, got 99999999999999999999",
        ),
        (
            "--seed",
            "18446744073709551616",
            0,
            u64::MAX,
            "`--seed` must be between 0 and 18446744073709551615, got 18446744073709551616",
        ),
    ];
    for (flag, value, min, max, message) in cases {
        let error = CliError::OutOfRange {
            flag: flag.to_string(),
            min,
            max,
            value: value.to_string(),
        };
        assert_eq!(parse_args(args(&["demo", flag, value])), Err(error.clone()));
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn test_largest_seed_is_accepted() {
    assert_eq!(
        parse_args(args(&["demo", "--seed", "18446744073709551615"])),
        Ok(Command::Demo(DemoConfig {
            seed: u64::MAX,
            ..DemoConfig::default()
        }))
    );
}

#[cfg(unix)]
#[test]
fn test_argument_that_is_not_utf8_is_a_usage_error() {
    use std::os::unix::ffi::OsStringExt;

    let line = vec![
        OsString::from("demo"),
        OsString::from("--txs"),
        OsString::from_vec(vec![b'1', 0xff]),
    ];
    let error = parse_args(line).expect_err("0xff is not UTF-8");
    assert_eq!(
        error,
        CliError::NotUnicode {
            lossy: "1\u{fffd}".to_string()
        }
    );
    assert_eq!(error.to_string(), "argument `1\u{fffd}` is not UTF-8");
}

#[test]
fn test_usage_states_the_bounds_the_parser_enforces() {
    let defaults = DemoConfig::default();
    assert!(USAGE.contains(&format!(
        "1 to {MAX_DEMO_TXS} (default {})",
        defaults.num_txs
    )));
    assert!(USAGE.contains(&format!(
        "1 to {MAX_BATCH_TXS} (default {})",
        defaults.max_batch_txs
    )));
    assert!(USAGE.contains(&format!("(default {})", defaults.seed)));
    assert_eq!(MAX_PROVABLE_OUTPUT_BYTES, 256 * 1024);
    assert!(USAGE.contains("passes 256 KiB"));
    assert_eq!(MAX_BATCH_TXS, 4096);
}

fn args(line: &[&str]) -> Vec<OsString> {
    line.iter().map(OsString::from).collect()
}

#[test]
fn test_scheme_flag_selects_a_scheme_by_its_name_in_any_case() {
    for (value, scheme) in [
        ("ml-dsa-44", SignatureScheme::MlDsa44),
        ("slh-dsa-sha2-128s", SignatureScheme::SlhDsaSha2_128s),
        ("SLH-DSA-SHA2-128s", SignatureScheme::SlhDsaSha2_128s),
    ] {
        assert_eq!(
            parse_args(args(&["demo", "--scheme", value])),
            Ok(Command::Demo(DemoConfig {
                scheme,
                ..DemoConfig::default()
            })),
            "{value}"
        );
    }
}

#[test]
fn test_unknown_scheme_is_a_usage_error() {
    let error = parse_args(args(&["demo", "--scheme", "rsa"])).expect_err("no such scheme");
    assert_eq!(
        error,
        CliError::UnknownScheme {
            value: "rsa".to_string()
        }
    );
    assert_eq!(
        error.to_string(),
        "`--scheme` must be ml-dsa-44 or slh-dsa-sha2-128s, got `rsa`"
    );
    assert_eq!(
        parse_args(args(&["demo", "--scheme"])),
        Err(CliError::MissingValue {
            flag: "--scheme".to_string()
        })
    );
}

#[test]
fn test_usage_and_errors_name_every_scheme() {
    let error = CliError::UnknownScheme {
        value: String::new(),
    }
    .to_string();
    for scheme in SignatureScheme::ALL {
        let name = scheme.name().to_ascii_lowercase();
        assert!(USAGE.contains(&name), "{name}");
        assert!(error.contains(&name), "{name}");
    }
    assert_eq!(DemoConfig::default().scheme, SignatureScheme::MlDsa44);
    assert!(USAGE.contains("ml-dsa-44 (default)"));
}
