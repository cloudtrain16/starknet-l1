use super::*;

fn parse(args: &[&str]) -> Result<Command, CliError> {
    parse_args(args.iter().map(OsString::from))
}

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn run_without_flags_is_the_default_relay_node() {
    assert_eq!(
        parse(&["run"]),
        Ok(Command::Run(Box::new(default_config())))
    );
    let config = default_config();
    assert_eq!(config.listen, addr("127.0.0.1:0"));
    assert_eq!(config.producer_id, None);
    assert!(!config.miner);
    assert_eq!(config.params.difficulty, DEFAULT_DIFFICULTY);
    assert_eq!(config.params.network, DEFAULT_NETWORK);
    assert_eq!(config.params.scheme, SignatureScheme::SlhBlake2s128s);
    assert_eq!(config.params.num_funded_accounts, 256);
    assert_eq!(config.params.block_interval_secs, 10);
    // The difficulty is adjusted unless the command line says otherwise.
    assert_eq!(config.params.difficulty_period_blocks, Some(60));
    assert_eq!(config.payment_interval, None);
    assert_eq!(config.run_for, None);
    assert_eq!(config.metrics_listen, None);
    assert!(!config.verbose);
    // A node verifies proofs of the standard format unless told otherwise, and keeps the
    // signatures they cover.
    assert_eq!(config.proof_format, Some(ProofFormat::Standard));
    assert!(!config.replace_proven_signatures);
}

#[test]
fn a_node_takes_another_proof_format_or_none_and_a_miner_has_none() {
    let proof_format = |args: &[&str]| match parse(args) {
        Ok(Command::Run(config)) => config.proof_format,
        other => panic!("a config, got {other:?}"),
    };
    for process in ["run", "wallet"] {
        assert_eq!(proof_format(&[process]), Some(ProofFormat::Standard));
        assert_eq!(
            proof_format(&[process, "--insecure-test-proofs"]),
            Some(ProofFormat::InsecureTest)
        );
        assert_eq!(proof_format(&[process, "--no-proofs"]), None);
    }
    // A miner serves no chain: it has no verifier, and the flags are not its own.
    assert_eq!(proof_format(&["miner"]), None);
    for flag in ["--insecure-test-proofs", "--no-proofs"] {
        assert_eq!(
            parse(&["miner", flag]),
            Err(CliError::UnknownFlag(flag.to_string()))
        );
    }
}

#[test]
fn a_node_with_a_verifier_may_replace_the_signatures_its_proofs_cover() {
    let replaces = |args: &[&str]| match parse(args) {
        Ok(Command::Run(config)) => config.replace_proven_signatures,
        other => panic!("a config, got {other:?}"),
    };
    for process in ["run", "wallet"] {
        assert!(!replaces(&[process]));
        assert!(replaces(&[process, "--replace-signatures"]));
        assert!(replaces(&[
            process,
            "--insecure-test-proofs",
            "--replace-signatures"
        ]));
        // With no verifier there is no proof to replace a signature by, in either order.
        for args in [
            [process, "--replace-signatures", "--no-proofs"],
            [process, "--no-proofs", "--replace-signatures"],
        ] {
            assert_eq!(parse(&args), Err(CliError::ReplaceSignaturesWithoutProofs));
        }
    }
    // A miner has no verifier, and the flag is not its own.
    assert_eq!(
        parse(&["miner", "--replace-signatures"]),
        Err(CliError::UnknownFlag("--replace-signatures".to_string()))
    );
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
        "--scheme",
        "slh-dsa-sha2-128s",
        "--network",
        "42",
        "--status-secs",
        "2",
        "--run-secs",
        "60",
        "--data-dir",
        "/var/lib/spq/producer-3",
        "--metrics-listen",
        "0.0.0.0:9100",
        "--api-listen",
        "127.0.0.1:9545",
        "--funded-accounts",
        "300",
        "--block-interval-secs",
        "60",
        "--fixed-difficulty",
        "--verbose",
        "--insecure-test-proofs",
        "--replace-signatures",
    ]);
    assert_eq!(
        parsed,
        Ok(Command::Run(Box::new(DevnetConfig {
            listen: addr("127.0.0.1:9000"),
            peers: vec![addr("127.0.0.1:9001"), addr("[::1]:9002")],
            peer_names: vec![],
            params: ChainParams {
                network: NetworkId(42),
                difficulty: 1000,
                scheme: SignatureScheme::SlhDsaSha2_128s,
                num_funded_accounts: 300,
                block_interval_secs: 60,
                difficulty_period_blocks: None,
            },
            relay_txs: true,
            producer_id: Some(3),
            miner: false,
            job_refresh: Duration::from_secs(5),
            payment_interval: None,
            split_accounts: false,
            seed: DEFAULT_SEED,
            data_dir: Some("/var/lib/spq/producer-3".into()),
            metrics_listen: Some(addr("0.0.0.0:9100")),
            api_listen: Some(addr("127.0.0.1:9545")),
            wallet_accounts: None,
            status_interval: Duration::from_secs(2),
            run_for: Some(Duration::from_secs(60)),
            verbose: true,
            proof_format: Some(ProofFormat::InsecureTest),
            replace_proven_signatures: true,
        })))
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
        parse(&["wallet", "--txs-per-block", "1025"]),
        Err(CliError::OutOfRange {
            flag: "--txs-per-block".to_string(),
            min: 1,
            max: 1_024,
            value: "1025".to_string(),
        })
    );
    for (accounts, in_range) in [("1", false), ("2", true), ("1024", true), ("1025", false)] {
        let parsed = parse(&["run", "--funded-accounts", accounts]);
        if in_range {
            let Ok(Command::Run(config)) = parsed else {
                panic!("{accounts} accounts are in range");
            };
            assert_eq!(config.params.num_funded_accounts.to_string(), accounts);
        } else {
            assert_eq!(
                parsed,
                Err(CliError::OutOfRange {
                    flag: "--funded-accounts".to_string(),
                    min: 2,
                    max: 1_024,
                    value: accounts.to_string(),
                })
            );
        }
    }
    for out_of_range in ["0", "86401"] {
        assert_eq!(
            parse(&["wallet", "--block-interval-secs", out_of_range]),
            Err(CliError::OutOfRange {
                flag: "--block-interval-secs".to_string(),
                min: 1,
                max: 86_400,
                value: out_of_range.to_string(),
            })
        );
    }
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
    for not_a_peer in [
        "localhost",
        "localhost:",
        ":9000",
        "localhost:0",
        "a b:9000",
        "http://a:9000",
    ] {
        assert_eq!(
            parse(&["run", "--peer", not_a_peer]),
            Err(CliError::NotAnAddress {
                flag: "--peer".to_string(),
                value: not_a_peer.to_string(),
            })
        );
    }
}

#[test]
fn a_peer_is_an_address_or_a_name_to_resolve() {
    let Ok(Command::Run(config)) = parse(&[
        "run",
        "--peer",
        "10.0.0.1:9000",
        "--peer",
        "producer-0.producers:9000",
        "--peer",
        "localhost:9001",
    ]) else {
        panic!("not a run command");
    };
    assert_eq!(config.peers, vec![addr("10.0.0.1:9000")]);
    assert_eq!(
        config.peer_names,
        vec!["producer-0.producers:9000", "localhost:9001"]
    );
}

#[test]
fn only_a_wallet_splits_its_accounts_over_the_producers() {
    let Ok(Command::Run(config)) = parse(&["wallet", "--split-accounts"]) else {
        panic!("not a run command");
    };
    assert!(config.split_accounts);
    let Ok(Command::Run(config)) = parse(&["wallet"]) else {
        panic!("not a run command");
    };
    assert!(!config.split_accounts);
    assert_eq!(
        parse(&["run", "--split-accounts"]),
        Err(CliError::UnknownFlag("--split-accounts".to_string()))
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
        "`--peer` needs an ip:port or host:port address, got `x`"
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
    // The least time between two payments, as a rate.
    let max_txs_per_minute = 60_000 / MIN_PAYMENT_INTERVAL.as_millis();
    assert_eq!(max_txs_per_minute, 6_000);
    assert!(USAGE.contains(&format!("at most {max_txs_per_minute} a minute")));
    assert!(USAGE.contains(&format!("2 to {MAX_FUNDED_ACCOUNTS}")));
    assert!(USAGE.contains(&format!("1 to {MAX_FUNDED_ACCOUNTS} (default")));
    assert!(USAGE.contains(&format!("(default {DEFAULT_NUM_FUNDED_ACCOUNTS})")));
    assert!(USAGE.contains(&format!("(default {DEFAULT_BLOCK_INTERVAL_SECS})")));
    assert!(USAGE.contains(&format!("Every {DIFFICULTY_PERIOD_BLOCKS} blocks")));
    assert!(USAGE.contains(&format!("(default {DEFAULT_WALLET_TXS_PER_BLOCK})")));
}

#[test]
fn the_scheme_is_named_as_the_ledger_names_it() {
    for scheme in SignatureScheme::ALL {
        let Ok(Command::Run(config)) = parse(&["run", "--scheme", scheme.name()]) else {
            panic!("{scheme} is a scheme");
        };
        assert_eq!(config.params.scheme, scheme);
        assert!(USAGE.contains(scheme.name()));
    }
    let error = parse(&["run", "--scheme", "rsa"]).unwrap_err();
    assert_eq!(error, CliError::UnknownScheme("rsa".to_string()));
    assert!(error.to_string().contains("rsa"));
}

#[test]
fn wallet_is_a_node_without_a_pool_that_sends_payments() {
    let Ok(Command::Run(config)) = parse(&["wallet", "--peer", "127.0.0.1:9000"]) else {
        panic!("wallet parses");
    };
    assert!(!config.relay_txs);
    assert_eq!(config.producer_id, None);
    // 5 payments per block of 10 seconds: one every 2 seconds.
    assert_eq!(config.payment_interval, Some(Duration::from_secs(2)));
    assert_eq!(config.seed, DEFAULT_SEED);
    assert_eq!(config.peers, vec![addr("127.0.0.1:9000")]);

    let Ok(Command::Run(config)) = parse(&["wallet", "--txs-per-block", "20", "--seed", "7"])
    else {
        panic!("wallet flags parse");
    };
    // 20 payments per block of 10 seconds.
    assert_eq!(config.payment_interval, Some(Duration::from_millis(500)));
    assert_eq!(config.seed, 7);

    // A wallet does not mine, and a producer sends no payments.
    assert_eq!(
        parse(&["wallet", "--producer", "1"]),
        Err(CliError::UnknownFlag("--producer".to_string()))
    );
    assert_eq!(
        parse(&["run", "--txs-per-block", "30"]),
        Err(CliError::UnknownFlag("--txs-per-block".to_string()))
    );
    assert_eq!(
        parse(&["run", "--seed", "7"]),
        Err(CliError::UnknownFlag("--seed".to_string()))
    );
    assert!(matches!(
        parse(&["wallet", "--txs-per-block", "0"]),
        Err(CliError::OutOfRange { .. })
    ));
}

#[test]
fn miner_is_a_node_without_a_pool_that_seals() {
    let Ok(Command::Run(config)) = parse(&["miner", "--peer", "127.0.0.1:9000"]) else {
        panic!("not a miner");
    };
    assert!(!config.relay_txs);
    assert_eq!(config.producer_id, None);
    assert_eq!(config.payment_interval, None);
    assert!(config.miner);
    assert_eq!(config.job_refresh, Duration::from_secs(5));
    assert_eq!(config.seed, DEFAULT_SEED);
    assert_eq!(config.peers, vec![addr("127.0.0.1:9000")]);

    let Ok(Command::Run(config)) = parse(&["miner", "--job-refresh-secs", "30", "--seed", "7"])
    else {
        panic!("not a miner");
    };
    assert!(config.miner);
    assert_eq!(config.job_refresh, Duration::from_secs(30));
    assert_eq!(config.seed, 7);
}

#[test]
fn the_miner_flags_are_a_miners_and_the_other_roles_flags_are_not() {
    for command in ["run", "wallet"] {
        assert_eq!(
            parse(&[command, "--job-refresh-secs", "1"]),
            Err(CliError::UnknownFlag("--job-refresh-secs".to_string())),
            "{command}"
        );
    }
    for flag in ["--producer", "--txs-per-block"] {
        assert_eq!(
            parse(&["miner", flag, "1"]),
            Err(CliError::UnknownFlag(flag.to_string())),
            "miner {flag}"
        );
    }
    assert_eq!(
        parse(&["miner", "--split-accounts"]),
        Err(CliError::UnknownFlag("--split-accounts".to_string()))
    );
    // A miner has no number: its seals name nobody.
    assert_eq!(
        parse(&["miner", "--miner", "1"]),
        Err(CliError::UnknownFlag("--miner".to_string()))
    );
    for out_of_range in ["0", "3601"] {
        assert_eq!(
            parse(&["miner", "--job-refresh-secs", out_of_range]),
            Err(CliError::OutOfRange {
                flag: "--job-refresh-secs".to_string(),
                min: 1,
                max: 3_600,
                value: out_of_range.to_string(),
            })
        );
    }
}

#[test]
fn the_metrics_address_is_an_ip_and_a_port_for_a_producer_or_a_wallet() {
    for command in ["run", "wallet"] {
        let Ok(Command::Run(config)) = parse(&[command, "--metrics-listen", "[::]:9100"]) else {
            panic!("{command} takes --metrics-listen");
        };
        assert_eq!(config.metrics_listen, Some(addr("[::]:9100")));
    }
    // A name is for peers only: the process binds this address itself.
    assert_eq!(
        parse(&["run", "--metrics-listen", "localhost:9100"]),
        Err(CliError::NotAnAddress {
            flag: "--metrics-listen".to_string(),
            value: "localhost:9100".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--metrics-listen"]),
        Err(CliError::MissingValue {
            flag: "--metrics-listen".to_string(),
        })
    );
}

#[test]
fn the_wallet_spreads_its_payments_per_block_over_the_block_interval() {
    // Whichever of the two flags comes first.
    for args in [
        [
            "wallet",
            "--txs-per-block",
            "141",
            "--block-interval-secs",
            "60",
        ],
        [
            "wallet",
            "--block-interval-secs",
            "60",
            "--txs-per-block",
            "141",
        ],
    ] {
        let Ok(Command::Run(config)) = parse(&args) else {
            panic!("{args:?} parses");
        };
        // A minute over 141 payments, to the millisecond below.
        assert_eq!(config.payment_interval, Some(Duration::from_millis(425)));
        assert_eq!(config.params.block_interval_secs, 60);
    }
    // A producer sends no payments, whatever its block interval.
    let Ok(Command::Run(config)) = parse(&["run", "--block-interval-secs", "60"]) else {
        panic!("run parses");
    };
    assert_eq!(config.payment_interval, None);

    assert_eq!(payment_interval(5, 10), Duration::from_secs(2));
    assert_eq!(payment_interval(141, 60), Duration::from_millis(425));
    assert_eq!(payment_interval(283, 180), Duration::from_millis(636));
    // One payment per block, however long the block interval: not one a minute.
    assert_eq!(payment_interval(1, 600), Duration::from_secs(600));
    assert_eq!(payment_interval(5, 3_600), Duration::from_secs(720));
    assert_eq!(payment_interval(1, 86_400), Duration::from_secs(86_400));
    // And no faster than the wallet sends.
    assert_eq!(payment_interval(1_024, 1), MIN_PAYMENT_INTERVAL);
    assert_eq!(payment_interval(100, 1), MIN_PAYMENT_INTERVAL);
    assert_eq!(payment_interval(99, 1), Duration::from_millis(10));
    assert_eq!(payment_interval(50, 1), Duration::from_millis(20));
    assert_eq!(payment_interval(u64::MAX, 1), MIN_PAYMENT_INTERVAL);
}

#[test]
fn the_difficulty_is_fixed_only_when_asked() {
    for command in ["run", "wallet"] {
        let Ok(Command::Run(adjusted)) = parse(&[command]) else {
            panic!("{command} parses");
        };
        assert_eq!(
            adjusted.params.difficulty_period_blocks,
            Some(DIFFICULTY_PERIOD_BLOCKS)
        );
        let Ok(Command::Run(fixed)) = parse(&[command, "--fixed-difficulty"]) else {
            panic!("{command} --fixed-difficulty parses");
        };
        assert_eq!(fixed.params.difficulty_period_blocks, None);
    }
    // It takes no value.
    assert_eq!(
        parse(&["run", "--fixed-difficulty", "yes"]),
        Err(CliError::UnknownFlag("yes".to_string()))
    );
}

#[test]
fn there_is_no_api_unless_an_address_is_given_and_every_process_takes_one() {
    for command in ["run", "wallet", "miner"] {
        let Ok(Command::Run(config)) = parse(&[command]) else {
            panic!("{command} parses");
        };
        assert_eq!(config.api_listen, None);
        let Ok(Command::Run(config)) = parse(&[command, "--api-listen", "127.0.0.1:9545"]) else {
            panic!("{command} takes --api-listen");
        };
        assert_eq!(config.api_listen, Some(addr("127.0.0.1:9545")));
    }
    // A name is for peers only: the process binds this address itself.
    assert_eq!(
        parse(&["run", "--api-listen", "localhost:9545"]),
        Err(CliError::NotAnAddress {
            flag: "--api-listen".to_string(),
            value: "localhost:9545".to_string(),
        })
    );
    assert_eq!(
        parse(&["run", "--api-listen"]),
        Err(CliError::MissingValue {
            flag: "--api-listen".to_string(),
        })
    );
}

#[test]
fn a_wallet_pays_between_all_funded_accounts_unless_told_how_many() {
    let Ok(Command::Run(config)) = parse(&["wallet"]) else {
        panic!("wallet parses");
    };
    assert_eq!(config.wallet_accounts, None);
    let Ok(Command::Run(config)) = parse(&["wallet", "--wallet-accounts", "200"]) else {
        panic!("wallet takes --wallet-accounts");
    };
    assert_eq!(config.wallet_accounts, Some(200));
    // All of them, said outright, and the fewest that can pay each other.
    for (funded, wallet_accounts) in [("512", "512"), ("512", "2"), ("2", "2")] {
        let Ok(Command::Run(config)) = parse(&[
            "wallet",
            "--funded-accounts",
            funded,
            "--wallet-accounts",
            wallet_accounts,
        ]) else {
            panic!("{wallet_accounts} of {funded} parses");
        };
        assert_eq!(config.wallet_accounts, wallet_accounts.parse().ok());
    }
    // Only a wallet has accounts to pay from.
    for command in ["run", "miner"] {
        assert_eq!(
            parse(&[command, "--wallet-accounts", "4"]),
            Err(CliError::UnknownFlag("--wallet-accounts".to_string()))
        );
    }
}

#[test]
fn a_wallet_cannot_pay_from_fewer_than_two_accounts_or_more_than_are_funded() {
    for out_of_range in ["0", "1", "1025"] {
        assert_eq!(
            parse(&["wallet", "--wallet-accounts", out_of_range]),
            Err(CliError::OutOfRange {
                flag: "--wallet-accounts".to_string(),
                min: 2,
                max: 1_024,
                value: out_of_range.to_string(),
            })
        );
    }
    // Above the default number of funded accounts.
    assert_eq!(
        parse(&["wallet", "--wallet-accounts", "257"]),
        Err(CliError::WalletAccountsAboveFunded {
            wallet_accounts: 257,
            funded_accounts: 256,
        })
    );
    // Above the number given, whichever flag comes first.
    for flags in [
        ["--wallet-accounts", "9", "--funded-accounts", "8"],
        ["--funded-accounts", "8", "--wallet-accounts", "9"],
    ] {
        let mut args = vec!["wallet"];
        args.extend(flags);
        assert_eq!(
            parse(&args),
            Err(CliError::WalletAccountsAboveFunded {
                wallet_accounts: 9,
                funded_accounts: 8,
            })
        );
    }
    assert_eq!(
        CliError::WalletAccountsAboveFunded {
            wallet_accounts: 9,
            funded_accounts: 8,
        }
        .to_string(),
        "`--wallet-accounts` is 9, above the 8 accounts the network funds"
    );
}

#[test]
fn usage_names_the_api_and_the_wallet_account_flags() {
    assert!(USAGE.contains("--api-listen ADDR"));
    assert!(USAGE.contains("--wallet-accounts N"));
}
