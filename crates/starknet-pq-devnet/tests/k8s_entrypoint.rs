//! The pod entrypoint (`deploy/k8s/entrypoint.sh`) builds command lines the binary accepts:
//! producer <i> produces as number i + 1 and dials the producers before it by name, and a
//! miner, the wallet, an API node, a syncing node and the prover dial all of them. A proving
//! worker dials the prover alone.

use std::path::PathBuf;
use std::process::Command as Process;
use std::time::Duration;

use starknet_pq_devnet::cli::{CliError, Command, parse_args};
use starknet_pq_devnet::devnet_producer::DevnetConfig;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;
use starknet_pq_proof_verifier::ProofFormat;

/// Runs the entrypoint with `env` on top of a network of three producers, asking it to print
/// its command line: the words after the program name, or the error it printed. The program
/// must be `spq-devnet`.
fn entrypoint(env: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let mut words = command_line(env)?.into_iter();
    assert_eq!(words.next().as_deref(), Some("spq-devnet"));
    Ok(words.collect())
}

/// The whole command line the entrypoint prints for `env`, the program included, or the error
/// it printed.
fn command_line(env: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/k8s/entrypoint.sh");
    let output = Process::new("bash")
        .arg(script)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs([
            ("NETWORK", "7"),
            ("DIFFICULTY", "5000"),
            ("SCHEME", "SLH-BLAKE2s-128s"),
            ("PRODUCERS", "3"),
            ("SPQ_PRINT_COMMAND", "1"),
        ])
        .envs(env.iter().copied())
        .output()
        .unwrap();
    if !output.status.success() {
        return Err(String::from_utf8(output.stderr).unwrap());
    }
    let line = String::from_utf8(output.stdout).unwrap();
    Ok(line.split_whitespace().map(str::to_string).collect())
}

/// The text of `name` under `deploy/k8s`.
fn manifest(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/k8s")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

fn parsed(env: &[(&str, &str)]) -> DevnetConfig {
    let words = entrypoint(env).unwrap();
    match parse_args(words.iter().map(Into::into)) {
        Ok(Command::Run(config)) => *config,
        other => panic!("{words:?} parsed as {other:?}"),
    }
}

#[test]
fn a_producer_pod_mines_and_dials_the_producers_before_it() {
    let first = parsed(&[("ROLE", "producer"), ("POD_NAME", "producer-0")]);
    assert_eq!(first.producer_id, Some(1));
    assert!(first.peer_names.is_empty() && first.peers.is_empty());
    assert_eq!(first.listen, "0.0.0.0:9000".parse().unwrap());
    assert_eq!(first.data_dir, Some("/data".into()));
    assert_eq!(first.params.network, NetworkId(7));
    assert_eq!(first.params.difficulty, 5000);
    assert_eq!(first.params.scheme, SignatureScheme::SlhBlake2s128s);
    assert!(first.relay_txs && first.payment_interval.is_none());
    assert_eq!(first.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));

    let third = parsed(&[("ROLE", "producer"), ("POD_NAME", "producer-2")]);
    assert_eq!(third.producer_id, Some(3));
    assert_eq!(
        third.peer_names,
        vec!["producer-0.producers:9000", "producer-1.producers:9000"]
    );
    assert_eq!(third.params, first.params);
}

#[test]
fn the_wallet_pod_dials_every_producer_and_splits_its_accounts() {
    let wallet = parsed(&[("ROLE", "wallet"), ("TXS_PER_BLOCK", "2")]);
    assert_eq!(wallet.producer_id, None);
    assert!(!wallet.relay_txs && wallet.split_accounts);
    // Two payments per block of the default 10 seconds.
    assert_eq!(wallet.payment_interval, Some(Duration::from_secs(5)));
    assert_eq!(
        wallet.peer_names,
        vec![
            "producer-0.producers:9000",
            "producer-1.producers:9000",
            "producer-2.producers:9000"
        ]
    );
    // The names follow the StatefulSet, the Service and the port.
    let renamed = parsed(&[
        ("ROLE", "wallet"),
        ("SPLIT_ACCOUNTS", "false"),
        ("PRODUCER_PREFIX", "bp"),
        ("PEER_DOMAIN", "bps.spq.svc.cluster.local"),
        ("PORT", "9100"),
    ]);
    assert!(!renamed.split_accounts);
    assert_eq!(renamed.peer_names[2], "bp-2.bps.spq.svc.cluster.local:9100");
    assert_eq!(renamed.listen, "0.0.0.0:9100".parse().unwrap());
}

#[test]
fn the_wallet_pod_leaves_the_accounts_above_its_own_to_people() {
    // Unset, it pays between all the funded accounts.
    assert_eq!(parsed(&[("ROLE", "wallet")]).wallet_accounts, None);
    let wallet = parsed(&[
        ("ROLE", "wallet"),
        ("FUNDED_ACCOUNTS", "512"),
        ("WALLET_ACCOUNTS", "500"),
    ]);
    assert_eq!(wallet.wallet_accounts, Some(500));
    assert_eq!(wallet.params.num_funded_accounts, 512);
    // More than the genesis state funds: the binary refuses the command line, so the pod
    // does not start.
    let words = entrypoint(&[
        ("ROLE", "wallet"),
        ("FUNDED_ACCOUNTS", "256"),
        ("WALLET_ACCOUNTS", "500"),
    ])
    .unwrap();
    assert_eq!(
        parse_args(words.iter().map(Into::into)),
        Err(CliError::WalletAccountsAboveFunded {
            wallet_accounts: 500,
            funded_accounts: 256,
        })
    );
    // No other pod reads it.
    for role in [
        &[("ROLE", "api")][..],
        &[("ROLE", "producer"), ("POD_NAME", "producer-0")],
        &[("ROLE", "miner"), ("POD_NAME", "miner-0")],
    ] {
        let mut env = role.to_vec();
        env.push(("WALLET_ACCOUNTS", "500"));
        assert_eq!(parsed(&env).wallet_accounts, None);
    }
}

#[test]
fn an_api_pod_serves_the_api_relays_and_produces_nothing() {
    let api = parsed(&[("ROLE", "api")]);
    assert_eq!(api.api_listen, Some("0.0.0.0:9545".parse().unwrap()));
    // Not a producer, a miner or the wallet: a node that follows the chain and relays the
    // transactions it is sent.
    assert_eq!(api.producer_id, None);
    assert!(!api.miner);
    assert!(api.relay_txs && api.payment_interval.is_none());
    assert_eq!(
        api.peer_names,
        vec![
            "producer-0.producers:9000",
            "producer-1.producers:9000",
            "producer-2.producers:9000"
        ]
    );
    assert_eq!(api.listen, "0.0.0.0:9000".parse().unwrap());
    assert_eq!(api.data_dir, Some("/data".into()));
    assert_eq!(api.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));
    // The same network as the producers it follows.
    let producer = parsed(&[("ROLE", "producer"), ("POD_NAME", "producer-0")]);
    assert_eq!(api.params, producer.params);

    let moved = parsed(&[("ROLE", "api"), ("API_PORT", "8080")]);
    assert_eq!(moved.api_listen, Some("0.0.0.0:8080".parse().unwrap()));
    // No other pod serves the API, whatever the shared configuration says.
    for role in [
        &[("ROLE", "wallet")][..],
        &[("ROLE", "producer"), ("POD_NAME", "producer-0")],
        &[("ROLE", "miner"), ("POD_NAME", "miner-0")],
        &[("ROLE", "sync")],
    ] {
        let mut env = role.to_vec();
        env.push(("API_PORT", "9545"));
        assert_eq!(parsed(&env).api_listen, None);
    }
    for role in ["prover", "prover-worker"] {
        let words = command_line(&[("ROLE", role), ("API_PORT", "9545")]).unwrap();
        assert!(
            !words.iter().any(|word| word == "--api-listen"),
            "{words:?}"
        );
    }
}

#[test]
fn a_miner_pod_has_its_own_seed_and_dials_every_producer() {
    let miner = parsed(&[("ROLE", "miner"), ("POD_NAME", "miner-0")]);
    assert!(miner.miner);
    assert_eq!(miner.producer_id, None);
    assert!(!miner.relay_txs && miner.payment_interval.is_none());
    // The binary's default.
    assert_eq!(miner.job_refresh, Duration::from_secs(5));
    assert_eq!(miner.seed, 2026);
    assert_eq!(
        miner.peer_names,
        vec![
            "producer-0.producers:9000",
            "producer-1.producers:9000",
            "producer-2.producers:9000"
        ]
    );
    assert_eq!(miner.listen, "0.0.0.0:9000".parse().unwrap());
    assert_eq!(miner.data_dir, Some("/data".into()));
    assert_eq!(miner.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));
    // The same network as the producers it seals for.
    let producer = parsed(&[("ROLE", "producer"), ("POD_NAME", "producer-0")]);
    assert_eq!(miner.params, producer.params);

    // A second replica is another miner, with its own draws.
    let third = parsed(&[
        ("ROLE", "miner"),
        ("POD_NAME", "miner-2"),
        ("JOB_REFRESH_SECS", "30"),
    ]);
    assert!(third.miner);
    assert_eq!(third.seed, 2028);
    assert_eq!(third.job_refresh, Duration::from_secs(30));
    assert_eq!(third.peer_names, miner.peer_names);

    // Outside a StatefulSet there is one miner, with the seed of miner-0.
    let unnamed = parsed(&[("ROLE", "miner")]);
    assert!(unnamed.miner);
    assert_eq!(unnamed.seed, 2026);
    let unnumbered = entrypoint(&[("ROLE", "miner"), ("POD_NAME", "miner")]);
    assert!(unnumbered.unwrap_err().contains("does not end in a number"));
}

#[test]
fn every_pod_serves_metrics_unless_the_port_is_zero() {
    let wallet = parsed(&[("ROLE", "wallet")]);
    assert_eq!(wallet.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));
    let moved = parsed(&[("ROLE", "wallet"), ("METRICS_PORT", "9500")]);
    assert_eq!(moved.metrics_listen, Some("0.0.0.0:9500".parse().unwrap()));
    for role in [
        &[("ROLE", "wallet")][..],
        &[("ROLE", "producer"), ("POD_NAME", "producer-1")],
        &[("ROLE", "miner"), ("POD_NAME", "miner-0")],
        &[("ROLE", "api")],
    ] {
        let mut env = role.to_vec();
        env.push(("METRICS_PORT", "0"));
        assert_eq!(parsed(&env).metrics_listen, None);
    }
}

/// The manifests name the metrics port in four places that must agree with the entrypoint's
/// default: the shared configuration, and each pod's container port and scrape annotation.
#[test]
fn the_manifests_agree_on_the_metrics_port() {
    assert!(manifest("config.yaml").contains("\n  METRICS_PORT: \"9464\"\n"));
    for pods in [
        "producers.yaml",
        "miner.yaml",
        "wallet.yaml",
        "api.yaml",
        "prover/prover.yaml",
        "prover/syncer.yaml",
    ] {
        let pods = manifest(pods);
        assert!(pods.contains("            - name: metrics\n              containerPort: 9464\n"));
        assert!(pods.contains("        prometheus.io/port: \"9464\"\n"));
    }
    assert!(manifest("pod-monitoring.yaml").contains("    - port: metrics\n"));
}

/// Each pod with a node (producers, miner, wallet, API node, prover) keeps its chain on a
/// persistent volume and reads it back before it opens its port, so each has the same startup
/// probe: 15 minutes before the kubelet restarts it. A liveness probe alone would restart a pod
/// that is still reading a long chain. The syncer starts from an empty chain, with the same
/// probe.
#[test]
fn every_pod_has_fifteen_minutes_to_open_its_port() {
    let startup_probe = "          startupProbe:\n            tcpSocket:\n              port: p2p\n            periodSeconds: 10\n            failureThreshold: 90\n";
    for pods in [
        "producers.yaml",
        "miner.yaml",
        "wallet.yaml",
        "api.yaml",
        "prover/prover.yaml",
        "prover/syncer.yaml",
    ] {
        let text = manifest(pods);
        assert!(
            text.contains(startup_probe),
            "{pods} lacks the 15-minute startup probe on the p2p port, exactly as the others have it"
        );
        assert!(
            !text.contains("initialDelaySeconds"),
            "{pods} delays a probe where the startup probe should wait"
        );
    }
}

/// The API port is named in the shared configuration, which the entrypoint reads, and in the
/// manifests, which do not read it: the container port, and the load balancer's health check.
/// Each Service sends to the container port by its name.
#[test]
fn the_manifests_agree_on_the_api_port() {
    assert!(manifest("config.yaml").contains("\n  API_PORT: \"9545\"\n"));
    let api = manifest("api.yaml");
    assert!(api.contains("            - name: api\n              containerPort: 9545\n"));
    assert!(api.contains("      port: 9545\n      targetPort: api\n"));
    assert!(api.contains("              path: /health\n              port: api\n"));
    let ingress = manifest("api-ingress.yaml");
    assert!(ingress.contains("    requestPath: /health\n    port: 9545\n"));
    assert!(ingress.contains("      port: 9545\n      targetPort: api\n"));
    // The Ingress redirects HTTP to HTTPS through the FrontendConfig the same file defines.
    assert!(ingress.contains(
        "kind: FrontendConfig\nmetadata:\n  name: api\nspec:\n  redirectToHttps:\n    enabled: true\n"
    ));
    assert!(ingress.contains("    networking.gke.io/v1beta1.FrontendConfig: api\n"));
    // Both Services select the API pods.
    assert!(api.contains("  selector:\n    app: spq-api\n"));
    assert!(ingress.contains("  selector:\n    app: spq-api\n"));
}

/// A manifest that is not in the kustomization is not deployed, and a pod whose label is not
/// in the pod monitoring is not scraped.
#[test]
fn every_kind_of_pod_is_deployed_and_scraped() {
    let kustomization = manifest("kustomization.yaml");
    for (pods, role, app) in [
        ("producers.yaml", "producer", "spq-producer"),
        ("miner.yaml", "miner", "spq-miner"),
        ("wallet.yaml", "wallet", "spq-wallet"),
        ("api.yaml", "api", "spq-api"),
    ] {
        assert!(kustomization.contains(&format!("\n  - {pods}\n")), "{pods}");
        let pods = manifest(pods);
        assert!(pods.contains(&format!(
            "            - name: ROLE\n              value: {role}\n"
        )));
        assert!(pods.contains(&format!("        app: {app}\n")));
    }
    // The prover's, applied on their own.
    let prover_kustomization = manifest("prover/kustomization.yaml");
    for (pods, role, app) in [
        ("prover/prover.yaml", "prover", "spq-prover"),
        ("prover/prover.yaml", "prover-worker", "spq-prover-worker"),
        ("prover/syncer.yaml", "sync", "spq-syncer"),
    ] {
        let file = pods.trim_start_matches("prover/");
        assert!(
            prover_kustomization.contains(&format!("\n  - {file}\n")),
            "{pods}"
        );
        let pods = manifest(pods);
        assert!(pods.contains(&format!(
            "            - name: ROLE\n              value: {role}\n"
        )));
        assert!(pods.contains(&format!("        app: {app}\n")));
    }
    // Every pod with a node is scraped; a proving worker has no node and serves no metrics.
    assert!(manifest("pod-monitoring.yaml").contains(
        "        values: [spq-producer, spq-miner, spq-wallet, spq-api, spq-prover, spq-syncer]\n"
    ));
}

#[test]
fn the_network_s_block_interval_accounts_and_start_difficulty_reach_every_pod() {
    let settings = [
        ("BLOCK_INTERVAL_SECS", "60"),
        ("FUNDED_ACCOUNTS", "300"),
        ("TXS_PER_BLOCK", "141"),
    ];
    let mut producer_env = vec![("ROLE", "producer"), ("POD_NAME", "producer-1")];
    producer_env.extend(settings);
    let mut wallet_env = vec![("ROLE", "wallet")];
    wallet_env.extend(settings);
    let mut miner_env = vec![("ROLE", "miner"), ("POD_NAME", "miner-0")];
    miner_env.extend(settings);
    let (producer, wallet) = (parsed(&producer_env), parsed(&wallet_env));
    // All are of the same network.
    assert_eq!(producer.params, wallet.params);
    assert_eq!(producer.params, parsed(&miner_env).params);
    assert_eq!(producer.params.block_interval_secs, 60);
    assert_eq!(producer.params.num_funded_accounts, 300);
    assert_eq!(producer.params.difficulty, 5000);
    // A pod's difficulty is adjusted: the entrypoint has no way to fix it.
    assert_eq!(producer.params.difficulty_period_blocks, Some(60));
    // 141 payments per block of a minute.
    assert_eq!(wallet.payment_interval, Some(Duration::from_millis(425)));
    assert_eq!(producer.payment_interval, None);

    // What is not set is the binary's default.
    let default = parsed(&[("ROLE", "wallet"), ("DIFFICULTY", "")]);
    assert_eq!(default.params.block_interval_secs, 10);
    assert_eq!(default.params.num_funded_accounts, 256);
    assert_eq!(default.params.difficulty, 90_000_000);
    assert_eq!(default.payment_interval, Some(Duration::from_secs(2)));
}

#[test]
fn a_wallet_configured_in_payments_per_minute_is_refused() {
    let old = entrypoint(&[("ROLE", "wallet"), ("TXS_PER_MINUTE", "30")]);
    assert!(old.unwrap_err().contains("set TXS_PER_BLOCK"));
    // A producer never read it.
    let producer = entrypoint(&[
        ("ROLE", "producer"),
        ("POD_NAME", "producer-0"),
        ("TXS_PER_MINUTE", "30"),
    ]);
    assert!(producer.is_ok());
}

/// `config.yaml` is the environment of every pod: with it the entrypoint starts the network
/// its comments describe.
#[test]
fn the_shipped_configuration_is_a_minute_a_block_and_141_payments_per_block() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/k8s/config.yaml");
    let config = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    // The entries of `data`: two spaces, a name in capitals, a value.
    let entries: Vec<(&str, &str)> = config
        .lines()
        .filter_map(|line| line.strip_prefix("  ")?.split_once(": "))
        .filter(|(name, _)| {
            name.chars()
                .all(|character| character.is_ascii_uppercase() || character == '_')
        })
        .map(|(name, value)| (name, value.trim_matches('"')))
        .collect();
    let names: Vec<&str> = entries.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            "NETWORK",
            "BLOCK_INTERVAL_SECS",
            "DIFFICULTY",
            "FUNDED_ACCOUNTS",
            "SCHEME",
            "PRODUCERS",
            "PORT",
            "STATUS_SECS",
            "METRICS_PORT",
            "TXS_PER_BLOCK",
            "SPLIT_ACCOUNTS",
            "WALLET_ACCOUNTS",
            "API_PORT",
            "PROOFS",
            "REPLACE_SIGNATURES",
            "PROVER_WORKERS_PORT",
        ]
    );
    let mut wallet_env = vec![("ROLE", "wallet")];
    wallet_env.extend(entries.iter().copied());
    let wallet = parsed(&wallet_env);
    assert_eq!(wallet.params.network, NetworkId(1));
    assert_eq!(wallet.params.scheme, SignatureScheme::SlhBlake2s128s);
    assert_eq!(wallet.params.block_interval_secs, 60);
    assert_eq!(wallet.params.difficulty_period_blocks, Some(60));
    assert_eq!(wallet.params.difficulty, 36_000_000);
    assert_eq!(wallet.params.num_funded_accounts, 512);
    // 141 payments per block of a minute, each announced to one producer of the three.
    assert_eq!(wallet.payment_interval, Some(Duration::from_millis(425)));
    assert!(wallet.split_accounts);
    // The last twelve accounts are left to people.
    assert_eq!(wallet.wallet_accounts, Some(500));
    assert_eq!(wallet.api_listen, None);
    assert_eq!(wallet.peer_names.len(), 3);
    assert_eq!(wallet.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));
    // The miner pod takes the same file: the wallet's entries do not disturb it.
    let mut miner_env = vec![("ROLE", "miner"), ("POD_NAME", "miner-0")];
    miner_env.extend(entries.iter().copied());
    let miner = parsed(&miner_env);
    assert_eq!(miner.params, wallet.params);
    assert!(miner.miner);
    assert_eq!(miner.peer_names.len(), 3);
    // So does the API pod, which serves the API where the file says.
    let mut api_env = vec![("ROLE", "api")];
    api_env.extend(entries.iter().copied());
    let api = parsed(&api_env);
    assert_eq!(api.params, wallet.params);
    assert_eq!(api.api_listen, Some("0.0.0.0:9545".parse().unwrap()));
    assert_eq!(api.wallet_accounts, None);
    // Every node verifies proofs of the standard format, and drops the signatures they cover.
    for node in [&wallet, &api] {
        assert_eq!(node.proof_format, Some(ProofFormat::Standard));
        assert!(node.replace_proven_signatures);
    }
    // But producer 0, which keeps them for the miner.
    let mut producer_env = vec![("ROLE", "producer"), ("POD_NAME", "producer-0")];
    producer_env.extend(entries.iter().copied());
    assert!(!parsed(&producer_env).replace_proven_signatures);
    // The prover listens for its workers where the workers dial it.
    let mut prover_env = vec![("ROLE", "prover")];
    prover_env.extend(entries.iter().copied());
    let prover = command_line(&prover_env).unwrap().join(" ");
    assert!(prover.contains("--workers-listen 0.0.0.0:9100"), "{prover}");
    let mut worker_env = vec![("ROLE", "prover-worker")];
    worker_env.extend(entries.iter().copied());
    assert_eq!(
        command_line(&worker_env).unwrap(),
        ["spq-prover", "work", "--prover", "prover-0.provers:9100"]
    );
    assert!(manifest("prover/prover.yaml").contains("    - name: workers\n      port: 9100\n"));
    assert!(
        manifest("prover/prover.yaml")
            .contains("            - name: workers\n              containerPort: 9100\n")
    );
}

#[test]
fn a_pod_outside_the_network_is_refused() {
    let beyond = entrypoint(&[("ROLE", "producer"), ("POD_NAME", "producer-3")]);
    assert!(beyond.unwrap_err().contains("not one of the 3 producers"));
    let unnamed = entrypoint(&[("ROLE", "producer")]);
    assert!(unnamed.unwrap_err().contains("POD_NAME"));
    let other_role = entrypoint(&[("ROLE", "observer")]);
    assert!(other_role.unwrap_err().contains("ROLE must be"));
}

#[test]
fn a_sync_pod_follows_every_producer_and_serves_nothing() {
    let sync = parsed(&[("ROLE", "sync")]);
    assert_eq!(sync.producer_id, None);
    assert!(!sync.miner);
    assert_eq!(sync.api_listen, None);
    assert!(sync.payment_interval.is_none());
    assert_eq!(
        sync.peer_names,
        vec![
            "producer-0.producers:9000",
            "producer-1.producers:9000",
            "producer-2.producers:9000"
        ]
    );
    assert_eq!(sync.data_dir, Some("/data".into()));
    assert_eq!(sync.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));
    let producer = parsed(&[("ROLE", "producer"), ("POD_NAME", "producer-0")]);
    assert_eq!(sync.params, producer.params);
}

/// `PROOFS` is the format every node verifies, the same for all of them; the miner takes none.
#[test]
fn every_node_takes_the_network_s_proof_format() {
    let nodes = [
        &[("ROLE", "producer"), ("POD_NAME", "producer-1")][..],
        &[("ROLE", "wallet")],
        &[("ROLE", "api")],
        &[("ROLE", "sync")],
    ];
    for (proofs, format) in [
        (None, Some(ProofFormat::Standard)),
        (Some("standard"), Some(ProofFormat::Standard)),
        (Some("insecure-test"), Some(ProofFormat::InsecureTest)),
        (Some("none"), None),
    ] {
        for node in nodes {
            let mut env = node.to_vec();
            if let Some(proofs) = proofs {
                env.push(("PROOFS", proofs));
            }
            assert_eq!(parsed(&env).proof_format, format, "{env:?}");
        }
        // The miner's command line takes no proof flag, whatever the setting.
        let mut miner = vec![("ROLE", "miner"), ("POD_NAME", "miner-0")];
        if let Some(proofs) = proofs {
            miner.push(("PROOFS", proofs));
        }
        let words = entrypoint(&miner).unwrap();
        assert!(
            !words
                .iter()
                .any(|word| word == "--insecure-test-proofs" || word == "--no-proofs"),
            "{words:?}"
        );
    }
    let other = entrypoint(&[("ROLE", "api"), ("PROOFS", "fast")]);
    assert!(
        other
            .unwrap_err()
            .contains("PROOFS must be standard, insecure-test or none")
    );
}

/// `REPLACE_SIGNATURES` drops the signatures the proven chain covers on every node that may,
/// but producer 0, which keeps them for the miner. The miner and the prover take no such flag.
#[test]
fn every_node_but_producer_0_replaces_signatures_when_set() {
    for (setting, replaces) in [(None, false), (Some("false"), false), (Some("true"), true)] {
        let with = |env: &[(&'static str, &'static str)]| {
            let mut env = env.to_vec();
            env.extend(setting.map(|setting| ("REPLACE_SIGNATURES", setting)));
            env
        };
        for node in [
            &[("ROLE", "producer"), ("POD_NAME", "producer-1")][..],
            &[("ROLE", "producer"), ("POD_NAME", "producer-2")],
            &[("ROLE", "wallet")],
            &[("ROLE", "api")],
            &[("ROLE", "sync")],
        ] {
            assert_eq!(
                parsed(&with(node)).replace_proven_signatures,
                replaces,
                "{node:?}"
            );
        }
        for node in [
            &[("ROLE", "producer"), ("POD_NAME", "producer-0")][..],
            &[("ROLE", "miner"), ("POD_NAME", "miner-0")],
        ] {
            assert!(!parsed(&with(node)).replace_proven_signatures, "{node:?}");
        }
        let prover = command_line(&with(&[("ROLE", "prover")])).unwrap();
        assert!(
            !prover.iter().any(|word| word == "--replace-signatures"),
            "{prover:?}"
        );
    }
    // With no proofs there is nothing to replace: the setting is left out, and the node
    // starts.
    for node in [
        &[("ROLE", "producer"), ("POD_NAME", "producer-1")][..],
        &[("ROLE", "wallet")],
        &[("ROLE", "api")],
        &[("ROLE", "sync")],
    ] {
        let mut env = node.to_vec();
        env.extend([("PROOFS", "none"), ("REPLACE_SIGNATURES", "true")]);
        let config = parsed(&env);
        assert_eq!(config.proof_format, None, "{env:?}");
        assert!(!config.replace_proven_signatures, "{env:?}");
    }
    let other = entrypoint(&[("ROLE", "api"), ("REPLACE_SIGNATURES", "yes")]);
    assert!(
        other
            .unwrap_err()
            .contains("REPLACE_SIGNATURES must be true or false, got yes")
    );
}

/// The prover runs `spq-prover prove`: its own flags, then those of the devnet node it is,
/// which `spq-devnet run` takes.
#[test]
fn the_prover_pod_proves_with_workers_and_dials_every_producer() {
    let words = command_line(&[("ROLE", "prover")]).unwrap();
    assert_eq!(&words[..2], ["spq-prover", "prove"]);
    let at = words
        .iter()
        .position(|word| word == "--workers-listen")
        .unwrap();
    assert_eq!(words[at + 1], "0.0.0.0:9100");
    // Without its own flags, the rest is a devnet node that follows the chain.
    let mut node_words = vec!["run".to_string()];
    node_words.extend(words[2..at].iter().chain(&words[at + 2..]).cloned());
    let node = match parse_args(node_words.iter().map(Into::into)) {
        Ok(Command::Run(config)) => *config,
        other => panic!("{node_words:?} parsed as {other:?}"),
    };
    assert_eq!(node.producer_id, None);
    assert_eq!(
        node.peer_names,
        vec![
            "producer-0.producers:9000",
            "producer-1.producers:9000",
            "producer-2.producers:9000"
        ]
    );
    assert_eq!(node.data_dir, Some("/data".into()));
    let producer = parsed(&[("ROLE", "producer"), ("POD_NAME", "producer-0")]);
    assert_eq!(node.params, producer.params);

    // The range flags come from the environment, only when set; the format from `PROOFS`.
    let set = command_line(&[
        ("ROLE", "prover"),
        ("PROVER_WORKERS_PORT", "9200"),
        ("RANGE_SIGNATURES", "48"),
        ("RANGE_BLOCKS", "60"),
        ("RANGE_DEPTH", "3"),
        ("RANGES_IN_FLIGHT", "8"),
        ("REORG_DEPTH", "50"),
        ("PROOFS", "insecure-test"),
    ])
    .unwrap()
    .join(" ");
    for flags in [
        "--workers-listen 0.0.0.0:9200",
        "--range-signatures 48",
        "--range-blocks 60",
        "--range-depth 3",
        "--ranges-in-flight 8",
        "--reorg-depth 50",
        "--insecure-test-proofs",
    ] {
        assert!(set.contains(flags), "{flags} in {set}");
    }
    assert!(
        !words
            .iter()
            .any(|word| word.starts_with("--range") || word == "--reorg-depth")
    );
    let none = command_line(&[("ROLE", "prover"), ("PROOFS", "none")]);
    assert!(none.unwrap_err().contains("a prover makes proofs"));
}

#[test]
fn a_proving_worker_pod_dials_the_prover_alone() {
    assert_eq!(
        command_line(&[("ROLE", "prover-worker")]).unwrap(),
        ["spq-prover", "work", "--prover", "prover-0.provers:9100"]
    );
    assert_eq!(
        command_line(&[
            ("ROLE", "prover-worker"),
            ("PROVER_WORKERS_PORT", "9200"),
            ("PROOFS", "insecure-test"),
        ])
        .unwrap(),
        [
            "spq-prover",
            "work",
            "--prover",
            "prover-0.provers:9200",
            "--insecure-test-proofs"
        ]
    );
    let none = command_line(&[("ROLE", "prover-worker"), ("PROOFS", "none")]);
    assert!(none.unwrap_err().contains("a prover-worker makes proofs"));
}
