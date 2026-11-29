//! The pod entrypoint (`deploy/k8s/entrypoint.sh`) builds `spq-prover` command lines the binary
//! accepts: the prover dials every producer by name and takes the network's range settings and
//! proof format; a syncing node dials the prover alone; a proving worker dials the prover's
//! port for workers. The prover's manifests agree with the entrypoint and the shared
//! configuration.

use std::path::PathBuf;
use std::process::Command as Process;

use prover_node::cli::{Mode, ProverCommand, ProverConfig, WorkersConfig, parse_args};
use prover_node::proof_format::ProofFormat;
use prover_node::range_policy::RangePolicy;
use prover_node::worker_process::WorkerConfig;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;

fn deploy_file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../deploy/k8s")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Runs the entrypoint with `env` on top of a network of three producers, asking it to print
/// its command line: the binary and the words after it, or the error it printed.
fn entrypoint(env: &[(&str, &str)]) -> Result<(String, Vec<String>), String> {
    let script =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../deploy/k8s/entrypoint.sh");
    let output = Process::new("bash")
        .arg(script)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs([
            ("NETWORK", "7"),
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
    let mut words = line.split_whitespace().map(str::to_string);
    let binary = words.next().expect("a command line");
    Ok((binary, words.collect()))
}

fn parsed(env: &[(&str, &str)]) -> ProverConfig {
    let (binary, words) = entrypoint(env).unwrap();
    assert_eq!(binary, "spq-prover");
    match parse_args(words.iter().map(Into::into)) {
        Ok(ProverCommand::Run(config)) => *config,
        other => panic!("{words:?} parsed as {other:?}"),
    }
}

#[test]
fn the_prover_pod_proves_with_the_network_s_settings_and_dials_every_producer() {
    let prover = parsed(&[
        ("ROLE", "prover"),
        ("RANGE_TXS", "96"),
        ("RANGE_BLOCKS", "60"),
        ("PROOF_DEPTH", "6"),
        ("CHAIN_PROOF_DEPTH", "40"),
        ("INSECURE_TEST_PROOFS", "false"),
    ]);
    assert_eq!(prover.chain_proof_depth, 40);
    assert_eq!(prover.mode, Mode::Prove);
    assert_eq!(prover.format, ProofFormat::Standard);
    assert_eq!(
        prover.policy,
        RangePolicy {
            max_txs: 96,
            max_blocks: 60,
            depth: 6,
        }
    );
    assert_eq!(
        prover.devnet.peer_names,
        vec![
            "producer-0.producers:9000",
            "producer-1.producers:9000",
            "producer-2.producers:9000"
        ]
    );
    assert_eq!(prover.devnet.params.network, NetworkId(7));
    assert_eq!(prover.devnet.params.scheme, SignatureScheme::SlhBlake2s128s);
    assert_eq!(prover.devnet.producer_id, None);
    assert!(!prover.devnet.relay_txs);
    assert_eq!(prover.devnet.data_dir, Some("/data".into()));
    assert_eq!(
        prover.devnet.metrics_listen,
        Some("0.0.0.0:9464".parse().unwrap())
    );

    // Unset, the range settings are the binary's; the test format is asked for by name.
    let defaults = parsed(&[("ROLE", "prover"), ("INSECURE_TEST_PROOFS", "true")]);
    assert_eq!(defaults.policy, RangePolicy::DEFAULT);
    assert_eq!(defaults.chain_proof_depth, 100);
    assert_eq!(defaults.format, ProofFormat::InsecureTest);
}

#[test]
fn a_syncing_pod_dials_the_prover_alone() {
    let syncer = parsed(&[("ROLE", "sync"), ("INSECURE_TEST_PROOFS", "true")]);
    assert_eq!(syncer.mode, Mode::Sync);
    assert_eq!(syncer.format, ProofFormat::InsecureTest);
    assert_eq!(syncer.devnet.peer_names, vec!["prover-0.provers:9000"]);
    assert_eq!(syncer.devnet.producer_id, None);
    let renamed = parsed(&[
        ("ROLE", "sync"),
        ("PROVER_PREFIX", "pv"),
        ("PROVER_DOMAIN", "pvs.spq.svc.cluster.local"),
        ("PORT", "9100"),
    ]);
    assert_eq!(
        renamed.devnet.peer_names,
        vec!["pv-0.pvs.spq.svc.cluster.local:9100"]
    );
    assert_eq!(renamed.format, ProofFormat::Standard);
}

#[test]
fn a_proof_format_that_is_not_true_or_false_is_refused() {
    for role in ["prover", "sync"] {
        let error = entrypoint(&[("ROLE", role), ("INSECURE_TEST_PROOFS", "yes")]).unwrap_err();
        assert!(
            error.contains("INSECURE_TEST_PROOFS must be true or false, got yes"),
            "{error}"
        );
    }
}

#[test]
fn a_prover_with_a_port_for_workers_listens_there_and_a_worker_pod_dials_it() {
    // Without the port, or with 0, the prover proves in its own pod.
    assert_eq!(parsed(&[("ROLE", "prover")]).workers, None);
    assert_eq!(
        parsed(&[("ROLE", "prover"), ("PROVER_WORKERS_PORT", "0")]).workers,
        None
    );
    let prover = parsed(&[("ROLE", "prover"), ("PROVER_WORKERS_PORT", "9100")]);
    assert_eq!(
        prover.workers,
        Some(WorkersConfig {
            listen: "0.0.0.0:9100".parse().unwrap(),
            max_ranges_in_flight: 16,
        })
    );
    let prover = parsed(&[
        ("ROLE", "prover"),
        ("PROVER_WORKERS_PORT", "9100"),
        ("RANGES_IN_FLIGHT", "5"),
    ]);
    assert_eq!(
        prover.workers.map(|workers| workers.max_ranges_in_flight),
        Some(5)
    );

    let worker = |env: &[(&str, &str)]| -> WorkerConfig {
        let (binary, words) = entrypoint(env).unwrap();
        assert_eq!(binary, "spq-prover");
        match parse_args(words.iter().map(Into::into)) {
            Ok(ProverCommand::Work(config)) => config,
            other => panic!("{words:?} parsed as {other:?}"),
        }
    };
    let default_names = worker(&[("ROLE", "prover-worker"), ("PROVER_WORKERS_PORT", "9100")]);
    assert_eq!(default_names.prover, "prover-0.provers:9100");
    assert_eq!(default_names.format, ProofFormat::Standard);
    let named = worker(&[
        ("ROLE", "prover-worker"),
        ("PROVER_WORKERS_PORT", "9200"),
        ("PROVER_PREFIX", "p"),
        ("PROVER_DOMAIN", "ps.ns.svc"),
        ("INSECURE_TEST_PROOFS", "true"),
    ]);
    assert_eq!(named.prover, "p-0.ps.ns.svc:9200");
    assert_eq!(named.format, ProofFormat::InsecureTest);

    // A worker of a prover that proves in its own pod has nothing to dial.
    for env in [
        vec![("ROLE", "prover-worker")],
        vec![("ROLE", "prover-worker"), ("PROVER_WORKERS_PORT", "0")],
    ] {
        let error = entrypoint(&env).unwrap_err();
        assert!(error.contains("PROVER_WORKERS_PORT must be"), "{error}");
    }
}

/// `config.yaml` is the environment of every pod: with it the prover starts with the settings
/// its comments describe.
#[test]
fn the_shipped_configuration_proves_ranges_of_96_transactions_6_blocks_deep() {
    let config = deploy_file("config.yaml");
    let mut env: Vec<(&str, &str)> = config
        .lines()
        .filter_map(|line| line.strip_prefix("  ")?.split_once(": "))
        .filter(|(name, _)| {
            name.chars()
                .all(|character| character.is_ascii_uppercase() || character == '_')
        })
        .map(|(name, value)| (name, value.trim_matches('"')))
        .collect();
    env.push(("ROLE", "prover"));
    let prover = parsed(&env);
    assert_eq!(
        prover.policy,
        RangePolicy {
            max_txs: 96,
            max_blocks: 60,
            depth: 6,
        }
    );
    assert_eq!(prover.format, ProofFormat::Standard);
    // As shipped, the prover proves in its own pod.
    assert_eq!(prover.workers, None);
    assert_eq!(prover.devnet.params.block_interval_secs, 60);
    assert_eq!(prover.devnet.params.num_funded_accounts, 512);
}

/// The prover's manifests name the metrics port where the entrypoint serves it, and Managed
/// Prometheus scrapes both of their pods.
#[test]
fn the_prover_manifests_agree_with_the_entrypoint_and_the_monitoring() {
    let pods = deploy_file("prover/prover.yaml");
    assert_eq!(
        pods.matches("            - name: metrics\n              containerPort: 9464\n")
            .count(),
        2
    );
    assert_eq!(
        pods.matches("        prometheus.io/port: \"9464\"\n")
            .count(),
        2
    );
    for (app, role) in [("spq-prover", "prover"), ("spq-syncer", "sync")] {
        assert!(pods.contains(&format!("        app: {app}\n")), "{app}");
        assert!(
            pods.contains(&format!("              value: {role}\n")),
            "{role}"
        );
    }
    // The syncing node dials the prover by the name its StatefulSet and Service give it.
    assert!(pods.contains("  name: provers\n") && pods.contains("  name: prover\n"));
    // The proving workers' pods, and the port they dial on the prover and its Service.
    assert!(pods.contains("        app: spq-prover-worker\n"));
    assert!(pods.contains("              value: prover-worker\n"));
    assert!(pods.contains("    - name: workers\n      port: 9100\n"));
    assert!(pods.contains("            - name: workers\n              containerPort: 9100\n"));
    assert!(deploy_file("config.yaml").contains("\"9100\" in the manifests"));
    assert!(deploy_file("prover/kustomization.yaml").contains("  - prover.yaml\n"));
    assert!(deploy_file("pod-monitoring.yaml").contains("spq-prover, spq-syncer]"));
}
