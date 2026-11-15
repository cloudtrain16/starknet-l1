//! The pod entrypoint (`deploy/k8s/entrypoint.sh`) builds command lines the binary accepts:
//! producer <i> mines as number i + 1 and dials the producers before it by name, and the
//! wallet dials all of them.

use std::path::PathBuf;
use std::process::Command as Process;

use starknet_pq_devnet::cli::{Command, parse_args};
use starknet_pq_devnet::devnet_producer::DevnetConfig;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;

/// Runs the entrypoint with `env` on top of a network of three producers, asking it to print
/// its command line: the words after the program name, or the error it printed.
fn entrypoint(env: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/k8s/entrypoint.sh");
    let output = Process::new("bash")
        .arg(script)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs([
            ("NETWORK", "7"),
            ("DIFFICULTY", "5000"),
            ("SCHEME", "ML-DSA-44"),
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
    assert_eq!(words.next().as_deref(), Some("spq-devnet"));
    Ok(words.collect())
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
    assert_eq!(first.params.scheme, SignatureScheme::MlDsa44);
    assert!(first.relay_txs && first.txs_per_minute == 0);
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
    let wallet = parsed(&[("ROLE", "wallet"), ("TXS_PER_MINUTE", "12")]);
    assert_eq!(wallet.producer_id, None);
    assert!(!wallet.relay_txs && wallet.split_accounts);
    assert_eq!(wallet.txs_per_minute, 12);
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
fn every_pod_serves_metrics_unless_the_port_is_zero() {
    let wallet = parsed(&[("ROLE", "wallet")]);
    assert_eq!(wallet.metrics_listen, Some("0.0.0.0:9464".parse().unwrap()));
    let moved = parsed(&[("ROLE", "wallet"), ("METRICS_PORT", "9500")]);
    assert_eq!(moved.metrics_listen, Some("0.0.0.0:9500".parse().unwrap()));
    for role in [
        &[("ROLE", "wallet")][..],
        &[("ROLE", "producer"), ("POD_NAME", "producer-1")],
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
    let manifest = |name: &str| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/k8s")
            .join(name);
        std::fs::read_to_string(path).unwrap()
    };
    assert!(manifest("config.yaml").contains("\n  METRICS_PORT: \"9464\"\n"));
    for pods in ["producers.yaml", "wallet.yaml"] {
        let pods = manifest(pods);
        assert!(pods.contains("            - name: metrics\n              containerPort: 9464\n"));
        assert!(pods.contains("        prometheus.io/port: \"9464\"\n"));
    }
    assert!(manifest("pod-monitoring.yaml").contains("    - port: metrics\n"));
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
