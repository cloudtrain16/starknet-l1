use starknet_pq_p2p::hash::{Address, Digest};
use starknet_pq_p2p::units::{Height, Target};
use starknet_pq_producer::chain_watch::BLOCK_INTERVAL_BOUNDS_MS;
use starknet_pq_producer::runner::Status;
use starknet_pq_wallet::wallet::{INCLUSION_BOUNDS_MS, SIGNING_BOUNDS_MS, WalletStats};

use super::*;
use crate::devnet_producer::MinerStatus;

fn tip() -> BlockHash {
    let mut bytes = [0xff; 32];
    bytes[..6].copy_from_slice(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
    BlockHash::from(bytes)
}

fn info(role: Role) -> ProcessInfo {
    ProcessInfo {
        network: NetworkId(7),
        scheme: SignatureScheme::SlhBlake2s128s,
        role,
        difficulty: 75_000_000,
        block_interval_secs: 180,
        start_time_secs: 1_794_750_000,
        // 141 payments per block interval of 180 seconds.
        wallet_load: (role == Role::Wallet).then_some(WalletLoad {
            payment_interval: Duration::from_millis(1_276),
            payment_gas: 53_048,
        }),
    }
}

/// A snapshot whose every figure is a different number, so a swapped pair shows.
fn snapshot(wallet: Option<WalletStats>, tip_header: Option<BlockHeader>) -> MetricsSnapshot {
    MetricsSnapshot {
        status: DevnetStatus {
            producer: Status {
                height: Height(30),
                tip: tip(),
                num_peers: 3,
                pool_size: 4,
                own_in_chain: 10,
                num_reorgs: 2,
                max_reorg_depth: 5,
                blocks_with_txs: 21,
                txs_pooled: 59,
                proven_height: Height(24),
            },
            wallet,
            miner: None,
        },
        node: NodeMetrics {
            signatures_verified: 61,
            invalid_signatures: 6,
            invalid_blocks: 7,
            state_invalid_blocks: 8,
            txs_pooled: 59,
            txs_waiting: 9,
            txs_refused: 12,
            reorgs: 2,
            blocks_connected: 33,
            blocks_disconnected: 15,
            txs_connected: 70,
            txs_disconnected: 16,
            held_bytes: 41,
            stored_block_scans: 3,
        },
        waiting_size: 13,
        blocks_dropped: 14,
        chain_gas: 987_654,
        tip_header,
        block_intervals: block_intervals(),
        messages: messages(),
        proof_checks: ProofCheckCounts {
            num_verified: 5,
            num_rejected: 1,
            verification_nanos: 250_000_000,
        },
        storage_file_bytes: None,
        wallet_timings: wallet.map(|_| wallet_timings()),
    }
}

/// Intervals of 4, 10 and 700 seconds: the last is above every bound.
fn block_intervals() -> Histogram {
    let mut block_intervals = Histogram::new(BLOCK_INTERVAL_BOUNDS_MS);
    for interval_ms in [4_000, 10_000, 700_000] {
        block_intervals.observe_ms(interval_ms);
    }
    block_intervals
}

/// Two inclusions, after 3 and 12 seconds, and one signing of 90 milliseconds.
fn wallet_timings() -> WalletTimings {
    let mut inclusion = Histogram::new(INCLUSION_BOUNDS_MS);
    inclusion.observe_ms(3_000);
    inclusion.observe_ms(12_000);
    let mut signing = Histogram::new(SIGNING_BOUNDS_MS);
    signing.observe_ms(90);
    WalletTimings { inclusion, signing }
}

/// Figures for `Txs` (kind 3) and `BlockAnnounce` (kind 4) only.
fn messages() -> [MessageKindStats; NUM_MESSAGE_KINDS] {
    let mut messages = [MessageKindStats::default(); NUM_MESSAGE_KINDS];
    messages[3] = MessageKindStats {
        num_received: 20,
        received_bytes: 160_000,
        num_sent: 21,
        sent_bytes: 168_000,
        send_wait_nanos: 2_250_000_000,
        send_wait_counts: [15, 3, 2, 0, 1, 0],
        handling_nanos: 1_500_000_007,
    };
    messages[4] = MessageKindStats {
        num_received: 30,
        received_bytes: 6_000,
        num_sent: 31,
        sent_bytes: 6_200,
        send_wait_nanos: 12_000_000_001,
        send_wait_counts: [30, 0, 0, 0, 0, 1],
        handling_nanos: 42,
    };
    messages
}

/// The samples of the metrics that are one sample per kind of message, in order.
fn message_samples() -> Vec<String> {
    let counts = [
        (0, 0),
        (0, 0),
        (0, 0),
        (20, 21),
        (30, 31),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
    ];
    let bytes = [
        (0, 0),
        (0, 0),
        (0, 0),
        (160_000, 168_000),
        (6_000, 6_200),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
    ];
    let mut samples = Vec::new();
    for (name, values) in [
        ("spq_messages_total", counts),
        ("spq_message_bytes_total", bytes),
    ] {
        for (kind_name, (received, sent)) in Message::KIND_NAMES.iter().zip(values) {
            samples.push(format!(
                "{name}{{message=\"{kind_name}\",direction=\"received\"}} {received}"
            ));
            samples.push(format!(
                "{name}{{message=\"{kind_name}\",direction=\"sent\"}} {sent}"
            ));
        }
    }
    for (kind, kind_name) in Message::KIND_NAMES.iter().enumerate() {
        let seconds = match kind {
            3 => "1.500000007",
            4 => "0.000000042",
            _ => "0.000000000",
        };
        samples.push(format!(
            "spq_message_handling_seconds_total{{message=\"{kind_name}\"}} {seconds}"
        ));
    }
    for (kind, kind_name) in Message::KIND_NAMES.iter().enumerate() {
        // Cumulative counts at 1 ms, 10 ms, 100 ms, 1 s and 10 s, then every message.
        let (cumulative_counts, sum, count) = match kind {
            3 => ([15, 18, 20, 20, 21], "2.250000000", 21),
            4 => ([30, 30, 30, 30, 30], "12.000000001", 31),
            _ => ([0; 5], "0.000000000", 0),
        };
        let name = "spq_message_send_wait_seconds";
        for (bound, cumulative_count) in ["0.001", "0.01", "0.1", "1", "10"]
            .iter()
            .zip(cumulative_counts)
        {
            samples.push(format!(
                "{name}_bucket{{message=\"{kind_name}\",le=\"{bound}\"}} {cumulative_count}"
            ));
        }
        samples.push(format!(
            "{name}_bucket{{message=\"{kind_name}\",le=\"+Inf\"}} {count}"
        ));
        samples.push(format!("{name}_sum{{message=\"{kind_name}\"}} {sum}"));
        samples.push(format!("{name}_count{{message=\"{kind_name}\"}} {count}"));
    }
    samples
}

/// The samples of a histogram of `bounds_ms` holding `durations_ms`.
fn histogram_samples(name: &str, bounds_ms: &[u64], durations_ms: &[u64]) -> Vec<String> {
    let mut samples: Vec<String> = bounds_ms
        .iter()
        .map(|bound_ms| {
            let count = durations_ms
                .iter()
                .filter(|duration_ms| *duration_ms <= bound_ms)
                .count();
            format!(
                "{name}_bucket{{le=\"{}\"}} {count}",
                seconds_from_millis(*bound_ms)
            )
        })
        .collect();
    samples.push(format!(
        "{name}_bucket{{le=\"+Inf\"}} {}",
        durations_ms.len()
    ));
    samples.push(format!(
        "{name}_sum {}",
        seconds_from_millis(durations_ms.iter().sum())
    ));
    samples.push(format!("{name}_count {}", durations_ms.len()));
    samples
}

fn tip_header() -> BlockHeader {
    BlockHeader {
        parent_hash: BlockHash::default(),
        tx_list_commitment: Digest::default(),
        release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
        gas: 4_200,
        base_price: 15,
        reward_address: Address::default(),
        timestamp: 1_794_753_000,
        // 300 million expected hashes: four times where the chain started.
        difficulty_target: Target(u128::MAX / 300_000_000),
    }
}

/// The exposition without its `#` lines.
fn samples(exposition: &str) -> Vec<&str> {
    exposition
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect()
}

#[test]
fn the_tip_hash_prefix_is_the_first_six_bytes_big_endian() {
    assert_eq!(tip_hash_prefix(tip()), 0x0001_0203_0405);
    assert_eq!(tip_hash_prefix(BlockHash::from([0xff; 32])), (1 << 48) - 1);
    assert_eq!(tip_hash_prefix(BlockHash::default()), 0);
}

#[test]
fn a_producer_exposes_every_figure_under_its_own_name() {
    let exposition = render(&info(Role::Producer), &snapshot(None, Some(tip_header())));
    let mut expected: Vec<String> = [
        "spq_info{network=\"7\",scheme=\"SLH-BLAKE2s-128s\",role=\"producer\"} 1",
        "spq_process_start_time_seconds 1794750000",
        "spq_difficulty_hashes 300000000",
        "spq_block_interval_target_seconds 180",
        "spq_chain_height 30",
        "spq_chain_tip_hash_prefix 4328719365",
        "spq_chain_tip_timestamp_seconds 1794753000",
        "spq_chain_tip_base_price 15",
        "spq_chain_tip_gas 4200",
        "spq_chain_gas 987654",
        "spq_chain_blocks_with_txs 21",
        "spq_chain_own_blocks 10",
        "spq_chain_reorgs_total 2",
        "spq_chain_blocks_dropped_total 14",
        "spq_chain_reorg_max_depth 5",
        "spq_proven_height 24",
        "spq_miner_seals_sent_total 0",
        "spq_miner_seals_stale_total 0",
        "spq_miner_jobs_started_total 0",
        "spq_miner_hashes_total 0",
        "spq_peers 3",
        "spq_pool_txs 4",
        "spq_waiting_txs 13",
        "spq_pending_held_bytes 41",
        "spq_txs_pooled_total 59",
        "spq_txs_waiting_total 9",
        "spq_txs_refused_total 12",
        "spq_signatures_verified_total 61",
        "spq_signatures_invalid_total 6",
        "spq_proofs_verified_total 5",
        "spq_proofs_rejected_total 1",
        "spq_proof_verification_seconds_total 0.250000000",
        "spq_blocks_invalid_total{validation=\"stateless\"} 7",
        "spq_blocks_invalid_total{validation=\"state\"} 8",
        "spq_chain_blocks_connected_total 33",
        "spq_chain_blocks_disconnected_total 15",
        "spq_chain_txs_connected_total 70",
        "spq_chain_txs_disconnected_total 16",
        "spq_block_interval_seconds_bucket{le=\"1\"} 0",
        "spq_block_interval_seconds_bucket{le=\"2\"} 0",
        "spq_block_interval_seconds_bucket{le=\"5\"} 1",
        "spq_block_interval_seconds_bucket{le=\"10\"} 2",
        "spq_block_interval_seconds_bucket{le=\"15\"} 2",
        "spq_block_interval_seconds_bucket{le=\"20\"} 2",
        "spq_block_interval_seconds_bucket{le=\"30\"} 2",
        "spq_block_interval_seconds_bucket{le=\"45\"} 2",
        "spq_block_interval_seconds_bucket{le=\"60\"} 2",
        "spq_block_interval_seconds_bucket{le=\"90\"} 2",
        "spq_block_interval_seconds_bucket{le=\"120\"} 2",
        "spq_block_interval_seconds_bucket{le=\"180\"} 2",
        "spq_block_interval_seconds_bucket{le=\"300\"} 2",
        "spq_block_interval_seconds_bucket{le=\"600\"} 2",
        "spq_block_interval_seconds_bucket{le=\"+Inf\"} 3",
        "spq_block_interval_seconds_sum 714",
        "spq_block_interval_seconds_count 3",
    ]
    .map(str::to_string)
    .to_vec();
    expected.extend(message_samples());
    assert_eq!(samples(&exposition), expected);
}

#[test]
fn a_miner_exposes_its_seals_its_jobs_and_its_hashes() {
    let mut snapshot = snapshot(None, Some(tip_header()));
    snapshot.status.miner = Some(MinerStatus {
        seals_sent: 11,
        seals_stale: 17,
        jobs_started: 19,
        hashes: 123_456_789,
    });
    let exposition = render(&info(Role::Miner), &snapshot);
    let samples = samples(&exposition);
    for expected in [
        "spq_info{network=\"7\",scheme=\"SLH-BLAKE2s-128s\",role=\"miner\"} 1",
        "spq_miner_seals_sent_total 11",
        "spq_miner_seals_stale_total 17",
        "spq_miner_jobs_started_total 19",
        "spq_miner_hashes_total 123456789",
    ] {
        assert!(samples.contains(&expected), "{expected} in {samples:?}");
    }
    assert_eq!(
        snapshot.status.to_string().rsplit_once(" | ").unwrap().1,
        "miner: sealed=11 stale=17 jobs=19 hashes=123456789"
    );
}

#[test]
fn durations_are_written_in_seconds() {
    assert_eq!(seconds_from_millis(0), "0");
    assert_eq!(seconds_from_millis(1), "0.001");
    assert_eq!(seconds_from_millis(250), "0.25");
    assert_eq!(seconds_from_millis(1_000), "1");
    assert_eq!(seconds_from_millis(1_500), "1.5");
    assert_eq!(seconds_from_millis(600_000), "600");
    assert_eq!(seconds_from_millis(10_007), "10.007");
    assert_eq!(seconds_from_nanos(0), "0.000000000");
    assert_eq!(seconds_from_nanos(999_999_999), "0.999999999");
    assert_eq!(seconds_from_nanos(61_000_000_001), "61.000000001");
}

#[test]
fn the_storage_file_size_is_there_for_a_process_with_a_data_directory() {
    let in_memory = render(&info(Role::Producer), &snapshot(None, None));
    assert!(!in_memory.contains("spq_storage_file_bytes"));
    let on_disk = MetricsSnapshot {
        storage_file_bytes: Some(1_572_864),
        ..snapshot(None, None)
    };
    let exposition = render(&info(Role::Producer), &on_disk);
    assert!(
        exposition
            .contains("# TYPE spq_storage_file_bytes gauge\nspq_storage_file_bytes 1572864\n")
    );
}

#[test]
fn every_metric_has_a_help_and_a_type_line_before_its_samples() {
    let wallet = WalletStats {
        num_accounts: 32,
        ..WalletStats::default()
    };
    let exposition = render(
        &info(Role::Wallet),
        &snapshot(Some(wallet), Some(tip_header())),
    );
    assert!(exposition.ends_with('\n'));
    let lines: Vec<&str> = exposition.lines().collect();
    let mut num_metrics = 0;
    let mut index = 0;
    while index < lines.len() {
        let name = lines[index]
            .strip_prefix("# HELP ")
            .and_then(|rest| rest.split(' ').next())
            .unwrap_or_else(|| panic!("line {index} is not a HELP line: {}", lines[index]));
        let kind = lines[index + 1]
            .strip_prefix(&format!("# TYPE {name} "))
            .unwrap_or_else(|| panic!("{name} has no TYPE line"));
        // A counter's name says so, and only a counter's; a histogram is in seconds.
        assert_eq!(kind == "counter", name.ends_with("_total"), "{name}");
        assert!(kind != "histogram" || name.ends_with("_seconds"), "{name}");
        assert!(
            ["counter", "gauge", "histogram"].contains(&kind),
            "{name} is a {kind}"
        );
        index += 2;
        let first_sample = index;
        while index < lines.len() && !lines[index].starts_with('#') {
            let series = lines[index].split(['{', ' ']).next().unwrap();
            if kind == "histogram" {
                let suffix = series.strip_prefix(name);
                assert!(
                    [Some("_bucket"), Some("_sum"), Some("_count")].contains(&suffix),
                    "{series} under {name}"
                );
            } else {
                assert_eq!(series, name);
            }
            index += 1;
        }
        assert!(index > first_sample, "{name} has no sample");
        num_metrics += 1;
    }
    // 30 of every process, 9 new with the chain's and the messages', 3 of the proofs, and 9 and 2
    // of the wallet.
    assert_eq!(num_metrics, 30 + 9 + 3 + 9 + 2);
}

#[test]
fn a_wallet_adds_its_figures_and_a_missing_tip_header_drops_its_three() {
    let wallet = WalletStats {
        num_accounts: 32,
        // Above what a double holds exactly: printed in full all the same.
        balance: 32_000_000_000_000_000_001,
        sent: 59,
        confirmed: 56,
        pending: 3,
        rebroadcasts: 4,
        reverted: 1,
    };
    let exposition = render(&info(Role::Wallet), &snapshot(Some(wallet), None));
    let samples = samples(&exposition);
    assert_eq!(
        samples[0],
        "spq_info{network=\"7\",scheme=\"SLH-BLAKE2s-128s\",role=\"wallet\"} 1"
    );
    let mut wallet_samples: Vec<String> = [
        "spq_wallet_accounts 32",
        "spq_wallet_balance 32000000000000000001",
        "spq_wallet_txs_sent_total 59",
        "spq_wallet_txs_confirmed 56",
        "spq_wallet_txs_pending 3",
        "spq_wallet_rebroadcasts_total 4",
        "spq_wallet_txs_reverted_total 1",
        "spq_wallet_payment_interval_seconds 1.276",
        "spq_wallet_payment_gas 53048",
    ]
    .map(str::to_string)
    .to_vec();
    wallet_samples.extend(histogram_samples(
        "spq_wallet_inclusion_seconds",
        INCLUSION_BOUNDS_MS,
        &[3_000, 12_000],
    ));
    wallet_samples.extend(histogram_samples(
        "spq_wallet_signing_seconds",
        SIGNING_BOUNDS_MS,
        &[90],
    ));
    assert_eq!(
        samples[samples.len() - wallet_samples.len()..],
        wallet_samples
    );
    assert!(wallet_samples.contains(&"spq_wallet_inclusion_seconds_sum 15".to_string()));
    assert!(
        wallet_samples.contains(&"spq_wallet_signing_seconds_bucket{le=\"0.1\"} 1".to_string())
    );
    assert!(
        wallet_samples.contains(&"spq_wallet_signing_seconds_bucket{le=\"0.05\"} 0".to_string())
    );
    assert!(wallet_samples.contains(&"spq_wallet_signing_seconds_sum 0.09".to_string()));
    // Without a wallet there are no wallet timings either.
    assert!(!render(&info(Role::Producer), &snapshot(None, None)).contains("spq_wallet_"));
    // Without the tip's header, the difficulty is the one the chain started at.
    assert!(exposition.contains("\nspq_difficulty_hashes 75000000\n"));
    assert!(!exposition.contains("spq_chain_tip_timestamp_seconds"));
    assert!(!exposition.contains("spq_chain_tip_base_price"));
    assert!(!exposition.contains("spq_chain_tip_gas"));
    assert!(exposition.contains("\nspq_chain_tip_hash_prefix 4328719365\n"));
}

#[test]
fn roles_are_named_in_the_info_metric() {
    assert_eq!(Role::Producer.name(), "producer");
    assert_eq!(Role::Miner.name(), "miner");
    assert_eq!(Role::Relay.name(), "relay");
    assert_eq!(Role::Wallet.name(), "wallet");
}

fn text(answer: &[u8]) -> &str {
    core::str::from_utf8(answer).unwrap()
}

#[test]
fn a_get_of_the_metrics_path_is_answered_with_the_metrics() {
    let expected = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
                    Content-Length: 12\r\nConnection: close\r\n\r\nspq_peers 3\n";
    for request in [
        "GET /metrics HTTP/1.1\r\nHost: producer-0:9464\r\n\r\n",
        "GET /metrics HTTP/1.0\r\n\r\n",
        "GET /metrics?format=text HTTP/1.1\r\n\r\n",
    ] {
        assert_eq!(
            text(&respond(request.as_bytes(), "spq_peers 3\n")),
            expected
        );
    }
}

#[test]
fn other_paths_methods_and_malformed_requests_get_an_error_status() {
    let status_of = |request: &[u8]| {
        let answer = respond(request, "spq_peers 3\n");
        let answer = text(&answer).to_string();
        // An error never carries the metrics.
        assert!(!answer.contains("spq_peers"), "{answer}");
        assert!(answer.contains("\r\nConnection: close\r\n\r\n"), "{answer}");
        answer.split("\r\n").next().unwrap().to_string()
    };
    for not_found in [
        "GET / HTTP/1.1\r\n\r\n",
        "GET /metrics/ HTTP/1.1\r\n\r\n",
        "GET /metricsx HTTP/1.1\r\n\r\n",
        "GET /METRICS HTTP/1.1\r\n\r\n",
        "POST /other HTTP/1.1\r\n\r\n",
    ] {
        assert_eq!(status_of(not_found.as_bytes()), "HTTP/1.1 404 Not Found");
    }
    for not_allowed in [
        "POST /metrics HTTP/1.1\r\n\r\n",
        "get /metrics HTTP/1.1\r\n\r\n",
    ] {
        assert_eq!(
            status_of(not_allowed.as_bytes()),
            "HTTP/1.1 405 Method Not Allowed"
        );
    }
    for malformed in [
        &b""[..],
        b"\r\n\r\n",
        b"GET\r\n\r\n",
        b"GET /metrics\r\n\r\n",
        b"GET /metrics HTTP/2\r\n\r\n",
        b"GET  /metrics HTTP/1.1\r\n\r\n",
        b"GET /metrics HTTP/1.1 extra\r\n\r\n",
        b"GET /metrics \xff\xfe\r\n\r\n",
    ] {
        assert_eq!(status_of(malformed), "HTTP/1.1 400 Bad Request");
    }
}

/// The dashboard in `deploy/k8s/dashboard.json` queries metrics by name: every `spq_` name
/// in it must be one a process exposes, or its panel stays empty without anyone noticing.
#[test]
fn the_dashboard_queries_only_metrics_a_process_exposes() {
    let wallet = WalletStats::default();
    let everything = MetricsSnapshot {
        storage_file_bytes: Some(1),
        ..snapshot(Some(wallet), Some(tip_header()))
    };
    let exposition = render(&info(Role::Wallet), &everything);
    let mut exposed = Vec::new();
    for line in exposition.lines() {
        let Some(declared) = line.strip_prefix("# TYPE ") else {
            continue;
        };
        let (name, kind) = declared.split_once(' ').unwrap();
        if kind == "histogram" {
            exposed.extend(["_bucket", "_sum", "_count"].map(|suffix| format!("{name}{suffix}")));
        } else {
            exposed.push(name.to_string());
        }
    }

    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/k8s/dashboard.json");
    let dashboard = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut queried: Vec<&str> = dashboard
        .match_indices("spq_")
        .map(|(start, _)| {
            let name = &dashboard[start..];
            let end = name
                .find(|character: char| !(character.is_ascii_lowercase() || character == '_'))
                .unwrap_or(name.len());
            &name[..end]
        })
        .collect();
    queried.sort_unstable();
    queried.dedup();
    // The dashboard is about this network: it reads a good part of what is exposed.
    assert!(queried.len() >= 30, "{queried:?}");
    for name in queried {
        assert!(
            exposed.iter().any(|exposed_name| exposed_name == name),
            "{name} is not exposed"
        );
    }
}
