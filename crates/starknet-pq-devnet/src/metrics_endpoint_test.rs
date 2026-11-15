use starknet_pq_p2p::hash::{Address, Digest};
use starknet_pq_p2p::units::{Height, Target};
use starknet_pq_producer::runner::Status;
use starknet_pq_wallet::wallet::WalletStats;

use super::*;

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
        start_time_secs: 1_794_750_000,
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
                blocks_found: 11,
                own_in_chain: 10,
                num_reorgs: 2,
                max_reorg_depth: 5,
                blocks_with_txs: 21,
                txs_pooled: 59,
                hashes: 123_456_789,
            },
            wallet,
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
        },
        waiting_size: 13,
        blocks_dropped: 14,
        chain_gas: 987_654,
        tip_header,
    }
}

fn tip_header() -> BlockHeader {
    BlockHeader {
        parent_hash: BlockHash::default(),
        tx_list_commitment: Digest::default(),
        gas: 4_200,
        base_price: 15,
        reward_address: Address::default(),
        timestamp: 1_794_753_000,
        difficulty_target: Target::EASIEST,
        nonce: 0,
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
    assert_eq!(
        samples(&exposition),
        vec![
            "spq_info{network=\"7\",scheme=\"SLH-BLAKE2s-128s\",role=\"producer\"} 1",
            "spq_process_start_time_seconds 1794750000",
            "spq_difficulty_hashes 75000000",
            "spq_block_interval_assumed_seconds 10",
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
            "spq_miner_blocks_found_total 11",
            "spq_miner_hashes_total 123456789",
            "spq_peers 3",
            "spq_pool_txs 4",
            "spq_waiting_txs 13",
            "spq_txs_pooled_total 59",
            "spq_txs_waiting_total 9",
            "spq_txs_refused_total 12",
            "spq_signatures_verified_total 61",
            "spq_signatures_invalid_total 6",
            "spq_blocks_invalid_total{validation=\"stateless\"} 7",
            "spq_blocks_invalid_total{validation=\"state\"} 8",
        ]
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
        // A counter's name says so, and only a counter's.
        assert_eq!(kind == "counter", name.ends_with("_total"), "{name}");
        assert!(kind == "counter" || kind == "gauge", "{name} is a {kind}");
        index += 2;
        let first_sample = index;
        while index < lines.len() && !lines[index].starts_with('#') {
            let sample_name = lines[index].split(['{', ' ']).next();
            assert_eq!(sample_name, Some(name));
            index += 1;
        }
        assert!(index > first_sample, "{name} has no sample");
        num_metrics += 1;
    }
    assert_eq!(num_metrics, 33);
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
    assert_eq!(
        samples[samples.len() - 7..],
        [
            "spq_wallet_accounts 32",
            "spq_wallet_balance 32000000000000000001",
            "spq_wallet_txs_sent_total 59",
            "spq_wallet_txs_confirmed 56",
            "spq_wallet_txs_pending 3",
            "spq_wallet_rebroadcasts_total 4",
            "spq_wallet_txs_reverted_total 1",
        ]
    );
    // The producer's 27 samples less the tip header's 3, and the wallet's 7.
    assert_eq!(samples.len(), 27 - 3 + 7);
    assert!(!exposition.contains("spq_chain_tip_timestamp_seconds"));
    assert!(!exposition.contains("spq_chain_tip_base_price"));
    assert!(!exposition.contains("spq_chain_tip_gas"));
    assert!(exposition.contains("\nspq_chain_tip_hash_prefix 4328719365\n"));
}

#[test]
fn roles_are_named_in_the_info_metric() {
    assert_eq!(Role::Producer.name(), "producer");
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
