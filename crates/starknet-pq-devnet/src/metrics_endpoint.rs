//! The metrics endpoint: the process's figures in the Prometheus text exposition format
//! (version 0.0.4), and the HTTP answer to a scrape of `GET /metrics`.
//!
//! The endpoint is for a monitoring system inside the deployment. It is not authenticated and
//! not encrypted, and it answers one small request per connection.

use core::fmt::{self, Write as _};
use std::time::Duration;

use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::node::NodeMetrics;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::chain_params::BLOCK_INTERVAL_SECS;
use crate::devnet_producer::DevnetStatus;

/// The path a scrape asks for.
pub const METRICS_PATH: &str = "/metrics";
/// The most bytes of a request that are read. A scrape's request is a few hundred bytes.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;
/// How long a connection has to send its request and take the answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Scrapes answered at the same time; a connection beyond them is closed unanswered.
pub const MAX_CONCURRENT_SCRAPES: usize = 16;

/// The end of a request's head.
const HEAD_END: &[u8] = b"\r\n\r\n";

/// What the process is in its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Mines blocks.
    Producer,
    /// Relays and validates without mining.
    Relay,
    /// Follows the chain and sends payments.
    Wallet,
}

impl Role {
    /// The value of the `role` label.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Relay => "relay",
            Self::Wallet => "wallet",
        }
    }
}

/// What does not change while the process runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub network: NetworkId,
    pub scheme: SignatureScheme,
    pub role: Role,
    /// Expected hashes per block.
    pub difficulty: u64,
    /// When the process started, in seconds since the Unix epoch.
    pub start_time_secs: u64,
}

/// The process's figures at one moment: the status line's, and those only a scrape reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub status: DevnetStatus,
    pub node: NodeMetrics,
    /// Transactions in the waiting cache.
    pub waiting_size: usize,
    /// Blocks reorgs took out of the main chain since the process started.
    pub blocks_dropped: u64,
    /// Gas of the main chain's blocks above genesis.
    pub chain_gas: u128,
    /// The tip's header; `None` if the node no longer had it when it was asked.
    pub tip_header: Option<BlockHeader>,
}

/// The first six bytes of `block_hash` as a big-endian number. Six bytes are exact in the
/// double a Prometheus sample is, so processes on the same tip expose the same value and a
/// query can count the distinct tips of a network.
pub fn tip_hash_prefix(block_hash: BlockHash) -> u64 {
    let digest = block_hash.0.as_bytes();
    let mut bytes = [0; 8];
    bytes[2..].copy_from_slice(&digest[..6]);
    u64::from_be_bytes(bytes)
}

/// The text of a scrape under construction.
struct Exposition(String);

impl Exposition {
    /// One metric with its `# HELP` and `# TYPE` lines and a sample per `(labels, value)`,
    /// `labels` being what goes between the braces, or empty for none.
    fn family(
        &mut self,
        name: &str,
        kind: &str,
        help: &str,
        samples: &[(&str, &dyn fmt::Display)],
    ) {
        // Writing to a `String` does not fail.
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
        for (labels, value) in samples {
            let _ = if labels.is_empty() {
                writeln!(self.0, "{name} {value}")
            } else {
                writeln!(self.0, "{name}{{{labels}}} {value}")
            };
        }
    }

    /// A value that goes up and down.
    fn gauge(&mut self, name: &str, help: &str, value: impl fmt::Display) {
        self.family(name, "gauge", help, &[("", &value)]);
    }

    /// A count since the process started.
    fn counter(&mut self, name: &str, help: &str, value: impl fmt::Display) {
        self.family(name, "counter", help, &[("", &value)]);
    }
}

/// `snapshot` and `info` in the Prometheus text exposition format: the body of the answer to
/// a scrape. Counters count since the process started. The wallet's metrics are there only
/// for a process with a wallet, and the tip header's only when `snapshot.tip_header` is set.
pub fn render(info: &ProcessInfo, snapshot: &MetricsSnapshot) -> String {
    let mut out = Exposition(String::new());
    let status = &snapshot.status.producer;
    let node = &snapshot.node;

    let info_labels = format!(
        "network=\"{}\",scheme=\"{}\",role=\"{}\"",
        info.network.0,
        info.scheme.name(),
        info.role.name()
    );
    out.family(
        "spq_info",
        "gauge",
        "The process's network id, signature scheme and role; always 1.",
        &[(&info_labels, &1)],
    );
    out.gauge(
        "spq_process_start_time_seconds",
        "When the process started, in seconds since the Unix epoch.",
        info.start_time_secs,
    );
    out.gauge(
        "spq_difficulty_hashes",
        "Expected hashes per block.",
        info.difficulty,
    );
    out.gauge(
        "spq_block_interval_assumed_seconds",
        "The block interval the timeouts assume; the difficulty decides the real one.",
        BLOCK_INTERVAL_SECS,
    );

    out.gauge("spq_chain_height", "Height of the tip.", status.height.0);
    out.gauge(
        "spq_chain_tip_hash_prefix",
        "First six bytes of the tip's hash as a number: equal on processes with the same tip.",
        tip_hash_prefix(status.tip),
    );
    if let Some(tip_header) = &snapshot.tip_header {
        out.gauge(
            "spq_chain_tip_timestamp_seconds",
            "The tip header's timestamp, in seconds since the Unix epoch.",
            tip_header.timestamp,
        );
        out.gauge(
            "spq_chain_tip_base_price",
            "The base price in force for the tip.",
            tip_header.base_price,
        );
        out.gauge(
            "spq_chain_tip_gas",
            "Gas of the tip's transactions.",
            tip_header.gas,
        );
    }
    out.gauge(
        "spq_chain_gas",
        "Gas of the main chain's blocks above genesis; a reorg can lower it.",
        snapshot.chain_gas,
    );
    out.gauge(
        "spq_chain_blocks_with_txs",
        "Main-chain blocks with at least one transaction.",
        status.blocks_with_txs,
    );
    out.gauge(
        "spq_chain_own_blocks",
        "Main-chain blocks this producer mined.",
        status.own_in_chain,
    );
    out.counter(
        "spq_chain_reorgs_total",
        "Tip changes that took at least one block out of the main chain.",
        status.num_reorgs,
    );
    out.counter(
        "spq_chain_blocks_dropped_total",
        "Blocks reorgs took out of the main chain.",
        snapshot.blocks_dropped,
    );
    out.gauge(
        "spq_chain_reorg_max_depth",
        "Blocks the deepest reorg took out of the main chain.",
        status.max_reorg_depth,
    );

    out.counter(
        "spq_miner_blocks_found_total",
        "Own blocks the producer accepted.",
        status.blocks_found,
    );
    out.counter(
        "spq_miner_hashes_total",
        "Proof-of-work hashes computed.",
        status.hashes,
    );

    out.gauge("spq_peers", "Connected peers.", status.num_peers);
    out.gauge(
        "spq_pool_txs",
        "Transactions in the pool, waiting for a block.",
        status.pool_size,
    );
    out.gauge(
        "spq_waiting_txs",
        "Transactions in the waiting cache.",
        snapshot.waiting_size,
    );
    out.counter(
        "spq_txs_pooled_total",
        "Transactions that entered the pool.",
        node.txs_pooled,
    );
    out.counter(
        "spq_txs_waiting_total",
        "Transactions that entered the waiting cache.",
        node.txs_waiting,
    );
    out.counter(
        "spq_txs_refused_total",
        "Transactions that entered neither the pool nor the waiting cache.",
        node.txs_refused,
    );
    out.counter(
        "spq_signatures_verified_total",
        "Transaction signatures verified.",
        node.signatures_verified,
    );
    out.counter(
        "spq_signatures_invalid_total",
        "Transaction signatures that did not verify.",
        node.invalid_signatures,
    );
    out.family(
        "spq_blocks_invalid_total",
        "counter",
        "Blocks that failed validation, by the validation that failed.",
        &[
            ("validation=\"stateless\"", &node.invalid_blocks),
            ("validation=\"state\"", &node.state_invalid_blocks),
        ],
    );

    if let Some(wallet) = &snapshot.status.wallet {
        out.gauge(
            "spq_wallet_accounts",
            "Accounts the wallet holds keys of.",
            wallet.num_accounts,
        );
        out.gauge(
            "spq_wallet_balance",
            "Sum of the wallet's balances at the tip.",
            wallet.balance,
        );
        out.counter(
            "spq_wallet_txs_sent_total",
            "Transactions the wallet signed and sent.",
            wallet.sent,
        );
        out.gauge(
            "spq_wallet_txs_confirmed",
            "Sent transactions the chain includes now; a reorg can lower it.",
            wallet.confirmed,
        );
        out.gauge(
            "spq_wallet_txs_pending",
            "Sent transactions waiting for a block.",
            wallet.pending,
        );
        out.counter(
            "spq_wallet_rebroadcasts_total",
            "Announcements repeated because a transaction was not included in time.",
            wallet.rebroadcasts,
        );
        out.counter(
            "spq_wallet_txs_reverted_total",
            "Times a reorg took a confirmed transaction out of the chain.",
            wallet.reverted,
        );
    }
    out.0
}

/// A complete HTTP/1.1 response that closes the connection.
fn response(status: &str, content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The HTTP response to the request whose head (the request line and the headers, as far as
/// they were read) is `request_head`: `metrics` for `GET /metrics`, with or without a query,
/// and an error status for anything else.
pub fn respond(request_head: &[u8], metrics: &str) -> Vec<u8> {
    const PLAIN: &str = "text/plain; charset=utf-8";
    let bad_request = || response("400 Bad Request", PLAIN, "bad request\n");
    let request_line = request_head
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let Ok(request_line) = core::str::from_utf8(request_line) else {
        return bad_request();
    };
    let mut words = request_line.trim_end_matches('\r').split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return bad_request();
    };
    if !version.starts_with("HTTP/1.") {
        return bad_request();
    }
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    if path != METRICS_PATH {
        return response(
            "404 Not Found",
            PLAIN,
            "not found: the metrics are at /metrics\n",
        );
    }
    if method != "GET" {
        return response("405 Method Not Allowed", PLAIN, "method not allowed\n");
    }
    response(
        "200 OK",
        "text/plain; version=0.0.4; charset=utf-8",
        metrics,
    )
}

/// Reads one request from `stream` and answers it with [`respond`], then closes the
/// connection. A connection that does not send a whole request head within
/// [`MAX_REQUEST_BYTES`] gets an error status; one that takes longer than
/// [`REQUEST_TIMEOUT`], or fails, is dropped.
pub async fn answer_scrape(mut stream: TcpStream, metrics: String) {
    let exchange = async {
        let mut request = Vec::new();
        let mut chunk = [0; 1024];
        let complete = loop {
            if request
                .windows(HEAD_END.len())
                .any(|window| window == HEAD_END)
            {
                break true;
            }
            if request.len() >= MAX_REQUEST_BYTES {
                break false;
            }
            let wanted = chunk.len().min(MAX_REQUEST_BYTES - request.len());
            match stream.read(&mut chunk[..wanted]).await? {
                0 => break false,
                num_read => request.extend_from_slice(&chunk[..num_read]),
            }
        };
        let answer = if complete {
            respond(&request, &metrics)
        } else {
            // Without the head's end, a request line cut short could pass for a whole one.
            respond(b"", &metrics)
        };
        stream.write_all(&answer).await?;
        stream.shutdown().await
    };
    // Either way the connection is done: a scraper asks again at its next interval.
    let _ = tokio::time::timeout(REQUEST_TIMEOUT, exchange).await;
}

#[cfg(test)]
#[path = "metrics_endpoint_test.rs"]
mod metrics_endpoint_test;
