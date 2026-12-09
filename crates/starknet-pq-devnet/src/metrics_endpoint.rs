//! The metrics endpoint: the process's figures in the Prometheus text exposition format
//! (version 0.0.4), and the HTTP answer to a scrape of `GET /metrics`.
//!
//! The endpoint is for a monitoring system inside the deployment. It is not authenticated and
//! not encrypted, and it answers one small request per connection.

use core::fmt::{self, Write as _};
use std::time::Duration;

use starknet_pq_metrics::histogram::Histogram;
use starknet_pq_net::message_stats::{MessageKindStats, NUM_MESSAGE_KINDS, SEND_WAIT_BOUNDS_MS};
use starknet_pq_net::proof_check_stats::ProofCheckCounts;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::message::Message;
use starknet_pq_p2p::node::NodeMetrics;
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;
use starknet_pq_wallet::wallet::WalletTimings;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
    /// Produces blocks.
    Producer,
    /// Seals the block candidates of producers.
    Miner,
    /// Relays and validates without producing blocks.
    Relay,
    /// Follows the chain and sends payments.
    Wallet,
    /// Follows the chain and proves its authorizations (design §8.9): `spq-prover prove`.
    Prover,
}

impl Role {
    /// The value of the `role` label.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Miner => "miner",
            Self::Relay => "relay",
            Self::Wallet => "wallet",
            Self::Prover => "prover",
        }
    }
}

/// What does not change while the process runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub network: NetworkId,
    pub scheme: SignatureScheme,
    pub role: Role,
    /// Expected hashes per block at the genesis block's target.
    pub difficulty: u64,
    /// The network's block interval, in seconds.
    pub block_interval_secs: u64,
    /// When the process started, in seconds since the Unix epoch.
    pub start_time_secs: u64,
    /// The payments the wallet sends; `None` for a process without a wallet.
    pub wallet_load: Option<WalletLoad>,
}

/// The payments a wallet sends: what it asks of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletLoad {
    /// The time between two payments, to the millisecond.
    pub payment_interval: Duration,
    /// The gas of each payment.
    pub payment_gas: u64,
}

/// The process's figures at one moment: the status line's, and those only a scrape reads.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// The time between each block that joined the main chain and its parent.
    pub block_intervals: Histogram,
    /// What the connections carried and what handling it cost, at each kind's
    /// [`Message::kind`].
    pub messages: [MessageKindStats; NUM_MESSAGE_KINDS],
    /// The authorization proofs verified for the node, and the time that took.
    pub proof_checks: ProofCheckCounts,
    /// Size of the database file; `None` for a process that keeps its chain in memory, or if
    /// the file could not be read.
    pub storage_file_bytes: Option<u64>,
    /// How long the wallet's transactions took; `None` for a process without a wallet.
    pub wallet_timings: Option<WalletTimings>,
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

/// `millis` milliseconds in seconds, without trailing zeros: `1500` is `1.5`.
fn seconds_from_millis(millis: u64) -> String {
    let fraction = format!("{:03}", millis % 1_000);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        format!("{}", millis / 1_000)
    } else {
        format!("{}.{fraction}", millis / 1_000)
    }
}

/// `nanos` nanoseconds in seconds, with all nine decimals.
fn seconds_from_nanos(nanos: u64) -> String {
    format!("{}.{:09}", nanos / 1_000_000_000, nanos % 1_000_000_000)
}

/// The text of a scrape under construction, for [`render`] and for the lines a process built on
/// the devnet adds to it.
#[derive(Default)]
pub struct Exposition(String);

impl Exposition {
    pub const fn new() -> Self {
        Self(String::new())
    }

    /// The `# HELP` and `# TYPE` lines that open the metric `name`.
    fn open(&mut self, name: &str, kind: &str, help: &str) {
        // Writing to a `String` does not fail.
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    /// One sample of `series`, `labels` being what goes between the braces, or empty for none.
    fn sample(&mut self, series: &str, labels: &str, value: impl fmt::Display) {
        let _ = if labels.is_empty() {
            writeln!(self.0, "{series} {value}")
        } else {
            writeln!(self.0, "{series}{{{labels}}} {value}")
        };
    }

    /// A value that goes up and down.
    pub fn gauge(&mut self, name: &str, help: &str, value: impl fmt::Display) {
        self.open(name, "gauge", help);
        self.sample(name, "", value);
    }

    /// A count since the process started.
    pub fn counter(&mut self, name: &str, help: &str, value: impl fmt::Display) {
        self.open(name, "counter", help);
        self.sample(name, "", value);
    }

    /// Durations since the process started, in seconds: a cumulative count per bucket, the
    /// sum and the count.
    pub fn histogram(&mut self, name: &str, help: &str, histogram: &Histogram) {
        self.open(name, "histogram", help);
        let bucket = format!("{name}_bucket");
        for (upper_bound_ms, cumulative_count) in histogram.cumulative_counts() {
            let labels = format!("le=\"{}\"", seconds_from_millis(upper_bound_ms));
            self.sample(&bucket, &labels, cumulative_count);
        }
        self.sample(&bucket, "le=\"+Inf\"", histogram.count());
        self.sample(
            &format!("{name}_sum"),
            "",
            seconds_from_millis(histogram.sum_ms()),
        );
        self.sample(&format!("{name}_count"), "", histogram.count());
    }

    /// One histogram per kind of message: the time its messages took from being queued to a
    /// peer to being written to its connection, in seconds.
    fn send_waits(
        &mut self,
        name: &str,
        help: &str,
        messages: &[MessageKindStats; NUM_MESSAGE_KINDS],
    ) {
        self.open(name, "histogram", help);
        let bucket = format!("{name}_bucket");
        for (kind_name, stats) in Message::KIND_NAMES.iter().zip(messages) {
            // A metric: the sum of a kind's buckets is the count of its messages.
            let mut cumulative_count: u64 = 0;
            for (bound_ms, count) in SEND_WAIT_BOUNDS_MS.iter().zip(stats.send_wait_counts) {
                cumulative_count = cumulative_count.saturating_add(count);
                let labels = format!(
                    "message=\"{kind_name}\",le=\"{}\"",
                    seconds_from_millis(*bound_ms)
                );
                self.sample(&bucket, &labels, cumulative_count);
            }
            let num_waits = stats
                .send_wait_counts
                .iter()
                .fold(0u64, |total, count| total.saturating_add(*count));
            let labels = format!("message=\"{kind_name}\"");
            self.sample(&bucket, &format!("{labels},le=\"+Inf\""), num_waits);
            self.sample(
                &format!("{name}_sum"),
                &labels,
                seconds_from_nanos(stats.send_wait_nanos),
            );
            self.sample(&format!("{name}_count"), &labels, num_waits);
        }
    }

    /// One counter per kind of message, and per direction when `sent` is given: `received`
    /// and `sent` pick the value out of a kind's figures.
    fn per_message_kind<V: fmt::Display>(
        &mut self,
        name: &str,
        help: &str,
        messages: &[MessageKindStats; NUM_MESSAGE_KINDS],
        received: impl Fn(&MessageKindStats) -> V,
        sent: Option<&dyn Fn(&MessageKindStats) -> V>,
    ) {
        self.open(name, "counter", help);
        for (kind_name, stats) in Message::KIND_NAMES.iter().zip(messages) {
            match sent {
                Some(sent) => {
                    let labels = format!("message=\"{kind_name}\",direction=\"received\"");
                    self.sample(name, &labels, received(stats));
                    let labels = format!("message=\"{kind_name}\",direction=\"sent\"");
                    self.sample(name, &labels, sent(stats));
                }
                None => {
                    let labels = format!("message=\"{kind_name}\"");
                    self.sample(name, &labels, received(stats));
                }
            }
        }
    }
}

/// `snapshot` and `info` in the Prometheus text exposition format: the body of the answer to
/// a scrape. Counters and histograms count since the process started. The wallet's metrics
/// are there only for a process with a wallet, the tip header's only when
/// `snapshot.tip_header` is set, and the storage's only when `snapshot.storage_file_bytes` is.
pub fn render(info: &ProcessInfo, snapshot: &MetricsSnapshot) -> String {
    let mut out = Exposition::new();
    let status = &snapshot.status.producer;
    let node = &snapshot.node;

    let info_labels = format!(
        "network=\"{}\",scheme=\"{}\",role=\"{}\"",
        info.network.0,
        info.scheme.name(),
        info.role.name()
    );
    out.open(
        "spq_info",
        "gauge",
        "The process's network id, signature scheme and role; always 1.",
    );
    out.sample("spq_info", &info_labels, 1);
    out.gauge(
        "spq_process_start_time_seconds",
        "When the process started, in seconds since the Unix epoch.",
        info.start_time_secs,
    );
    // The tip's difficulty; the one the chain started at while the tip's header is unknown.
    let difficulty = snapshot
        .tip_header
        .map_or(u128::from(info.difficulty), |tip_header| {
            u128::MAX / tip_header.difficulty_target.0.max(1)
        });
    out.gauge(
        "spq_difficulty_hashes",
        "Expected hashes per block at the tip's difficulty target.",
        difficulty,
    );
    out.gauge(
        "spq_block_interval_target_seconds",
        "The network's block interval: the timeouts are multiples of it, and the difficulty \
         adjustment holds it unless the difficulty is fixed.",
        info.block_interval_secs,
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
    out.gauge(
        "spq_proven_height",
        "Height of the last block of the node's proven chain; 0 while it has none.",
        status.proven_height.0,
    );

    // Zero on a process that is not a miner.
    let miner = snapshot.status.miner;
    out.counter(
        "spq_miner_seals_sent_total",
        "Seals a miner found and sent to the producer whose block candidate they seal.",
        miner.map_or(0, |miner| miner.seals_sent),
    );
    out.counter(
        "spq_miner_seals_stale_total",
        "Seals a miner found after the candidate was gone: the tip changed, or its producer \
         replaced it or left.",
        miner.map_or(0, |miner| miner.seals_stale),
    );
    out.counter(
        "spq_miner_jobs_started_total",
        "Times a miner drew a block candidate to seal.",
        miner.map_or(0, |miner| miner.jobs_started),
    );
    out.counter(
        "spq_miner_hashes_total",
        "Proof-of-work hashes a miner computed.",
        miner.map_or(0, |miner| miner.hashes),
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
    out.gauge(
        "spq_pending_held_bytes",
        "Bytes of the transactions held in memory for pending blocks alone.",
        node.held_bytes,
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
    out.counter(
        "spq_proofs_verified_total",
        "Authorization proofs of listings that verified.",
        snapshot.proof_checks.num_verified,
    );
    out.counter(
        "spq_proofs_rejected_total",
        "Authorization proofs of listings that did not verify.",
        snapshot.proof_checks.num_rejected,
    );
    out.counter(
        "spq_proof_verification_seconds_total",
        "Time spent verifying authorization proofs, on threads of their own: not part of \
         the time to handle a message.",
        seconds_from_nanos(snapshot.proof_checks.verification_nanos),
    );
    out.open(
        "spq_blocks_invalid_total",
        "counter",
        "Blocks that failed validation, by the validation that failed.",
    );
    out.sample(
        "spq_blocks_invalid_total",
        "validation=\"stateless\"",
        node.invalid_blocks,
    );
    out.sample(
        "spq_blocks_invalid_total",
        "validation=\"state\"",
        node.state_invalid_blocks,
    );

    out.counter(
        "spq_chain_blocks_connected_total",
        "Blocks that passed state validation and joined the chain, again each time one joins.",
        node.blocks_connected,
    );
    out.counter(
        "spq_chain_blocks_disconnected_total",
        "Blocks reverted off the chain.",
        node.blocks_disconnected,
    );
    out.counter(
        "spq_chain_txs_connected_total",
        "Transactions of the blocks that joined the chain.",
        node.txs_connected,
    );
    out.counter(
        "spq_chain_txs_disconnected_total",
        "Transactions of the blocks reverted off the chain.",
        node.txs_disconnected,
    );
    out.histogram(
        "spq_block_interval_seconds",
        "Time between the timestamps of a block that joined the chain and of its parent.",
        &snapshot.block_intervals,
    );

    out.per_message_kind(
        "spq_messages_total",
        "Protocol messages read from and written to peers, by kind.",
        &snapshot.messages,
        |stats| stats.num_received,
        Some(&|stats| stats.num_sent),
    );
    out.per_message_kind(
        "spq_message_bytes_total",
        "Bytes of the frames of the messages read from and written to peers, by kind.",
        &snapshot.messages,
        |stats| stats.received_bytes,
        Some(&|stats| stats.sent_bytes),
    );
    out.per_message_kind(
        "spq_message_handling_seconds_total",
        "Time the node took to handle the messages read, by kind: signature verification \
         for Txs, validation and execution for blocks.",
        &snapshot.messages,
        |stats| seconds_from_nanos(stats.handling_nanos),
        None,
    );
    out.send_waits(
        "spq_message_send_wait_seconds",
        "Time the messages written to peers took from being queued to a peer to being \
         written to its connection, by kind: the wait behind the messages queued before.",
        &snapshot.messages,
    );

    if let Some(storage_file_bytes) = snapshot.storage_file_bytes {
        out.gauge(
            "spq_storage_file_bytes",
            "Size of the database file.",
            storage_file_bytes,
        );
    }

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
    if let Some(wallet_load) = &info.wallet_load {
        let payment_interval_ms =
            u64::try_from(wallet_load.payment_interval.as_millis()).unwrap_or(u64::MAX);
        out.gauge(
            "spq_wallet_payment_interval_seconds",
            "Time between two of the wallet's payments: the block interval over it is the \
             payments per block the wallet asks for.",
            seconds_from_millis(payment_interval_ms),
        );
        out.gauge(
            "spq_wallet_payment_gas",
            "Gas of each of the wallet's payments: times the payments per block, the gas per \
             block the wallet asks for.",
            wallet_load.payment_gas,
        );
    }
    if let Some(wallet_timings) = &snapshot.wallet_timings {
        out.histogram(
            "spq_wallet_inclusion_seconds",
            "Time from sending a transaction to first observing it included.",
            &wallet_timings.inclusion,
        );
        out.histogram(
            "spq_wallet_signing_seconds",
            "Time to sign a transaction.",
            &wallet_timings.signing,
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
