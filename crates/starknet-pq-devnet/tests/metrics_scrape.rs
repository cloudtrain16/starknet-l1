//! A monitoring system scrapes a running process: `run` with a metrics address prints where
//! the endpoint is, and a `GET /metrics` there is answered with the process's figures in the
//! Prometheus text format, while other requests and connections that send no request are
//! turned away without stopping the process. Connections beyond the endpoint's limit are closed
//! unanswered, and the endpoint answers again once they are gone.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use starknet_pq_devnet::chain_params::{ChainParams, GENESIS_TIMESTAMP};
use starknet_pq_devnet::devnet_producer::{DevnetConfig, run};
use starknet_pq_devnet::metrics_endpoint::{MAX_CONCURRENT_SCRAPES, MAX_REQUEST_BYTES};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(120);

/// What the process printed so far, readable while `run` still writes to it.
#[derive(Clone, Default)]
struct Printed(Arc<Mutex<Vec<u8>>>);

impl Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Printed {
    /// The address in the `metrics on` line, once it is printed.
    fn metrics_addr(&self) -> Option<SocketAddr> {
        let printed = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        printed
            .lines()
            .find_map(|line| line.strip_prefix("metrics on ")?.parse().ok())
    }
}

/// A node alone on its network that does not mine: its chain stays at genesis.
fn relay_config() -> DevnetConfig {
    DevnetConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers: vec![],
        peer_names: vec![],
        params: ChainParams {
            network: NetworkId(77),
            difficulty: 100_000,
            // The fastest scheme to derive the funded accounts' keys with.
            scheme: SignatureScheme::MlDsa44,
        },
        relay_txs: true,
        producer_id: None,
        txs_per_minute: 0,
        split_accounts: false,
        seed: 1,
        data_dir: None,
        metrics_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        status_interval: Duration::from_secs(1),
        run_for: None,
        verbose: false,
    }
}

/// Sends `request` and returns the whole answer, up to the connection's close.
async fn exchange(metrics_addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(metrics_addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

/// The value of the sample whose name and labels are `series`.
fn sample<'a>(exposition: &'a str, series: &str) -> &'a str {
    exposition
        .lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no sample of {series} in:\n{exposition}"))
}

async fn scrape_a_relay_at_genesis(printed: Printed) {
    let started = Instant::now();
    let metrics_addr = loop {
        if let Some(metrics_addr) = printed.metrics_addr() {
            break metrics_addr;
        }
        assert!(started.elapsed() < WAIT, "no `metrics on` line");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let answer = exchange(metrics_addr, b"GET /metrics HTTP/1.1\r\nHost: node\r\n\r\n").await;
    let (head, exposition) = answer.split_once("\r\n\r\n").unwrap();
    let mut head_lines = head.split("\r\n");
    assert_eq!(head_lines.next(), Some("HTTP/1.1 200 OK"));
    assert_eq!(
        head_lines.collect::<Vec<_>>(),
        vec![
            "Content-Type: text/plain; version=0.0.4; charset=utf-8".to_string(),
            format!("Content-Length: {}", exposition.len()),
            "Connection: close".to_string(),
        ]
    );
    assert_eq!(
        sample(
            exposition,
            "spq_info{network=\"77\",scheme=\"ML-DSA-44\",role=\"relay\"}"
        ),
        "1"
    );
    assert_eq!(sample(exposition, "spq_difficulty_hashes"), "100000");
    assert_eq!(sample(exposition, "spq_chain_height"), "0");
    assert_eq!(
        sample(exposition, "spq_chain_tip_timestamp_seconds"),
        GENESIS_TIMESTAMP.to_string()
    );
    assert_eq!(sample(exposition, "spq_chain_tip_gas"), "0");
    assert_eq!(sample(exposition, "spq_chain_gas"), "0");
    assert_eq!(sample(exposition, "spq_peers"), "0");
    assert_eq!(sample(exposition, "spq_pool_txs"), "0");
    assert_eq!(sample(exposition, "spq_miner_hashes_total"), "0");
    assert_eq!(sample(exposition, "spq_signatures_verified_total"), "0");
    // The process started within this test.
    let start_time: u64 = sample(exposition, "spq_process_start_time_seconds")
        .parse()
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        (now - WAIT.as_secs()..=now).contains(&start_time),
        "{start_time}"
    );
    // No wallet in this process.
    assert!(!exposition.contains("spq_wallet_"));

    // Every scrape reads the figures again: the tip is the same one.
    let again = exchange(metrics_addr, b"GET /metrics HTTP/1.0\r\n\r\n").await;
    assert_eq!(
        sample(&again, "spq_chain_tip_hash_prefix"),
        sample(exposition, "spq_chain_tip_hash_prefix")
    );

    let not_found = exchange(metrics_addr, b"GET / HTTP/1.1\r\n\r\n").await;
    assert!(
        not_found.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "{not_found}"
    );
    let not_allowed = exchange(metrics_addr, b"DELETE /metrics HTTP/1.1\r\n\r\n").await;
    assert!(
        not_allowed.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "{not_allowed}"
    );
    // A head that never ends is cut off at the limit, and one cut short by the peer is not
    // taken for a whole request.
    let endless = exchange(metrics_addr, &vec![b'a'; MAX_REQUEST_BYTES]).await;
    assert!(
        endless.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "{endless}"
    );
    let mut cut_short = TcpStream::connect(metrics_addr).await.unwrap();
    cut_short
        .write_all(b"GET /metrics HTTP/1.1\r\n")
        .await
        .unwrap();
    cut_short.shutdown().await.unwrap();
    let mut answer = String::new();
    cut_short.read_to_string(&mut answer).await.unwrap();
    assert!(
        answer.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "{answer}"
    );

    // Connections that send nothing do not keep a scrape from being answered.
    let mut silent_connections = Vec::new();
    for _ in 0..4 {
        silent_connections.push(TcpStream::connect(metrics_addr).await.unwrap());
    }
    let answer = exchange(metrics_addr, b"GET /metrics HTTP/1.1\r\n\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");

    // With every slot held by a silent connection, the next one is closed unanswered.
    // Connections are accepted in the order they were made, so the slots are taken first.
    while silent_connections.len() < MAX_CONCURRENT_SCRAPES {
        silent_connections.push(TcpStream::connect(metrics_addr).await.unwrap());
    }
    let mut turned_away = TcpStream::connect(metrics_addr).await.unwrap();
    let mut answer = String::new();
    // The close arrives as an end of stream, or as a reset.
    let _ = turned_away.read_to_string(&mut answer).await;
    assert_eq!(answer, "");
    // Once they are gone, scrapes are answered again.
    drop(silent_connections);
    let started = Instant::now();
    loop {
        let mut stream = TcpStream::connect(metrics_addr).await.unwrap();
        let mut answer = String::new();
        let sent = stream.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await;
        let received = stream.read_to_string(&mut answer).await;
        if sent.is_ok() && received.is_ok() && !answer.is_empty() {
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            break;
        }
        assert!(started.elapsed() < WAIT, "scrapes stayed refused");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scrape_reads_the_figures_of_a_running_process() {
    let printed = Printed::default();
    let config = relay_config();
    let mut out = printed.clone();
    tokio::select! {
        stopped = run(&config, &mut out) => panic!("the process stopped: {:?}", stopped.map(|_| ())),
        () = scrape_a_relay_at_genesis(printed) => {}
    }
}

#[tokio::test]
async fn a_taken_metrics_address_fails_the_start() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = DevnetConfig {
        metrics_listen: Some(taken.local_addr().unwrap()),
        ..relay_config()
    };
    let mut out = Vec::new();
    let error = run(&config, &mut out).await.unwrap_err();
    assert!(
        matches!(&error, starknet_pq_producer::runner::RunError::Io(io_error)
            if io_error.kind() == io::ErrorKind::AddrInUse),
        "{error}"
    );
    // Nothing was started before the failure.
    assert_eq!(out, b"");
}
