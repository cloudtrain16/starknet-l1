//! The `spq-devnet` binary as real processes on disk: two producers and a wallet. Each producer
//! in turn is killed with SIGKILL while the rest keep running and is started again on its data
//! directory: it comes back at the height it had stored, the others reach it again on the
//! address it had, all processes converge on one tip, and the wallet's payments keep being
//! included.
//!
//! The processes are observed through what they print: the `listening on` line and the status
//! lines on stdout, and the `block producer started` log line on stderr.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const WAIT: Duration = Duration::from_secs(180);
/// Expected hashes per block: about a block a second for the one unoptimized miner, slow
/// enough for processes that print their status once a second to be seen on the same tip.
const DIFFICULTY: &str = "500000";

/// What a process printed last.
#[derive(Clone, Debug, Default)]
struct Printed {
    listen: Option<SocketAddr>,
    /// Height and short tip of the last status line.
    status: Option<(u64, String)>,
    /// `confirmed` of the wallet figures on the last status line.
    confirmed: Option<u64>,
}

/// One `spq-devnet` process. Killed when dropped, so a failed assertion leaves none behind.
struct Process {
    child: Child,
    printed: Arc<Mutex<Printed>>,
    stderr_path: PathBuf,
}

impl Process {
    /// Starts `spq-devnet <command>` with the network's flags, `--data-dir <data_dir>` and
    /// `flags`; its stderr goes to `<data_dir>.<run>.log`.
    fn start(command: &str, data_dir: &Path, run: u32, flags: &[String]) -> Self {
        let stderr_path = data_dir.with_extension(format!("{run}.log"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_spq-devnet"))
            .arg(command)
            // Fast blocks at a low difficulty: the adjustment would slow them to seconds.
            .args([
                "--network",
                "46",
                "--difficulty",
                DIFFICULTY,
                "--fixed-difficulty",
            ])
            // The scheme the devnet runs by default.
            .args(["--scheme", "SLH-BLAKE2s-128s", "--status-secs", "1"])
            // Every process derives the funded accounts' keys each time it starts, 256 of them
            // by default, and the wallet needs few.
            .args(["--funded-accounts", "8"])
            .arg("--data-dir")
            .arg(data_dir)
            .args(flags)
            .stdout(Stdio::piped())
            .stderr(File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap();
        let printed = Arc::new(Mutex::new(Printed::default()));
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let seen = Arc::clone(&printed);
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                read_stdout_line(&line, &mut seen.lock().unwrap());
            }
        });
        Self {
            child,
            printed,
            stderr_path,
        }
    }

    fn printed(&self) -> Printed {
        self.printed.lock().unwrap().clone()
    }

    fn height(&self) -> u64 {
        self.printed().status.map_or(0, |(height, _)| height)
    }

    fn confirmed(&self) -> u64 {
        self.printed().confirmed.unwrap_or(0)
    }

    /// The address the process listens on, once it printed it.
    fn listen(&self) -> SocketAddr {
        wait_for("a process to listen", || self.printed().listen)
    }

    /// The height the process logged it started at: what its storage held, before it heard
    /// from any peer.
    fn started_at_height(&self) -> u64 {
        wait_for("a process to log its start", || {
            let log = std::fs::read_to_string(&self.stderr_path).ok()?;
            let line = log
                .lines()
                .find(|line| line.contains("block producer started"))?;
            field(line, "height")?.parse().ok()
        })
    }

    /// SIGTERM, as Kubernetes stops a pod; returns whether the process exited with success and
    /// everything it logged.
    fn terminate(mut self) -> (bool, String) {
        let pid = self.child.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success()
        );
        let exited = self.child.wait().unwrap();
        let log = std::fs::read_to_string(&self.stderr_path).unwrap();
        (exited.success(), log)
    }

    /// SIGKILL: the process gets no chance to close its database.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The value of `name=value` among the line's words.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(name)?.strip_prefix('='))
}

fn read_stdout_line(line: &str, printed: &mut Printed) {
    if let Some(addr) = line.strip_prefix("listening on ") {
        printed.listen = addr.parse().ok();
    } else if let (Some(height), Some(tip)) = (field(line, "h"), field(line, "tip")) {
        printed.status = height.parse().ok().map(|height| (height, tip.to_string()));
        printed.confirmed = field(line, "confirmed").and_then(|confirmed| confirmed.parse().ok());
    }
}

/// Polls `check` until it returns a value, failing after [`WAIT`].
fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits until every process printed the same height and tip, at `min_height` or above.
fn wait_for_one_tip(what: &str, processes: &[&Process], min_height: u64) -> u64 {
    wait_for(what, || {
        let first = processes[0].printed().status?;
        let same = processes
            .iter()
            .all(|process| process.printed().status.as_ref() == Some(&first));
        (same && first.0 >= min_height).then_some(first.0)
    })
}

fn producer(
    data_dir: &Path,
    run: u32,
    id: u32,
    listen: SocketAddr,
    peers: &[SocketAddr],
) -> Process {
    let mut flags = vec![
        "--producer".to_string(),
        id.to_string(),
        "--listen".to_string(),
        listen.to_string(),
    ];
    for peer in peers {
        flags.extend(["--peer".to_string(), peer.to_string()]);
    }
    Process::start("run", data_dir, run, &flags)
}

/// A miner that dials `producers` and seals their candidates.
fn miner(data_dir: &Path, producers: &[SocketAddr]) -> Process {
    let mut flags = Vec::new();
    for producer in producers {
        flags.extend(["--peer".to_string(), producer.to_string()]);
    }
    Process::start("miner", data_dir, 0, &flags)
}

#[test]
fn killed_producers_come_back_from_disk_and_the_network_converges() {
    let directory = TempDir::new().unwrap();
    let dir = |name: &str| directory.path().join(name);
    let any_port: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let first = producer(&dir("first"), 0, 1, any_port, &[]);
    let first_addr = first.listen();
    let second = producer(&dir("second"), 0, 2, any_port, &[first_addr]);
    let second_addr = second.listen();
    // One miner for both producers. It is never killed: it dials a producer that comes back
    // on its address again.
    let _miner = miner(&dir("miner"), &[first_addr, second_addr]);
    // The wallet knows only the first producer.
    let wallet = Process::start(
        "wallet",
        &dir("wallet"),
        0,
        &[
            // Ten payments a second, at the default block interval of 10 seconds.
            "--txs-per-block".to_string(),
            "100".to_string(),
            "--peer".to_string(),
            first_addr.to_string(),
        ],
    );
    assert_eq!(first.started_at_height(), 0);
    wait_for_one_tip("the first blocks", &[&first, &second, &wallet], 3);
    wait_for("the first payments in blocks", || {
        (wallet.confirmed() >= 3).then_some(())
    });

    // The second producer is killed, and the first continues.
    let killed_at = second.height();
    second.kill();
    wait_for("the first producer continuing alone", || {
        (first.height() >= killed_at + 3).then_some(())
    });
    // It comes back on its address with what it had stored, which is at least the last height
    // it printed, and catches up.
    let second = producer(&dir("second"), 1, 2, second_addr, &[first_addr]);
    let started_at = second.started_at_height();
    assert!(
        started_at >= killed_at && started_at > 0,
        "started at {started_at}, was killed at {killed_at}"
    );
    let height = wait_for_one_tip(
        "the restarted second producer catching up",
        &[&first, &second, &wallet],
        first.height() + 2,
    );

    // The first producer, the only one the wallet knows, is killed: the wallet has nobody to
    // send to, and the second continues.
    let confirmed_before = wallet.confirmed();
    let killed_at = first.height();
    first.kill();
    wait_for("the second producer continuing alone", || {
        (second.height() >= height.max(killed_at) + 3).then_some(())
    });
    // The second producer dials it again and the wallet too; the payments resume.
    let first = producer(&dir("first"), 1, 1, first_addr, &[]);
    let started_at = first.started_at_height();
    assert!(
        started_at >= killed_at,
        "started at {started_at}, was killed at {killed_at}"
    );
    wait_for_one_tip(
        "the restarted first producer catching up",
        &[&first, &second, &wallet],
        second.height() + 2,
    );
    wait_for("payments included after the restarts", || {
        (wallet.confirmed() >= confirmed_before + 3).then_some(())
    });
}

/// SIGTERM stops a process cleanly: it exits with success after closing its storage, and the
/// next run continues from what it stored.
#[test]
fn a_terminated_producer_stops_cleanly_and_continues_on_the_next_run() {
    let directory = TempDir::new().unwrap();
    let data_dir = directory.path().join("producer");
    let any_port: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let first_run = producer(&data_dir, 0, 1, any_port, &[]);
    let _miner = miner(&directory.path().join("miner"), &[first_run.listen()]);
    wait_for("the first blocks", || {
        (first_run.height() >= 3).then_some(())
    });
    let height = first_run.height();
    let (success, log) = first_run.terminate();
    assert!(success, "{log}");
    assert!(log.contains("stopped"), "{log}");

    let second_run = producer(&data_dir, 1, 1, any_port, &[]);
    assert!(second_run.started_at_height() >= height);
}
