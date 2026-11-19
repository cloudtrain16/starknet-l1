use std::sync::mpsc::Sender;
use std::thread::JoinHandle as ThreadHandle;

use starknet_pq_p2p::hash::{BlockHash, Digest};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::units::Target;
use tokio::sync::mpsc::UnboundedReceiver;

use super::*;

const CHAIN_ID: ChainId = ChainId(0x5350);
const WAIT: Duration = Duration::from_secs(10);

fn miner_address() -> Address {
    Address::from([9; 32])
}

fn candidate(producer: u8, target: Target) -> (PeerId, BlockHeader) {
    (
        PeerId(u64::from(producer)),
        BlockHeader {
            parent_hash: BlockHash(Digest([1; 32])),
            tx_list_commitment: Digest([2; 32]),
            gas: 0,
            base_price: 1,
            reward_address: Address::from([producer; 32]),
            timestamp: 1_762_000_000,
            difficulty_target: target,
        },
    )
}

struct RunningThread {
    candidates: Sender<Vec<(PeerId, BlockHeader)>>,
    found: UnboundedReceiver<FoundSeal>,
    stats: Arc<MinerStats>,
    thread: ThreadHandle<()>,
}

fn start(job_refresh: Duration) -> RunningThread {
    let (candidates, candidates_rx) = channel();
    let (found_tx, found) = unbounded_channel();
    let stats = Arc::new(MinerStats::default());
    let thread_stats = Arc::clone(&stats);
    let config = SealingConfig {
        miner_address: miner_address(),
        job_refresh,
        seed: 7,
    };
    let thread =
        thread::spawn(move || sealing_thread(config, &candidates_rx, &found_tx, &thread_stats));
    RunningThread {
        candidates,
        found,
        stats,
        thread,
    }
}

impl RunningThread {
    /// The next seal the thread finds, waited for.
    fn next_found(&mut self) -> FoundSeal {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Ok(found) = self.found.try_recv() {
                return found;
            }
            assert!(Instant::now() < deadline, "no seal within {WAIT:?}");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn stop(self) {
        drop(self.candidates);
        self.thread.join().unwrap();
    }
}

#[test]
fn the_thread_seals_the_candidate_it_is_given_and_stops_with_the_channel() {
    let mut running = start(Duration::from_secs(3_600));
    let (peer, header) = candidate(1, Target::EASIEST);
    running.candidates.send(vec![(peer, header)]).unwrap();
    let found = running.next_found();
    assert_eq!((found.peer, found.block_hash), (peer, header.hash()));
    assert_eq!(found.seal.miner_address, miner_address());
    assert_eq!(
        found.seal.check(&header.hash(), CHAIN_ID, Target::EASIEST),
        Ok(())
    );
    assert_eq!(running.stats.hashes.load(Ordering::Relaxed), 1);
    assert_eq!(running.stats.jobs_started.load(Ordering::Relaxed), 1);
    running.stop();
}

#[test]
fn a_candidate_replaced_while_it_is_searched_is_not_sealed() {
    let mut running = start(Duration::from_secs(3_600));
    // No nonce seals the first candidate; the thread works on it until the list changes.
    running
        .candidates
        .send(vec![candidate(1, Target(0))])
        .unwrap();
    let deadline = Instant::now() + WAIT;
    while running.stats.hashes.load(Ordering::Relaxed) == 0 {
        assert!(
            Instant::now() < deadline,
            "the thread never started hashing"
        );
        thread::sleep(Duration::from_millis(1));
    }
    let (peer, header) = candidate(2, Target::EASIEST);
    running.candidates.send(vec![(peer, header)]).unwrap();
    let found = running.next_found();
    assert_eq!((found.peer, found.block_hash), (peer, header.hash()));
    running.stop();
}

#[test]
fn the_candidate_is_drawn_again_at_every_job_refresh() {
    let running = start(Duration::from_millis(20));
    running
        .candidates
        .send(vec![candidate(1, Target(0)), candidate(2, Target(0))])
        .unwrap();
    let deadline = Instant::now() + WAIT;
    while running.stats.jobs_started.load(Ordering::Relaxed) < 4 {
        assert!(Instant::now() < deadline, "the job was not refreshed");
        thread::sleep(Duration::from_millis(1));
    }
    running.stop();
}

#[test]
fn an_idle_thread_sleeps_until_candidates_arrive() {
    let mut running = start(Duration::from_millis(20));
    // Several refreshes pass with nothing to seal.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(running.stats.hashes.load(Ordering::Relaxed), 0);
    assert_eq!(running.stats.jobs_started.load(Ordering::Relaxed), 0);
    let (peer, header) = candidate(1, Target::EASIEST);
    running.candidates.send(vec![(peer, header)]).unwrap();
    assert_eq!(running.next_found().block_hash, header.hash());
    running.stop();
}
