use proptest::prelude::*;
use starknet_pq_p2p::hash::Digest;
use starknet_pq_p2p::seal::ChainId;

use super::*;

const CHAIN_ID: ChainId = ChainId(0x5350);
const BATCH_SIZE: NonZeroU32 = NonZeroU32::new(4_096).unwrap();
const PROCESS_START: u64 = 0x0123_4567_89ab_cdef;
/// Little-endian, this extra nonce is the magic followed by four zero bytes.
const MAGIC_EXTRA_NONCE: u64 = u32::from_le_bytes([0xfa, 0xbe, 0x6d, 0x6d]) as u64;
/// One header in 16 meets it on average.
const ONE_IN_16: Target = Target(u128::MAX / 16);

fn work(hash_byte: u8, target: Target) -> AuxWork {
    AuxWork {
        block_hash: BlockHash(Digest([hash_byte; 32])),
        target,
    }
}

fn num_threads(num_threads: u16) -> NonZeroU16 {
    NonZeroU16::new(num_threads).unwrap()
}

fn only_run(process_start: u64) -> ExtraNonceRun {
    ExtraNonceRun::split(process_start, num_threads(1))[0]
}

fn thread(work: AuxWork) -> HashingThread {
    HashingThread::new(work, only_run(PROCESS_START), BATCH_SIZE)
}

fn job(work: AuxWork, extra_nonce: u64) -> BitcoinJob {
    BitcoinJob::new(&work.block_hash, extra_nonce).unwrap()
}

/// The first header nonce of `job` that meets `target`.
fn first_qualifying_nonce(job: &BitcoinJob, target: Target) -> u32 {
    (0u32..)
        .find(|&nonce| target.is_met_by(&job.seal(nonce).pow_digest()))
        .unwrap()
}

#[test]
fn an_easy_target_gives_a_proof_that_passes_the_check() {
    let work = work(1, ONE_IN_16);
    let job = job(work, PROCESS_START);
    let first = first_qualifying_nonce(&job, ONE_IN_16);
    let mut thread = thread(work);
    assert_eq!(thread.work(), &work);
    assert_eq!(thread.extra_nonce(), PROCESS_START);

    let step = thread.step();
    assert_eq!(
        step,
        HashingStep {
            outcome: StepOutcome::Found(job.seal(first)),
            num_hashes: u64::from(first) + 1,
        }
    );
    let StepOutcome::Found(seal) = step.outcome else {
        unreachable!("asserted above");
    };
    assert_eq!(seal.check(&work.block_hash, CHAIN_ID, ONE_IN_16), Ok(()));

    // The thread goes on after the proof, on the same extra nonce.
    let second = (first + 1..)
        .find(|&nonce| ONE_IN_16.is_met_by(&job.seal(nonce).pow_digest()))
        .unwrap();
    assert_eq!(
        thread.step(),
        HashingStep {
            outcome: StepOutcome::Found(job.seal(second)),
            num_hashes: u64::from(second - first),
        }
    );
}

#[test]
fn a_batch_without_a_proof_is_hashed_whole_and_the_next_follows_it() {
    let mut thread = thread(work(1, Target(0)));
    let nothing_found = HashingStep {
        outcome: StepOutcome::NothingFound,
        num_hashes: u64::from(BATCH_SIZE.get()),
    };
    assert_eq!(thread.step(), nothing_found);
    assert_eq!(thread.nonces_tried_in_job, 4_096);
    assert_eq!(thread.step(), nothing_found);
    assert_eq!(thread.nonces_tried_in_job, 8_192);
}

#[test]
fn new_work_restarts_from_its_first_nonce() {
    let old_work = work(1, Target(0));
    let new_work = work(2, ONE_IN_16);
    let mut thread = thread(old_work);
    assert_eq!(thread.step().outcome, StepOutcome::NothingFound);
    assert_eq!(thread.nonces_tried_in_job, 4_096);

    thread.set_work(new_work);
    assert_eq!(thread.work(), &new_work);
    assert_eq!(thread.nonces_tried_in_job, 0);
    assert_eq!(thread.extra_nonce(), PROCESS_START);
    // The proof is the first qualifying nonce counted from 0, on the new block.
    let new_job = job(new_work, PROCESS_START);
    let first = first_qualifying_nonce(&new_job, ONE_IN_16);
    assert_eq!(
        thread.step(),
        HashingStep {
            outcome: StepOutcome::Found(new_job.seal(first)),
            num_hashes: u64::from(first) + 1,
        }
    );
}

#[test]
fn the_work_a_thread_is_on_does_not_restart_it() {
    let work = work(1, Target(0));
    let mut thread = thread(work);
    assert_eq!(thread.step().outcome, StepOutcome::NothingFound);
    thread.set_work(work);
    assert_eq!(thread.nonces_tried_in_job, 4_096);
}

#[test]
fn spent_header_nonces_move_the_thread_to_its_next_extra_nonce() {
    let hard_work = work(1, Target(0));
    let mut thread = thread(hard_work);
    thread.nonces_tried_in_job = NONCES_PER_JOB - 2;
    // The batch is cut at the last header nonce.
    assert_eq!(
        thread.step(),
        HashingStep {
            outcome: StepOutcome::ExtraNonceSpent,
            num_hashes: 2,
        }
    );
    assert_eq!(thread.extra_nonce(), PROCESS_START + 1);
    assert_eq!(thread.nonces_tried_in_job, 0);
    assert_eq!(thread.job, Some(job(hard_work, PROCESS_START + 1)));
    assert_eq!(thread.step().num_hashes, 4_096);

    // A proof at the last header nonce is reported, and the next step is on the next extra
    // nonce.
    let easy_work = work(1, Target::EASIEST);
    let mut thread = HashingThread::new(easy_work, only_run(PROCESS_START), BATCH_SIZE);
    thread.nonces_tried_in_job = NONCES_PER_JOB - 1;
    assert_eq!(
        thread.step().outcome,
        StepOutcome::Found(job(easy_work, PROCESS_START).seal(u32::MAX))
    );
    assert_eq!(
        thread.step().outcome,
        StepOutcome::Found(job(easy_work, PROCESS_START + 1).seal(0))
    );
}

#[test]
fn new_work_keeps_the_extra_nonce_the_thread_reached() {
    let mut thread = thread(work(1, Target(0)));
    thread.nonces_tried_in_job = NONCES_PER_JOB - 1;
    assert_eq!(thread.step().outcome, StepOutcome::ExtraNonceSpent);

    let new_work = work(2, Target::EASIEST);
    thread.set_work(new_work);
    assert_eq!(thread.extra_nonce(), PROCESS_START + 1);
    assert_eq!(
        thread.step().outcome,
        StepOutcome::Found(job(new_work, PROCESS_START + 1).seal(0))
    );
}

#[test]
fn a_thread_past_the_last_extra_nonce_of_its_run_is_on_the_first_again() {
    let run = ExtraNonceRun {
        first: u64::MAX,
        num_extra_nonces: 2,
    };
    let mut thread = HashingThread::new(work(1, Target(0)), run, BATCH_SIZE);
    let mut extra_nonces = Vec::new();
    for _ in 0..3 {
        extra_nonces.push(thread.extra_nonce());
        thread.nonces_tried_in_job = NONCES_PER_JOB - 1;
        assert_eq!(thread.step().outcome, StepOutcome::ExtraNonceSpent);
    }
    // The run wraps at 2^64, and the thread wraps to the run's first extra nonce.
    assert_eq!(extra_nonces, [u64::MAX, 0, u64::MAX]);
}

#[test]
fn an_extra_nonce_that_holds_the_magic_is_skipped() {
    let work = work(1, Target::EASIEST);
    assert_eq!(
        BitcoinJob::new(&work.block_hash, MAGIC_EXTRA_NONCE),
        Err(BitcoinJobError::MagicInExtraNonce)
    );
    // At the start of a run.
    let mut thread = HashingThread::new(work, only_run(MAGIC_EXTRA_NONCE), BATCH_SIZE);
    assert_eq!(thread.extra_nonce(), MAGIC_EXTRA_NONCE + 1);
    assert_eq!(
        thread.step().outcome,
        StepOutcome::Found(job(work, MAGIC_EXTRA_NONCE + 1).seal(0))
    );

    // When the extra nonce before it is spent.
    let mut thread = HashingThread::new(work, only_run(MAGIC_EXTRA_NONCE - 1), BATCH_SIZE);
    assert_eq!(thread.extra_nonce(), MAGIC_EXTRA_NONCE - 1);
    thread.nonces_tried_in_job = NONCES_PER_JOB - 1;
    thread.step();
    assert_eq!(thread.extra_nonce(), MAGIC_EXTRA_NONCE + 1);
}

#[test]
fn a_block_hash_that_holds_the_magic_has_no_job_until_other_work_comes() {
    // The coinbase carries the block hash reversed, so these bytes read as the magic there.
    let mut hash_bytes = [1u8; 32];
    hash_bytes[10..14].copy_from_slice(&[0x6d, 0x6d, 0xbe, 0xfa]);
    let unsealable_work = AuxWork {
        block_hash: BlockHash(Digest(hash_bytes)),
        target: Target::EASIEST,
    };
    assert_eq!(
        BitcoinJob::new(&unsealable_work.block_hash, PROCESS_START),
        Err(BitcoinJobError::MagicInBlockHash)
    );
    let mut thread = thread(unsealable_work);
    let no_job = HashingStep {
        outcome: StepOutcome::NoJob,
        num_hashes: 0,
    };
    assert_eq!(thread.step(), no_job);
    assert_eq!(thread.step(), no_job);

    let sealable_work = work(1, Target::EASIEST);
    thread.set_work(sealable_work);
    assert_eq!(
        thread.step().outcome,
        StepOutcome::Found(job(sealable_work, PROCESS_START).seal(0))
    );
}

#[test]
fn a_process_is_split_into_equal_runs_in_thread_order() {
    let runs = ExtraNonceRun::split(u64::MAX - 1, num_threads(4));
    let quarter = u64::MAX / 4;
    assert_eq!(
        runs,
        [
            ExtraNonceRun {
                first: u64::MAX - 1,
                num_extra_nonces: quarter,
            },
            // The second run starts past 2^64, so its first extra nonce wrapped.
            ExtraNonceRun {
                first: quarter - 2,
                num_extra_nonces: quarter,
            },
            ExtraNonceRun {
                first: 2 * quarter - 2,
                num_extra_nonces: quarter,
            },
            ExtraNonceRun {
                first: 3 * quarter - 2,
                num_extra_nonces: quarter,
            },
        ]
    );
    assert_eq!(runs[1].first(), quarter - 2);
    assert_eq!(runs[1].num_extra_nonces(), quarter);

    // The most threads a process has: a run still holds 2^48 extra nonces.
    let runs = ExtraNonceRun::split(0, num_threads(u16::MAX));
    assert_eq!(runs.len(), 65_535);
    assert_eq!(runs[0].num_extra_nonces(), u64::MAX / 65_535);
    assert!(runs[0].num_extra_nonces() >= 1 << 48);
}

proptest! {
    /// Two threads of one process never hold the same extra nonce: the runs lie one after
    /// the other on the ring of 2^64 extra nonces, and all of them together do not go round
    /// it.
    #[test]
    fn two_threads_of_a_process_share_no_extra_nonce(
        process_start: u64,
        num_threads in 1u16..=u16::MAX,
        thread_draw: u16,
    ) {
        let runs = ExtraNonceRun::split(process_start, NonZeroU16::new(num_threads).unwrap());
        prop_assert_eq!(runs.len(), usize::from(num_threads));
        let num_extra_nonces = runs[0].num_extra_nonces;
        // Together the runs hold at most 2^64 - 1 extra nonces, so the last does not reach
        // the first again.
        let num_extra_nonces_of_all = u128::from(num_threads) * u128::from(num_extra_nonces);
        prop_assert!(num_extra_nonces_of_all <= u128::from(u64::MAX));

        let thread_index = thread_draw % num_threads;
        let run = runs[usize::from(thread_index)];
        prop_assert_eq!(run.num_extra_nonces, num_extra_nonces);
        // Each run starts right after the last extra nonce of the run before it.
        let distance_from_process_start = run.first.wrapping_sub(process_start);
        prop_assert_eq!(
            distance_from_process_start,
            u64::from(thread_index) * num_extra_nonces
        );
        let last_extra_nonce = run.extra_nonce(num_extra_nonces - 1);
        prop_assert_eq!(last_extra_nonce.wrapping_sub(run.first), num_extra_nonces - 1);
        if let Some(next_run) = runs.get(usize::from(thread_index) + 1) {
            prop_assert_eq!(next_run.first, last_extra_nonce.wrapping_add(1));
        }
    }

    /// A thread never leaves its run: after the last index comes the first, and after any
    /// other the next.
    #[test]
    fn a_thread_never_leaves_its_run(
        process_start: u64,
        num_threads in 1u16..=u16::MAX,
        index_draw: u64,
    ) {
        let run = ExtraNonceRun::split(process_start, NonZeroU16::new(num_threads).unwrap())[0];
        let last_index = run.num_extra_nonces - 1;
        prop_assert_eq!(run.index_after(last_index), 0);
        prop_assert_eq!(run.index_after(last_index - 1), last_index);
        let index_in_run = index_draw % last_index;
        prop_assert_eq!(run.index_after(index_in_run), index_in_run + 1);
    }
}
