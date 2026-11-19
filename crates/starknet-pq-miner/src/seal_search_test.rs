use starknet_pq_p2p::hash::{BlockHash, Digest};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::units::Target;

use super::*;

const CHAIN_ID: ChainId = ChainId(0x5350);
const MAX_NONCES: u32 = 4_096;

fn miner_address() -> Address {
    Address::from([9; 32])
}

fn header(target: Target) -> BlockHeader {
    BlockHeader {
        parent_hash: BlockHash(Digest([1; 32])),
        tx_list_commitment: Digest([2; 32]),
        gas: 5,
        base_price: 1,
        reward_address: Address::from([4; 32]),
        timestamp: 1_762_000_000,
        difficulty_target: target,
    }
}

fn job(header: &BlockHeader, extra_nonce: u64) -> BitcoinJob {
    BitcoinJob::new(&header.hash(), miner_address(), extra_nonce).unwrap()
}

#[test]
fn the_easiest_target_is_met_by_the_first_nonce() {
    let header = header(Target::EASIEST);
    let mut search = SealSearch::new(header, miner_address());
    assert_eq!(search.header(), &header);
    let result = search.grind(MAX_NONCES);
    assert_eq!(
        result,
        GrindResult {
            seal: Some(job(&header, 0).seal(0)),
            num_hashes: 1,
        }
    );
    // The seal names the miner, not the producer the reward goes to, and is the header's.
    let seal = result.seal.unwrap();
    assert_eq!(seal.miner_address, miner_address());
    assert_eq!(
        seal.check(&header.hash(), CHAIN_ID, Target::EASIEST),
        Ok(())
    );
}

#[test]
fn an_impossible_target_exhausts_the_range_and_the_search_goes_on_from_there() {
    let mut search = SealSearch::new(header(Target(0)), miner_address());
    assert_eq!(
        search.grind(100),
        GrindResult {
            seal: None,
            num_hashes: 100,
        }
    );
    assert_eq!(search.nonces_tried_in_job, 100);
    assert_eq!(search.grind(50).num_hashes, 50);
    assert_eq!(search.nonces_tried_in_job, 150);
}

#[test]
fn a_real_target_is_met_at_the_first_qualifying_nonce_in_order() {
    // One nonce in 16 qualifies on average, so a chunk holds many; the search must stop at
    // the first, and go on after it.
    let target = Target(u128::MAX / 16);
    let header = header(target);
    let job = job(&header, 0);
    let mut qualifying = (0u32..).filter(|&nonce| target.is_met_by(&job.seal(nonce).pow_digest()));
    let first = qualifying.next().unwrap();
    let second = qualifying.next().unwrap();

    let mut search = SealSearch::new(header, miner_address());
    let result = search.grind(MAX_NONCES);
    assert_eq!(result.num_hashes, u64::from(first) + 1);
    let seal = result.seal.unwrap();
    assert_eq!(seal, job.seal(first));
    assert_eq!(seal.check(&header.hash(), CHAIN_ID, target), Ok(()));

    let result = search.grind(MAX_NONCES);
    assert_eq!(result.seal, Some(job.seal(second)));
    assert_eq!(result.num_hashes, u64::from(second - first));
}

#[test]
fn a_job_out_of_nonces_is_followed_by_the_next_extra_nonce() {
    let mut search = SealSearch::new(header(Target(0)), miner_address());
    search.nonces_tried_in_job = NONCES_PER_JOB - 2;
    // The chunk is cut at the end of the job.
    assert_eq!(search.grind(5).num_hashes, 2);
    assert_eq!(search.extra_nonce, 1);
    assert_eq!(search.nonces_tried_in_job, 0);
    assert_eq!(search.grind(5).num_hashes, 5);

    let easy = header(Target::EASIEST);
    let mut search = SealSearch::new(easy, miner_address());
    search.nonces_tried_in_job = NONCES_PER_JOB - 1;
    assert_eq!(search.grind(5).seal, Some(job(&easy, 0).seal(u32::MAX)));
    assert_eq!(search.grind(5).seal, Some(job(&easy, 1).seal(0)));
}

#[test]
fn an_extra_nonce_that_holds_the_magic_is_skipped() {
    let header = header(Target::EASIEST);
    // Little-endian, this extra nonce is the magic followed by four zero bytes.
    let magic_extra_nonce = u64::from(u32::from_le_bytes([0xfa, 0xbe, 0x6d, 0x6d]));
    assert_eq!(
        BitcoinJob::new(&header.hash(), miner_address(), magic_extra_nonce),
        Err(BitcoinJobError::MagicInExtraNonce)
    );
    let (job_after, extra_nonce) =
        job_from_extra_nonce(&header, miner_address(), magic_extra_nonce);
    assert_eq!(extra_nonce, magic_extra_nonce + 1);
    assert_eq!(job_after, Some(job(&header, magic_extra_nonce + 1)));
}

#[test]
fn a_search_without_a_job_is_hopeless_and_computes_nothing() {
    let mut search = SealSearch::new(header(Target::EASIEST), miner_address());
    assert!(!search.is_hopeless());
    search.job = None;
    assert!(search.is_hopeless());
    assert_eq!(
        search.grind(MAX_NONCES),
        GrindResult {
            seal: None,
            num_hashes: 0,
        }
    );
}
