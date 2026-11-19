use proptest::prelude::*;

use super::*;
use crate::seal::{ChainId, SealError, coinbase_input_script};

const TEST_CHAIN_ID: ChainId = ChainId(0x5350);

fn block_hash() -> BlockHash {
    BlockHash::from([0x11; 32])
}

fn miner_address() -> Address {
    Address::from([0x22; 32])
}

fn job(extra_nonce: u64) -> BitcoinJob {
    BitcoinJob::new(&block_hash(), miner_address(), extra_nonce).unwrap()
}

#[test]
fn a_seal_is_for_its_block_and_its_miner() {
    let seal = job(0).seal(9);
    assert_eq!(seal.miner_address, miner_address());
    assert_eq!(
        seal.check(&block_hash(), TEST_CHAIN_ID, Target::EASIEST),
        Ok(())
    );
    assert_eq!(
        seal.check(&BlockHash::from([0x12; 32]), TEST_CHAIN_ID, Target::EASIEST),
        Err(SealError::WrongAuxRoot)
    );
    let mut other_miner = seal;
    other_miner.miner_address = Address::from([0x23; 32]);
    assert_eq!(
        other_miner.check(&block_hash(), TEST_CHAIN_ID, Target::EASIEST),
        Err(SealError::WrongAuxRoot)
    );
}

#[test]
fn a_tree_of_one_leaf_has_the_same_slot_for_every_chain() {
    let seal = job(0).seal(0);
    assert!(seal.aux_branch.is_empty());
    assert_eq!(
        seal.check(&block_hash(), ChainId(1), Target::EASIEST),
        Ok(())
    );
    assert_eq!(
        seal.check(&block_hash(), ChainId(u32::MAX), Target::EASIEST),
        Ok(())
    );
}

#[test]
fn the_coinbase_is_a_bitcoin_coinbase_with_the_commitment_in_its_script() {
    let seal = job(0x0807_0605_0403_0201).seal(0);
    let input_script = coinbase_input_script(seal.coinbase_tx.as_slice()).unwrap();
    let mut commitment_reversed = Seal::commitment(&block_hash(), &miner_address()).0;
    commitment_reversed.reverse();
    let mut expected_script = vec![0x03, 0x00, 0x00, 0x00, 0xfa, 0xbe, 0x6d, 0x6d];
    expected_script.extend_from_slice(&commitment_reversed);
    expected_script.extend_from_slice(&[1, 0, 0, 0]);
    expected_script.extend_from_slice(&[0, 0, 0, 0]);
    expected_script.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(input_script, expected_script);
    assert_eq!(seal.coinbase_tx.len(), 117);
    assert!(seal.coinbase_branch.is_empty());
}

#[test]
fn the_header_holds_the_coinbase_id_and_the_nonce() {
    let seal = job(0).seal(0x0403_0201);
    let coinbase_txid = Sha256dHash::of(seal.coinbase_tx.as_slice());
    let mut expected_header = [0u8; BITCOIN_HEADER_BYTES];
    expected_header[..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x20]);
    expected_header[36..68].copy_from_slice(&coinbase_txid.0);
    expected_header[76..].copy_from_slice(&[1, 2, 3, 4]);
    assert_eq!(seal.bitcoin_header, expected_header);
}

#[test]
fn extra_nonces_give_different_headers_for_the_same_block() {
    let first = job(0).seal(0);
    let second = job(1).seal(0);
    assert_ne!(first.bitcoin_header, second.bitcoin_header);
    assert_eq!(
        second.check(&block_hash(), TEST_CHAIN_ID, Target::EASIEST),
        Ok(())
    );
}

#[test]
fn an_extra_nonce_with_the_magic_is_refused() {
    for shift in [0, 8, 32] {
        let extra_nonce = u64::from(u32::from_le_bytes(MERGED_MINING_MAGIC)) << shift;
        assert_eq!(
            BitcoinJob::new(&block_hash(), miner_address(), extra_nonce),
            Err(BitcoinJobError::MagicInExtraNonce),
            "shifted by {shift} bits"
        );
    }
    // Three bytes of the magic are not the magic.
    let almost = u64::from(u32::from_le_bytes([0xfa, 0xbe, 0x6d, 0x00]));
    assert!(BitcoinJob::new(&block_hash(), miner_address(), almost).is_ok());
}

#[test]
fn grind_stops_at_the_first_nonce_that_meets_the_target() {
    // One nonce in 16 qualifies on average.
    let target = Target(u128::MAX / 16);
    let job = job(0);
    let first_nonce = 1_000u32;
    let expected_nonce = (first_nonce..)
        .find(|&nonce| target.is_met_by(&job.seal(nonce).pow_digest()))
        .unwrap();

    let result = job.grind(target, first_nonce, 4_096);
    assert_eq!(
        result.num_hashes,
        u64::from(expected_nonce - first_nonce) + 1
    );
    let seal = result.seal.unwrap();
    assert_eq!(seal, job.seal(expected_nonce));
    assert_eq!(seal.check(&block_hash(), TEST_CHAIN_ID, target), Ok(()));
}

#[test]
fn grind_exhausts_its_range_on_an_impossible_target() {
    assert_eq!(
        job(0).grind(Target(0), 0, 100),
        GrindResult {
            seal: None,
            num_hashes: 100,
        }
    );
    assert_eq!(job(0).grind(Target::EASIEST, 0, 0).seal, None);
}

#[test]
fn grind_wraps_around_the_nonce_range() {
    let job = job(0);
    assert_eq!(
        job.grind(Target::EASIEST, u32::MAX, 2),
        GrindResult {
            seal: Some(job.seal(u32::MAX)),
            num_hashes: 1,
        }
    );
    assert_eq!(job.grind(Target(0), u32::MAX, 2).num_hashes, 2);
}

proptest! {
    #[test]
    fn every_seal_of_a_job_commits_to_its_block(
        block_hash in any::<[u8; 32]>(),
        miner_address in any::<[u8; 32]>(),
        extra_nonce in any::<u64>(),
        nonce in any::<u32>(),
    ) {
        let block_hash = BlockHash::from(block_hash);
        let Ok(job) = BitcoinJob::new(&block_hash, Address::from(miner_address), extra_nonce)
        else {
            // The magic in the commitment or the extra nonce: about one case in 2^27.
            return Ok(());
        };
        prop_assert_eq!(
            job.seal(nonce).check(&block_hash, TEST_CHAIN_ID, Target::EASIEST),
            Ok(())
        );
    }
}
