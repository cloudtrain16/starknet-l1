use starknet_pq_p2p::rules::ProofVerifier;

use super::*;

fn anchor() -> StateRoot {
    StateRoot::from([9; 32])
}

#[test]
fn the_same_seed_gives_the_same_batches_and_another_seed_differs() {
    let mut first = FakeBatches::new(2026, anchor());
    let mut same = FakeBatches::new(2026, anchor());
    let mut other = FakeBatches::new(2027, anchor());
    let batch = first.next_batch();
    assert_eq!(same.next_batch(), batch);
    assert_ne!(other.next_batch().hash(), batch.hash());
    assert_eq!(first.next_batch(), same.next_batch());
}

#[test]
fn batches_are_within_the_fake_limits_anchored_and_mock_proven() {
    let mut batches = FakeBatches::new(1, anchor());
    let mut expected_aggregator = [0; 32];
    expected_aggregator[31] = 1;
    for index in 0..100u64 {
        let batch = batches.next_batch();
        let output = batch.output();
        assert_eq!(output.anchor(), anchor());
        assert_eq!(output.aggregator(), Digest(expected_aggregator));
        assert_eq!(output.bodies(), index.to_be_bytes());
        assert!((1..=MAX_FAKE_TXS as usize).contains(&output.num_transactions()));
        for transaction in output.transactions() {
            assert!((MIN_FAKE_GAS..=MAX_FAKE_GAS).contains(&transaction.gas));
            assert!((1..=MAX_FAKE_PRICE).contains(&transaction.price));
        }
        assert!(MockProofVerifier.verify(&batch));
    }
}

#[test]
fn consecutive_batches_have_distinct_hashes() {
    let mut batches = FakeBatches::new(5, anchor());
    let hashes: std::collections::HashSet<_> =
        (0..1_000).map(|_| batches.next_batch().hash()).collect();
    assert_eq!(hashes.len(), 1_000);
}

#[test]
fn splitmix_matches_the_reference_sequence() {
    // The first outputs of SplitMix64 from seed 0, as in the reference implementation.
    let mut generator = SplitMix64(0);
    assert_eq!(generator.next_u64(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(generator.next_u64(), 0x6E78_9E6A_A1B9_65F4);
    assert_eq!(generator.next_u64(), 0x06C4_5D18_8009_454F);
}

#[test]
fn in_range_stays_within_bounds() {
    let mut generator = SplitMix64(7);
    for _ in 0..10_000 {
        assert!((3..=5).contains(&generator.in_range(3, 5)));
    }
    assert_eq!(generator.in_range(4, 4), 4);
}
