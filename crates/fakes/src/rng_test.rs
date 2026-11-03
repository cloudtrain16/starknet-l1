use std::collections::HashSet;

use ledger_core::{LedgerHash, LedgerHasher};

use crate::rng::{FAKE_RNG_TAG, FakeRng};

#[test]
fn test_stream_is_the_tagged_hash_of_seed_and_block_index() {
    let mut rng = FakeRng::from_seed(5);
    let mut first_block_preimage = 5u64.to_le_bytes().to_vec();
    first_block_preimage.extend(0u64.to_le_bytes());
    let mut second_block_preimage = 5u64.to_le_bytes().to_vec();
    second_block_preimage.extend(1u64.to_le_bytes());
    let mut expected = LedgerHasher::hash(FAKE_RNG_TAG, &first_block_preimage)
        .0
        .to_vec();
    expected.extend(LedgerHasher::hash(FAKE_RNG_TAG, &second_block_preimage).0);
    // Reads that straddle a block boundary see the same stream as one long read.
    let mut streamed = rng.bytes(20);
    streamed.extend(rng.bytes(44));
    assert_eq!(streamed, expected);
}

#[test]
fn test_below_is_the_next_little_endian_u64_modulo_the_bound() {
    let mut rng = FakeRng::from_seed(6);
    let mut first_block_preimage = 6u64.to_le_bytes().to_vec();
    first_block_preimage.extend(0u64.to_le_bytes());
    let first_block = LedgerHasher::hash(FAKE_RNG_TAG, &first_block_preimage).0;
    // A 32-byte block holds four draws.
    let draws: Vec<u64> = first_block
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_le_bytes(*chunk))
        .collect();
    for (draw, bound) in draws.iter().zip([3, 7, 1_000, u64::MAX]) {
        assert_eq!(rng.below(bound), draw % bound, "bound {bound}");
    }
}

#[test]
fn test_below_reaches_every_value_of_a_small_bound() {
    let mut rng = FakeRng::from_seed(6);
    let seen: HashSet<u64> = (0..100).map(|_| rng.below(3)).collect();
    assert_eq!(seen, HashSet::from([0, 1, 2]));
}

#[test]
#[should_panic(expected = "FakeRng::below needs a positive bound")]
fn test_below_zero_panics() {
    FakeRng::from_seed(1).below(0);
}
