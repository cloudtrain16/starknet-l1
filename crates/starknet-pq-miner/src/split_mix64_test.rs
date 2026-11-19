use super::*;

#[test]
fn the_first_outputs_are_the_reference_implementations() {
    // The first outputs of Vigna's `splitmix64.c` seeded with 1234567, as listed with the
    // reference implementation of xoshiro256** that it seeds
    // (https://rosettacode.org/wiki/Pseudo-random_numbers/Splitmix64).
    let mut generator = SplitMix64::new(1_234_567);
    assert_eq!(
        [
            generator.next_u64(),
            generator.next_u64(),
            generator.next_u64(),
            generator.next_u64(),
            generator.next_u64(),
        ],
        [
            6_457_827_717_110_365_317,
            3_203_168_211_198_807_973,
            9_817_491_932_198_370_423,
            4_593_380_528_125_082_431,
            16_408_922_859_458_223_821,
        ]
    );
}

#[test]
fn the_same_seed_gives_the_same_draws() {
    let (mut first, mut second) = (SplitMix64::new(7), SplitMix64::new(7));
    for _ in 0..100 {
        assert_eq!(first.below(10), second.below(10));
    }
}

#[test]
fn draws_below_a_bound_are_below_it_and_spread_evenly() {
    let mut generator = SplitMix64::new(42);
    let mut counts = [0u32; 3];
    for _ in 0..30_000 {
        let draw = generator.below(3);
        counts[usize::try_from(draw).unwrap()] += 1;
    }
    // 10,000 each on average, with a standard deviation near 82.
    for count in counts {
        assert!((9_500..=10_500).contains(&count), "{counts:?}");
    }
    assert_eq!(generator.below(1), 0);
}

#[test]
#[should_panic(expected = "nothing is below zero")]
fn a_zero_bound_panics() {
    SplitMix64::new(0).below(0);
}
