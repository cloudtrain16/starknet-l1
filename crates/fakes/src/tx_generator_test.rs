use std::collections::{BTreeMap, HashSet};

use ledger_core::{Address, Amount, Digest, Encode, ServerAction, TxOutput, decode_exact};

use crate::{FakeTxGenerator, MIN_FAKE_FEE_AGG};

#[test]
fn test_generated_outputs_have_the_fee_part_shape() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    for _ in 0..50 {
        let output = generator.output();
        let fee_actions = output.body.actions_fee.as_slice();
        assert!(
            (1..=3).contains(&fee_actions.len()),
            "{} fee actions",
            fee_actions.len()
        );
        assert!(
            fee_actions
                .iter()
                .all(|action| matches!(action, ServerAction::WriteOnce { .. })),
            "fee actions {fee_actions:?}"
        );
        assert!(
            output.body.actions_main.len() <= 3,
            "{} main actions",
            output.body.actions_main.len()
        );
        // One or two 1-byte values, then optionally one 16-byte value.
        let fee_value_lens: Vec<usize> = fee_actions.iter().map(value_len).collect();
        let (num_one_byte, rest) = match fee_value_lens.as_slice() {
            [rest @ .., 16] => (fee_value_lens.len() - 1, rest),
            all => (all.len(), all),
        };
        assert!(
            (1..=2).contains(&num_one_byte),
            "fee values {fee_value_lens:?}"
        );
        assert!(
            rest.iter().all(|len| *len == 1),
            "fee values {fee_value_lens:?}"
        );
        for action in output.body.actions_main.as_slice() {
            match action {
                ServerAction::WriteOnce { value, .. } => {
                    let value_len = value.as_slice().len();
                    assert!(
                        (1..=48).contains(&value_len),
                        "main value of {value_len} bytes"
                    );
                }
                ServerAction::AppendToVec { entry, .. } => {
                    let entry_len = entry.as_slice().len();
                    assert!(
                        (32..=255).contains(&entry_len),
                        "entry of {entry_len} bytes"
                    );
                }
            }
        }
    }
}

#[test]
fn test_generator_produces_every_shape_it_documents() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    let mut fee_shapes: BTreeMap<Vec<usize>, usize> = BTreeMap::new();
    let mut main_action_counts: BTreeMap<usize, usize> = BTreeMap::new();
    let mut num_main_write_once = 0;
    let mut num_main_append = 0;
    for _ in 0..50 {
        let output = generator.output();
        let fee_value_lens: Vec<usize> = output
            .body
            .actions_fee
            .as_slice()
            .iter()
            .map(value_len)
            .collect();
        *fee_shapes.entry(fee_value_lens).or_default() += 1;
        let main_actions = output.body.actions_main.as_slice();
        *main_action_counts.entry(main_actions.len()).or_default() += 1;
        for action in main_actions {
            match action {
                ServerAction::WriteOnce { .. } => num_main_write_once += 1,
                ServerAction::AppendToVec { .. } => num_main_append += 1,
            }
        }
    }
    // Pinned for seed 8: every fee-part shape (value lengths), every main-part action count and
    // both main-part action kinds occur.
    assert_eq!(
        fee_shapes,
        BTreeMap::from([
            (vec![1], 10),
            (vec![1, 1], 15),
            (vec![1, 1, 16], 13),
            (vec![1, 16], 12),
        ])
    );
    assert_eq!(
        main_action_counts,
        BTreeMap::from([(0, 14), (1, 15), (2, 12), (3, 9)])
    );
    assert_eq!((num_main_write_once, num_main_append), (34, 32));
}

#[test]
fn test_generated_fees_stay_in_their_documented_ranges() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    let fees: Vec<(u128, u128)> = (0..500)
        .map(|_| {
            let body = generator.output().body;
            (*body.fee_agg, *body.fee_cong)
        })
        .collect();
    assert_eq!(MIN_FAKE_FEE_AGG, Amount(100));
    for (fee_agg, fee_cong) in &fees {
        assert!((100..=999).contains(fee_agg), "aggregator fee {fee_agg}");
        assert!((1..=10_000).contains(fee_cong), "congestion fee {fee_cong}");
    }
    // Pinned for seed 8, so a change to either draw fails even while it stays in range.
    assert_eq!(
        fees[..4],
        [(694, 9744), (433, 6745), (510, 8087), (830, 2657)]
    );
}

#[test]
fn test_generated_outputs_are_distinct() {
    let mut generator = FakeTxGenerator::new(9, aggregator());
    let tx_hashes: HashSet<_> = (0..200).map(|_| generator.output().tx_hash()).collect();
    assert_eq!(tx_hashes.len(), 200);
}

#[test]
fn test_same_seed_gives_the_same_outputs() {
    let mut first = FakeTxGenerator::new(42, aggregator());
    let mut second = FakeTxGenerator::new(42, aggregator());
    for _ in 0..20 {
        assert_eq!(first.output(), second.output());
    }
}

#[test]
fn test_generated_outputs_round_trip_through_the_encoding() {
    let mut generator = FakeTxGenerator::new(10, aggregator());
    for _ in 0..20 {
        let output = generator.output();
        assert_eq!(decode_exact::<TxOutput>(&output.encode()), Ok(output));
    }
}

fn aggregator() -> Address {
    Address(Digest([0xa9; 32]))
}

fn value_len(action: &ServerAction) -> usize {
    match action {
        ServerAction::WriteOnce { value, .. } => value.as_slice().len(),
        ServerAction::AppendToVec { entry, .. } => entry.as_slice().len(),
    }
}
