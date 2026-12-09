use ledger_core::{
    DefinitionChange, DelayedTransfer, DelayedTransferKey, Digest, MAX_DELAYED_TRANSFER_WEIGHT,
    delayed_transfer_weight,
};
use proptest::prelude::*;

use crate::executor::StateFailure;
use crate::hash::{Address, TxHash};
use crate::release_outcome::{ReleaseEffect, ReleaseOutcome, release_commitment};
use crate::storage::{AccountConfig, AccountRecord, AlertLevel, StateRow};
use crate::test_world::{
    DAY, FUNDS, GRID, HOUR, PRODUCER, REWARD, START, STEPS, TestAccount, Tx, World, alert, change,
    fee, fresh, guarded, params_with, plain, record, tower, transfer, transfers, trivial_change,
};
use crate::tx_execution::TxFailure;

/// A chain on which these have sent their first action: the guardian, an account it guards
/// that names tower 1, and tower 1. Returns the guardian and the guarded account.
fn guarded_world() -> (World, TestAccount, TestAccount) {
    let guardian = plain(9);
    let alice = guarded(1, &guardian, vec![tower(1).address]);
    let mut world = World::new();
    for declared in [&guardian, &alice, &tower(1)] {
        world.declare(declared);
    }
    (world, guardian, alice)
}

/// The time a transfer of the guarded account requested at [`START`] is due, with no alert.
const DUE_TIME: u64 = START + 2 * HOUR;

fn outcome(tx: &Tx, effect: ReleaseEffect) -> ReleaseOutcome {
    ReleaseOutcome {
        tx_id: tx.tx_id(),
        effect,
    }
}

#[test]
fn test_a_row_is_released_by_the_first_block_stamped_at_its_release_time() {
    let (mut world, guardian, alice) = guarded_world();
    let recipient = fresh(0x51);
    let tx = transfer(&alice, 1, &[(recipient, 700)]).by_both(&guardian);
    let requested = world.apply(START, core::slice::from_ref(&tx)).unwrap();
    let balance_after_request = FUNDS - fee(requested.gas[0]);

    // A second before its release time the row is not examined: the header commits to no
    // outcome.
    let early = world.apply(DUE_TIME - 1, &[]).unwrap();
    assert_eq!(early.releases, vec![]);
    assert_eq!(early.header.release_commitment, release_commitment(&[]));
    assert_eq!(world.queue().len(), 1);
    assert_eq!(world.record(recipient), AccountRecord::default());

    // At its release time it is paid: the sender debited, the recipient's record created.
    let rows_before = world.storage.state_rows();
    let supply_before = world.total_supply();
    let released = outcome(&tx, ReleaseEffect::Released);
    let at_due_time = world.header_of(DUE_TIME, 1, &[]);
    assert_eq!(at_due_time.releases, vec![released]);
    // A header that commits to no outcome is refused, and writes nothing.
    let mut no_outcome = at_due_time.header;
    no_outcome.release_commitment = release_commitment(&[]);
    assert_eq!(
        world.apply_under(&no_outcome, &[]),
        Err(StateFailure::ReleaseCommitmentMismatch {
            expected: release_commitment(&[released])
        })
    );
    assert_eq!(world.storage.state_rows(), rows_before);
    world.apply_under(&at_due_time.header, &[]).unwrap();
    assert_eq!(world.balance(alice.address), balance_after_request - 700);
    assert_eq!(world.record(recipient), record(700, 0));
    assert_eq!(world.queue(), vec![]);
    // A release charges nothing and counts in no gas: the block mints its reward, and the
    // amount only moved.
    assert_eq!(at_due_time.header.gas, 0);
    assert_eq!(world.total_supply(), supply_before + REWARD);
    assert_eq!(
        world.balance(PRODUCER),
        3 * REWARD + u128::from(requested.gas[0]) * 3
    );
    // The reads that a producer makes of the phase agree with the block.
    world.revert(&at_due_time);
    assert_eq!(world.storage.state_rows(), rows_before);
    assert_eq!(
        world
            .executor
            .release_outcomes(&world.storage, &world.params, DUE_TIME),
        Ok(vec![released])
    );
    let fields = world
        .executor
        .block_fields(&world.storage, &world.params, 1, DUE_TIME, &[])
        .unwrap();
    assert_eq!(
        (fields.gas, fields.release_commitment),
        (0, release_commitment(&[released]))
    );
}

#[test]
fn test_a_transfer_is_dropped_as_canceled_whatever_became_of_the_change_that_canceled_it() {
    // The change that cancels is still pending when the row is read, is due by then, or was
    // itself replaced.
    for case in ["pending", "due", "replaced"] {
        let (mut world, guardian, alice) = guarded_world();
        let recipient = fresh(0x51);
        let tx = transfer(&alice, 1, &[(recipient, 700)]).by_both(&guardian);
        world.apply(START, core::slice::from_ref(&tx)).unwrap();
        let read_at = match case {
            // The owner's trivial change waits a day.
            "pending" => {
                world
                    .apply(START + 1, &[trivial_change(&alice, 2)])
                    .unwrap();
                DUE_TIME
            }
            // A change of both is due two hours after its request.
            "due" => {
                world
                    .apply(START + 1, &[trivial_change(&alice, 2).by_both(&guardian)])
                    .unwrap();
                DUE_TIME + HOUR
            }
            _ => {
                world
                    .apply(START + 1, &[trivial_change(&alice, 2)])
                    .unwrap();
                world
                    .apply(
                        START + 2,
                        &[change(&alice, 3, DefinitionChange::default()).by_both(&guardian)],
                    )
                    .unwrap();
                DUE_TIME
            }
        };
        let balance_before = world.balance(alice.address);
        let applied = world.apply(read_at, &[]).unwrap();
        assert_eq!(
            applied.releases,
            vec![outcome(&tx, ReleaseEffect::DroppedCanceled)],
            "{case}"
        );
        assert_eq!(world.queue(), vec![], "{case}");
        assert_eq!(world.balance(alice.address), balance_before, "{case}");
        assert_eq!(world.record(recipient), AccountRecord::default(), "{case}");
    }
}

#[test]
fn test_a_transfer_requested_after_a_change_is_not_canceled_by_it() {
    let (mut world, guardian, alice) = guarded_world();
    world
        .apply(START, &[trivial_change(&alice, 1).by_both(&guardian)])
        .unwrap();
    // Requested once the change is due: the row carries the count the change left.
    let tx = transfer(&alice, 2, &[(fresh(0x51), 700)]).by_both(&guardian);
    world.apply(DUE_TIME, core::slice::from_ref(&tx)).unwrap();
    let applied = world.apply(DUE_TIME + 2 * HOUR, &[]).unwrap();
    assert_eq!(
        applied.releases,
        vec![outcome(&tx, ReleaseEffect::Released)]
    );
    assert_eq!(world.balance(fresh(0x51)), 700);
}

#[test]
fn test_a_row_whose_sender_cannot_pay_its_amounts_is_dropped_and_pays_nothing() {
    let (mut world, guardian, alice) = guarded_world();
    let tx = transfer(&alice, 1, &[(fresh(0x51), 300), (fresh(0x52), 400)]).by_both(&guardian);
    world.apply(START, core::slice::from_ref(&tx)).unwrap();
    // A unit short of the two amounts: nothing is paid, not the first of them.
    world.set_balance(alice.address, 699);
    let dropped = world.apply(DUE_TIME, &[]).unwrap();
    let dropped_for_funds = outcome(&tx, ReleaseEffect::DroppedInsufficientFunds);
    assert_eq!(dropped.releases, vec![dropped_for_funds]);
    assert_eq!(
        dropped.header.release_commitment,
        release_commitment(&[dropped_for_funds])
    );
    assert_eq!(world.balance(alice.address), 699);
    assert_eq!(world.record(fresh(0x51)), AccountRecord::default());
    assert_eq!(world.record(fresh(0x52)), AccountRecord::default());
    assert_eq!(world.queue(), vec![]);

    // With exactly the amounts the row is released, and leaves nothing.
    world.revert(&dropped);
    world.set_balance(alice.address, 700);
    let released = world.apply(DUE_TIME, &[]).unwrap();
    assert_eq!(
        released.releases,
        vec![outcome(&tx, ReleaseEffect::Released)]
    );
    assert_eq!(world.balance(alice.address), 0);
    assert_eq!(world.balance(fresh(0x51)), 300);
    assert_eq!(world.balance(fresh(0x52)), 400);
}

#[test]
fn test_an_alert_raised_after_the_request_reschedules_the_row_once_per_step() {
    let (mut world, guardian, alice) = guarded_world();
    let tx = transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian);
    world.apply(START, core::slice::from_ref(&tx)).unwrap();
    world
        .apply(START + HOUR, &[alert(&tower(1), 1, AlertLevel::Low)])
        .unwrap();
    // Read as ready under the low step, a day: its release point is a day after its own
    // request, which the block has not reached.
    let low_release = START + DAY;
    let rescheduled = world.apply(DUE_TIME, &[]).unwrap();
    assert_eq!(
        rescheduled.releases,
        vec![outcome(
            &tx,
            ReleaseEffect::Rescheduled {
                release_time: low_release
            }
        )]
    );
    // The row is written under its release point, with the next sequence number.
    let queue = world.queue();
    assert_eq!(queue.len(), 1);
    assert_eq!(
        queue[0].0,
        DelayedTransferKey {
            release_time: low_release,
            sequence_number: 1
        }
    );
    assert_eq!(queue[0].1.requested_at(), START);
    assert_eq!(world.record(fresh(0x51)), AccountRecord::default());
    // Not examined before that time.
    assert_eq!(world.apply(low_release - 1, &[]).unwrap().releases, vec![]);

    // The alert rises to the medium step, two days: the row is rescheduled once more.
    world
        .apply(low_release - 1, &[alert(&tower(1), 2, AlertLevel::Medium)])
        .unwrap();
    let medium_release = START + 2 * DAY;
    assert_eq!(
        world.apply(low_release, &[]).unwrap().releases,
        vec![outcome(
            &tx,
            ReleaseEffect::Rescheduled {
                release_time: medium_release
            }
        )]
    );
    // The alert is still active at the new release point, which the row has now waited: it
    // is released, and not rescheduled twice under one step.
    assert!(medium_release < START + HOUR + 2 * DAY);
    assert_eq!(
        world.apply(medium_release, &[]).unwrap().releases,
        vec![outcome(&tx, ReleaseEffect::Released)]
    );
    assert_eq!(world.balance(fresh(0x51)), 700);
}

#[test]
fn test_a_row_that_has_waited_the_active_step_is_released() {
    let (mut world, guardian, alice) = guarded_world();
    let tx = transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian);
    world.apply(START, core::slice::from_ref(&tx)).unwrap();
    world
        .apply(START + HOUR, &[alert(&tower(1), 1, AlertLevel::Low)])
        .unwrap();
    // No block reads the row until a day after its request: the low alert is still active,
    // and the row has waited its step.
    let applied = world.apply(START + DAY, &[]).unwrap();
    assert_eq!(
        applied.releases,
        vec![outcome(&tx, ReleaseEffect::Released)]
    );
    // A second earlier it would have been rescheduled to that time.
    world.revert(&applied);
    assert_eq!(
        world.apply(START + DAY - 1, &[]).unwrap().releases,
        vec![outcome(
            &tx,
            ReleaseEffect::Rescheduled {
                release_time: START + DAY
            }
        )]
    );
}

#[test]
fn test_a_release_point_off_the_grid_is_rounded_up_to_it() {
    let (mut world, guardian, alice) = guarded_world();
    // Requested seven seconds past a grid point: two hours later is off the grid, and the
    // row is due at the next point of it.
    let tx = transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian);
    world.apply(START + 7, core::slice::from_ref(&tx)).unwrap();
    let release_time = START + 2 * HOUR + GRID;
    assert_eq!(world.queue()[0].0.release_time, release_time);
    world
        .apply(START + HOUR, &[alert(&tower(1), 1, AlertLevel::Low)])
        .unwrap();
    // Under the low step it is due a day after its request, rounded up the same way.
    let rescheduled_to = START + DAY + GRID;
    assert_eq!(
        world.apply(release_time, &[]).unwrap().releases,
        vec![outcome(
            &tx,
            ReleaseEffect::Rescheduled {
                release_time: rescheduled_to
            }
        )]
    );
    // A second before that point it is not examined, and at it it is released.
    assert_eq!(
        world.apply(rescheduled_to - 1, &[]).unwrap().releases,
        vec![]
    );
    assert_eq!(
        world.apply(rescheduled_to, &[]).unwrap().releases,
        vec![outcome(&tx, ReleaseEffect::Released)]
    );
}

#[test]
fn test_in_the_block_stamped_at_an_alerts_expiry_the_alert_reschedules_nothing() {
    let (mut world, guardian, alice) = guarded_world();
    // A low alert is active at the request, so the row is due a day after its request.
    world
        .apply(START, &[alert(&tower(1), 1, AlertLevel::Low)])
        .unwrap();
    let tx = transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian);
    let requested_at = START + HOUR;
    world
        .apply(requested_at, core::slice::from_ref(&tx))
        .unwrap();
    // The alert rises to the high step and keeps the time it was raised: it expires a week
    // after that, an hour before the row has waited a week.
    world
        .apply(START + 2 * HOUR, &[alert(&tower(1), 2, AlertLevel::High)])
        .unwrap();
    let expiry = START + STEPS[2];
    // In the last second before the expiry the alert is active: the row is rescheduled.
    let before_expiry = world.apply(expiry - 1, &[]).unwrap();
    assert_eq!(
        before_expiry.releases,
        vec![outcome(
            &tx,
            ReleaseEffect::Rescheduled {
                release_time: requested_at + STEPS[2]
            }
        )]
    );
    // In the block stamped at the expiry it is not: the row is released.
    world.revert(&before_expiry);
    assert_eq!(
        world.apply(expiry, &[]).unwrap().releases,
        vec![outcome(&tx, ReleaseEffect::Released)]
    );
}

#[test]
fn test_the_phase_stops_at_the_first_row_that_does_not_fit_its_budget() {
    // A block releases at most the weight of the heaviest transfer.
    let guardian = plain(9);
    let alice = guarded(1, &guardian, vec![]);
    let mut world = World::on(params_with(&STEPS, MAX_DELAYED_TRANSFER_WEIGHT));
    world.declare(&guardian);
    world.declare(&alice);
    // A light row, the heaviest row, and a light row behind it, due at the same time.
    let sixteen_new: Vec<(Address, u128)> = (0..16).map(|index| (fresh(0x60 + index), 1)).collect();
    let light_first = transfer(&alice, 1, &[(guardian.address, 5)]).by_both(&guardian);
    let heaviest = transfer(&alice, 2, &sixteen_new).by_both(&guardian);
    let light_behind = transfer(&alice, 3, &[(guardian.address, 7)]).by_both(&guardian);
    world
        .apply(
            START,
            &[light_first.clone(), heaviest.clone(), light_behind.clone()],
        )
        .unwrap();
    let weights: Vec<u64> = world
        .queue()
        .iter()
        .map(|(_, delayed_transfer)| delayed_transfer_weight(delayed_transfer))
        .collect();
    assert_eq!(weights, [20_500, 348_000, 20_500]);
    // The first fits. The heaviest does not fit what is left, and the phase does not look
    // past it for the light row behind, which would fit.
    assert_eq!(
        world.apply(DUE_TIME, &[]).unwrap().releases,
        vec![outcome(&light_first, ReleaseEffect::Released)]
    );
    assert_eq!(world.queue().len(), 2);
    // What was ready and not reached is first in the next block: the heaviest takes the
    // whole budget, and the light row waits one block more.
    assert_eq!(
        world.apply(DUE_TIME + 1, &[]).unwrap().releases,
        vec![outcome(&heaviest, ReleaseEffect::Released)]
    );
    assert_eq!(
        world.apply(DUE_TIME + 2, &[]).unwrap().releases,
        vec![outcome(&light_behind, ReleaseEffect::Released)]
    );
    assert_eq!(world.queue(), vec![]);
    assert_eq!(world.balance(fresh(0x6f)), 1);
}

#[test]
fn test_a_queue_row_whose_sender_has_no_config_row_fails_the_block() {
    let mut world = World::new();
    let tx_id = TxHash(Digest([0x77; 32]));
    world.seed(vec![
        StateRow::Account(fresh(0x71), record(FUNDS, 1)),
        StateRow::DelayedTransfer(
            DelayedTransferKey {
                release_time: START,
                sequence_number: 0,
            },
            Some(
                DelayedTransfer::new(
                    tx_id,
                    fresh(0x71),
                    START - 2 * HOUR,
                    0,
                    0,
                    transfers(&[(fresh(0x51), 5)]),
                )
                .unwrap(),
            ),
        ),
        StateRow::DelayedSequence(1),
    ]);
    let rows_before = world.storage.state_rows();
    let failure = StateFailure::Release {
        failure: TxFailure::DelayedTransferSenderHasNoConfig { tx_id },
    };
    assert_eq!(world.apply(START, &[]), Err(failure));
    assert_eq!(world.storage.state_rows(), rows_before);
    assert_eq!(
        world
            .executor
            .release_outcomes(&world.storage, &world.params, START),
        Err(failure)
    );
    assert_eq!(
        world
            .executor
            .block_fields(&world.storage, &world.params, 1, START, &[]),
        Err(failure)
    );
    // The row is not ready a second earlier, and the block is valid.
    assert_eq!(world.apply(START - 1, &[]).unwrap().releases, vec![]);
}

/// A row of the queue as a generated state seeds it.
#[derive(Clone, Debug)]
struct SeededRow {
    /// Which of the three seeded accounts sent it.
    sender_index: usize,
    /// Its release time, in grid cells after [`START`].
    release_cell: u64,
    cancel_count: u64,
    amounts: Vec<u128>,
    /// How many of its recipients have no record, which its request paid for.
    num_new_recipients: usize,
}

fn arbitrary_seeded_row() -> impl Strategy<Value = SeededRow> {
    (
        0usize..3,
        0u64..6,
        0u64..2,
        proptest::collection::vec(1u128..600, 1..=16),
        any::<proptest::sample::Index>(),
    )
        .prop_map(
            |(sender_index, release_cell, cancel_count, amounts, num_new_recipients)| SeededRow {
                sender_index,
                release_cell,
                cancel_count,
                num_new_recipients: num_new_recipients.index(amounts.len() + 1),
                amounts,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// On any queue and at any timestamp, the phase examines the rows in key order from the
    /// head, none whose release time is above the timestamp, within its budget, and stops
    /// only where the next row is not ready or does not fit. It releases no row whose count
    /// is stale and none before its release point under the active alert, creates and
    /// destroys no coin, and is undone exactly.
    #[test]
    fn test_the_release_phase_keeps_its_budget_and_releases_only_what_is_due_and_alive(
        seeded_rows in proptest::collection::vec(arbitrary_seeded_row(), 0..24),
        balances in proptest::collection::vec(prop_oneof![Just(0u128), Just(500), Just(FUNDS)], 3),
        cancel_counts in proptest::collection::vec(0u64..2, 3),
        alert_level in proptest::sample::select(AlertLevel::ALL.to_vec()),
        alert_cell in 0u64..4,
        now_offset in 0u64..(7 * GRID),
        has_small_budget in any::<bool>(),
    ) {
        let block_release_gas_limit = if has_small_budget {
            MAX_DELAYED_TRANSFER_WEIGHT
        } else {
            3 * MAX_DELAYED_TRANSFER_WEIGHT
        };
        let mut world = World::on(params_with(&STEPS, block_release_gas_limit));
        let guardian = plain(9);
        let senders: Vec<TestAccount> = (1..=3)
            .map(|seed| guarded(seed, &guardian, vec![tower(1).address]))
            .collect();
        // The transfers were requested off the grid, less than a cell more than two hours
        // before the first release time.
        let requested_at = START - 2 * HOUR - 7;
        let mut rows = vec![StateRow::Account(
            tower(1).address,
            AccountRecord {
                alert_level,
                alert_raised_at: requested_at + alert_cell * GRID,
                ..record(FUNDS, 1)
            },
        )];
        for (index, sender) in senders.iter().enumerate() {
            rows.push(StateRow::Account(sender.address, record(balances[index], 1)));
            rows.push(StateRow::AccountConfig(
                sender.address,
                Some(AccountConfig::from_parts(
                    sender.definition().clone(),
                    cancel_counts[index],
                    None,
                )),
            ));
        }
        for (sequence_number, seeded_row) in seeded_rows.iter().enumerate() {
            let sequence_number = u64::try_from(sequence_number).unwrap();
            let list: Vec<(Address, u128)> = seeded_row
                .amounts
                .iter()
                .enumerate()
                .map(|(index, amount)| {
                    // The first recipients are new addresses, the others the guardian.
                    let recipient = if index < seeded_row.num_new_recipients {
                        fresh(0x40 + u8::try_from(index).unwrap())
                    } else {
                        guardian.address
                    };
                    (recipient, *amount)
                })
                .collect();
            let mut tx_id = [0u8; 32];
            tx_id[..8].copy_from_slice(&sequence_number.to_le_bytes());
            rows.push(StateRow::DelayedTransfer(
                DelayedTransferKey {
                    release_time: START + seeded_row.release_cell * GRID,
                    sequence_number,
                },
                Some(
                    DelayedTransfer::new(
                        TxHash(Digest(tx_id)),
                        senders[seeded_row.sender_index].address,
                        requested_at,
                        seeded_row.cancel_count,
                        u8::try_from(seeded_row.num_new_recipients).unwrap(),
                        transfers(&list),
                    )
                    .unwrap(),
                ),
            ));
        }
        if !seeded_rows.is_empty() {
            rows.push(StateRow::DelayedSequence(u64::try_from(seeded_rows.len()).unwrap()));
        }
        world.seed(rows);

        let now = START + now_offset;
        // The tower's alert is raised about two hours before `now` and its step is at least a
        // day, so it is active at `now` whenever its level names a step. Every sender names
        // the tower, and waits the longer of its two hours and that step, up to the grid.
        let active_step_seconds = match alert_level {
            AlertLevel::None => 0,
            AlertLevel::Low => STEPS[0],
            AlertLevel::Medium => STEPS[1],
            AlertLevel::High => STEPS[2],
        };
        let wait_seconds = active_step_seconds.max(2 * HOUR);
        let release_point = (requested_at + wait_seconds).div_ceil(GRID) * GRID;
        let queue_before = world.queue();
        let rows_before = world.storage.state_rows();
        let supply_before = world.total_supply();
        let applied = world.apply(now, &[]).unwrap();

        // The rows examined are the head of the queue, in order.
        let num_examined = applied.releases.len();
        prop_assert!(num_examined <= queue_before.len());
        let mut budget_left = block_release_gas_limit;
        for (outcome, (key, delayed_transfer)) in applied.releases.iter().zip(&queue_before) {
            prop_assert_eq!(outcome.tx_id, delayed_transfer.tx_id());
            prop_assert!(key.release_time <= now);
            let weight = delayed_transfer_weight(delayed_transfer);
            prop_assert!(weight <= budget_left, "the phase went over its budget");
            budget_left -= weight;
            let sender_index = senders
                .iter()
                .position(|sender| sender.address == delayed_transfer.sender())
                .unwrap();
            let is_stale = delayed_transfer.cancel_count() != cancel_counts[sender_index];
            prop_assert_eq!(outcome.effect == ReleaseEffect::DroppedCanceled, is_stale);
            // A row that is alive is rescheduled to its release point when that is above
            // the timestamp, and paid or dropped for funds only when it is not.
            match outcome.effect {
                ReleaseEffect::DroppedCanceled => {}
                ReleaseEffect::Rescheduled { release_time } => {
                    prop_assert_eq!(release_time, release_point);
                    prop_assert!(release_point > now);
                }
                ReleaseEffect::Released | ReleaseEffect::DroppedInsufficientFunds => {
                    prop_assert!(release_point <= now);
                }
            }
        }
        // It stopped at a row that is not ready or does not fit, or at the end of the queue.
        if let Some((key, delayed_transfer)) = queue_before.get(num_examined) {
            prop_assert!(
                key.release_time > now || delayed_transfer_weight(delayed_transfer) > budget_left
            );
        }
        // The block has no transaction: it mints its reward, and the releases only move.
        prop_assert_eq!(world.total_supply(), supply_before + REWARD);
        prop_assert_eq!(
            applied.header.release_commitment,
            release_commitment(&applied.releases)
        );
        world.revert(&applied);
        prop_assert_eq!(world.storage.state_rows(), rows_before);
    }
}
