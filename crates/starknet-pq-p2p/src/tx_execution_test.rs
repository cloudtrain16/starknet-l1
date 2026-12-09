use ledger_core::{
    AccountDefinitionError, AccountDelays, ActionBodyError, BoundedVec, CancelBody,
    DefinitionChange, DefinitionDelayError, DelayedTransfer, DelayedTransferKey, ExecuteBody,
    KeyHash, PendingChange, PendingNotDue, RecoveryDelay, SignerSet, TransactionBody,
    TransactionVersion,
};

use proptest::prelude::*;

use crate::hash::TxHash;
use crate::storage::{AccountConfig, AccountDefinition, AccountRecord, AlertLevel};
use crate::test_world::{
    DAY, FUNDS, GRID, HOUR, MIN_TRANSFER_DELAY, NETWORK, PRICE, PRIORITY, PRODUCER, REWARD, START,
    STEPS, TIP_CAP, TestAccount, Tx, World, account, account_of, alert, change, fee, fresh,
    guarded, key_hash, params_with, plain, record, tower, transfer, transfers, trivial_change,
};
use crate::transaction::{Amount, Nonce};
use crate::tx_execution::{SignerRole, TxFailure};

// The gas of the test transactions, by the gas table: a signature is 50,000, a body byte 16,
// a balance change 500, a new record 20,000, the row of a delayed transfer 20,000, a
// definition byte 64.

/// What every action pays for: `num_signatures` signatures, the bytes of its body, the
/// sender's balance change, and the bytes of the definition it declares.
fn base_gas(tx: &Tx, num_signatures: u64) -> u64 {
    let body = tx.action_body();
    let num_declared_bytes = body
        .declaration
        .as_ref()
        .map_or(0, |declaration| declaration.definition.encoded_len());
    num_signatures * 50_000 + body.encoded_len() as u64 * 16 + 500 + num_declared_bytes as u64 * 64
}

/// The last timestamp on the grid: no due time is above it.
const LAST_GRID_TIME: u64 = u64::MAX - u64::MAX % GRID;

/// A chain on which these have sent their first action: the guardian, an account it guards
/// that names tower 1, and towers 1 and 2. Returns the guardian and the guarded account.
fn guarded_world() -> (World, TestAccount, TestAccount) {
    let guardian = plain(9);
    let alice = guarded(1, &guardian, vec![tower(1).address]);
    let mut world = World::new();
    for declared in [&guardian, &alice, &tower(1), &tower(2)] {
        world.declare(declared);
    }
    (world, guardian, alice)
}

/// A change of the one key of an account to the key of `seed`.
fn key_change(seed: u8) -> DefinitionChange {
    DefinitionChange {
        key_hashes: Some(BoundedVec::new(vec![key_hash(seed)]).unwrap()),
        ..DefinitionChange::default()
    }
}

/// The definition of `account` with its one key replaced by the key of `seed`.
fn with_key(account: &TestAccount, seed: u8) -> AccountDefinition {
    account.definition().with_change(&key_change(seed)).unwrap()
}

#[test]
fn test_a_first_action_declares_its_account_and_pays() {
    let alice = plain(1);
    let recipient = fresh(0x51);
    let mut world = World::new();
    world.fund(alice.address);
    let first = transfer(&alice, 0, &[(recipient, 700)]).first(&alice);

    let applied = world.apply(START, core::slice::from_ref(&first)).unwrap();
    // One signature, a body of 136 bytes and the declaration's 91, the sender's balance
    // change, the declared definition's 59 bytes, one credit and one new record.
    let gas = 50_000 + 227 * 16 + 500 + 59 * 64 + 500 + 20_000;
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(gas, 78_408);
    assert_eq!(base_gas(&first, 1), gas - 20_500);
    assert_eq!(world.balance(alice.address), FUNDS - 700 - fee(gas));
    assert_eq!(world.nonce(alice.address), 1);
    assert_eq!(world.record(recipient), record(700, 0));
    assert_eq!(
        world.config(alice.address),
        Some(AccountConfig::new(alice.definition().clone()))
    );
    // The base fee is burned, and the producer has the priority fee and the reward.
    assert_eq!(world.balance(PRODUCER), REWARD + u128::from(gas) * PRIORITY);
    assert_eq!(world.queue(), vec![]);

    // Undone: no record of the recipient, no config, and the first action is valid again.
    world.revert(&applied);
    assert_eq!(world.record(alice.address), record(FUNDS, 0));
    assert_eq!(world.record(recipient), AccountRecord::default());
    assert_eq!(world.record(PRODUCER), AccountRecord::default());
    assert_eq!(world.config(alice.address), None);
    world.apply(START, &[first]).unwrap();

    // Its next transfer carries no declaration, and reads the config from the state.
    let next = transfer(&alice, 1, &[(recipient, 5)]);
    let applied = world
        .apply(START + 1, core::slice::from_ref(&next))
        .unwrap();
    assert_eq!(applied.gas, vec![base_gas(&next, 1) + 500]);
    assert_eq!(applied.gas, vec![50_000 + 136 * 16 + 500 + 500]);
    assert_eq!(world.record(recipient), record(705, 0));
    assert_eq!(world.nonce(alice.address), 2);
}

#[test]
fn test_a_cancel_and_an_execute_are_unknown_kinds() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let cancel = Tx {
        body: TransactionBody::Cancel(CancelBody {
            version: TransactionVersion::V1,
            network: NETWORK,
            pending: TxHash::default(),
            price: Amount(PRICE),
            priority: Amount(PRIORITY),
            signed_with_custodian: false,
        }),
        owner: vec![alice.key_hash],
        custodian: Vec::new(),
    };
    let execute = Tx {
        body: TransactionBody::Execute(ExecuteBody {
            version: TransactionVersion::V1,
            network: NETWORK,
            pending: TxHash::default(),
        }),
        owner: Vec::new(),
        custodian: Vec::new(),
    };
    for tx in [cancel, execute] {
        assert_eq!(world.check(START, &tx), Err(TxFailure::UnknownKind));
        assert_eq!(world.failure(START, &tx), TxFailure::UnknownKind);
    }
}

#[test]
fn test_a_body_is_checked_on_its_own_before_the_state_is_read() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let valid = transfer(&alice, 1, &[(fresh(0x51), 5)]);
    let other_network = valid
        .clone()
        .with_body(|body| body.network = ledger_core::NetworkId(10));
    assert_eq!(
        world.failure(START, &other_network),
        TxFailure::WrongNetwork {
            network: ledger_core::NetworkId(10)
        }
    );
    // No declaration at nonce 0, whatever the account's nonce is.
    let no_declaration = valid.clone().with_body(|body| body.nonce = Nonce(0));
    assert_eq!(
        world.failure(START, &no_declaration),
        TxFailure::Body(ActionBodyError::NoDeclarationAtNonceZero)
    );
    // The guardian alone signs nothing yet.
    let by_guardian = valid
        .clone()
        .with_body(|body| body.signer_set = SignerSet::Guardian);
    assert_eq!(
        world.failure(START, &by_guardian),
        TxFailure::Body(ActionBodyError::GuardianSignerSet)
    );
    let zero_amount = transfer(&alice, 1, &[(fresh(0x51), 0)]);
    assert_eq!(
        world.failure(START, &zero_amount),
        TxFailure::Body(ActionBodyError::NonPositiveAmount)
    );
    for nonce in [0, 2] {
        let wrong_nonce = transfer(&alice, nonce, &[(fresh(0x51), 5)]).with_body(|body| {
            if nonce == 0 {
                body.declaration = Some(alice.declaration.clone());
            }
        });
        assert_eq!(
            world.failure(START, &wrong_nonce),
            TxFailure::Nonce {
                expected: 1,
                found: nonce
            }
        );
    }
    world.apply(START, &[valid]).unwrap();
}

#[test]
fn test_a_transfer_names_at_least_one_recipient() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let no_recipient = transfer(&alice, 1, &[]);
    assert_eq!(
        world.check(START, &no_recipient),
        Err(TxFailure::NoRecipient)
    );
    assert_eq!(world.failure(START, &no_recipient), TxFailure::NoRecipient);
    // With one recipient it is valid.
    world
        .apply(START, &[transfer(&alice, 1, &[(fresh(0x51), 1)])])
        .unwrap();
    assert_eq!(world.balance(fresh(0x51)), 1);
}

#[test]
fn test_an_account_with_no_config_past_its_first_action_sends_nothing() {
    let alice = plain(1);
    let mut world = World::new();
    world.seed(vec![crate::storage::StateRow::Account(
        alice.address,
        record(FUNDS, 1),
    )]);
    assert_eq!(
        world.failure(START, &transfer(&alice, 1, &[(fresh(0x51), 1)])),
        TxFailure::NoDefinition
    );
}

#[test]
fn test_a_declared_config_is_within_the_bounds_and_names_whitelisted_watchtowers() {
    let guardian = plain(9);
    let mut world = World::new();
    world.declare(&guardian);
    // With a guardian the transfer delay is at least the network's shortest: the last
    // second below it is refused, and the bound itself accepted.
    let delays = |transfer_delay_seconds| {
        AccountDelays::new(transfer_delay_seconds, DAY, RecoveryDelay::Never).unwrap()
    };
    let too_short = account(
        1,
        delays(MIN_TRANSFER_DELAY - 1),
        vec![],
        Some(guardian.address),
    );
    world.fund(too_short.address);
    let first = |sender: &TestAccount| {
        transfer(sender, 0, &[(fresh(0x51), 1)])
            .first(sender)
            .by_both(&guardian)
    };
    assert_eq!(
        world.failure(START, &first(&too_short)),
        TxFailure::DelayNotAllowed(DefinitionDelayError::TransferDelayTooShort {
            transfer_delay_seconds: MIN_TRANSFER_DELAY - 1,
            min_transfer_delay_seconds: MIN_TRANSFER_DELAY,
        })
    );
    let shortest = account(
        2,
        delays(MIN_TRANSFER_DELAY),
        vec![],
        Some(guardian.address),
    );
    world.fund(shortest.address);
    world.apply(START, &[first(&shortest)]).unwrap();

    // A watchtower off the whitelist is refused, and one on it accepted.
    let off_whitelist = plain(0xb1).address;
    let names_stranger = account(3, AccountDelays::NONE, vec![off_whitelist], None);
    world.fund(names_stranger.address);
    assert_eq!(
        world.failure(
            START,
            &transfer(&names_stranger, 0, &[(fresh(0x51), 1)]).first(&names_stranger)
        ),
        TxFailure::WatchtowerNotOnWhitelist {
            watchtower: off_whitelist
        }
    );
    let names_tower = account(4, AccountDelays::NONE, vec![tower(3).address], None);
    world.fund(names_tower.address);
    world
        .apply(
            START,
            &[transfer(&names_tower, 0, &[(fresh(0x51), 1)]).first(&names_tower)],
        )
        .unwrap();
}

#[test]
fn test_a_config_names_its_own_account_neither_as_guardian_nor_as_watchtower() {
    // Tower 1 is on the whitelist, so only naming itself is wrong with its change.
    let itself = tower(1);
    let mut world = World::new();
    world.declare(&itself);
    let as_watchtower = change(
        &itself,
        1,
        DefinitionChange {
            watchtowers: Some(BoundedVec::new(vec![itself.address]).unwrap()),
            ..DefinitionChange::default()
        },
    );
    assert_eq!(
        world.failure(START, &as_watchtower),
        TxFailure::ConfigNamesItself
    );
    let as_guardian = change(
        &itself,
        1,
        DefinitionChange {
            guardian: Some(Some(itself.address)),
            transfer_delay_seconds: Some(MIN_TRANSFER_DELAY),
            owner_delay_seconds: Some(MIN_TRANSFER_DELAY),
            ..DefinitionChange::default()
        },
    );
    assert_eq!(
        world.failure(START, &as_guardian),
        TxFailure::ConfigNamesItself
    );
    // Naming another watchtower on the whitelist is valid.
    let another = change(
        &itself,
        1,
        DefinitionChange {
            watchtowers: Some(BoundedVec::new(vec![tower(2).address]).unwrap()),
            ..DefinitionChange::default()
        },
    );
    world.apply(START, &[another]).unwrap();
}

/// An account of two keys, of seeds 1 and 2, that asks for `threshold` of them.
fn two_key_account(threshold: u8) -> TestAccount {
    let definition = AccountDefinition::new(
        vec![key_hash(1), key_hash(2)],
        threshold,
        AccountDelays::NONE,
        vec![],
        None,
    )
    .unwrap();
    account_of(1, definition)
}

#[test]
fn test_the_signers_are_keys_of_the_config_and_as_many_as_its_threshold() {
    let alice = two_key_account(2);
    let mut world = World::new();
    world.declare(&alice);
    let tx = transfer(&alice, 1, &[(fresh(0x51), 5)]);
    let signed_by = |owner: &[KeyHash]| tx.clone().with_owner_signers(owner);
    assert_eq!(
        world.failure(START, &signed_by(&[key_hash(1), key_hash(7)])),
        TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: key_hash(7)
        }
    );
    assert_eq!(
        world.failure(START, &signed_by(&[key_hash(1), key_hash(1)])),
        TxFailure::SignerTwice {
            role: SignerRole::Owner,
            key_hash: key_hash(1)
        }
    );
    assert_eq!(
        world.failure(START, &signed_by(&[key_hash(2)])),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Owner,
            threshold: 2,
            num_signers: 1
        }
    );
    // Guardian signers on a body the owner signs alone.
    assert_eq!(
        world.failure(
            START,
            &signed_by(&[key_hash(1), key_hash(2)]).with_custodian_signers(&[key_hash(9)])
        ),
        TxFailure::UnexpectedCustodianSigners
    );
    // Two signatures are paid for.
    let both_keys = signed_by(&[key_hash(1), key_hash(2)]);
    let applied = world
        .apply(START, core::slice::from_ref(&both_keys))
        .unwrap();
    assert_eq!(applied.gas, vec![base_gas(&both_keys, 2) + 500 + 20_000]);
}

#[test]
fn test_each_action_has_the_signer_sets_its_account_allows() {
    let (mut world, guardian, alice) = guarded_world();
    let carol = plain(3);
    world.declare(&carol);
    let not_allowed = |signer_set| TxFailure::SignerSetNotAllowed { signer_set };
    // With a guardian: a transfer by the owner alone is refused, by both accepted.
    let owner_transfer = transfer(&alice, 1, &[(fresh(0x51), 5)]);
    assert_eq!(
        world.failure(START, &owner_transfer),
        not_allowed(SignerSet::Owner)
    );
    assert!(
        world
            .check(START, &owner_transfer.by_both(&guardian))
            .is_ok()
    );
    // A config change by the owner alone or by both.
    world.check(START, &trivial_change(&alice, 1)).unwrap();
    assert!(
        world
            .check(START, &trivial_change(&alice, 1).by_both(&guardian))
            .is_ok()
    );
    // An alert is the owner's alone, by the body's own check.
    assert_eq!(
        world.failure(START, &alert(&alice, 1, AlertLevel::Low).by_both(&guardian)),
        TxFailure::Body(ActionBodyError::AlertSignedWithCustodian)
    );
    // With no guardian: the owner alone for everything.
    for by_both in [
        transfer(&carol, 1, &[(fresh(0x51), 5)]).by_both(&guardian),
        trivial_change(&carol, 1).by_both(&guardian),
    ] {
        assert_eq!(world.failure(START, &by_both), not_allowed(SignerSet::Both));
    }
    assert!(
        world
            .check(START, &transfer(&carol, 1, &[(fresh(0x51), 5)]))
            .is_ok()
    );
    world.check(START, &trivial_change(&carol, 1)).unwrap();
}

#[test]
fn test_a_guardian_signs_under_its_own_config_in_force() {
    // The guardian's own changes wait an hour.
    let guardian = account(
        9,
        AccountDelays::without_recovery(HOUR).unwrap(),
        vec![],
        None,
    );
    let alice = guarded(1, &guardian, vec![]);
    let mut world = World::new();
    world.fund(guardian.address);
    world.declare(&alice);
    let tx = transfer(&alice, 1, &[(fresh(0x51), 5)]).by_both(&guardian);
    // A guardian that has not declared signs nothing.
    assert_eq!(
        world.failure(START, &tx),
        TxFailure::CustodianHasNoDefinition
    );
    world.declare(&guardian);
    assert_eq!(
        world.failure(START, &tx.clone().with_custodian_signers(&[key_hash(7)])),
        TxFailure::NotAKey {
            role: SignerRole::Custodian,
            key_hash: key_hash(7)
        }
    );
    assert_eq!(
        world.failure(START, &tx.clone().with_custodian_signers(&[])),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Custodian,
            threshold: 1,
            num_signers: 0
        }
    );

    // The guardian replaces its key: due an hour later.
    world
        .apply(START, &[change(&guardian, 1, key_change(0x99))])
        .unwrap();
    let guardian_row = world.config(guardian.address);
    let due_time = START + HOUR;
    let by_new_key = tx.clone().with_custodian_signers(&[key_hash(0x99)]);
    // A second before, the old key signs and the new one does not.
    world.check(due_time - 1, &tx).unwrap();
    assert_eq!(
        world.failure(due_time - 1, &by_new_key),
        TxFailure::NotAKey {
            role: SignerRole::Custodian,
            key_hash: key_hash(0x99)
        }
    );
    // At the time, the new key signs and the old one does not.
    assert_eq!(
        world.failure(due_time, &tx),
        TxFailure::NotAKey {
            role: SignerRole::Custodian,
            key_hash: key_hash(9)
        }
    );
    world.apply(due_time, &[by_new_key]).unwrap();
    // The guardian's row is not written by the transaction that found its change due.
    assert_eq!(world.config(guardian.address), guardian_row);
}

// Transfers.

#[test]
fn test_a_transfer_that_waits_is_queued_under_its_due_time_and_pays_its_weight() {
    let (mut world, guardian, alice) = guarded_world();
    let recipient = fresh(0x51);
    let tx = transfer(&alice, 1, &[(recipient, 700)]).by_both(&guardian);
    let rows_before = world.storage.state_rows();
    let now = START + 10;

    // Two signatures, a body of 136 bytes, the sender's balance change, and the weight of
    // the row: the row, one credit and one new record.
    let gas = 2 * 50_000 + 136 * 16 + 500 + 20_000 + 500 + 20_000;
    assert_eq!(gas, 143_176);
    let at_tip = world.outcome_at_tip(now, &tx).unwrap();
    assert_eq!((at_tip.gas, at_tip.waits), (gas, true));
    let applied = world.apply(now, core::slice::from_ref(&tx)).unwrap();
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(applied.releases, vec![]);
    // The fee is taken, the amount is not, and the recipient has nothing yet.
    assert_eq!(world.balance(alice.address), FUNDS - fee(gas));
    assert_eq!(world.nonce(alice.address), 2);
    assert_eq!(world.record(recipient), AccountRecord::default());
    // Due two hours after the request, rounded up to the grid.
    assert_eq!(
        world.queue(),
        vec![(
            DelayedTransferKey {
                release_time: START + 2 * HOUR + GRID,
                sequence_number: 0,
            },
            DelayedTransfer::new(
                tx.tx_id(),
                alice.address,
                now,
                0,
                1,
                transfers(&[(recipient, 700)])
            )
            .unwrap()
        )]
    );
    // No config row is written by a transfer.
    assert_eq!(
        world.config(alice.address),
        Some(AccountConfig::new(alice.definition().clone()))
    );

    world.revert(&applied);
    assert_eq!(world.storage.state_rows(), rows_before);
}

#[test]
fn test_a_transfer_to_a_record_that_exists_pays_for_no_record() {
    let (mut world, guardian, alice) = guarded_world();
    let tx = transfer(
        &alice,
        1,
        &[(guardian.address, 700), (fresh(0x51), 1), (fresh(0x51), 2)],
    )
    .by_both(&guardian);
    let applied = world.apply(START, core::slice::from_ref(&tx)).unwrap();
    // Three credits, and one record for the two transfers to the one new address.
    assert_eq!(
        applied.gas,
        vec![base_gas(&tx, 2) + 20_000 + 3 * 500 + 20_000]
    );
    assert_eq!(world.queue()[0].1.num_records_paid_for(), 1);
    assert_eq!(world.queue()[0].0.release_time, START + 2 * HOUR);
}

#[test]
fn test_a_transfer_that_waits_needs_a_balance_that_covers_its_fee_and_its_amounts() {
    let (mut world, guardian, alice) = guarded_world();
    let tx = transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian);
    let gas = world.check(START, &tx).unwrap();
    // A unit short of the fee and the amount.
    world.set_balance(alice.address, fee(gas) + 700 - 1);
    assert_eq!(world.failure(START, &tx), TxFailure::Balance);
    // Exactly the fee and the amount: accepted, and the amount stays in the balance.
    world.set_balance(alice.address, fee(gas) + 700);
    world.apply(START, &[tx]).unwrap();
    assert_eq!(world.balance(alice.address), 700);
    assert_eq!(world.queue().len(), 1);
}

#[test]
fn test_a_transfer_whose_latest_release_point_does_not_fit_is_refused_at_its_request() {
    let (world, guardian, alice) = guarded_world();
    let tx = transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian);
    // The longest it can wait is the network's longest alert step, 7 days. The last request
    // time whose due time under it fits, and the first whose does not.
    let latest = LAST_GRID_TIME - STEPS[2];
    world.check(latest, &tx).unwrap();
    assert_eq!(world.check(latest + 1, &tx), Err(TxFailure::RequestTooLate));
}

#[test]
fn test_an_alert_active_at_the_request_counts_in_the_release_time() {
    let (mut world, guardian, alice) = guarded_world();
    world
        .apply(START, &[alert(&tower(1), 1, AlertLevel::Low)])
        .unwrap();
    // The low step is a day, longer than the account's two hours: the row is due a day
    // after its own request, not after the alert was raised.
    let now = START + HOUR;
    world
        .apply(
            now,
            &[transfer(&alice, 1, &[(fresh(0x51), 700)]).by_both(&guardian)],
        )
        .unwrap();
    assert_eq!(world.queue()[0].0.release_time, now + DAY);

    // In the block stamped at the alert's expiry it is not active: the account's own delay.
    let expiry = START + DAY;
    world
        .apply(
            expiry - 1,
            &[transfer(&alice, 2, &[(fresh(0x51), 1)]).by_both(&guardian)],
        )
        .unwrap();
    world
        .apply(
            expiry,
            &[transfer(&alice, 3, &[(fresh(0x51), 2)]).by_both(&guardian)],
        )
        .unwrap();
    let release_times: Vec<u64> = world
        .queue()
        .iter()
        .map(|(key, _)| key.release_time)
        .collect();
    assert_eq!(
        release_times,
        [now + DAY, expiry + 2 * HOUR, expiry - 1 + DAY + 1]
    );
}

#[test]
fn test_an_account_with_no_delay_waits_under_an_active_alert_of_its_watchtower() {
    let bob = account(2, AccountDelays::NONE, vec![tower(2).address], None);
    let mut world = World::new();
    world.declare(&bob);
    world.declare(&tower(2));
    // With no alert it pays in its block.
    let applied = world
        .apply(START, &[transfer(&bob, 1, &[(fresh(0x51), 5)])])
        .unwrap();
    assert_eq!(world.balance(fresh(0x51)), 5);
    assert_eq!(world.queue(), vec![]);
    assert_eq!(applied.gas, vec![50_000 + 136 * 16 + 500 + 500 + 20_000]);
    // An alert in a block acts on the transfers after it, in the same block included.
    let later = transfer(&bob, 2, &[(fresh(0x51), 7)]);
    let applied = world
        .apply(
            START + GRID,
            &[alert(&tower(2), 1, AlertLevel::Medium), later.clone()],
        )
        .unwrap();
    assert_eq!(applied.gas[1], base_gas(&later, 1) + 20_000 + 500);
    assert_eq!(world.balance(fresh(0x51)), 5);
    assert_eq!(world.queue()[0].0.release_time, START + GRID + 2 * DAY);
}

// Config changes.

#[test]
fn test_a_config_change_takes_the_slot_and_is_in_force_once_it_is_due() {
    let (mut world, guardian, alice) = guarded_world();
    let rows_before = world.storage.state_rows();
    // The owner alone shortens nothing at once: the change waits the owner delay, a day.
    let shorter = DefinitionChange {
        owner_delay_seconds: Some(3 * HOUR),
        ..DefinitionChange::default()
    };
    let by_owner = change(&alice, 1, shorter.clone());
    let changed = alice.definition().with_change(&shorter).unwrap();
    let now = START + 30;
    let applied = world.apply(now, core::slice::from_ref(&by_owner)).unwrap();
    // One signature, the body, the balance change, and the bytes of the config it gives:
    // a key, a guardian and a watchtower, 123 bytes.
    assert_eq!(changed.encoded_len(), 123);
    assert_eq!(applied.gas, vec![base_gas(&by_owner, 1) + 123 * 64]);
    assert_eq!(world.balance(alice.address), FUNDS - fee(applied.gas[0]));
    let row = AccountConfig::from_parts(
        alice.definition().clone(),
        1,
        Some(PendingChange {
            change: shorter,
            signer_set: SignerSet::Owner,
            requested_at: now,
        }),
    );
    assert_eq!(world.config(alice.address), Some(row));
    // Not due a second before a day has passed, rounded up to the grid; due at it.
    let due_time = START + DAY + GRID;
    let not_due = world.in_force(alice.address, due_time - 1);
    assert_eq!(&not_due.definition, alice.definition());
    assert_eq!(
        not_due.pending_change,
        Some(PendingNotDue {
            signer_set: SignerSet::Owner,
            own_due_time: due_time,
            spacing_end: START + MIN_TRANSFER_DELAY + GRID,
        })
    );
    let due = world.in_force(alice.address, due_time);
    assert_eq!((due.definition, due.pending_change), (changed, None));

    // Undone, the row is as it was: config, count and slot.
    world.revert(&applied);
    assert_eq!(world.storage.state_rows(), rows_before);

    // Signed by both, the same change waits the transfer delay: two hours.
    world.apply(now, &[by_owner.by_both(&guardian)]).unwrap();
    let due_time = START + 2 * HOUR + GRID;
    assert!(
        world
            .in_force(alice.address, due_time - 1)
            .pending_change
            .is_some()
    );
    assert_eq!(world.in_force(alice.address, due_time).pending_change, None);
}

#[test]
fn test_a_transfer_is_blocked_until_the_pending_change_is_due() {
    let (mut world, guardian, alice) = guarded_world();
    world
        .apply(
            START,
            &[change(&alice, 1, key_change(0x11)).by_both(&guardian)],
        )
        .unwrap();
    let row = world.config(alice.address);
    let due_time = START + 2 * HOUR;
    let by_old_key = transfer(&alice, 2, &[(fresh(0x51), 5)]).by_both(&guardian);
    let by_new_key = by_old_key.clone().with_owner_signers(&[key_hash(0x11)]);
    // In the block after the change, and in the last second before it is due.
    for now in [START + 1, due_time - 1] {
        assert_eq!(
            world.failure(now, &by_old_key),
            TxFailure::TransferBlockedByPendingChange
        );
    }
    // At the time it is due the transfer is checked under the new config: the replaced key
    // signs nothing.
    assert_eq!(
        world.failure(due_time, &by_old_key),
        TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: key_hash(1)
        }
    );
    let applied = world.apply(due_time, &[by_new_key]).unwrap();
    assert_eq!(world.queue().len(), 1);
    // The row was not written when the change became due, nor by the transfer: the transfer
    // carries the count the change left.
    assert_eq!(world.config(alice.address), row);
    assert_eq!(world.queue()[0].1.cancel_count(), 1);
    // A revert across the due time has nothing to restore of the change.
    world.revert(&applied);
    assert_eq!(world.config(alice.address), row);
}

#[test]
fn test_the_trivial_change_is_valid_cancels_and_blocks_and_leaves_the_config() {
    let (mut world, guardian, alice) = guarded_world();
    world
        .apply(START, &[trivial_change(&alice, 1).by_both(&guardian)])
        .unwrap();
    assert_eq!(
        world.config(alice.address),
        Some(AccountConfig::from_parts(
            alice.definition().clone(),
            1,
            Some(PendingChange {
                change: DefinitionChange::default(),
                signer_set: SignerSet::Both,
                requested_at: START,
            }),
        ))
    );
    let tx = transfer(&alice, 2, &[(fresh(0x51), 5)]).by_both(&guardian);
    assert_eq!(
        world.failure(START + 2 * HOUR - 1, &tx),
        TxFailure::TransferBlockedByPendingChange
    );
    world.apply(START + 2 * HOUR, &[tx]).unwrap();
    assert_eq!(
        &world.in_force(alice.address, START + 2 * HOUR).definition,
        alice.definition()
    );
    // A change that names a field at the value it has is valid too.
    let same_value = change(
        &alice,
        3,
        DefinitionChange {
            threshold: Some(1),
            ..DefinitionChange::default()
        },
    );
    world.apply(START + 3 * HOUR, &[same_value]).unwrap();
    assert_eq!(world.config(alice.address).unwrap().cancel_count(), 2);
}

#[test]
fn test_a_change_of_the_same_signer_set_replaces_the_pending_one_after_the_spacing() {
    let (mut world, _guardian, alice) = guarded_world();
    world.apply(START, &[trivial_change(&alice, 1)]).unwrap();
    let second = change(&alice, 2, key_change(0x11));
    // The owner's change is due after a day; the spacing ends after two hours.
    let spacing_end = START + MIN_TRANSFER_DELAY;
    assert_eq!(
        world.failure(spacing_end - 1, &second),
        TxFailure::ChangeInsideSpacing { spacing_end }
    );
    world.apply(spacing_end, &[second]).unwrap();
    // It replaced the pending change, and starts its own delay from its own block.
    assert_eq!(
        world.config(alice.address),
        Some(AccountConfig::from_parts(
            alice.definition().clone(),
            2,
            Some(PendingChange {
                change: key_change(0x11),
                signer_set: SignerSet::Owner,
                requested_at: spacing_end,
            }),
        ))
    );
    assert!(
        world
            .in_force(alice.address, START + DAY)
            .pending_change
            .is_some()
    );
    assert_eq!(
        world.in_force(alice.address, spacing_end + DAY).definition,
        with_key(&alice, 0x11)
    );
}

#[test]
fn test_a_stronger_signer_set_replaces_at_once_and_a_weaker_one_is_refused() {
    let (mut world, guardian, alice) = guarded_world();
    world.apply(START, &[trivial_change(&alice, 1)]).unwrap();
    // One block after the owner's change, both sign another: it replaces at once, and the
    // cancel count has grown twice.
    let by_both = change(&alice, 2, key_change(0x11)).by_both(&guardian);
    world.apply(START + 1, &[by_both]).unwrap();
    let row = world.config(alice.address).unwrap();
    assert_eq!(row.cancel_count(), 2);
    assert_eq!(
        row.pending_change(),
        Some(&PendingChange {
            change: key_change(0x11),
            signer_set: SignerSet::Both,
            requested_at: START + 1,
        })
    );
    // The owner alone does not replace the change of both while it is not due, inside the
    // spacing or after it.
    let due_time = START + 2 * HOUR + GRID;
    for now in [START + 2, due_time - 1] {
        assert_eq!(
            world.failure(now, &trivial_change(&alice, 3)),
            TxFailure::ChangeWeakerThanPending {
                pending_signer_set: SignerSet::Both
            }
        );
    }
}

#[test]
fn test_both_replace_their_own_pending_change_after_the_spacing() {
    // A transfer delay of three hours, so that a change of both is still pending when the
    // spacing of two hours ends.
    let guardian = plain(9);
    let alice = account(
        1,
        AccountDelays::new(3 * HOUR, DAY, RecoveryDelay::Never).unwrap(),
        vec![],
        Some(guardian.address),
    );
    let mut world = World::new();
    world.declare(&guardian);
    world.declare(&alice);
    world
        .apply(START, &[trivial_change(&alice, 1).by_both(&guardian)])
        .unwrap();
    let second = change(&alice, 2, key_change(0x11)).by_both(&guardian);
    let spacing_end = START + MIN_TRANSFER_DELAY;
    assert_eq!(
        world.failure(spacing_end - 1, &second),
        TxFailure::ChangeInsideSpacing { spacing_end }
    );
    world.apply(spacing_end, &[second]).unwrap();
    assert_eq!(world.config(alice.address).unwrap().cancel_count(), 2);
    // The first change would have been due at three hours; the replacement is not.
    assert!(
        world
            .in_force(alice.address, START + 3 * HOUR)
            .pending_change
            .is_some()
    );
    assert_eq!(
        world
            .in_force(alice.address, spacing_end + 3 * HOUR)
            .definition,
        with_key(&alice, 0x11)
    );
}

#[test]
fn test_a_change_on_a_due_change_is_checked_under_it_and_folds_it_in() {
    let (mut world, guardian, alice) = guarded_world();
    world
        .apply(
            START,
            &[change(&alice, 1, key_change(0x11)).by_both(&guardian)],
        )
        .unwrap();
    let due_time = START + 2 * HOUR;
    // The owner's next change, once the change of both is due: the replaced key does not
    // sign it, and no spacing or strength holds it, since the slot counts as empty.
    let next = DefinitionChange {
        threshold: Some(1),
        ..DefinitionChange::default()
    };
    let by_old_key = change(&alice, 2, next.clone());
    assert_eq!(
        world.failure(due_time, &by_old_key),
        TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: key_hash(1)
        }
    );
    world
        .apply(
            due_time,
            &[by_old_key.with_owner_signers(&[key_hash(0x11)])],
        )
        .unwrap();
    // The due change is folded into the stored config, and the new one is pending.
    assert_eq!(
        world.config(alice.address),
        Some(AccountConfig::from_parts(
            with_key(&alice, 0x11),
            2,
            Some(PendingChange {
                change: next,
                signer_set: SignerSet::Owner,
                requested_at: due_time,
            }),
        ))
    );
}

#[test]
fn test_two_changes_with_no_delay_in_one_block_each_take_effect_in_turn() {
    let carol = plain(3);
    let mut world = World::new();
    world.declare(&carol);
    let first = change(&carol, 1, key_change(0x31));
    let second = change(&carol, 2, key_change(0x32));
    // The first is in force for the second: the second is signed by the key the first set.
    let by_old_key = second.clone();
    let by_new_key = second.with_owner_signers(&[key_hash(0x31)]);
    assert_eq!(
        world.apply(START + 7, &[first.clone(), by_old_key]),
        Err(crate::executor::StateFailure::Tx {
            index: 1,
            failure: TxFailure::NotAKey {
                role: SignerRole::Owner,
                key_hash: key_hash(3)
            }
        })
    );
    world.apply(START + 7, &[first, by_new_key]).unwrap();
    // The second replaced nothing: it folded the first in, and is itself in force.
    assert_eq!(
        world.config(carol.address),
        Some(AccountConfig::from_parts(
            with_key(&carol, 0x31),
            2,
            Some(PendingChange {
                change: key_change(0x32),
                signer_set: SignerSet::Owner,
                requested_at: START + 7,
            }),
        ))
    );
    let in_force = world.in_force(carol.address, START + 7);
    assert_eq!(
        (in_force.definition, in_force.pending_change),
        (with_key(&carol, 0x32), None)
    );
}

#[test]
fn test_a_change_that_removes_the_guardian_waits_like_any_other() {
    let (mut world, guardian, alice) = guarded_world();
    let no_guardian = DefinitionChange {
        guardian: Some(None),
        ..DefinitionChange::default()
    };
    world
        .apply(START, &[change(&alice, 1, no_guardian).by_both(&guardian)])
        .unwrap();
    let due_time = START + 2 * HOUR;
    assert_eq!(
        world
            .in_force(alice.address, due_time - 1)
            .definition
            .guardian(),
        Some(guardian.address)
    );
    assert_eq!(
        world
            .in_force(alice.address, due_time)
            .definition
            .guardian(),
        None
    );
    // From then on the owner signs its transfers alone, and both sign none.
    let tx = transfer(&alice, 2, &[(fresh(0x51), 5)]);
    assert_eq!(
        world.failure(due_time, &tx.clone().by_both(&guardian)),
        TxFailure::SignerSetNotAllowed {
            signer_set: SignerSet::Both
        }
    );
    world.apply(due_time, &[tx]).unwrap();
}

#[test]
fn test_a_change_gives_a_config_a_declaration_would_accept() {
    let (mut world, _guardian, alice) = guarded_world();
    let threshold_of_three = change(
        &alice,
        1,
        DefinitionChange {
            threshold: Some(3),
            ..DefinitionChange::default()
        },
    );
    assert_eq!(
        world.failure(START, &threshold_of_three),
        TxFailure::ChangeInvalid(AccountDefinitionError::ThresholdOutOfRange {
            threshold: 3,
            num_keys: 1
        })
    );
    let delay_too_short = change(
        &alice,
        1,
        DefinitionChange {
            transfer_delay_seconds: Some(MIN_TRANSFER_DELAY - 1),
            ..DefinitionChange::default()
        },
    );
    assert_eq!(
        world.failure(START, &delay_too_short),
        TxFailure::DelayNotAllowed(DefinitionDelayError::TransferDelayTooShort {
            transfer_delay_seconds: MIN_TRANSFER_DELAY - 1,
            min_transfer_delay_seconds: MIN_TRANSFER_DELAY,
        })
    );
    let off_whitelist = plain(0xb1).address;
    let names_stranger = change(
        &alice,
        1,
        DefinitionChange {
            watchtowers: Some(BoundedVec::new(vec![off_whitelist]).unwrap()),
            ..DefinitionChange::default()
        },
    );
    assert_eq!(
        world.failure(START, &names_stranger),
        TxFailure::WatchtowerNotOnWhitelist {
            watchtower: off_whitelist
        }
    );
}

#[test]
fn test_a_change_whose_times_do_not_fit_is_refused_at_its_request() {
    let (world, guardian, alice) = guarded_world();
    // The owner's change is due after a day, which is the later of its two times.
    let by_owner = trivial_change(&alice, 1);
    let latest = LAST_GRID_TIME - DAY;
    world.check(latest, &by_owner).unwrap();
    assert_eq!(
        world.check(latest + 1, &by_owner),
        Err(TxFailure::RequestTooLate)
    );
    // A change of both is due after two hours, which is also the spacing.
    let by_both = trivial_change(&alice, 1).by_both(&guardian);
    let latest = LAST_GRID_TIME - 2 * HOUR;
    world.check(latest, &by_both).unwrap();
    assert_eq!(
        world.check(latest + 1, &by_both),
        Err(TxFailure::RequestTooLate)
    );
    // A change with no delay still has a spacing after it, whose end must fit.
    let carol = plain(3);
    let mut world = World::new();
    world.declare(&carol);
    let no_delay = trivial_change(&carol, 1);
    world.check(latest, &no_delay).unwrap();
    assert_eq!(
        world.check(latest + 1, &no_delay),
        Err(TxFailure::RequestTooLate)
    );
}

#[test]
fn test_the_tip_of_a_change_and_of_an_alert_is_at_most_its_cap() {
    let (mut world, _guardian, alice) = guarded_world();
    let with_tip = |tx: Tx, priority: u128| {
        tx.with_body(|body| {
            body.price = Amount(TIP_CAP + 5);
            body.priority = Amount(priority);
        })
    };
    for tx in [
        trivial_change(&alice, 1),
        alert(&tower(1), 1, AlertLevel::Low),
    ] {
        assert_eq!(
            world.failure(START, &with_tip(tx.clone(), TIP_CAP + 1)),
            TxFailure::PriorityFeeAboveCap {
                priority: Amount(TIP_CAP + 1),
                cap: Amount(TIP_CAP)
            }
        );
        world.apply(START, &[with_tip(tx, TIP_CAP)]).unwrap();
    }
    // A transfer has no cap.
    let carol = plain(3);
    world.declare(&carol);
    world
        .apply(
            START + 1,
            &[with_tip(
                transfer(&carol, 1, &[(fresh(0x51), 1)]),
                TIP_CAP + 5,
            )],
        )
        .unwrap();
}

#[test]
fn test_an_alert_raised_before_a_change_is_due_holds_it_until_it_expires() {
    let (mut world, guardian, alice) = guarded_world();
    world
        .apply(
            START,
            &[change(&alice, 1, key_change(0x11)).by_both(&guardian)],
        )
        .unwrap();
    let due_time = START + 2 * HOUR;
    // Tower 1 raises a low alert in the last grid cell before the change is due.
    let raised_at = due_time - GRID;
    world
        .apply(raised_at, &[alert(&tower(1), 1, AlertLevel::Low)])
        .unwrap();
    let blocked = transfer(&alice, 2, &[(fresh(0x51), 5)]).by_both(&guardian);
    let expiry = raised_at + DAY;
    for now in [due_time, expiry - 1] {
        assert!(world.in_force(alice.address, now).pending_change.is_some());
        assert_eq!(
            world.failure(now, &blocked),
            TxFailure::TransferBlockedByPendingChange
        );
    }
    assert_eq!(
        world.in_force(alice.address, expiry).definition,
        with_key(&alice, 0x11)
    );
    // The alert rises to the medium step while it holds: the hold lasts to the new expiry,
    // counted from the time the alert was first raised.
    world
        .apply(expiry - 1, &[alert(&tower(1), 2, AlertLevel::Medium)])
        .unwrap();
    let longer_expiry = raised_at + 2 * DAY;
    assert!(
        world
            .in_force(alice.address, longer_expiry - 1)
            .pending_change
            .is_some()
    );
    assert_eq!(
        world.failure(longer_expiry - 1, &blocked),
        TxFailure::TransferBlockedByPendingChange
    );
    world
        .apply(
            longer_expiry,
            &[blocked.with_owner_signers(&[key_hash(0x11)])],
        )
        .unwrap();
}

#[test]
fn test_an_alert_raised_at_the_due_time_of_a_change_or_after_it_holds_nothing() {
    for seconds_after_due_time in [0, 1] {
        let (mut world, guardian, alice) = guarded_world();
        world
            .apply(
                START,
                &[change(&alice, 1, key_change(0x11)).by_both(&guardian)],
            )
            .unwrap();
        let raised_at = START + 2 * HOUR + seconds_after_due_time;
        world
            .apply(raised_at, &[alert(&tower(1), 1, AlertLevel::High)])
            .unwrap();
        let in_force = world.in_force(alice.address, raised_at);
        assert_eq!(
            (in_force.definition, in_force.pending_change),
            (with_key(&alice, 0x11), None)
        );
        // The transfer is not blocked. It waits the alert's step, like any transfer.
        world
            .apply(
                raised_at,
                &[transfer(&alice, 2, &[(fresh(0x51), 5)])
                    .by_both(&guardian)
                    .with_owner_signers(&[key_hash(0x11)])],
            )
            .unwrap();
        assert_eq!(
            world.queue()[0].0.release_time,
            START + 2 * HOUR + 7 * DAY + GRID * seconds_after_due_time
        );
    }
}

/// A chain with an account of no delay that names tower 2, and tower 2 with a low alert
/// raised at [`START`].
fn alerted_no_delay_world() -> (World, TestAccount) {
    let bob = account(2, AccountDelays::NONE, vec![tower(2).address], None);
    let mut world = World::new();
    world.declare(&bob);
    world.declare(&tower(2));
    world
        .apply(START, &[alert(&tower(2), 1, AlertLevel::Low)])
        .unwrap();
    (world, bob)
}

#[test]
fn test_a_change_with_no_delay_is_held_by_an_alert_raised_in_an_earlier_block() {
    let (mut world, bob) = alerted_no_delay_world();
    let requested_at = START + HOUR;
    // In its own block the change is not in force: the transfer after it is blocked.
    assert_eq!(
        world.apply(
            requested_at,
            &[
                change(&bob, 1, key_change(0x21)),
                transfer(&bob, 2, &[(fresh(0x51), 5)])
            ]
        ),
        Err(crate::executor::StateFailure::Tx {
            index: 1,
            failure: TxFailure::TransferBlockedByPendingChange
        })
    );
    world
        .apply(requested_at, &[change(&bob, 1, key_change(0x21))])
        .unwrap();
    let expiry = START + DAY;
    let tx = transfer(&bob, 2, &[(fresh(0x51), 5)]);
    assert_eq!(
        world.failure(expiry - 1, &tx),
        TxFailure::TransferBlockedByPendingChange
    );
    // At the expiry the change is due, and the transfer pays in its block.
    world
        .apply(expiry, &[tx.with_owner_signers(&[key_hash(0x21)])])
        .unwrap();
    assert_eq!(world.balance(fresh(0x51)), 5);
}

#[test]
fn test_against_a_held_change_the_spacing_runs_until_the_hold_or_the_spacing_ends() {
    // The hold ends first: the change is requested an hour before the alert expires, and
    // its spacing ends an hour after.
    let (mut world, bob) = alerted_no_delay_world();
    let expiry = START + DAY;
    world
        .apply(expiry - HOUR, &[change(&bob, 1, key_change(0x21))])
        .unwrap();
    let second = trivial_change(&bob, 2);
    assert_eq!(
        world.failure(expiry - 1, &second),
        TxFailure::ChangeInsideSpacing {
            spacing_end: expiry + HOUR
        }
    );
    // From the expiry the held change is due, so the slot counts as empty: the next change
    // is checked under it.
    world
        .apply(expiry, &[second.with_owner_signers(&[key_hash(0x21)])])
        .unwrap();
    assert_eq!(
        world
            .config(bob.address)
            .unwrap()
            .stored_definition_for_display(),
        &with_key(&bob, 0x21)
    );

    // The spacing ends first: the change is requested an hour after the alert was raised.
    let (mut world, bob) = alerted_no_delay_world();
    world
        .apply(START + HOUR, &[change(&bob, 1, key_change(0x21))])
        .unwrap();
    let spacing_end = START + HOUR + MIN_TRANSFER_DELAY;
    let second = trivial_change(&bob, 2);
    assert_eq!(
        world.failure(spacing_end - 1, &second),
        TxFailure::ChangeInsideSpacing { spacing_end }
    );
    // It replaces the held change, which never came in force: the old key signs it.
    world.apply(spacing_end, &[second]).unwrap();
    assert_eq!(
        world
            .config(bob.address)
            .unwrap()
            .stored_definition_for_display(),
        bob.definition()
    );
}

// Alerts.

#[test]
fn test_an_alert_writes_its_level_and_the_time_it_was_raised_to_the_senders_record() {
    let mut world = World::new();
    world.declare(&tower(1));
    let rows_before = world.storage.state_rows();
    let raise = alert(&tower(1), 1, AlertLevel::Low);
    let now = START + 7;
    let applied = world.apply(now, &[raise]).unwrap();
    // One signature, a body of 85 bytes, the sender's balance change, and nothing else.
    assert_eq!(applied.gas, vec![50_000 + 85 * 16 + 500]);
    assert_eq!(
        world.record(tower(1).address),
        AccountRecord {
            balance: Amount(FUNDS - fee(51_860)),
            nonce: Nonce(2),
            alert_level: AlertLevel::Low,
            alert_raised_at: now,
        }
    );
    // The config row of the watchtower is not written.
    assert_eq!(
        world.config(tower(1).address),
        Some(AccountConfig::new(tower(1).definition().clone()))
    );
    world.revert(&applied);
    assert_eq!(world.storage.state_rows(), rows_before);
}

#[test]
fn test_only_an_address_on_the_whitelist_raises_an_alert_at_a_level_that_names_a_step() {
    let stranger = plain(0xb1);
    let mut world = World::new();
    world.declare(&stranger);
    world.declare(&tower(1));
    assert_eq!(
        world.failure(START, &alert(&stranger, 1, AlertLevel::Low)),
        TxFailure::WatchtowerNotOnWhitelist {
            watchtower: stranger.address
        }
    );
    assert_eq!(
        world.failure(START, &alert(&tower(1), 1, AlertLevel::None)),
        TxFailure::AlertLevelNamesNoStep {
            level: AlertLevel::None
        }
    );
    // On a network of two steps, the second level is the last that names one.
    let mut world = World::on(params_with(&STEPS[..2], ledger_core::BLOCK_GAS_LIMIT));
    world.declare(&tower(1));
    assert_eq!(
        world.failure(START, &alert(&tower(1), 1, AlertLevel::High)),
        TxFailure::AlertLevelNamesNoStep {
            level: AlertLevel::High
        }
    );
    world
        .apply(START, &[alert(&tower(1), 1, AlertLevel::Medium)])
        .unwrap();
}

#[test]
fn test_an_alert_only_rises_while_it_is_active_and_keeps_the_time_it_was_raised() {
    let mut world = World::new();
    world.declare(&tower(1));
    let raised_at = START + 7;
    world
        .apply(raised_at, &[alert(&tower(1), 1, AlertLevel::Medium)])
        .unwrap();
    // A step equal to the active one, and one below it.
    for level in [AlertLevel::Medium, AlertLevel::Low] {
        assert_eq!(
            world.failure(raised_at + 100, &alert(&tower(1), 2, level)),
            TxFailure::AlertStepNotAboveActive {
                active_level: AlertLevel::Medium
            }
        );
    }
    // The medium alert expires two days after it was raised, rounded up to the grid. In the
    // last second before, a lower level is refused; at the expiry it is a new alert.
    let expiry = START + 2 * DAY + GRID;
    assert_eq!(
        world.failure(expiry - 1, &alert(&tower(1), 2, AlertLevel::Low)),
        TxFailure::AlertStepNotAboveActive {
            active_level: AlertLevel::Medium
        }
    );
    // A higher level is accepted while it is active, and keeps the time it was raised.
    world
        .apply(raised_at + 100, &[alert(&tower(1), 2, AlertLevel::High)])
        .unwrap();
    let record = world.record(tower(1).address);
    assert_eq!(
        (record.alert_level, record.alert_raised_at),
        (AlertLevel::High, raised_at)
    );
    // The high alert expires a week after the first raise. Then a low one starts afresh.
    let expiry = START + 7 * DAY + GRID;
    assert_eq!(
        world.failure(expiry - 1, &alert(&tower(1), 3, AlertLevel::Low)),
        TxFailure::AlertStepNotAboveActive {
            active_level: AlertLevel::High
        }
    );
    world
        .apply(expiry, &[alert(&tower(1), 3, AlertLevel::Low)])
        .unwrap();
    let record = world.record(tower(1).address);
    assert_eq!(
        (record.alert_level, record.alert_raised_at),
        (AlertLevel::Low, expiry)
    );
}

#[test]
fn test_an_alert_whose_expiry_does_not_fit_is_refused() {
    let mut world = World::new();
    world.declare(&tower(1));
    let raise = alert(&tower(1), 1, AlertLevel::High);
    let latest = LAST_GRID_TIME - STEPS[2];
    world.check(latest, &raise).unwrap();
    assert_eq!(
        world.check(latest + 1, &raise),
        Err(TxFailure::AlertExpiryOverflow)
    );
}

#[test]
fn test_fees_follow_the_base_price_and_a_price_below_it_is_refused() {
    let carol = plain(3);
    let mut world = World::new();
    world.declare(&carol);
    let tx = trivial_change(&carol, 1);
    assert_eq!(
        world.apply_at_price(START, 5, core::slice::from_ref(&tx)),
        Err(crate::executor::StateFailure::Tx {
            index: 0,
            failure: TxFailure::PriceBelowBase
        })
    );
    // At a base price of 4 nothing is left for the producer.
    let applied = world.apply_at_price(START, 4, &[tx]).unwrap();
    assert_eq!(world.balance(carol.address), FUNDS - fee(applied.gas[0]));
    assert_eq!(world.balance(PRODUCER), REWARD);
    assert_eq!(applied.gas_sum(), u128::from(applied.gas[0]));
}

// Blocks of generated actions: the properties of `.claude/rules/testing.md` on this ledger.

/// One action a generated block may hold. Its nonce and its signers are set when the block
/// is built, from the state.
#[derive(Clone, Debug)]
enum GeneratedAction {
    /// A transfer of the account with this index among [`actors`], of `amount`, to a new
    /// address or to one that has a record.
    Transfer {
        sender_index: usize,
        amount: u128,
        to_new_address: bool,
    },
    /// A config change of the account with this index: the trivial one, or one that sets
    /// its transfer delay to `transfer_delay_hours`. Signed by both when the account has a
    /// guardian and `by_both` says so.
    Change {
        sender_index: usize,
        transfer_delay_hours: Option<u64>,
        by_both: bool,
    },
    /// An alert of the tower with this number.
    Alert { tower_number: u8, level: AlertLevel },
}

fn arbitrary_action() -> impl Strategy<Value = GeneratedAction> {
    prop_oneof![
        4 => (0usize..3, 1u128..5_000, any::<bool>()).prop_map(
            |(sender_index, amount, to_new_address)| GeneratedAction::Transfer {
                sender_index,
                amount,
                to_new_address,
            }
        ),
        2 => (0usize..3, proptest::option::of(2u64..5), any::<bool>()).prop_map(
            |(sender_index, transfer_delay_hours, by_both)| GeneratedAction::Change {
                sender_index,
                transfer_delay_hours,
                by_both,
            }
        ),
        1 => (1u8..=2, proptest::sample::select(AlertLevel::ALL[1..].to_vec()))
            .prop_map(|(tower_number, level)| GeneratedAction::Alert { tower_number, level }),
    ]
}

/// A generated block: how long after the block before it is stamped, and its actions.
fn arbitrary_block() -> impl Strategy<Value = (u64, Vec<GeneratedAction>)> {
    (
        // A second, less than a grid cell, a cell, and the delays and steps of the network:
        // timestamps fall on both sides of the times at which something is due.
        proptest::sample::select(vec![
            1,
            GRID - 1,
            GRID,
            HOUR,
            2 * HOUR - 1,
            2 * HOUR,
            DAY,
            2 * DAY,
        ]),
        proptest::collection::vec(arbitrary_action(), 0..5),
    )
}

/// The accounts that act in a generated chain: one with a guardian that names tower 1, one
/// with no delay that names tower 2, and one with no delay and no watchtower.
fn actors() -> (TestAccount, [TestAccount; 3]) {
    let guardian = plain(9);
    let senders = [
        guarded(1, &guardian, vec![tower(1).address]),
        account(2, AccountDelays::NONE, vec![tower(2).address], None),
        plain(3),
    ];
    (guardian, senders)
}

/// A chain on which the [`actors`] and towers 1 and 2 have sent their first action.
fn generated_world(block_release_gas_limit: u64) -> World {
    let (guardian, senders) = actors();
    let mut world = World::on(params_with(&STEPS, block_release_gas_limit));
    world.declare(&guardian);
    for declared in senders.iter().chain(&[tower(1), tower(2)]) {
        world.declare(declared);
    }
    world
}

/// `generated` as a transaction of its sender at `nonce`, with the signers its account's
/// config asks for.
fn generated_tx(generated: &GeneratedAction, nonce: u64, num_new_addresses: &mut u8) -> Tx {
    let (guardian, senders) = actors();
    match generated {
        GeneratedAction::Transfer {
            sender_index,
            amount,
            to_new_address,
        } => {
            let recipient = if *to_new_address {
                *num_new_addresses += 1;
                fresh(*num_new_addresses)
            } else {
                guardian.address
            };
            let tx = transfer(&senders[*sender_index], nonce, &[(recipient, *amount)]);
            if *sender_index == 0 {
                tx.by_both(&guardian)
            } else {
                tx
            }
        }
        GeneratedAction::Change {
            sender_index,
            transfer_delay_hours,
            by_both,
        } => {
            let definition_change = DefinitionChange {
                transfer_delay_seconds: transfer_delay_hours.map(|hours| hours * HOUR),
                // Never below the transfer delay.
                owner_delay_seconds: transfer_delay_hours.map(|_| DAY),
                ..DefinitionChange::default()
            };
            let tx = change(&senders[*sender_index], nonce, definition_change);
            if *sender_index == 0 && *by_both {
                tx.by_both(&guardian)
            } else {
                tx
            }
        }
        GeneratedAction::Alert {
            tower_number,
            level,
        } => alert(&tower(*tower_number), nonce, *level),
    }
}

/// The transactions of `actions` that a block stamped `now` on the tip of `world` holds:
/// each is kept if it is valid after the ones kept before it.
fn valid_txs(world: &World, now: u64, actions: &[GeneratedAction]) -> Vec<Tx> {
    let (_, senders) = actors();
    let mut txs: Vec<Tx> = Vec::new();
    let mut num_new_addresses =
        u8::try_from(world.storage.num_accounts()).expect("few accounts in a generated chain");
    for generated in actions {
        let sender = match generated {
            GeneratedAction::Transfer { sender_index, .. }
            | GeneratedAction::Change { sender_index, .. } => senders[*sender_index].address,
            GeneratedAction::Alert { tower_number, .. } => tower(*tower_number).address,
        };
        let num_kept_of_sender = txs
            .iter()
            .filter(|tx| tx.action_body().sender == sender)
            .count();
        let nonce = world.nonce(sender) + u64::try_from(num_kept_of_sender).unwrap();
        txs.push(generated_tx(generated, nonce, &mut num_new_addresses));
        let (_, gas) = world.outcomes_and_gas(now, 1, &txs);
        if gas.len() < txs.len() {
            txs.pop();
        }
    }
    txs
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Applying blocks and undoing them leaves the state exactly as it was, with a queue,
    /// reschedules, alerts and config changes in the blocks. Each block changes the total
    /// supply by its reward minus the fees it burns: releases move amounts and create or
    /// destroy none. A config that is in force stays in force in every later block until the
    /// account's next change is requested.
    #[test]
    fn test_blocks_are_undone_exactly_and_keep_the_supply_and_the_configs_in_force(
        blocks in proptest::collection::vec(arbitrary_block(), 1..14),
        has_small_budget in any::<bool>(),
    ) {
        let mut world = generated_world(if has_small_budget {
            ledger_core::MAX_DELAYED_TRANSFER_WEIGHT
        } else {
            ledger_core::BLOCK_GAS_LIMIT
        });
        let (_, senders) = actors();
        let mut now = START;
        let mut applied_blocks = Vec::new();
        for (seconds_after_parent, actions) in &blocks {
            let parent_time = now;
            now += seconds_after_parent;
            let txs = valid_txs(&world, now, actions);
            let rows_before = world.storage.state_rows();
            let supply_before = world.total_supply();
            let configs_before: Vec<_> = senders
                .iter()
                .map(|sender| (world.config(sender.address), world.in_force(sender.address, parent_time)))
                .collect();
            let applied = world.apply(now, &txs).unwrap();
            prop_assert_eq!(applied.gas.len(), txs.len());

            // The base price is 1: a unit of gas burns one base unit.
            prop_assert_eq!(world.total_supply() + applied.gas_sum(), supply_before + REWARD);
            for (sender, (row_before, in_force_before)) in senders.iter().zip(configs_before) {
                // No request of this account in the block, and no change pending before it:
                // what was in force is in force.
                if world.config(sender.address) == row_before
                    && in_force_before.pending_change.is_none()
                {
                    prop_assert_eq!(world.in_force(sender.address, now), in_force_before);
                }
            }
            applied_blocks.push((applied, rows_before));
        }
        for (applied, rows_before) in applied_blocks.into_iter().rev() {
            world.revert(&applied);
            prop_assert_eq!(world.storage.state_rows(), rows_before);
        }
    }

    /// On one parent state, a block holds the same valid transactions, gives the same
    /// outcomes of the release phase and has the same gas and release commitment for every
    /// timestamp of one grid cell.
    #[test]
    fn test_a_block_is_the_same_for_every_timestamp_of_a_grid_cell(
        blocks in proptest::collection::vec(arbitrary_block(), 1..10),
        seconds_into_cell in proptest::collection::vec(0..GRID, 10),
    ) {
        let mut world = generated_world(ledger_core::BLOCK_GAS_LIMIT);
        let mut now = START;
        for ((seconds_after_parent, actions), seconds_into_cell) in
            blocks.iter().zip(seconds_into_cell)
        {
            let parent_time = now;
            now += seconds_after_parent;
            // Another timestamp of the cell of `now`, above the parent's.
            let cell_start = now - now % GRID;
            let other_time = (cell_start + seconds_into_cell).max(parent_time + 1);
            let txs = valid_txs(&world, now, actions);
            let other_txs = valid_txs(&world, other_time, actions);
            let bodies = |txs: &[Tx]| txs.iter().map(|tx| tx.body.clone()).collect::<Vec<_>>();
            prop_assert_eq!(bodies(&txs), bodies(&other_txs));
            let at_now = world.header_of(now, 1, &txs);
            let at_other_time = world.header_of(other_time, 1, &txs);
            prop_assert_eq!(&at_now.releases, &at_other_time.releases);
            prop_assert_eq!(&at_now.gas, &at_other_time.gas);
            prop_assert_eq!(
                at_now.header.release_commitment,
                at_other_time.header.release_commitment
            );
            world.apply(now, &txs).unwrap();
        }
    }
}
