use ledger_core::AccountDelays;

use super::*;
use crate::storage::MemoryStorage;

#[test]
fn a_table_in_a_block_reads_the_tip_once_and_then_what_the_block_wrote() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    let mut num_reads_at_tip = 0;
    let mut read_at_tip = |value: u32| {
        num_reads_at_tip += 1;
        value
    };
    // The first read of a row is the tip's, and the next is not asked of the tip again.
    assert_eq!(table.read(1, || read_at_tip(10)), 10);
    assert_eq!(table.read(1, || read_at_tip(99)), 10);
    // A written row reads as written, however often it is written.
    table.write(1, 11, || unreachable!("read before"));
    assert_eq!(table.read(1, || read_at_tip(99)), 11);
    table.write(1, 12, || unreachable!("read before"));
    assert_eq!(table.read(1, || read_at_tip(99)), 12);
    // Another row, read and never written.
    assert_eq!(table.read(2, || read_at_tip(20)), 20);
    assert_eq!(num_reads_at_tip, 2);
    // What the block wrote: the row once, as it is now and as it was at the tip. The row
    // it only read is no part of it.
    assert_eq!(table.into_written().collect::<Vec<_>>(), vec![(1, 12, 10)]);
}

#[test]
fn a_write_of_a_row_the_block_never_read_keeps_its_value_at_the_tip() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    let mut num_reads_at_tip = 0;
    let mut read_at_tip = |value: u32| {
        num_reads_at_tip += 1;
        value
    };
    // The first write asks the tip once; the next write, and a read, do not ask again.
    table.write(1, 11, || read_at_tip(10));
    table.write(1, 12, || read_at_tip(99));
    assert_eq!(table.read(1, || read_at_tip(99)), 12);
    // Taken back to the tip's value, the row reads as the tip has it.
    table.rollback();
    assert_eq!(table.read(1, || read_at_tip(99)), 10);
    table.write(1, 13, || read_at_tip(99));
    assert_eq!(num_reads_at_tip, 1);
    assert_eq!(table.into_written().collect::<Vec<_>>(), vec![(1, 13, 10)]);
}

#[test]
fn a_table_in_a_block_that_wrote_nothing_has_written_nothing() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    assert_eq!(table.read(1, || 10), 10);
    assert_eq!(table.into_written().count(), 0);
}

#[test]
fn a_rollback_takes_back_the_writes_since_the_checkpoint_and_no_others() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    // Before the checkpoint: row 1 written, row 2 read.
    assert_eq!(table.read(1, || 10), 10);
    table.write(1, 11, || unreachable!("read before"));
    assert_eq!(table.read(2, || 20), 20);
    table.checkpoint();
    // After it: row 1 written twice more, row 2 written for the first time, row 3 read and
    // written, and row 4 written without a read.
    table.write(1, 12, || unreachable!("read before"));
    table.write(1, 13, || unreachable!("read before"));
    table.write(2, 21, || unreachable!("read before"));
    assert_eq!(table.read(3, || 30), 30);
    table.write(3, 31, || unreachable!("read before"));
    table.write(4, 41, || 40);
    table.rollback();
    // Row 1 is as the checkpoint left it, and rows 2 and 3 are the tip's again, which is not
    // asked for a second time.
    assert_eq!(table.read(1, || unreachable!("written")), 11);
    assert_eq!(table.read(2, || unreachable!("read before")), 20);
    assert_eq!(table.read(3, || unreachable!("read before")), 30);
    assert_eq!(table.read(4, || unreachable!("written before")), 40);
    // A second rollback has nothing to take back.
    table.rollback();
    assert_eq!(table.into_written().collect::<Vec<_>>(), vec![(1, 11, 10)]);
}

#[test]
fn a_rollback_with_no_checkpoint_takes_back_every_write() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    assert_eq!(table.read(1, || 10), 10);
    table.write(1, 11, || unreachable!("read before"));
    table.rollback();
    assert_eq!(table.read(1, || unreachable!("read before")), 10);
    assert_eq!(table.into_written().count(), 0);
}

fn address(byte: u8) -> Address {
    Address(crate::hash::Digest([byte; 32]))
}

#[test]
fn a_block_state_holds_the_four_tables_and_gives_their_undo_rows_in_key_order() {
    let executor = Executor::new(16);
    let storage = MemoryStorage::default();
    let mut state = BlockState::new(&executor, &storage);
    let request_hash = TxHash(crate::hash::Digest([7; 32]));
    // An empty state reads as absent rows.
    assert_eq!(state.account(address(1)), AccountRecord::default());
    assert!(!state.account_exists(address(1)));
    assert_eq!(state.account_config(address(1)), None);
    assert_eq!(state.delayed_action(request_hash), None);
    assert_eq!(
        state.delayed_by_account(address(1)),
        DelayedSlots::default()
    );

    // One row of each of two tables is written, the higher address first.
    let funded = |balance: u128| AccountRecord {
        balance: ledger_core::Amount(balance),
        ..AccountRecord::default()
    };
    assert_eq!(state.account(address(2)), AccountRecord::default());
    state.set_account(address(2), funded(5));
    state.set_account(address(1), funded(3));
    assert!(state.account_exists(address(1)));
    let definition = AccountDefinition::new(
        vec![ledger_core::KeyHash(crate::hash::Digest([9; 32]))],
        1,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("one key of one");
    // An account with no row gets a new one: nothing canceled, nothing pending.
    assert_eq!(state.account_definition(address(1)), None);
    state.set_account_definition(address(1), definition.clone());
    assert_eq!(
        state.account_definition(address(1)),
        Some(definition.clone())
    );
    let config = AccountConfig::new(definition);
    assert_eq!(state.account_config(address(1)), Some(config.clone()));

    // A transaction that fails is taken back, in every table: a row the block had written, and
    // rows it reads for the first time after the checkpoint.
    state.checkpoint();
    state.set_account(address(1), funded(99));
    state.set_account_config(address(1), None);
    let delayed_action = DelayedAction::new(
        address(1),
        false,
        ledger_core::Amount(4),
        ledger_core::Amount(3),
        ledger_core::Action::Alert(ledger_core::AlertLevel::Low),
    )
    .expect("an alert the keys alone requested");
    assert_eq!(state.delayed_action(request_hash), None);
    state.set_delayed_action(request_hash, Some(delayed_action));
    let mut slots = state.delayed_by_account(address(2));
    assert_eq!(slots, DelayedSlots::default());
    slots
        .take_slot(
            ledger_core::ActionTag::Alert,
            request_hash,
            core::num::NonZeroU64::MIN,
            2,
            0,
        )
        .expect("a free lowering slot");
    state.set_delayed_by_account(address(2), slots);
    state.rollback();
    assert_eq!(state.account(address(1)), funded(3));
    assert_eq!(state.account_config(address(1)), Some(config.clone()));
    assert_eq!(state.delayed_action(request_hash), None);
    assert_eq!(
        state.delayed_by_account(address(2)),
        DelayedSlots::default()
    );

    let (rows, rows_at_tip) = state.into_rows();
    let mut rows = rows;
    rows.sort_by_key(StateRow::key);
    assert_eq!(
        rows,
        vec![
            StateRow::Account(address(1), funded(3)),
            StateRow::Account(address(2), funded(5)),
            StateRow::AccountConfig(address(1), Some(config)),
        ]
    );
    // The undo record's rows: each as it was at the tip, by table and then by key.
    assert_eq!(
        rows_at_tip,
        vec![
            StateRow::Account(address(1), AccountRecord::default()),
            StateRow::Account(address(2), AccountRecord::default()),
            StateRow::AccountConfig(address(1), None),
        ]
    );
}

#[test]
fn test_a_definition_written_into_a_config_row_keeps_the_rows_other_fields() {
    let definition = |delay_seconds: u64| {
        AccountDefinition::new(
            vec![ledger_core::KeyHash(crate::hash::Digest([9; 32]))],
            1,
            AccountDelays::without_recovery(delay_seconds).unwrap(),
            vec![],
            None,
        )
        .expect("one key of one")
    };
    let config_at_tip = AccountConfig {
        definition: definition(60),
        cancel_count: 3,
        pending_change: Some(ledger_core::PendingChange {
            change: ledger_core::DefinitionChange::default(),
            signer_set: ledger_core::SignerSet::Owner,
            requested_at: 1_000,
        }),
    };
    let executor = Executor::new(16);
    let mut storage = MemoryStorage::default();
    crate::storage::Storage::write(
        &mut storage,
        vec![crate::storage::WriteOp::PutStateRow(
            StateRow::AccountConfig(address(1), Some(config_at_tip.clone())),
        )],
    );
    let mut state = BlockState::new(&executor, &storage);
    assert_eq!(state.account_definition(address(1)), Some(definition(60)));
    state.set_account_definition(address(1), definition(120));
    let config = AccountConfig {
        definition: definition(120),
        ..config_at_tip.clone()
    };
    assert_eq!(state.account_config(address(1)), Some(config.clone()));
    let (rows, rows_at_tip) = state.into_rows();
    assert_eq!(
        rows,
        vec![StateRow::AccountConfig(address(1), Some(config))]
    );
    assert_eq!(
        rows_at_tip,
        vec![StateRow::AccountConfig(address(1), Some(config_at_tip))]
    );
}

/// A transfer of 500 that the account at `sender` requested, which waits in the queue.
fn queued_transfer(sender: Address) -> DelayedTransfer {
    DelayedTransfer::new(
        TxHash(crate::hash::Digest([7; 32])),
        sender,
        1_000,
        0,
        1,
        ledger_core::Transfers::new(vec![ledger_core::Transfer {
            recipient: address(0xee),
            amount: ledger_core::Amount(500),
        }])
        .expect("one transfer is a list of transfers"),
    )
    .expect("one record for one transfer")
}

#[test]
fn test_a_block_state_holds_the_queue_under_the_checkpoints_of_the_tables_and_gives_its_rows_last()
{
    const fn key(release_time: u64, sequence_number: u64) -> DelayedTransferKey {
        DelayedTransferKey {
            release_time,
            sequence_number,
        }
    }
    let executor = Executor::new(16);
    let mut storage = MemoryStorage::default();
    // The tip's queue holds one transfer, which took sequence number 0.
    crate::storage::Storage::write(
        &mut storage,
        vec![
            crate::storage::WriteOp::PutStateRow(StateRow::DelayedTransfer(
                key(120, 0),
                Some(queued_transfer(address(1))),
            )),
            crate::storage::WriteOp::PutStateRow(StateRow::DelayedSequence(1)),
        ],
    );
    let mut state = BlockState::new(&executor, &storage);
    assert_eq!(
        state.first_delayed_transfer(key(0, 0)),
        Some((key(120, 0), queued_transfer(address(1))))
    );

    // A transaction puts a transfer in ahead of the tip's and writes an account.
    assert_eq!(
        state.push_delayed_transfer(60, queued_transfer(address(2))),
        Ok(key(60, 1))
    );
    let funded = AccountRecord {
        balance: ledger_core::Amount(5),
        ..AccountRecord::default()
    };
    state.set_account(address(2), funded.clone());
    assert_eq!(
        state.first_delayed_transfer(key(0, 0)),
        Some((key(60, 1), queued_transfer(address(2))))
    );

    // A transaction that fails is taken back in the queue as in the tables: the row it
    // deleted is back, the one it put in is gone, and its sequence number is free again.
    state.checkpoint();
    assert_eq!(state.delete_delayed_transfer(key(60, 1)), Ok(()));
    assert_eq!(state.delete_delayed_transfer(key(120, 0)), Ok(()));
    assert_eq!(
        state.push_delayed_transfer(180, queued_transfer(address(3))),
        Ok(key(180, 2))
    );
    state.set_account(address(2), AccountRecord::default());
    assert_eq!(
        state.first_delayed_transfer(key(0, 0)),
        Some((key(180, 2), queued_transfer(address(3))))
    );
    state.rollback();
    assert_eq!(state.account(address(2)), funded);
    assert_eq!(
        state.first_delayed_transfer(key(0, 0)),
        Some((key(60, 1), queued_transfer(address(2))))
    );
    assert_eq!(
        state.first_delayed_transfer(key(60, 2)),
        Some((key(120, 0), queued_transfer(address(1))))
    );
    assert_eq!(state.first_delayed_transfer(key(120, 1)), None);
    // A write the queue refuses changes nothing.
    assert_eq!(
        state.delete_delayed_transfer(key(180, 2)),
        Err(DelayedQueueError::NoRow(key(180, 2)))
    );

    let (rows, rows_at_tip) = state.into_rows();
    let mut rows = rows;
    rows.sort_by_key(StateRow::key);
    assert_eq!(
        rows,
        vec![
            StateRow::Account(address(2), funded),
            StateRow::DelayedTransfer(key(60, 1), Some(queued_transfer(address(2)))),
            StateRow::DelayedSequence(2),
        ]
    );
    // The undo record's rows: the queue's after the tables', and its counter last.
    assert_eq!(
        rows_at_tip,
        vec![
            StateRow::Account(address(2), AccountRecord::default()),
            StateRow::DelayedTransfer(key(60, 1), None),
            StateRow::DelayedSequence(1),
        ]
    );
}
