use std::net::{IpAddr, Ipv4Addr};

use std::num::NonZeroU64;

use ledger_core::{
    AccountDelays, Action, DefinitionChange, DelayedSlot, Digest, KeyHash, PendingChange, SignerSet,
};

use super::*;
use crate::block::test_support::{header, seal};
use crate::transaction::test_support::{address, transaction};
use crate::transaction::{Amount, Nonce};

/// The middle one of three addresses, in address order.
fn median_address(mut addresses: [Address; 3]) -> Address {
    addresses.sort();
    addresses[1]
}

fn delayed_action(account: Address, action: Action) -> DelayedAction {
    DelayedAction::new(account, false, Amount(9), Amount(2), action)
        .expect("an action signed by the account's keys alone is one of any kind")
}

/// A definition of one key, whose hash is `key_byte`s, and a delay of `delay_seconds`.
fn account_definition(key_byte: u8, delay_seconds: u64) -> AccountDefinition {
    AccountDefinition::new(
        vec![KeyHash(Digest([key_byte; 32]))],
        1,
        AccountDelays::without_recovery(delay_seconds).unwrap(),
        vec![],
        None,
    )
    .expect("one key with a threshold of one is a definition")
}

/// A slot whose action waits under the request hash of `byte`s, requested at second 1,000.
fn waiting_slot(byte: u8) -> DelayedSlot {
    DelayedSlot::Waiting {
        requested_at: NonZeroU64::new(1_000).expect("1,000 is above zero"),
        request_hash: TxHash::from([byte; 32]),
    }
}

fn stored(parent: BlockHash, height: u64, work: u128) -> StoredHeader {
    StoredHeader {
        header: header(parent, height),
        height: Height(height),
        total_work: Work(work),
        status: BlockStatus::Stored,
    }
}

#[test]
fn txs_and_pool_members() {
    let mut storage = MemoryStorage::new();
    let tx = transaction(1, 0, 5, 2, 10);
    let tx_id = tx.tx_hash();
    assert!(!storage.has_tx(tx_id));
    storage.write(vec![
        WriteOp::PutTx {
            transaction: tx.clone(),
        },
        WriteOp::PutPoolMember {
            tx_id,
            first_seen: 7,
        },
    ]);
    assert!(storage.has_tx(tx_id));
    assert_eq!(storage.tx(tx_id), Some(tx));
    assert_eq!(storage.pool_members(), vec![(tx_id, 7)]);
    assert_eq!(storage.tx_ids(), vec![tx_id]);
    assert_eq!(storage.num_txs(), 1);
    storage.write(vec![
        WriteOp::DeletePoolMember { tx_id },
        WriteOp::DeleteTx { tx_id },
    ]);
    assert!(!storage.has_tx(tx_id));
    assert!(storage.pool_members().is_empty());
}

#[test]
fn one_write_applies_its_ops_in_order() {
    let mut storage = MemoryStorage::new();
    let tx = transaction(1, 0, 5, 2, 10);
    let tx_id = tx.tx_hash();
    storage.write(vec![
        WriteOp::PutTx { transaction: tx },
        WriteOp::DeleteTx { tx_id },
    ]);
    assert!(!storage.has_tx(tx_id));
}

#[test]
fn blocks_reverse_index_and_status() {
    let mut storage = MemoryStorage::new();
    let (first, second) = (
        transaction(1, 0, 5, 2, 10).tx_hash(),
        transaction(3, 0, 5, 2, 10).tx_hash(),
    );
    let block_a = stored(BlockHash::default(), 1, 2);
    let block_b = stored(BlockHash::default(), 2, 3);
    let (hash_a, hash_b) = (block_a.header.hash(), block_b.header.hash());
    storage.write(vec![
        WriteOp::PutBlock {
            block_hash: hash_a,
            stored: block_a,
            seal: Some(Box::new(seal(&block_a.header))),
            tx_ids: vec![first, second],
        },
        WriteOp::PutBlock {
            block_hash: hash_b,
            stored: block_b,
            seal: None,
            tx_ids: vec![second],
        },
    ]);
    assert_eq!(storage.header(hash_a), Some(block_a));
    // A seal is kept with its block; a block written without one, as genesis is, has none.
    assert_eq!(storage.seal(hash_a), Some(seal(&block_a.header)));
    assert_eq!(storage.seal(hash_b), None);
    assert_eq!(storage.seal(BlockHash::from([9; 32])), None);
    assert_eq!(storage.block_txs(hash_a), Some(vec![first, second]));
    assert_eq!(storage.blocks_including(first), vec![hash_a]);
    let mut including = storage.blocks_including(second);
    including.sort();
    let mut expected = vec![hash_a, hash_b];
    expected.sort();
    assert_eq!(including, expected);
    assert_eq!(storage.headers().len(), 2);
    assert_eq!(storage.block_txs(BlockHash::default()), None);

    storage.write(vec![WriteOp::SetBlockStatus {
        block_hash: hash_b,
        status: BlockStatus::StateInvalid,
    }]);
    assert_eq!(
        storage.header(hash_b).unwrap().status,
        BlockStatus::StateInvalid
    );
    assert_eq!(storage.header(hash_a).unwrap().status, BlockStatus::Stored);
}

#[test]
fn block_undo_records_are_kept_per_block() {
    let mut storage = MemoryStorage::new();
    let (first, second) = (BlockHash::from([1; 32]), BlockHash::from([2; 32]));
    assert_eq!(storage.block_undo(first), None);
    let mut rows_before = vec![
        StateRow::Account(
            address(1),
            AccountRecord {
                balance: Amount(700),
                nonce: Nonce(3),
                alert_level: AlertLevel::None,
                alert_raised_at: 0,
            },
        ),
        StateRow::Account(address(2), AccountRecord::default()),
        StateRow::Account(address(9), AccountRecord::default()),
    ];
    rows_before.sort_by_key(StateRow::key);
    let undo = BlockUndo { rows_before };
    storage.write(vec![
        WriteOp::PutBlockUndo {
            block_hash: first,
            undo: undo.clone(),
        },
        WriteOp::PutBlockUndo {
            block_hash: second,
            undo: BlockUndo::default(),
        },
    ]);
    assert_eq!(storage.block_undo(first), Some(undo));
    assert_eq!(storage.block_undo(second), Some(BlockUndo::default()));
    assert_eq!(storage.num_block_undos(), 2);
    storage.write(vec![WriteOp::DeleteBlockUndo { block_hash: first }]);
    assert_eq!(storage.block_undo(first), None);
    assert_eq!(storage.num_block_undos(), 1);
    // Deleting a record that is not there changes nothing.
    storage.write(vec![WriteOp::DeleteBlockUndo { block_hash: first }]);
    assert_eq!(storage.num_block_undos(), 1);
}

#[test]
fn main_chain_tip_accounts_and_bans() {
    let mut storage = MemoryStorage::new();
    assert_eq!(storage.tip(), None);
    let tip = |byte: u8, height: u64| ChainTip {
        hash: BlockHash::from([byte; 32]),
        height: Height(height),
        total_work: Work(u128::from(height) + 1),
    };
    storage.write(vec![
        WriteOp::ConnectTip { tip: tip(0, 0) },
        WriteOp::ConnectTip { tip: tip(1, 1) },
    ]);
    assert_eq!(storage.tip(), Some(tip(1, 1)));
    assert_eq!(storage.main_chain_at(Height(1)), Some(tip(1, 1).hash));
    storage.write(vec![WriteOp::DisconnectTip { new_tip: tip(0, 0) }]);
    assert_eq!(storage.tip(), Some(tip(0, 0)));
    assert_eq!(storage.main_chain_at(Height(1)), None);

    assert_eq!(storage.account(address(1)), AccountRecord::default());
    let record = AccountRecord {
        balance: Amount(50),
        nonce: Nonce(2),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    };
    storage.write(vec![WriteOp::PutStateRow(StateRow::Account(
        address(1),
        record.clone(),
    ))]);
    assert_eq!(storage.account(address(1)), record);
    assert_eq!(storage.num_accounts(), 1);
    storage.write(vec![WriteOp::PutStateRow(StateRow::Account(
        address(1),
        AccountRecord::default(),
    ))]);
    assert_eq!(storage.num_accounts(), 0);

    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    storage.write(vec![WriteOp::PutBan { ip, banned_at: 99 }]);
    assert_eq!(storage.bans(), vec![(ip, 99)]);
}

#[test]
fn a_state_row_with_the_absent_value_is_no_row_and_the_rows_read_in_key_order() {
    let record = |balance: u128, nonce: u64| AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    };
    // A record with a nonce and no balance is a record: only the empty one is absent.
    let rows = [
        StateRow::Account(address(3), record(0, 1)),
        StateRow::Account(address(1), record(5, 0)),
        StateRow::Account(address(2), record(7, 2)),
    ];
    assert!(rows.iter().all(|row| !row.is_absent()));
    let absent = StateRow::Account(address(2), AccountRecord::default());
    assert!(absent.is_absent());
    assert_eq!(absent.key(), StateRowKey::Account(address(2)));
    assert_eq!(absent.key(), rows[2].key());

    let mut storage = MemoryStorage::new();
    assert_eq!(storage.state_rows(), vec![]);
    storage.write(rows.iter().cloned().map(WriteOp::PutStateRow).collect());
    let mut in_key_order = rows.to_vec();
    in_key_order.sort_by_key(StateRow::key);
    assert_eq!(storage.state_rows(), in_key_order);
    // Key order is address order.
    let keys: Vec<StateRowKey> = storage.state_rows().iter().map(StateRow::key).collect();
    assert_eq!(
        keys,
        vec![
            StateRowKey::Account(address(1).min(address(2)).min(address(3))),
            StateRowKey::Account(median_address([address(1), address(2), address(3)])),
            StateRowKey::Account(address(1).max(address(2)).max(address(3))),
        ]
    );

    // The absent value deletes the row, and deleting it again changes nothing.
    for _ in 0..2 {
        storage.write(vec![WriteOp::PutStateRow(absent.clone())]);
        assert_eq!(storage.account(address(2)), AccountRecord::default());
        assert_eq!(storage.num_accounts(), 2);
        assert_eq!(
            storage.state_rows(),
            in_key_order
                .iter()
                .filter(|row| row.key() != absent.key())
                .cloned()
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn a_txs_row_without_an_authorization_holds_the_body_alone() {
    let mut storage = MemoryStorage::new();
    let tx = transaction(1, 0, 5, 2, 10);
    let tx_id = tx.tx_hash();
    let after = BlockHash::from([4; 32]);
    storage.write(vec![WriteOp::PutProvenBody {
        body: tx.body.clone(),
        after,
    }]);
    assert!(storage.has_tx(tx_id));
    assert_eq!(storage.tx(tx_id), None);
    assert_eq!(storage.tx_body(tx_id), Some(tx.body.clone()));
    assert_eq!(storage.proven_by(tx_id), Some(after));
    assert_eq!(storage.tx_ids(), vec![tx_id]);
    assert_eq!(storage.num_txs(), 1);
    // A copy whose signature verified: held with its authorization, by its signature.
    storage.write(vec![WriteOp::PutTx {
        transaction: tx.clone(),
    }]);
    assert_eq!(storage.tx(tx_id), Some(tx.clone()));
    assert_eq!(storage.tx_body(tx_id), Some(tx.body.clone()));
    assert_eq!(storage.proven_by(tx_id), None);
    assert_eq!(storage.num_txs(), 1);
    // Written as its body alone again: the authorization is discarded, the body kept.
    storage.write(vec![WriteOp::PutProvenBody {
        body: tx.body.clone(),
        after,
    }]);
    assert_eq!(storage.tx(tx_id), None);
    assert_eq!(storage.tx_body(tx_id), Some(tx.body.clone()));
    assert_eq!(storage.proven_by(tx_id), Some(after));
    assert_eq!(storage.num_txs(), 1);
    // Deleting the row deletes the body and the mark.
    storage.write(vec![WriteOp::DeleteTx { tx_id }]);
    assert!(!storage.has_tx(tx_id));
    assert_eq!(storage.tx_body(tx_id), None);
    assert_eq!(storage.proven_by(tx_id), None);
    assert_eq!(storage.tx_ids(), vec![]);
}

#[test]
fn delayed_actions_and_their_slots_are_rows_of_their_own_tables() {
    let mut storage = MemoryStorage::new();
    let (first_hash, second_hash) = (TxHash::from([1; 32]), TxHash::from([2; 32]));
    let account = address(1);
    assert_eq!(storage.delayed_action(first_hash), None);
    assert_eq!(storage.delayed_by_account(account), DelayedSlots::default());

    let lowering = delayed_action(account, Action::Alert(AlertLevel::Low));
    let clearing = delayed_action(account, Action::Alert(AlertLevel::None));
    // The storage keeps the rows it is given: which action may sit in which slot is the
    // executor's rule, not the table's.
    let slots = DelayedSlots::new(vec![waiting_slot(1)], vec![], waiting_slot(2)).unwrap();
    let rows = [
        StateRow::DelayedByAccount(account, slots.clone()),
        StateRow::DelayedAction(second_hash, Some(clearing.clone())),
        StateRow::DelayedAction(first_hash, Some(lowering.clone())),
    ];
    assert!(rows.iter().all(|row| !row.is_absent()));
    storage.write(rows.iter().cloned().map(WriteOp::PutStateRow).collect());
    assert_eq!(storage.delayed_action(first_hash), Some(lowering.clone()));
    assert_eq!(storage.delayed_action(second_hash), Some(clearing.clone()));
    assert_eq!(storage.delayed_by_account(account), slots);
    // The tables are apart: an address is no request hash, and neither is an account row.
    assert_eq!(storage.delayed_action(TxHash(account.0)), None);
    assert_eq!(storage.account(account), AccountRecord::default());
    assert_eq!(storage.num_accounts(), 0);
    // Rows read by table, then by key: the actions before the slots.
    assert_eq!(
        storage.state_rows(),
        vec![
            StateRow::DelayedAction(first_hash, Some(lowering)),
            StateRow::DelayedAction(second_hash, Some(clearing.clone())),
            StateRow::DelayedByAccount(account, slots),
        ]
    );

    // A write replaces a row, and the absent value of each table deletes it.
    let absent_action = StateRow::DelayedAction(first_hash, None);
    let absent_slots = StateRow::DelayedByAccount(account, DelayedSlots::default());
    assert!(absent_action.is_absent());
    assert!(absent_slots.is_absent());
    let fewer_slots = DelayedSlots::new(vec![], vec![], waiting_slot(2)).unwrap();
    storage.write(vec![
        WriteOp::PutStateRow(absent_action.clone()),
        WriteOp::PutStateRow(StateRow::DelayedByAccount(account, fewer_slots.clone())),
    ]);
    assert_eq!(storage.delayed_action(first_hash), None);
    assert_eq!(storage.delayed_by_account(account), fewer_slots);
    for _ in 0..2 {
        storage.write(vec![
            WriteOp::PutStateRow(absent_action.clone()),
            WriteOp::PutStateRow(absent_slots.clone()),
        ]);
        assert_eq!(storage.delayed_by_account(account), DelayedSlots::default());
        assert_eq!(
            storage.state_rows(),
            vec![StateRow::DelayedAction(second_hash, Some(clearing.clone()))]
        );
    }
}

#[test]
fn account_configs_are_rows_of_their_own_table() {
    let mut storage = MemoryStorage::new();
    // Named in address order, the order the rows of a table read back in.
    let mut addresses = [address(1), address(2)];
    addresses.sort();
    let [first, second] = addresses;
    assert_eq!(storage.account_config(first), None);
    let record = |balance: u128, nonce: u64| AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    };

    // A row as an account's declaration writes it, and one with a count and a pending change.
    let (first_config, second_config) = (
        AccountConfig::new(account_definition(7, 0)),
        AccountConfig {
            definition: account_definition(8, 3_600),
            cancel_count: 2,
            pending_change: Some(PendingChange {
                change: DefinitionChange::default(),
                signer_set: SignerSet::Both,
                requested_at: 1_000,
            }),
        },
    );
    let rows = [
        StateRow::AccountConfig(second, Some(second_config.clone())),
        StateRow::AccountConfig(first, Some(first_config.clone())),
        StateRow::Account(first, record(500, 1)),
    ];
    assert!(rows.iter().all(|row| !row.is_absent()));
    storage.write(rows.iter().cloned().map(WriteOp::PutStateRow).collect());
    assert_eq!(storage.account_config(first), Some(first_config.clone()));
    assert_eq!(storage.account_config(second), Some(second_config.clone()));
    // The tables are apart: a definition is no account record, and the account's record does
    // not stand in for a definition it never set.
    assert_eq!(storage.account(first), record(500, 1));
    assert_eq!(storage.account(second), AccountRecord::default());
    assert_eq!(storage.num_accounts(), 1);
    assert_eq!(storage.account_config(address(3)), None);
    // Rows read by table, then by key: the accounts before the definitions.
    assert_eq!(
        storage.state_rows(),
        vec![
            StateRow::Account(first, record(500, 1)),
            StateRow::AccountConfig(first, Some(first_config)),
            StateRow::AccountConfig(second, Some(second_config.clone())),
        ]
    );

    // A write replaces a row, and the absent value deletes it and nothing else.
    let replaced = AccountConfig::new(account_definition(9, 60));
    let absent = StateRow::AccountConfig(second, None);
    assert!(absent.is_absent());
    storage.write(vec![WriteOp::PutStateRow(StateRow::AccountConfig(
        first,
        Some(replaced.clone()),
    ))]);
    assert_eq!(storage.account_config(first), Some(replaced.clone()));
    assert_eq!(storage.account_config(second), Some(second_config));
    for _ in 0..2 {
        storage.write(vec![WriteOp::PutStateRow(absent.clone())]);
        assert_eq!(storage.account_config(second), None);
        assert_eq!(
            storage.state_rows(),
            vec![
                StateRow::Account(first, record(500, 1)),
                StateRow::AccountConfig(first, Some(replaced.clone())),
            ]
        );
    }
}

#[test]
fn state_row_keys_order_by_table_then_by_key() {
    let (low, high) = ([0; 32], [0xff; 32]);
    let keys = [
        StateRowKey::Account(Address::from(low)),
        StateRowKey::Account(Address::from(high)),
        StateRowKey::AccountConfig(Address::from(low)),
        StateRowKey::AccountConfig(Address::from(high)),
        StateRowKey::DelayedAction(TxHash::from(low)),
        StateRowKey::DelayedAction(TxHash::from(high)),
        StateRowKey::DelayedByAccount(Address::from(low)),
        StateRowKey::DelayedByAccount(Address::from(high)),
        // The queue's rows by release time, then by sequence number.
        StateRowKey::DelayedTransfer(queue_key(0, 0)),
        StateRowKey::DelayedTransfer(queue_key(0, u64::MAX)),
        StateRowKey::DelayedTransfer(queue_key(1, 0)),
        StateRowKey::DelayedTransfer(queue_key(u64::MAX, u64::MAX)),
        StateRowKey::DelayedSequence,
    ];
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]), "{keys:?}");
    assert_eq!(
        StateRow::AccountConfig(Address::from(low), None).key(),
        keys[2]
    );
    assert_eq!(
        StateRow::DelayedAction(TxHash::from(low), None).key(),
        keys[4]
    );
    assert_eq!(
        StateRow::DelayedByAccount(Address::from(high), DelayedSlots::default()).key(),
        keys[7]
    );
    assert_eq!(
        StateRow::DelayedTransfer(queue_key(1, 0), None).key(),
        keys[10]
    );
    assert_eq!(StateRow::DelayedSequence(9).key(), keys[12]);
}

fn queue_key(release_time: u64, sequence_number: u64) -> DelayedTransferKey {
    DelayedTransferKey {
        release_time,
        sequence_number,
    }
}

/// A transfer of 500 that the account of `sender_byte` requested, which waits.
fn queued_transfer(sender_byte: u8) -> DelayedTransfer {
    DelayedTransfer::new(
        TxHash::from([sender_byte; 32]),
        address(sender_byte),
        1_000,
        0,
        1,
        ledger_core::Transfers::new(vec![ledger_core::Transfer {
            recipient: address(0xee),
            amount: Amount(500),
        }])
        .expect("one transfer is a list of transfers"),
    )
    .expect("one record for one transfer")
}

#[test]
fn test_the_queue_of_delayed_transfers_reads_in_key_order_from_any_key() {
    let mut storage = MemoryStorage::new();
    let head = queue_key(0, 0);
    assert_eq!(storage.first_delayed_transfer(head), None);
    assert_eq!(storage.next_delayed_sequence_number(), 0);

    // Written out of order: two transfers of one release time, and one of a later time that
    // took its sequence number before them.
    let rows = [
        StateRow::DelayedTransfer(queue_key(120, 2), Some(queued_transfer(3))),
        StateRow::DelayedTransfer(queue_key(180, 0), Some(queued_transfer(1))),
        StateRow::DelayedTransfer(queue_key(120, 1), Some(queued_transfer(2))),
        StateRow::DelayedSequence(3),
    ];
    assert!(rows.iter().all(|row| !row.is_absent()));
    storage.write(rows.iter().cloned().map(WriteOp::PutStateRow).collect());
    assert_eq!(storage.next_delayed_sequence_number(), 3);
    // The head is the earliest release time's lowest sequence number.
    assert_eq!(
        storage.first_delayed_transfer(head),
        Some((queue_key(120, 1), queued_transfer(2)))
    );
    // A read at a key gives its row; one past it gives the next row, across release times.
    for (from, first) in [
        (queue_key(120, 1), Some(queue_key(120, 1))),
        (queue_key(120, 2), Some(queue_key(120, 2))),
        (queue_key(120, 3), Some(queue_key(180, 0))),
        (queue_key(121, 0), Some(queue_key(180, 0))),
        (queue_key(180, 0), Some(queue_key(180, 0))),
        (queue_key(180, 1), None),
        (queue_key(u64::MAX, u64::MAX), None),
    ] {
        assert_eq!(
            storage.first_delayed_transfer(from).map(|(key, _)| key),
            first,
            "the first row at or after {from:?}"
        );
    }
    // Rows read by table, then by key: the queue in its order, then its counter.
    assert_eq!(
        storage.state_rows(),
        vec![
            StateRow::DelayedTransfer(queue_key(120, 1), Some(queued_transfer(2))),
            StateRow::DelayedTransfer(queue_key(120, 2), Some(queued_transfer(3))),
            StateRow::DelayedTransfer(queue_key(180, 0), Some(queued_transfer(1))),
            StateRow::DelayedSequence(3),
        ]
    );

    // The absent value deletes a row and nothing else, and the counter back at 0 is no row.
    let absent = StateRow::DelayedTransfer(queue_key(120, 1), None);
    assert!(absent.is_absent());
    assert!(StateRow::DelayedSequence(0).is_absent());
    for _ in 0..2 {
        storage.write(vec![
            WriteOp::PutStateRow(absent.clone()),
            WriteOp::PutStateRow(StateRow::DelayedSequence(0)),
        ]);
        assert_eq!(
            storage.first_delayed_transfer(head),
            Some((queue_key(120, 2), queued_transfer(3)))
        );
        assert_eq!(storage.next_delayed_sequence_number(), 0);
        assert_eq!(
            storage.state_rows(),
            vec![
                StateRow::DelayedTransfer(queue_key(120, 2), Some(queued_transfer(3))),
                StateRow::DelayedTransfer(queue_key(180, 0), Some(queued_transfer(1))),
            ]
        );
    }
    // A write replaces the row under its key, and the greatest key and number are rows as any.
    storage.write(vec![
        WriteOp::PutStateRow(StateRow::DelayedTransfer(
            queue_key(120, 2),
            Some(queued_transfer(9)),
        )),
        WriteOp::PutStateRow(StateRow::DelayedTransfer(
            queue_key(u64::MAX, u64::MAX),
            Some(queued_transfer(4)),
        )),
        WriteOp::PutStateRow(StateRow::DelayedSequence(u64::MAX)),
    ]);
    assert_eq!(
        storage.first_delayed_transfer(head),
        Some((queue_key(120, 2), queued_transfer(9)))
    );
    assert_eq!(
        storage.first_delayed_transfer(queue_key(180, 1)),
        Some((queue_key(u64::MAX, u64::MAX), queued_transfer(4)))
    );
    assert_eq!(storage.next_delayed_sequence_number(), u64::MAX);
}

#[test]
fn the_proven_chain_is_kept_by_range_start_block_and_checkpoint_height() {
    use crate::authorization_proof::{ProofBytes, ProofOutput};
    use crate::authorization_record::{AuthorizationRecord, KeyBits};
    use crate::chain_proof::ChainProof;
    use crate::proven_range::ProvenRange;

    let (genesis_hash, first_hash) = (BlockHash::from([1; 32]), BlockHash::from([2; 32]));
    let range = ProvenRange {
        after: genesis_hash,
        last: first_hash,
        last_height: Height(5),
        num_entries: 2,
        digest: Some(ProofOutput([3; 32])),
    };
    let proof_at = |last_height: u64, byte: u8| ChainProof {
        format: 0,
        last: first_hash,
        last_height: Height(last_height),
        output: ProofOutput([byte; 32]),
        proof: ProofBytes::new(vec![byte; 8]).expect("under the cap"),
    };
    let records = vec![
        AuthorizationRecord::Covered {
            owner_keys: KeyBits::from_byte(0b1),
            custody_keys: KeyBits::NONE,
        },
        AuthorizationRecord::NotCovered,
    ];
    let mut storage = MemoryStorage::new();
    assert_eq!(storage.proven_range(genesis_hash), None);
    assert_eq!(storage.block_records(first_hash), None);
    assert_eq!(storage.checkpoint_heights(), vec![]);
    assert_eq!(storage.chain_proof(), None);

    storage.write(vec![
        WriteOp::PutProvenRange { range },
        WriteOp::PutBlockRecords {
            block_hash: first_hash,
            records: records.clone(),
        },
        // Written out of order: read back by height.
        WriteOp::PutCheckpoint {
            chain_proof: proof_at(9, 9),
        },
        WriteOp::PutCheckpoint {
            chain_proof: proof_at(5, 5),
        },
        WriteOp::PutChainProof {
            chain_proof: proof_at(9, 9),
        },
    ]);
    assert_eq!(storage.proven_range(genesis_hash), Some(range));
    // A range is keyed by the block before it, not by its last block.
    assert_eq!(storage.proven_range(first_hash), None);
    assert_eq!(storage.block_records(first_hash), Some(records));
    assert_eq!(storage.checkpoint_heights(), vec![Height(5), Height(9)]);
    assert_eq!(storage.checkpoint(Height(5)), Some(proof_at(5, 5)));
    assert_eq!(storage.checkpoint(Height(6)), None);
    assert_eq!(storage.chain_proof(), Some(proof_at(9, 9)));

    // The latest chain proof is replaced; a checkpoint stays until it is deleted.
    storage.write(vec![
        WriteOp::PutChainProof {
            chain_proof: proof_at(12, 12),
        },
        WriteOp::DeleteCheckpoint {
            last_height: Height(9),
        },
        WriteOp::DeleteProvenRange {
            after: genesis_hash,
        },
        WriteOp::DeleteBlockRecords {
            block_hash: first_hash,
        },
    ]);
    assert_eq!(storage.chain_proof(), Some(proof_at(12, 12)));
    assert_eq!(storage.checkpoint_heights(), vec![Height(5)]);
    assert_eq!(storage.proven_range(genesis_hash), None);
    assert_eq!(storage.block_records(first_hash), None);
    storage.write(vec![WriteOp::DeleteChainProof]);
    assert_eq!(storage.chain_proof(), None);
}
