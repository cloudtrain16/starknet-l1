use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::authorization_proof::AuthorizationProof;
use crate::block::test_support::{header, seal};
use crate::transaction::test_support::{address, transaction};
use crate::transaction::{Amount, Nonce};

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
                definition: None,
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
        definition: None,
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
        definition: None,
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
    let addresses: Vec<Address> = storage
        .state_rows()
        .iter()
        .map(|row| match row {
            StateRow::Account(address, _) => *address,
        })
        .collect();
    let mut sorted_addresses = addresses.clone();
    sorted_addresses.sort();
    assert_eq!(addresses, sorted_addresses);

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

fn sample_proof(after: u8, last: u8) -> AuthorizationProof {
    AuthorizationProof {
        format: crate::authorization_proof::STANDARD_PROOF_FORMAT,
        after: BlockHash::from([after; 32]),
        last: BlockHash::from([last; 32]),
        blocks: vec![vec![crate::authorization_proof::TxSender {
            tx_id: TxHash::from([after ^ last; 32]),
            sender: address(1),
        }]],
        proof: crate::authorization_proof::ProofBytes::new(vec![after; 10]).expect("under the cap"),
    }
}

#[test]
fn a_txs_row_a_proof_authorized_holds_the_body_alone() {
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
    // A proof covers its block: the authorization is discarded, the body kept.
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
fn authorization_proofs_are_kept_by_their_after() {
    let mut storage = MemoryStorage::new();
    let (first, second) = (sample_proof(1, 2), sample_proof(2, 3));
    storage.write(vec![
        WriteOp::PutAuthorizationProof {
            proof: first.clone(),
        },
        WriteOp::PutAuthorizationProof {
            proof: second.clone(),
        },
    ]);
    assert_eq!(
        storage.authorization_proof(first.after),
        Some(first.clone())
    );
    assert_eq!(
        storage.authorization_proof(second.after),
        Some(second.clone())
    );
    assert_eq!(storage.authorization_proof(BlockHash::from([3; 32])), None);
    let mut all = storage.authorization_proofs();
    all.sort_by_key(|proof| proof.after);
    assert_eq!(all, vec![first.clone(), second]);
    storage.write(vec![WriteOp::DeleteAuthorizationProof {
        after: BlockHash::from([2; 32]),
    }]);
    assert_eq!(storage.authorization_proofs(), vec![first]);
}
