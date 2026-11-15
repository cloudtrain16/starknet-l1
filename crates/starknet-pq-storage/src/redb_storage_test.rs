use ledger_core::transaction::{Transfer, Transfers, TxBody};
use ledger_core::{Amount, Digest, Nonce, SigningKey};
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::storage::{BlockStatus, MemoryStorage};
use starknet_pq_p2p::units::{Target, Work};
use tempfile::TempDir;

use super::*;

fn transaction(sender: u8, nonce: u64) -> Transaction {
    let key = SigningKey::ml_dsa_44(&[sender; 32]);
    let body = TxBody {
        sender: key.address(),
        nonce: Nonce(nonce),
        price: Amount(3),
        priority: Amount(1),
        transfers: Transfers::new(vec![Transfer {
            recipient: Address::from([9; 32]),
            amount: Amount(5),
        }])
        .unwrap(),
        definition: None,
    };
    let authorization = key.authorize_tx(&body.tx_hash()).unwrap();
    Transaction {
        body,
        authorization,
    }
}

fn block(parent_hash: BlockHash, height: u64, nonce: u64) -> (BlockHash, StoredHeader) {
    let header = BlockHeader {
        parent_hash,
        tx_list_commitment: Digest::default(),
        gas: 0,
        base_price: 1,
        reward_address: Address::default(),
        timestamp: 1_700_000_000,
        difficulty_target: Target::EASIEST,
        nonce,
    };
    let stored = StoredHeader {
        header,
        height: Height(height),
        total_work: Work(u128::from(height) + 1),
        status: BlockStatus::Stored,
    };
    (header.hash(), stored)
}

fn tip_of(block_hash: BlockHash, stored: &StoredHeader) -> ChainTip {
    ChainTip {
        hash: block_hash,
        height: stored.height,
        total_work: stored.total_work,
    }
}

fn account(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        definition: None,
    }
}

/// Writes that between them use every op: a chain of two blocks with transactions and their
/// undo records, a side block marked invalid, a reorg of one block, pool changes, accounts and
/// bans.
fn writes() -> Vec<Vec<WriteOp>> {
    let (tx_a, tx_b, tx_c) = (transaction(1, 0), transaction(2, 0), transaction(3, 0));
    let (id_a, id_b, id_c) = (tx_a.tx_hash(), tx_b.tx_hash(), tx_c.tx_hash());
    let (genesis_hash, genesis) = block(BlockHash::default(), 0, 0);
    let (first_hash, first) = block(genesis_hash, 1, 0);
    let (side_hash, side) = block(genesis_hash, 1, 1);
    let (second_hash, second) = block(first_hash, 2, 0);
    let (address_a, address_b) = (tx_a.body.sender, tx_b.body.sender);
    vec![
        vec![
            WriteOp::PutBlock {
                block_hash: genesis_hash,
                stored: genesis,
                tx_ids: vec![],
            },
            WriteOp::ConnectTip {
                tip: tip_of(genesis_hash, &genesis),
            },
            WriteOp::PutAccount {
                address: address_a,
                record: account(1_000, 0),
            },
            WriteOp::PutAccount {
                address: address_b,
                record: account(2_000, 0),
            },
        ],
        vec![
            WriteOp::PutTx { transaction: tx_a },
            WriteOp::PutPoolMember {
                tx_id: id_a,
                first_seen: 11,
            },
        ],
        vec![
            WriteOp::PutTx { transaction: tx_b },
            WriteOp::PutPoolMember {
                tx_id: id_b,
                first_seen: 12,
            },
            WriteOp::PutTx { transaction: tx_c },
            WriteOp::PutBan {
                ip: "10.0.0.1".parse().unwrap(),
                banned_at: 13,
            },
            WriteOp::PutBan {
                ip: "2001:db8::1".parse().unwrap(),
                banned_at: 14,
            },
        ],
        vec![
            WriteOp::PutBlock {
                block_hash: first_hash,
                stored: first,
                tx_ids: vec![id_a, id_b],
            },
            WriteOp::PutBlock {
                block_hash: side_hash,
                stored: side,
                tx_ids: vec![id_b, id_c],
            },
        ],
        vec![
            WriteOp::ConnectTip {
                tip: tip_of(first_hash, &first),
            },
            WriteOp::DeletePoolMember { tx_id: id_a },
            WriteOp::DeletePoolMember { tx_id: id_b },
            WriteOp::PutAccount {
                address: address_a,
                record: account(900, 1),
            },
            // The empty record deletes the row.
            WriteOp::PutAccount {
                address: address_b,
                record: AccountRecord::default(),
            },
            WriteOp::PutBlockUndo {
                block_hash: first_hash,
                undo: BlockUndo {
                    overwritten: vec![
                        (address_a, account(1_000, 0)),
                        (address_b, account(2_000, 0)),
                    ],
                    created: vec![Address::from([0xcc; 32])],
                },
            },
        ],
        vec![
            WriteOp::PutBlock {
                block_hash: second_hash,
                stored: second,
                tx_ids: vec![],
            },
            WriteOp::ConnectTip {
                tip: tip_of(second_hash, &second),
            },
            WriteOp::PutBlockUndo {
                block_hash: second_hash,
                undo: BlockUndo::default(),
            },
        ],
        vec![
            WriteOp::DisconnectTip {
                new_tip: tip_of(first_hash, &first),
            },
            WriteOp::DeleteBlockUndo {
                block_hash: second_hash,
            },
            WriteOp::SetBlockStatus {
                block_hash: side_hash,
                status: BlockStatus::StateInvalid,
            },
            // A status for a block that is not stored changes nothing.
            WriteOp::SetBlockStatus {
                block_hash: BlockHash::from([0xee; 32]),
                status: BlockStatus::StateInvalid,
            },
            WriteOp::DeleteTx { tx_id: id_c },
        ],
    ]
}

/// Everything the trait reads, in a comparable order.
#[derive(Debug, PartialEq, Eq)]
struct Contents {
    txs: Vec<(TxHash, Option<Transaction>, bool, Vec<BlockHash>)>,
    pool_members: Vec<(TxHash, u64)>,
    headers: Vec<(BlockHash, Option<StoredHeader>, Option<Vec<TxHash>>)>,
    /// The undo record of every stored block, `None` for a block that has none.
    block_undos: Vec<Option<BlockUndo>>,
    main_chain: Vec<Option<BlockHash>>,
    tip: Option<ChainTip>,
    accounts: Vec<AccountRecord>,
    bans: Vec<(IpAddr, u64)>,
}

fn contents(storage: &impl Storage) -> Contents {
    let known_txs = [transaction(1, 0), transaction(2, 0), transaction(3, 0)];
    let mut tx_ids = storage.tx_ids();
    tx_ids.sort();
    // Asked by ID, so a transaction that is no longer stored is looked up too.
    let txs = known_txs
        .iter()
        .map(|transaction| {
            let tx_id = transaction.tx_hash();
            let mut blocks = storage.blocks_including(tx_id);
            blocks.sort();
            assert_eq!(storage.has_tx(tx_id), tx_ids.contains(&tx_id));
            (tx_id, storage.tx(tx_id), storage.has_tx(tx_id), blocks)
        })
        .collect();
    let mut pool_members = storage.pool_members();
    pool_members.sort();
    let mut headers: Vec<_> = storage
        .headers()
        .into_iter()
        .map(|(block_hash, stored)| {
            assert_eq!(storage.header(block_hash), Some(stored));
            (
                block_hash,
                storage.header(block_hash),
                storage.block_txs(block_hash),
            )
        })
        .collect();
    headers.sort_by_key(|(block_hash, ..)| *block_hash);
    let block_undos = headers
        .iter()
        .map(|(block_hash, ..)| storage.block_undo(*block_hash))
        .collect();
    let mut bans = storage.bans();
    bans.sort();
    Contents {
        txs,
        pool_members,
        headers,
        block_undos,
        main_chain: (0..4)
            .map(|height| storage.main_chain_at(Height(height)))
            .collect(),
        tip: storage.tip(),
        accounts: known_txs
            .iter()
            .map(|transaction| storage.account(transaction.body.sender))
            .collect(),
        bans,
    }
}

fn open(directory: &TempDir) -> RedbStorage {
    RedbStorage::open(directory.path().join("chain.redb")).unwrap()
}

#[test]
fn a_new_file_is_empty() {
    let directory = TempDir::new().unwrap();
    assert_eq!(contents(&open(&directory)), contents(&MemoryStorage::new()));
}

#[test]
fn every_write_reads_back_as_from_the_memory_storage() {
    let directory = TempDir::new().unwrap();
    let mut on_disk = open(&directory);
    let mut in_memory = MemoryStorage::new();
    for ops in writes() {
        on_disk.write(ops.clone());
        in_memory.write(ops);
        assert_eq!(contents(&on_disk), contents(&in_memory));
    }
    // The script ends with something in every table.
    let end = contents(&on_disk);
    assert_eq!(end.tip.unwrap().height, Height(1));
    assert_eq!(end.main_chain.iter().flatten().count(), 2);
    assert_eq!(end.headers.len(), 4);
    assert_eq!(end.bans.len(), 2);
}

#[test]
fn a_reopened_file_holds_every_write() {
    let directory = TempDir::new().unwrap();
    let mut in_memory = MemoryStorage::new();
    // Closed and opened again after every write, the pool-only ones included.
    for ops in writes() {
        let mut on_disk = open(&directory);
        on_disk.write(ops.clone());
        in_memory.write(ops);
        drop(on_disk);
        assert_eq!(contents(&open(&directory)), contents(&in_memory));
    }
}

#[test]
fn a_write_is_applied_in_order() {
    let directory = TempDir::new().unwrap();
    let mut storage = open(&directory);
    let transaction = transaction(1, 0);
    let tx_id = transaction.tx_hash();
    storage.write(vec![
        WriteOp::PutTx {
            transaction: transaction.clone(),
        },
        WriteOp::DeleteTx { tx_id },
        WriteOp::PutTx { transaction },
        WriteOp::PutPoolMember {
            tx_id,
            first_seen: 1,
        },
        WriteOp::PutPoolMember {
            tx_id,
            first_seen: 2,
        },
    ]);
    assert!(storage.has_tx(tx_id));
    assert_eq!(storage.pool_members(), vec![(tx_id, 2)]);
}

#[test]
fn a_file_another_process_holds_open_is_refused() {
    let directory = TempDir::new().unwrap();
    let _held = open(&directory);
    let error = RedbStorage::open(directory.path().join("chain.redb")).unwrap_err();
    assert!(matches!(error, OpenError::Database(_)), "{error}");
}

#[test]
fn a_file_of_another_format_version_is_refused() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("chain.redb");
    {
        let database = Database::create(&path).unwrap();
        let transaction = database.begin_write().unwrap();
        transaction
            .open_table(CHAIN_META)
            .unwrap()
            .insert(FORMAT_VERSION_KEY, 1_u64.to_be_bytes().as_slice())
            .unwrap();
        transaction.commit().unwrap();
    }
    let error = RedbStorage::open(&path).unwrap_err();
    assert!(
        matches!(&error, OpenError::FormatVersion { found } if *found == 1_u64.to_be_bytes()),
        "{error}"
    );
}

#[test]
fn a_file_stays_bound_to_the_network_params_it_was_first_given() {
    let directory = TempDir::new().unwrap();
    let mut storage = open(&directory);
    assert_eq!(storage.bind_to_network(b"network 1"), Ok(()));
    assert_eq!(storage.bind_to_network(b"network 1"), Ok(()));
    let other = OtherNetwork {
        stored: b"network 1".to_vec(),
    };
    assert_eq!(storage.bind_to_network(b"network 2"), Err(other.clone()));
    drop(storage);
    // Across opens too, and a refused call did not replace what is stored.
    let mut reopened = open(&directory);
    assert_eq!(reopened.bind_to_network(b"network 2"), Err(other));
    assert_eq!(reopened.bind_to_network(b"network 1"), Ok(()));
}

#[test]
fn a_file_that_is_not_a_database_is_refused() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("chain.redb");
    std::fs::write(
        &path,
        b"not a database, but long enough to be read as a header",
    )
    .unwrap();
    let error = RedbStorage::open(&path).unwrap_err();
    assert!(matches!(error, OpenError::Database(_)), "{error}");
}
