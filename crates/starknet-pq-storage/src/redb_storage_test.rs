use ledger_core::transaction::{Transfer, Transfers, TxBody};
use ledger_core::{Amount, Digest, Nonce, SigningKey};
use starknet_pq_p2p::authorization_proof::{
    AuthorizationProof, ChainProof, ProofBytes, STANDARD_PROOF_FORMAT, TxSender,
};
use starknet_pq_p2p::bitcoin_job::BitcoinJob;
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

/// A block on `parent_hash`; `salt` tells siblings apart, through the reward address.
fn block(parent_hash: BlockHash, height: u64, salt: u8) -> (BlockHash, StoredHeader) {
    let header = BlockHeader {
        parent_hash,
        tx_list_commitment: Digest::default(),
        gas: 0,
        base_price: 1,
        reward_address: Address::from([salt; 32]),
        timestamp: 1_700_000_000,
        difficulty_target: Target::EASIEST,
    };
    let stored = StoredHeader {
        header,
        height: Height(height),
        total_work: Work(u128::from(height) + 1),
        status: BlockStatus::Stored,
    };
    (header.hash(), stored)
}

/// A seal of `stored`'s block.
fn seal_of(stored: &StoredHeader) -> Seal {
    BitcoinJob::new(&stored.header.hash(), stored.header.reward_address, 0)
        .unwrap()
        .seal(0)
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

/// A proof of the range `(after, last)` holding `tx_id`, sent by `sender`.
fn proof(after: BlockHash, last: BlockHash, tx_id: TxHash, sender: Address) -> AuthorizationProof {
    AuthorizationProof {
        format: STANDARD_PROOF_FORMAT,
        after,
        last,
        blocks: vec![vec![TxSender { tx_id, sender }], vec![]],
        proof: ProofBytes::new(vec![0x5a; 64]).unwrap(),
    }
}

/// Writes that between them use every op: a chain of two blocks with transactions and their
/// undo records, a side block marked invalid, a reorg of one block, pool changes, accounts and
/// bans, then authorization proofs and the transactions they authorized.
fn chain_proof(last: BlockHash, byte: u8) -> ChainProof {
    ChainProof {
        format: STANDARD_PROOF_FORMAT,
        last,
        proof: ProofBytes::new(vec![byte; 5]).expect("under the cap"),
    }
}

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
                seal: None,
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
                seal: Some(Box::new(seal_of(&first))),
                tx_ids: vec![id_a, id_b],
            },
            WriteOp::PutBlock {
                block_hash: side_hash,
                stored: side,
                seal: Some(Box::new(seal_of(&side))),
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
                seal: Some(Box::new(seal_of(&second))),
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
        // Authorization proofs, and transactions a proof authorized: one stays proven, one is
        // verified by its signature afterwards, one is deleted.
        vec![
            WriteOp::PutAuthorizationProof {
                proof: proof(genesis_hash, first_hash, id_a, address_a),
            },
            WriteOp::PutAuthorizationProof {
                proof: proof(first_hash, second_hash, id_b, address_b),
            },
            WriteOp::PutProvenBody {
                body: transaction(1, 0).body,
                after: genesis_hash,
            },
            WriteOp::PutProvenBody {
                body: transaction(2, 0).body,
                after: first_hash,
            },
            WriteOp::PutProvenBody {
                body: transaction(3, 0).body,
                after: first_hash,
            },
        ],
        vec![
            WriteOp::PutTx {
                transaction: transaction(2, 0),
            },
            WriteOp::DeleteTx { tx_id: id_c },
            WriteOp::DeleteAuthorizationProof { after: first_hash },
        ],
        // The chain proof: stored, replaced, deleted, and stored again.
        vec![WriteOp::PutChainProof {
            chain_proof: chain_proof(first_hash, 1),
        }],
        vec![WriteOp::PutChainProof {
            chain_proof: chain_proof(second_hash, 2),
        }],
        vec![WriteOp::DeleteChainProof, WriteOp::DeleteChainProof],
        vec![WriteOp::PutChainProof {
            chain_proof: chain_proof(first_hash, 3),
        }],
    ]
}

/// What the trait reads of one transaction.
#[derive(Debug, PartialEq, Eq)]
struct TxContents {
    tx_id: TxHash,
    row: Option<Transaction>,
    body: Option<TxBody>,
    held: bool,
    blocks_including: Vec<BlockHash>,
    proven_by: Option<BlockHash>,
}

/// What the tables hold of one stored block.
#[derive(Debug, PartialEq, Eq)]
struct BlockRows {
    block_hash: BlockHash,
    header: Option<StoredHeader>,
    seal: Option<Seal>,
    tx_ids: Option<Vec<TxHash>>,
}

/// Everything the trait reads, in a comparable order.
#[derive(Debug, PartialEq, Eq)]
struct Contents {
    txs: Vec<TxContents>,
    /// The bodies of the known transactions, read in one go.
    bodies_read_together: Vec<Option<TxBody>>,
    pool_members: Vec<(TxHash, u64)>,
    blocks: Vec<BlockRows>,
    /// The undo record of every stored block, `None` for a block that has none.
    block_undos: Vec<Option<BlockUndo>>,
    main_chain: Vec<Option<BlockHash>>,
    tip: Option<ChainTip>,
    accounts: Vec<AccountRecord>,
    bans: Vec<(IpAddr, u64)>,
    /// Every stored proof by its `after`, each also read by key.
    authorization_proofs: Vec<AuthorizationProof>,
    chain_proof: Option<ChainProof>,
}

fn contents(storage: &impl Storage) -> Contents {
    let known_txs = [transaction(1, 0), transaction(2, 0), transaction(3, 0)];
    let known_tx_ids: Vec<TxHash> = known_txs.iter().map(Transaction::tx_hash).collect();
    let bodies_read_together = storage.tx_bodies(&known_tx_ids);
    let mut tx_ids = storage.tx_ids();
    tx_ids.sort();
    // Asked by ID, so a transaction that is no longer stored is looked up too.
    let txs: Vec<TxContents> = known_txs
        .iter()
        .map(|transaction| {
            let tx_id = transaction.tx_hash();
            let mut blocks = storage.blocks_including(tx_id);
            blocks.sort();
            assert_eq!(storage.has_tx(tx_id), tx_ids.contains(&tx_id));
            TxContents {
                tx_id,
                row: storage.tx(tx_id),
                body: storage.tx_body(tx_id),
                held: storage.has_tx(tx_id),
                blocks_including: blocks,
                proven_by: storage.proven_by(tx_id),
            }
        })
        .collect();
    let mut pool_members = storage.pool_members();
    pool_members.sort();
    let mut blocks: Vec<_> = storage
        .headers()
        .into_iter()
        .map(|(block_hash, stored)| {
            assert_eq!(storage.header(block_hash), Some(stored));
            BlockRows {
                block_hash,
                header: storage.header(block_hash),
                seal: storage.seal(block_hash),
                tx_ids: storage.block_txs(block_hash),
            }
        })
        .collect();
    blocks.sort_by_key(|block| block.block_hash);
    let block_undos = blocks
        .iter()
        .map(|block| storage.block_undo(block.block_hash))
        .collect();
    let mut bans = storage.bans();
    bans.sort();
    let mut authorization_proofs = storage.authorization_proofs();
    authorization_proofs.sort_by_key(|proof| proof.after);
    for proof in &authorization_proofs {
        assert_eq!(
            storage.authorization_proof(proof.after).as_ref(),
            Some(proof)
        );
    }
    let one_by_one: Vec<Option<TxBody>> =
        txs.iter().map(|tx: &TxContents| tx.body.clone()).collect();
    assert_eq!(bodies_read_together, one_by_one);
    Contents {
        txs,
        bodies_read_together,
        pool_members,
        blocks,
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
        authorization_proofs,
        chain_proof: storage.chain_proof(),
    }
}

fn open(directory: &TempDir) -> RedbStorage {
    RedbStorage::open(directory.path().join("chain.redb")).unwrap()
}

#[test]
fn a_whole_transaction_an_earlier_build_stored_on_a_proof_becomes_its_body_at_open() {
    let directory = TempDir::new().unwrap();
    let (proven, verified) = (transaction(1, 0), transaction(2, 0));
    let after = BlockHash::from([7; 32]);
    let mut storage = open(&directory);
    storage.write(vec![WriteOp::PutTx {
        transaction: verified.clone(),
    }]);
    drop(storage);
    // What a build before `tx_bodies` wrote for a transaction taken on a proof: the whole
    // transaction in `txs`, and its mark.
    {
        let database = Database::create(directory.path().join("chain.redb")).unwrap();
        let write = database.begin_write().unwrap();
        write
            .open_table(TXS)
            .unwrap()
            .insert(proven.tx_hash().as_bytes(), proven.encode().as_slice())
            .unwrap();
        write
            .open_table(PROVEN_TXS)
            .unwrap()
            .insert(proven.tx_hash().as_bytes(), after.as_bytes())
            .unwrap();
        write.commit().unwrap();
    }

    let storage = open(&directory);
    assert_eq!(storage.tx(proven.tx_hash()), None);
    assert_eq!(storage.tx_body(proven.tx_hash()), Some(proven.body.clone()));
    assert_eq!(storage.proven_by(proven.tx_hash()), Some(after));
    assert!(storage.has_tx(proven.tx_hash()));
    // A transaction verified by its signature is left whole.
    assert_eq!(storage.tx(verified.tx_hash()), Some(verified.clone()));
    assert_eq!(storage.proven_by(verified.tx_hash()), None);
    assert!(!storage.has_tx(transaction(3, 0).tx_hash()));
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
    assert_eq!(end.blocks.len(), 4);
    assert_eq!(end.bans.len(), 2);
    // The first transaction stays proven, the second was verified by its signature, the third
    // is deleted; one proof is left.
    let (genesis_hash, _) = block(BlockHash::default(), 0, 0);
    let proven: Vec<Option<BlockHash>> = end.txs.iter().map(|tx| tx.proven_by).collect();
    assert_eq!(proven, vec![Some(genesis_hash), None, None]);
    let afters: Vec<BlockHash> = end
        .authorization_proofs
        .iter()
        .map(|proof| proof.after)
        .collect();
    assert_eq!(afters, vec![genesis_hash]);
}

#[test]
fn transactions_read_in_one_go_are_those_read_one_by_one_in_order() {
    let directory = TempDir::new().unwrap();
    let mut on_disk = open(&directory);
    let (held, other, never_written) = (transaction(1, 0), transaction(2, 0), transaction(3, 0));
    on_disk.write(vec![
        WriteOp::PutTx {
            transaction: held.clone(),
        },
        WriteOp::PutTx {
            transaction: other.clone(),
        },
    ]);
    let tx_ids = [
        other.tx_hash(),
        never_written.tx_hash(),
        held.tx_hash(),
        other.tx_hash(),
    ];
    assert_eq!(
        on_disk.txs(&tx_ids),
        vec![Some(other.clone()), None, Some(held), Some(other)]
    );
    assert_eq!(on_disk.txs(&[]), vec![]);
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
fn a_deleted_proof_is_synced_and_an_added_one_is_not() {
    // A deleted proof is one the node judged wrong or gave up on: a crash must not bring it
    // back to be served (design §8.5). An added one lost to a crash is fetched again.
    let (genesis_hash, _) = block(BlockHash::default(), 0, 0);
    let (first_hash, _) = block(genesis_hash, 1, 0);
    let transaction = transaction(1, 0);
    let added = proof(
        genesis_hash,
        first_hash,
        transaction.tx_hash(),
        transaction.body.sender,
    );
    assert!(!must_survive_a_crash(&WriteOp::PutAuthorizationProof {
        proof: added
    }));
    assert!(must_survive_a_crash(&WriteOp::DeleteAuthorizationProof {
        after: genesis_hash
    }));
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
    assert_eq!(FORMAT_VERSION, 3);
    // Version 2 had the proof of work in the header row and no `seals` table.
    for other_version in [1_u64, 2, 4] {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("chain.redb");
        {
            let database = Database::create(&path).unwrap();
            let transaction = database.begin_write().unwrap();
            transaction
                .open_table(CHAIN_META)
                .unwrap()
                .insert(FORMAT_VERSION_KEY, other_version.to_be_bytes().as_slice())
                .unwrap();
            transaction.commit().unwrap();
        }
        let error = RedbStorage::open(&path).unwrap_err();
        assert!(
            matches!(&error, OpenError::FormatVersion { found } if *found == other_version.to_be_bytes()),
            "{error}"
        );
    }
}

#[test]
fn a_seal_is_stored_with_its_block_and_outlives_a_reopen() {
    let directory = TempDir::new().unwrap();
    let (genesis_hash, genesis) = block(BlockHash::default(), 0, 0);
    let (first_hash, first) = block(genesis_hash, 1, 0);
    let mut storage = open(&directory);
    storage.write(vec![
        WriteOp::PutBlock {
            block_hash: genesis_hash,
            stored: genesis,
            seal: None,
            tx_ids: vec![],
        },
        WriteOp::PutBlock {
            block_hash: first_hash,
            stored: first,
            seal: Some(Box::new(seal_of(&first))),
            tx_ids: vec![],
        },
    ]);
    // A status change rewrites the header row and leaves the seal alone.
    storage.write(vec![WriteOp::SetBlockStatus {
        block_hash: first_hash,
        status: BlockStatus::StateInvalid,
    }]);
    let check = |storage: &RedbStorage| {
        assert_eq!(storage.seal(first_hash), Some(seal_of(&first)));
        assert_eq!(storage.seal(genesis_hash), None);
        assert_eq!(storage.seal(BlockHash::from([0xee; 32])), None);
        assert_eq!(
            storage.header(first_hash).map(|stored| stored.status),
            Some(BlockStatus::StateInvalid)
        );
    };
    check(&storage);
    drop(storage);
    check(&open(&directory));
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

#[test]
fn a_file_written_before_the_proof_tables_opens_with_them_empty_and_its_state_kept() {
    let directory = TempDir::new().unwrap();
    let mut all_writes = writes();
    // The last six writes are the ones about proofs: two of range proofs, four of the chain
    // proof.
    let proof_writes = all_writes.split_off(all_writes.len() - 6);
    let mut in_memory = MemoryStorage::new();
    {
        let mut on_disk = open(&directory);
        for ops in &all_writes {
            on_disk.write(ops.clone());
            in_memory.write(ops.clone());
        }
        // A file of this format version from before the proof tables has neither of them.
        let transaction = on_disk.database.begin_write().unwrap();
        assert!(transaction.delete_table(AUTHORIZATION_PROOFS).unwrap());
        assert!(transaction.delete_table(PROVEN_TXS).unwrap());
        assert!(transaction.delete_table(TX_BODIES).unwrap());
        transaction.commit().unwrap();
    }
    let mut reopened = open(&directory);
    assert_eq!(contents(&reopened), contents(&in_memory));
    assert_eq!(reopened.authorization_proofs(), vec![]);
    // The tables it gained take the proof writes.
    for ops in proof_writes {
        reopened.write(ops.clone());
        in_memory.write(ops);
    }
    assert_eq!(contents(&reopened), contents(&in_memory));
    assert_eq!(reopened.authorization_proofs().len(), 1);
}
