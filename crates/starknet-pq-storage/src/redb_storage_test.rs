use std::num::NonZeroU64;

use ledger_core::transaction::{Transfer, Transfers, TxBody};
use ledger_core::{
    Action, ActionBody, AlertDelays, AlertLevel, Amount, BLOCK_GAS_LIMIT, DelayParams, Digest,
    KIND_GAS_MAX, KeyHash, NetworkId, Nonce, SigningKey, TransactionBody, TransactionVersion,
};
use starknet_pq_p2p::authorization_proof::{
    AuthorizationProof, ChainProof, ProofBytes, STANDARD_PROOF_FORMAT, TxSender,
};
use starknet_pq_p2p::bitcoin_job::BitcoinJob;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::executor::{Executor, SignedBody, StateFailure};
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::storage::{BlockStatus, MemoryStorage};
use starknet_pq_p2p::tx_execution::{ExecutionParams, Signers};
use starknet_pq_p2p::units::{Target, Work};
use tempfile::TempDir;

use super::*;
use crate::generated_state_rows::{
    account_definition, generated_account_definition, generated_delayed_action, generated_slots,
    slots_of,
};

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
    BitcoinJob::new(&stored.header.hash(), 0).unwrap().seal(0)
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
        alert_level: AlertLevel::None,
    }
}

/// An alert lowering of `account` to `level` that waits.
fn delayed_lowering(account: Address, level: AlertLevel) -> DelayedAction {
    DelayedAction::new(account, false, Amount(4), Amount(1), Action::Alert(level)).unwrap()
}

/// The request hash of 32 bytes `byte`.
fn request_hash(byte: u8) -> TxHash {
    TxHash::from([byte; 32])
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
            WriteOp::PutStateRow(StateRow::Account(address_a, account(1_000, 0))),
            WriteOp::PutStateRow(StateRow::Account(address_b, account(2_000, 0))),
            // Both accounts set a definition.
            WriteOp::PutStateRow(StateRow::AccountConfig(
                address_a,
                Some(account_definition(1)),
            )),
            WriteOp::PutStateRow(StateRow::AccountConfig(
                address_b,
                Some(account_definition(5)),
            )),
            // Two actions of the first account wait, and one of the second.
            WriteOp::PutStateRow(StateRow::DelayedAction(
                request_hash(1),
                Some(delayed_lowering(address_a, AlertLevel::Low)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedAction(
                request_hash(2),
                Some(delayed_lowering(address_a, AlertLevel::None)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedAction(
                request_hash(3),
                Some(delayed_lowering(address_b, AlertLevel::None)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedByAccount(address_a, slots_of(&[1, 2]))),
            WriteOp::PutStateRow(StateRow::DelayedByAccount(address_b, slots_of(&[3]))),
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
            WriteOp::PutStateRow(StateRow::Account(address_a, account(900, 1))),
            // The empty record deletes the row.
            WriteOp::PutStateRow(StateRow::Account(address_b, AccountRecord::default())),
            // The first account's definition changed; the second's is gone, as when the
            // block that set it is undone.
            WriteOp::PutStateRow(StateRow::AccountConfig(
                address_a,
                Some(account_definition(3)),
            )),
            WriteOp::PutStateRow(StateRow::AccountConfig(address_b, None)),
            // One action of the first account is gone and it has a slot fewer; the second
            // account's only action is gone, and with it its row of slots.
            WriteOp::PutStateRow(StateRow::DelayedAction(request_hash(1), None)),
            WriteOp::PutStateRow(StateRow::DelayedByAccount(address_a, slots_of(&[2]))),
            WriteOp::PutStateRow(StateRow::DelayedAction(request_hash(3), None)),
            WriteOp::PutStateRow(StateRow::DelayedByAccount(
                address_b,
                DelayedSlots::default(),
            )),
            WriteOp::PutBlockUndo {
                block_hash: first_hash,
                undo: {
                    // Rows that existed and one the block created, of every state table.
                    let mut rows_before = vec![
                        StateRow::Account(address_a, account(1_000, 0)),
                        StateRow::Account(address_b, account(2_000, 0)),
                        StateRow::Account(Address::from([0xcc; 32]), AccountRecord::default()),
                        StateRow::AccountConfig(address_a, Some(account_definition(1))),
                        StateRow::AccountConfig(address_b, Some(account_definition(5))),
                        StateRow::AccountConfig(Address::from([0xcc; 32]), None),
                        StateRow::DelayedAction(
                            request_hash(1),
                            Some(delayed_lowering(address_a, AlertLevel::Low)),
                        ),
                        StateRow::DelayedAction(request_hash(9), None),
                        StateRow::DelayedByAccount(address_a, slots_of(&[1, 2])),
                        StateRow::DelayedByAccount(address_b, slots_of(&[3])),
                    ];
                    rows_before.sort_by_key(StateRow::key);
                    BlockUndo { rows_before }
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
    /// The definition of each account the script uses, `None` for one that set none.
    account_configs: Vec<Option<AccountDefinition>>,
    /// The delayed action under each of the request hashes the script uses.
    delayed_actions: Vec<Option<DelayedAction>>,
    /// The slots of each account the script uses.
    delayed_slots: Vec<DelayedSlots>,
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
        account_configs: known_txs
            .iter()
            .map(|transaction| storage.account_config(transaction.body.sender))
            .collect(),
        delayed_actions: (1..=3)
            .map(|byte| storage.delayed_action(request_hash(byte)))
            .collect(),
        delayed_slots: known_txs
            .iter()
            .map(|transaction| storage.delayed_by_account(transaction.body.sender))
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
    assert_eq!(FORMAT_VERSION, 5);
    // Version 2 had the proof of work in the header row and no `seals` table. Version 3 had
    // undo records of overwritten records and created addresses, which do not decode as the
    // rows of version 4. Version 4 had a miner address in each seal.
    for other_version in [1_u64, 2, 3, 4, 6] {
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

#[test]
fn a_file_written_before_the_delayed_tables_opens_with_them_empty_and_its_state_kept() {
    let directory = TempDir::new().unwrap();
    let (address_a, address_b) = (Address::from([0xa1; 32]), Address::from([0xa2; 32]));
    let account_rows = vec![
        WriteOp::PutStateRow(StateRow::Account(address_a, account(1_000, 3))),
        WriteOp::PutStateRow(StateRow::Account(address_b, account(2_000, 0))),
    ];
    {
        let mut on_disk = open(&directory);
        on_disk.write(account_rows);
        // A file of this format version from before the delayed tables has neither of them.
        let transaction = on_disk.database.begin_write().unwrap();
        assert!(transaction.delete_table(DELAYED_ACTIONS).unwrap());
        assert!(transaction.delete_table(DELAYED_BY_ACCOUNT).unwrap());
        transaction.commit().unwrap();
    }
    let mut reopened = open(&directory);
    assert_eq!(reopened.account(address_a), account(1_000, 3));
    assert_eq!(reopened.account(address_b), account(2_000, 0));
    assert_eq!(reopened.delayed_action(request_hash(1)), None);
    assert_eq!(
        reopened.delayed_by_account(address_a),
        DelayedSlots::default()
    );
    // The tables it gained take writes.
    let lowering = delayed_lowering(address_a, AlertLevel::None);
    reopened.write(vec![
        WriteOp::PutStateRow(StateRow::DelayedAction(
            request_hash(1),
            Some(lowering.clone()),
        )),
        WriteOp::PutStateRow(StateRow::DelayedByAccount(address_a, slots_of(&[1]))),
    ]);
    drop(reopened);
    let reopened = open(&directory);
    assert_eq!(reopened.delayed_action(request_hash(1)), Some(lowering));
    assert_eq!(reopened.delayed_by_account(address_a), slots_of(&[1]));
    assert_eq!(reopened.account(address_a), account(1_000, 3));
}

#[test]
fn a_file_written_before_the_account_configs_table_opens_with_it_empty_and_its_state_kept() {
    let directory = TempDir::new().unwrap();
    let (address_a, address_b) = (Address::from([0xa1; 32]), Address::from([0xa2; 32]));
    let lowering = delayed_lowering(address_a, AlertLevel::None);
    {
        let mut on_disk = open(&directory);
        on_disk.write(vec![
            WriteOp::PutStateRow(StateRow::Account(address_a, account(1_000, 3))),
            WriteOp::PutStateRow(StateRow::Account(address_b, account(2_000, 0))),
            WriteOp::PutStateRow(StateRow::DelayedAction(
                request_hash(1),
                Some(lowering.clone()),
            )),
            WriteOp::PutStateRow(StateRow::DelayedByAccount(address_a, slots_of(&[1]))),
        ]);
        // A file of this format version from before the table does not have it.
        let transaction = on_disk.database.begin_write().unwrap();
        assert!(transaction.delete_table(ACCOUNT_CONFIGS).unwrap());
        transaction.commit().unwrap();
    }
    let mut reopened = open(&directory);
    assert_eq!(reopened.account(address_a), account(1_000, 3));
    assert_eq!(reopened.account(address_b), account(2_000, 0));
    assert_eq!(
        reopened.delayed_action(request_hash(1)),
        Some(lowering.clone())
    );
    assert_eq!(reopened.delayed_by_account(address_a), slots_of(&[1]));
    assert_eq!(reopened.account_config(address_a), None);
    assert_eq!(reopened.account_config(address_b), None);
    // The table it gained takes writes.
    reopened.write(vec![WriteOp::PutStateRow(StateRow::AccountConfig(
        address_a,
        Some(account_definition(1)),
    ))]);
    drop(reopened);
    let reopened = open(&directory);
    assert_eq!(
        reopened.account_config(address_a),
        Some(account_definition(1))
    );
    assert_eq!(reopened.account_config(address_b), None);
    assert_eq!(reopened.account(address_a), account(1_000, 3));
    assert_eq!(reopened.delayed_action(request_hash(1)), Some(lowering));
}

/// The address of generated account `index`.
fn generated_address(index: u8) -> Address {
    Address::from([index; 32])
}

/// The hash of generated block `index`.
fn generated_block_hash(index: u8) -> BlockHash {
    BlockHash::from([index; 32])
}

const NUM_GENERATED_ACCOUNTS: u8 = 5;
const NUM_GENERATED_BLOCKS: u8 = 3;

/// A record of a generated account: the empty one, which is no row, or any other.
fn generated_record() -> impl proptest::strategy::Strategy<Value = AccountRecord> {
    use proptest::prelude::*;
    prop_oneof![
        1 => Just(AccountRecord::default()),
        3 => (
            any::<u128>(),
            any::<u64>(),
            proptest::sample::select(AlertLevel::ALL.to_vec()),
        )
            .prop_map(|(balance, nonce, alert_level)| AccountRecord {
                balance: Amount(balance),
                nonce: Nonce(nonce),
                alert_level,
            }),
    ]
}

const NUM_GENERATED_REQUESTS: u8 = 4;

/// A row of any state table, over a few keys so that writes meet on the same rows.
fn generated_state_row() -> impl proptest::strategy::Strategy<Value = StateRow> {
    use proptest::prelude::*;
    prop_oneof![
        (0..NUM_GENERATED_ACCOUNTS, generated_record())
            .prop_map(|(index, record)| StateRow::Account(generated_address(index), record)),
        (
            0..NUM_GENERATED_ACCOUNTS,
            proptest::option::weighted(0.75, generated_account_definition())
        )
            .prop_map(|(index, definition)| StateRow::AccountConfig(
                generated_address(index),
                definition
            )),
        (
            0..NUM_GENERATED_REQUESTS,
            proptest::option::weighted(0.75, generated_delayed_action())
        )
            .prop_map(|(byte, delayed_action)| StateRow::DelayedAction(
                request_hash(byte),
                delayed_action
            )),
        (0..NUM_GENERATED_ACCOUNTS, generated_slots()).prop_map(|(index, delayed_slots)| {
            StateRow::DelayedByAccount(generated_address(index), delayed_slots)
        }),
    ]
}

/// A write of the state or of an undo record, over a few accounts, requests and blocks so
/// that writes meet on the same rows.
fn generated_state_op() -> impl proptest::strategy::Strategy<Value = WriteOp> {
    use proptest::prelude::*;
    // An undo record as the executor makes one: distinct keys, in key order.
    let block_undo = proptest::collection::vec(generated_state_row(), 0..8).prop_map(|rows| {
        let rows_by_key: std::collections::BTreeMap<_, _> =
            rows.into_iter().map(|row| (row.key(), row)).collect();
        BlockUndo {
            rows_before: rows_by_key.into_values().collect(),
        }
    });
    prop_oneof![
        4 => generated_state_row().prop_map(WriteOp::PutStateRow),
        2 => (0..NUM_GENERATED_BLOCKS, block_undo).prop_map(|(index, undo)| {
            WriteOp::PutBlockUndo {
                block_hash: generated_block_hash(index),
                undo,
            }
        }),
        1 => (0..NUM_GENERATED_BLOCKS).prop_map(|index| WriteOp::DeleteBlockUndo {
            block_hash: generated_block_hash(index),
        }),
    ]
}

/// The rows of a table keyed by 32 bytes, as key and value bytes, in the table's order.
type TableBytes = Vec<([u8; 32], Vec<u8>)>;

/// The rows of `table` as the file holds them, key and value bytes, in the table's order.
fn table_bytes(storage: &RedbStorage, table: TableDefinition<HashKey, &[u8]>) -> TableBytes {
    let table = storage
        .database
        .begin_read()
        .unwrap()
        .open_table(table)
        .unwrap();
    table
        .iter()
        .unwrap()
        .map(|row| {
            let (key, value) = row.unwrap();
            (*key.value(), value.value().to_vec())
        })
        .collect()
}

/// The rows of the `accounts` table as the file holds them.
fn accounts_table_bytes(storage: &RedbStorage) -> TableBytes {
    table_bytes(storage, ACCOUNTS)
}

/// The rows of the four state tables that hold `in_memory`'s state: one per row, none for
/// an absent one, each table in key order, which is the table's.
fn expected_state_tables_bytes(in_memory: &MemoryStorage) -> [TableBytes; 4] {
    let mut tables: [TableBytes; 4] = Default::default();
    for row in in_memory.state_rows() {
        match row {
            StateRow::Account(address, record) => {
                tables[0].push((*address.as_bytes(), encode_account(&record)));
            }
            StateRow::AccountConfig(address, definition) => {
                let definition = definition.expect("a row that is there is not absent");
                tables[1].push((*address.as_bytes(), definition.encode()));
            }
            StateRow::DelayedAction(request_hash, delayed_action) => {
                let delayed_action = delayed_action.expect("a row that is there is not absent");
                tables[2].push((*request_hash.as_bytes(), delayed_action.encode()));
            }
            StateRow::DelayedByAccount(address, slots) => {
                tables[3].push((*address.as_bytes(), slots.encode()));
            }
        }
    }
    tables
}

/// Checks that the two storages read the same state and the same undo records, and that the
/// file's four state tables are the memory storage's state, row for row and byte for byte.
fn assert_same_state_and_undo_records(
    on_disk: &RedbStorage,
    in_memory: &MemoryStorage,
    block_hashes: &[BlockHash],
) {
    for index in 0..NUM_GENERATED_ACCOUNTS {
        let address = generated_address(index);
        assert_eq!(
            on_disk.account(address),
            in_memory.account(address),
            "account {index}"
        );
        assert_eq!(
            on_disk.account_config(address),
            in_memory.account_config(address),
            "the definition of account {index}"
        );
        assert_eq!(
            on_disk.delayed_by_account(address),
            in_memory.delayed_by_account(address),
            "the slots of account {index}"
        );
    }
    for byte in 0..NUM_GENERATED_REQUESTS {
        assert_eq!(
            on_disk.delayed_action(request_hash(byte)),
            in_memory.delayed_action(request_hash(byte)),
            "the delayed action under request {byte}"
        );
    }
    for block_hash in block_hashes {
        assert_eq!(
            on_disk.block_undo(*block_hash),
            in_memory.block_undo(*block_hash),
            "the undo record of {block_hash:?}"
        );
    }
    assert_eq!(
        [
            table_bytes(on_disk, ACCOUNTS),
            table_bytes(on_disk, ACCOUNT_CONFIGS),
            table_bytes(on_disk, DELAYED_ACTIONS),
            table_bytes(on_disk, DELAYED_BY_ACCOUNT),
        ],
        expected_state_tables_bytes(in_memory)
    );
}

/// A generated block: the index of the account it rewards, and its transactions, each one
/// transfer as (sender, recipient, amount) with the accounts by index.
type GeneratedBlock = (u8, Vec<(u8, u8, u128)>);

/// The hash of the one key of generated account `index`: executing reads no key.
fn generated_key_hash(index: u8) -> KeyHash {
    KeyHash(Digest([index; 32]))
}

/// The transactions of `block` against the state `on_disk` holds, each body with the key hash
/// of its sender, which signs it: each nonce is the sender's at that point of the block.
fn generated_txs(
    executor: &Executor,
    on_disk: &RedbStorage,
    block: &GeneratedBlock,
) -> Vec<(TransactionBody, [KeyHash; 1])> {
    let mut num_sent = [0u64; NUM_GENERATED_ACCOUNTS as usize];
    block
        .1
        .iter()
        .map(|(sender, recipient, amount)| {
            let sent = &mut num_sent[usize::from(*sender)];
            let nonce = *executor.view(on_disk, generated_address(*sender)).nonce + *sent;
            *sent += 1;
            let body = ActionBody {
                version: TransactionVersion::V0,
                network: NetworkId(1),
                sender: generated_address(*sender),
                nonce: Nonce(nonce),
                price: Amount(4),
                priority: Amount(1),
                signed_with_custodian: false,
                declaration: None,
                action: Action::Transfers(
                    Transfers::new(vec![Transfer {
                        recipient: generated_address(*recipient),
                        amount: Amount(*amount),
                    }])
                    .unwrap(),
                ),
            };
            (
                TransactionBody::Action(Box::new(body)),
                [generated_key_hash(*sender)],
            )
        })
        .collect()
}

proptest::proptest! {
    // Every write of the state is synced to the disk, so the cases are few.
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]

    /// Differential: after any writes of state rows and undo records, the file reads as the
    /// memory storage does, its three state tables hold that state byte for byte, with no
    /// row for an absent value, and it reads the same once reopened.
    #[test]
    fn any_writes_of_state_rows_and_undo_records_read_back_as_from_the_memory_storage(
        writes in proptest::collection::vec(
            proptest::collection::vec(generated_state_op(), 1..6),
            1..6,
        ),
    ) {
        let directory = TempDir::new().unwrap();
        let mut on_disk = open(&directory);
        let mut in_memory = MemoryStorage::new();
        let block_hashes: Vec<BlockHash> =
            (0..NUM_GENERATED_BLOCKS).map(generated_block_hash).collect();
        for ops in writes {
            on_disk.write(ops.clone());
            in_memory.write(ops);
            assert_same_state_and_undo_records(&on_disk, &in_memory, &block_hashes);
        }
        drop(on_disk);
        assert_same_state_and_undo_records(&open(&directory), &in_memory, &block_hashes);
    }

    /// Undo, on disk: generated blocks are applied to the state the file holds and reverted
    /// newest first from the undo records it holds. After each revert the `accounts` table is
    /// byte for byte what it was before the block, and at every step the file reads as the
    /// memory storage given the same writes.
    #[test]
    fn blocks_applied_then_reverted_leave_the_accounts_table_byte_for_byte_as_it_was(
        funded in proptest::collection::vec(
            proptest::prelude::any::<bool>(),
            usize::from(NUM_GENERATED_ACCOUNTS),
        ),
        blocks in proptest::collection::vec(
            (
                0..NUM_GENERATED_ACCOUNTS,
                proptest::collection::vec(
                    (0..NUM_GENERATED_ACCOUNTS, 0..NUM_GENERATED_ACCOUNTS, 1u128..1_000),
                    0..4,
                ),
            ),
            1..5,
        ),
    ) {
        let rules = FixedTargetRules {
            chain_id: ChainId(1),
            target: Target::EASIEST,
            base_price: BasePriceRule::constant(NonZeroU64::MIN),
            reward: 1_000,
        };
        let alert_delays = AlertDelays::new([0, 86_400, 172_800, 604_800]).unwrap();
        let params = ExecutionParams {
            network: NetworkId(1),
            gas_max: KIND_GAS_MAX,
            delay_params: DelayParams::new(4, 60, alert_delays).unwrap(),
        };
        let directory = TempDir::new().unwrap();
        let mut on_disk = open(&directory);
        let mut in_memory = MemoryStorage::new();
        // A funded account is past its first action, with the definition of its one key.
        let genesis_rows: Vec<WriteOp> = (0..NUM_GENERATED_ACCOUNTS)
            .zip(funded)
            .filter(|(_, funded)| *funded)
            .flat_map(|(index, _)| {
                let address = generated_address(index);
                let definition = AccountDefinition::single_key(generated_key_hash(index));
                [
                    StateRow::Account(address, account(1_000_000_000_000, u64::from(index) + 1)),
                    StateRow::AccountConfig(address, Some(definition)),
                ]
            })
            .map(WriteOp::PutStateRow)
            .collect();
        on_disk.write(genesis_rows.clone());
        in_memory.write(genesis_rows);

        let mut executor = Executor::new(2);
        // Each applied block's header, with the table's bytes before the block.
        let mut applied: Vec<(BlockHeader, TableBytes)> = Vec::new();
        let mut block_hashes: Vec<BlockHash> = Vec::new();
        let mut parent_hash = BlockHash::default();
        for block in &blocks {
            let bytes_at_tip = accounts_table_bytes(&on_disk);
            let txs = generated_txs(&executor, &on_disk, block);
            let signed: Vec<SignedBody<'_>> = txs
                .iter()
                .map(|(body, owner)| SignedBody {
                    body,
                    signers: Signers {
                        owner,
                        custodian: &[],
                    },
                })
                .collect();
            let mut header = BlockHeader {
                parent_hash,
                tx_list_commitment: Digest::default(),
                gas: 0,
                base_price: 1,
                reward_address: generated_address(block.0),
                timestamp: 1_700_000_000,
                difficulty_target: Target::EASIEST,
            };
            // The header's gas is a function of the state: a first attempt without it names
            // the sum, unless a transaction fails or the block is empty.
            let mut apply = |header: &BlockHeader| {
                executor.apply_kinds(&on_disk, &rules, &params, BLOCK_GAS_LIMIT, header, &signed)
            };
            let mut outcome = apply(&header);
            if let Err(StateFailure::GasMismatch { found, .. }) = outcome {
                header.gas = u64::try_from(found).expect("the gas of a few transactions");
                outcome = apply(&header);
            }
            let Ok(ops) = outcome else {
                // A sender that was not funded, still at nonce 0 with no definition: the block
                // is invalid and nothing is written.
                continue;
            };
            on_disk.write(ops.clone());
            in_memory.write(ops);
            block_hashes.push(header.hash());
            assert_same_state_and_undo_records(&on_disk, &in_memory, &block_hashes);
            proptest::prop_assert!(on_disk.block_undo(header.hash()).is_some());
            applied.push((header, bytes_at_tip));
            parent_hash = header.hash();
        }
        while let Some((header, bytes_before_block)) = applied.pop() {
            let undo = on_disk
                .block_undo(header.hash())
                .expect("an applied block has an undo record");
            let ops = executor.revert(&header, undo);
            on_disk.write(ops.clone());
            in_memory.write(ops);
            proptest::prop_assert_eq!(accounts_table_bytes(&on_disk), bytes_before_block);
            proptest::prop_assert_eq!(on_disk.block_undo(header.hash()), None);
            assert_same_state_and_undo_records(&on_disk, &in_memory, &block_hashes);
        }
    }
}
