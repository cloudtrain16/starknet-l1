use std::num::NonZeroU64;

use ledger_core::transaction::{Transfer, Transfers, TxBody};
use ledger_core::{
    AccountDefinition, Action, ActionBody, AlertDelays, AlertLevel, Amount, Authorization,
    BLOCK_GAS_LIMIT, DelayBounds, DelayParams, Digest, KIND_GAS_MAX, KeyHash, NetworkId, Nonce,
    PublicKey, Signature, SignatureScheme, SignerSet, TipCaps, TransactionBody, TransactionVersion,
    WatchtowerWhitelist,
};
use starknet_pq_p2p::authorization_proof::{ProofBytes, ProofOutput};
use starknet_pq_p2p::authorization_record::{AuthorizationRecord, KeyBits};
use starknet_pq_p2p::bitcoin_job::BitcoinJob;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::chain_proof::ChainProof;
use starknet_pq_p2p::executor::{Executor, SignedBody, StateFailure};
use starknet_pq_p2p::proven_range::ProvenRange;
use starknet_pq_p2p::rules::{BasePriceRule, FixedTargetRules};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::storage::{BlockStatus, MemoryStorage};
use starknet_pq_p2p::tx_execution::{ExecutionParams, Signers};
use starknet_pq_p2p::units::{Target, Work};
use tempfile::TempDir;

use super::*;
use crate::generated_state_rows::{
    GENERATED_KEY_PARTS, account_config, generated_account_config, generated_delayed_action,
    generated_queue_key, generated_queued_transfer, generated_slots, queue_key, queued_transfer,
    slots_of,
};

/// A payment of account `sender` at `nonce`. Storage writes a transaction and reads it back
/// and never verifies one, so its key and signature are bytes of the scheme's lengths that
/// no key signed: `sender` repeated for the key, and the nonce's low byte for the signature.
/// The sender is that key's address, as in a signed transaction.
fn transaction(sender: u8, nonce: u64) -> Transaction {
    let scheme = SignatureScheme::SlhBlake2s128s;
    let public_key = PublicKey::new(scheme, &vec![sender; scheme.public_key_bytes()])
        .expect("the scheme's key length");
    let signature = Signature::new(
        scheme,
        &vec![nonce.to_le_bytes()[0]; scheme.signature_bytes()],
    )
    .expect("the scheme's signature length");
    let body = TxBody {
        sender: public_key.address(),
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
    Transaction {
        body,
        authorization: Authorization::new(public_key, signature).expect("one scheme"),
    }
}

/// A block on `parent_hash`; `salt` tells siblings apart, through the reward address.
fn block(parent_hash: BlockHash, height: u64, salt: u8) -> (BlockHash, StoredHeader) {
    let header = BlockHeader {
        parent_hash,
        tx_list_commitment: Digest::default(),
        release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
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
        alert_raised_at: 0,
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

/// Writes that between them use every op: a chain of two blocks with transactions and their
/// undo records, a side block marked invalid, a reorg of one block, pool changes, accounts and
/// bans, then rows that hold a transaction's body alone.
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
            WriteOp::PutStateRow(StateRow::AccountConfig(address_a, Some(account_config(1)))),
            WriteOp::PutStateRow(StateRow::AccountConfig(address_b, Some(account_config(5)))),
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
            // Three transfers wait in the queue, written out of key order: two of one release
            // time, and one of a later time that took its sequence number before them.
            WriteOp::PutStateRow(StateRow::DelayedTransfer(
                queue_key(120, 2),
                Some(queued_transfer(3)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedTransfer(
                queue_key(180, 0),
                Some(queued_transfer(1)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedTransfer(
                queue_key(120, 1),
                Some(queued_transfer(2)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedSequence(3)),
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
            WriteOp::PutStateRow(StateRow::AccountConfig(address_a, Some(account_config(3)))),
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
            // The head of the queue left it, and a transfer that is released last joined.
            WriteOp::PutStateRow(StateRow::DelayedTransfer(queue_key(120, 1), None)),
            WriteOp::PutStateRow(StateRow::DelayedTransfer(
                queue_key(u64::MAX, 3),
                Some(queued_transfer(4)),
            )),
            WriteOp::PutStateRow(StateRow::DelayedSequence(4)),
            WriteOp::PutBlockUndo {
                block_hash: first_hash,
                undo: {
                    // Rows that existed and one the block created, of every state table.
                    let mut rows_before = vec![
                        StateRow::Account(address_a, account(1_000, 0)),
                        StateRow::Account(address_b, account(2_000, 0)),
                        StateRow::Account(Address::from([0xcc; 32]), AccountRecord::default()),
                        StateRow::AccountConfig(address_a, Some(account_config(1))),
                        StateRow::AccountConfig(address_b, Some(account_config(5))),
                        StateRow::AccountConfig(Address::from([0xcc; 32]), None),
                        StateRow::DelayedAction(
                            request_hash(1),
                            Some(delayed_lowering(address_a, AlertLevel::Low)),
                        ),
                        StateRow::DelayedAction(request_hash(9), None),
                        StateRow::DelayedByAccount(address_a, slots_of(&[1, 2])),
                        StateRow::DelayedByAccount(address_b, slots_of(&[3])),
                        StateRow::DelayedTransfer(queue_key(120, 1), Some(queued_transfer(2))),
                        StateRow::DelayedTransfer(queue_key(u64::MAX, 3), None),
                        StateRow::DelayedSequence(3),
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
        // Rows that hold a body alone: one stays so, one gains a copy with its authorization
        // afterwards, one is deleted.
        vec![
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
        ],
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
    /// The config row of each account the script uses, `None` for one that set no definition.
    account_configs: Vec<Option<AccountConfig>>,
    /// The delayed action under each of the request hashes the script uses.
    delayed_actions: Vec<Option<DelayedAction>>,
    /// The slots of each account the script uses.
    delayed_slots: Vec<DelayedSlots>,
    /// The queue of delayed transfers, from its head to its end.
    queued_transfers: Vec<(DelayedTransferKey, DelayedTransfer)>,
    next_delayed_sequence_number: u64,
    bans: Vec<(IpAddr, u64)>,
}

/// Every row of the queue of delayed transfers, in the order the storage reads them: each
/// read starts at the least key above the row before, and the first at the least key.
fn queue_rows(storage: &impl Storage) -> Vec<(DelayedTransferKey, DelayedTransfer)> {
    let mut rows = Vec::new();
    let mut from = Some(queue_key(0, 0));
    while let Some(key) = from {
        let Some((found_key, delayed_transfer)) = storage.first_delayed_transfer(key) else {
            break;
        };
        assert!(found_key >= key, "{found_key:?} is below {key:?}");
        rows.push((found_key, delayed_transfer));
        from = found_key.successor();
    }
    rows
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
        queued_transfers: queue_rows(storage),
        next_delayed_sequence_number: storage.next_delayed_sequence_number(),
        bans,
    }
}

fn output(byte: u8) -> ProofOutput {
    ProofOutput([byte; 32])
}

fn chain_proof(last: BlockHash, last_height: u64, byte: u8) -> ChainProof {
    ChainProof {
        format: 255,
        last,
        last_height: Height(last_height),
        output: output(byte),
        proof: ProofBytes::new(vec![byte; 40]).expect("under the cap"),
    }
}

fn covered(owner_byte: u8, custody_byte: u8) -> AuthorizationRecord {
    AuthorizationRecord::Covered {
        owner_keys: KeyBits::from_byte(owner_byte),
        custody_keys: KeyBits::from_byte(custody_byte),
    }
}

/// The block hashes the proven-chain script uses, in chain order.
fn proven_blocks() -> [BlockHash; 3] {
    let (genesis_hash, _) = block(BlockHash::default(), 0, 0);
    let (first_hash, _) = block(genesis_hash, 1, 0);
    let (second_hash, _) = block(first_hash, 2, 0);
    [genesis_hash, first_hash, second_hash]
}

/// Writes that between them use every op of the proven chain (design §8.4): two ranges with
/// their blocks' records, a checkpoint at each end, the latest chain proof stored, replaced,
/// deleted and stored again, and the second range dropped as a reorg drops it.
fn proven_chain_writes() -> Vec<Vec<WriteOp>> {
    let [genesis_hash, first_hash, second_hash] = proven_blocks();
    let first_range = ProvenRange {
        after: genesis_hash,
        last: first_hash,
        last_height: Height(1),
        num_entries: 3,
        digest: Some(output(1)),
    };
    let second_range = ProvenRange {
        after: first_hash,
        last: second_hash,
        last_height: Height(2),
        num_entries: 0,
        digest: Some(output(2)),
    };
    vec![
        // An interval commits in one write: its ranges, records and proofs.
        vec![
            WriteOp::PutProvenRange { range: first_range },
            WriteOp::PutBlockRecords {
                block_hash: first_hash,
                records: vec![
                    covered(0b1, 0),
                    AuthorizationRecord::NotCovered,
                    covered(0b11, 0b1),
                ],
            },
            WriteOp::PutCheckpoint {
                chain_proof: chain_proof(first_hash, 1, 11),
            },
            WriteOp::PutChainProof {
                chain_proof: chain_proof(first_hash, 1, 11),
            },
        ],
        vec![
            WriteOp::PutProvenRange {
                range: second_range,
            },
            // A block without transactions has records all the same: none.
            WriteOp::PutBlockRecords {
                block_hash: second_hash,
                records: vec![],
            },
            WriteOp::PutCheckpoint {
                chain_proof: chain_proof(second_hash, 2, 12),
            },
            WriteOp::PutChainProof {
                chain_proof: chain_proof(second_hash, 2, 12),
            },
        ],
        // A range written again replaces the row under its `after`: here without its digest,
        // as one whose digest the node no longer keeps.
        vec![WriteOp::PutProvenRange {
            range: ProvenRange {
                digest: None,
                ..first_range
            },
        }],
        // A reorg below the second range's end drops it, with what was kept at its end; the
        // chain proof falls back to the checkpoint before.
        vec![
            WriteOp::DeleteProvenRange { after: first_hash },
            WriteOp::DeleteBlockRecords {
                block_hash: second_hash,
            },
            WriteOp::DeleteCheckpoint {
                last_height: Height(2),
            },
            WriteOp::DeleteChainProof,
            WriteOp::DeleteChainProof,
        ],
        vec![WriteOp::PutChainProof {
            chain_proof: chain_proof(first_hash, 1, 11),
        }],
        // Deleting what is not there changes nothing.
        vec![
            WriteOp::DeleteProvenRange { after: second_hash },
            WriteOp::DeleteBlockRecords {
                block_hash: genesis_hash,
            },
            WriteOp::DeleteCheckpoint {
                last_height: Height(9),
            },
        ],
    ]
}

/// Everything the trait reads of the proven chain, for the script's blocks.
#[derive(Debug, PartialEq, Eq)]
struct ProvenContents {
    ranges: Vec<Option<ProvenRange>>,
    block_records: Vec<Option<Vec<AuthorizationRecord>>>,
    checkpoint_heights: Vec<Height>,
    checkpoints: Vec<Option<ChainProof>>,
    chain_proof: Option<ChainProof>,
}

fn proven_contents(storage: &impl Storage) -> ProvenContents {
    let blocks = proven_blocks();
    ProvenContents {
        ranges: blocks
            .iter()
            .map(|after| storage.proven_range(*after))
            .collect(),
        block_records: blocks
            .iter()
            .map(|block_hash| storage.block_records(*block_hash))
            .collect(),
        checkpoint_heights: storage.checkpoint_heights(),
        checkpoints: (0..4)
            .map(|height| storage.checkpoint(Height(height)))
            .collect(),
        chain_proof: storage.chain_proof(),
    }
}

#[test]
fn the_proven_chain_reads_back_as_from_the_memory_storage_and_outlives_a_reopen() {
    let directory = TempDir::new().unwrap();
    let mut in_memory = MemoryStorage::new();
    {
        let mut on_disk = open(&directory);
        assert_eq!(proven_contents(&on_disk), proven_contents(&in_memory));
        assert_eq!(on_disk.checkpoint_heights(), vec![]);
        for (index, ops) in proven_chain_writes().into_iter().enumerate() {
            on_disk.write(ops.clone());
            in_memory.write(ops);
            assert_eq!(
                proven_contents(&on_disk),
                proven_contents(&in_memory),
                "after write {index}"
            );
            if index == 1 {
                // Both ranges, their records and a checkpoint at each end, in height order.
                assert_eq!(on_disk.checkpoint_heights(), vec![Height(1), Height(2)]);
                assert_eq!(on_disk.chain_proof().unwrap().last_height, Height(2));
                assert_eq!(on_disk.block_records(proven_blocks()[2]), Some(vec![]));
            }
        }
    }
    // What the script leaves: the first range as written the second time, without its digest, its block's records,
    // its checkpoint, and the chain proof at it.
    let [genesis_hash, first_hash, second_hash] = proven_blocks();
    let reopened = open(&directory);
    assert_eq!(proven_contents(&reopened), proven_contents(&in_memory));
    let kept = reopened.proven_range(genesis_hash).unwrap();
    assert_eq!(
        (kept.last, kept.num_entries, kept.digest),
        (first_hash, 3, None)
    );
    assert_eq!(reopened.proven_range(first_hash), None);
    assert_eq!(
        reopened.block_records(first_hash),
        Some(vec![
            covered(0b1, 0),
            AuthorizationRecord::NotCovered,
            covered(0b11, 0b1)
        ])
    );
    assert_eq!(reopened.block_records(second_hash), None);
    assert_eq!(reopened.checkpoint_heights(), vec![Height(1)]);
    assert_eq!(
        reopened.checkpoint(Height(1)),
        Some(chain_proof(first_hash, 1, 11))
    );
    assert_eq!(reopened.chain_proof(), Some(chain_proof(first_hash, 1, 11)));
}

#[test]
fn every_write_of_the_proven_chain_is_synced() {
    // They are written with the state they authorize and dropped with the blocks they cover:
    // a crash must not leave a state without the proof it was committed on, or bring back a
    // range a reorg dropped.
    for ops in proven_chain_writes() {
        for op in ops {
            assert!(must_survive_a_crash(&op), "{op:?}");
        }
    }
}

#[test]
fn a_file_written_before_the_proven_chain_tables_opens_with_them_empty_and_its_state_kept() {
    let directory = TempDir::new().unwrap();
    let mut in_memory = MemoryStorage::new();
    {
        let mut on_disk = open(&directory);
        for ops in writes() {
            on_disk.write(ops.clone());
            in_memory.write(ops);
        }
        // A file of this format version from before these tables has none of them.
        let transaction = on_disk.database.begin_write().unwrap();
        assert!(transaction.delete_table(PROVEN_RANGES).unwrap());
        assert!(transaction.delete_table(BLOCK_RECORDS).unwrap());
        assert!(transaction.delete_table(CHECKPOINTS).unwrap());
        transaction.commit().unwrap();
    }
    let mut reopened = open(&directory);
    assert_eq!(contents(&reopened), contents(&in_memory));
    assert_eq!(proven_contents(&reopened), proven_contents(&in_memory));
    assert_eq!(reopened.chain_proof(), None);
    // The tables it gained take the writes.
    for ops in proven_chain_writes() {
        reopened.write(ops.clone());
        in_memory.write(ops);
    }
    assert_eq!(proven_contents(&reopened), proven_contents(&in_memory));
    assert_eq!(contents(&reopened), contents(&in_memory));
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
    assert_eq!(end.blocks.len(), 4);
    assert_eq!(end.bans.len(), 2);
    // The queue reads in key order whatever the order of the writes, and its end is the
    // greatest release time.
    assert_eq!(
        end.queued_transfers,
        vec![
            (queue_key(120, 2), queued_transfer(3)),
            (queue_key(180, 0), queued_transfer(1)),
            (queue_key(u64::MAX, 3), queued_transfer(4)),
        ]
    );
    assert_eq!(end.next_delayed_sequence_number, 4);
    // The first transaction stays held as its body alone, the second was verified by its
    // signature, the third is deleted.
    let (genesis_hash, _) = block(BlockHash::default(), 0, 0);
    let proven: Vec<Option<BlockHash>> = end.txs.iter().map(|tx| tx.proven_by).collect();
    assert_eq!(proven, vec![Some(genesis_hash), None, None]);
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
fn a_file_another_process_holds_open_is_refused() {
    let directory = TempDir::new().unwrap();
    let _held = open(&directory);
    let error = RedbStorage::open(directory.path().join("chain.redb")).unwrap_err();
    assert!(matches!(error, OpenError::Database(_)), "{error}");
}

#[test]
fn a_refused_file_of_another_format_version_keeps_every_row_it_held() {
    // A file of version 3 with what its build stored: a transaction marked as taken on a
    // proof and held whole. This build refuses the file, so it must not migrate the
    // transaction on the way.
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("chain.redb");
    let whole = transaction(1, 0);
    let tx_id = *whole.tx_hash().as_bytes();
    {
        let database = Database::create(&path).unwrap();
        let write = database.begin_write().unwrap();
        {
            let mut chain_meta = write.open_table(CHAIN_META).unwrap();
            chain_meta
                .insert(FORMAT_VERSION_KEY, 3_u64.to_be_bytes().as_slice())
                .unwrap();
            write
                .open_table(TXS)
                .unwrap()
                .insert(&tx_id, whole.encode().as_slice())
                .unwrap();
            write
                .open_table(PROVEN_TXS)
                .unwrap()
                .insert(&tx_id, &[9; 32])
                .unwrap();
        }
        write.commit().unwrap();
    }
    let error = RedbStorage::open(&path).unwrap_err();
    assert!(
        matches!(&error, OpenError::FormatVersion { found } if *found == 3_u64.to_be_bytes()),
        "{error}"
    );

    let database = Database::create(&path).unwrap();
    let read = database.begin_read().unwrap();
    let chain_meta = read.open_table(CHAIN_META).unwrap();
    // The transaction is still whole in `txs`, and no table of this build was created.
    let txs = read.open_table(TXS).unwrap();
    assert_eq!(
        txs.get(&tx_id).unwrap().unwrap().value(),
        whole.encode().as_slice()
    );
    assert_eq!(
        read.open_table(PROVEN_TXS)
            .unwrap()
            .get(&tx_id)
            .unwrap()
            .unwrap()
            .value(),
        &[9; 32]
    );
    assert_eq!(
        chain_meta.get(FORMAT_VERSION_KEY).unwrap().unwrap().value(),
        3_u64.to_be_bytes().as_slice()
    );
    assert!(read.open_table(TX_BODIES).is_err());
    assert!(read.open_table(HEADERS).is_err());
}

#[test]
fn a_file_of_another_format_version_is_refused() {
    assert_eq!(FORMAT_VERSION, 8);
    // Version 2 had the proof of work in the header row and no `seals` table. Version 3 had
    // undo records of overwritten records and created addresses, which do not decode as the
    // rows of version 4. Version 4 had a miner address in each seal. Version 5 had rows of
    // `accounts` that end with the alert level, without the time the alert was raised.
    // Version 6 had no queue of delayed transfers: neither its tables nor its rows in an undo
    // record. Version 7 had headers of 136 bytes, without the release commitment.
    for other_version in [1_u64, 2, 3, 4, 5, 6, 7, 9] {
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
fn a_file_written_before_the_body_tables_opens_with_them_empty_and_its_state_kept() {
    let directory = TempDir::new().unwrap();
    let mut all_writes = writes();
    // The last two writes are the ones about rows that hold a body alone.
    let body_writes = all_writes.split_off(all_writes.len() - 2);
    let mut in_memory = MemoryStorage::new();
    {
        let mut on_disk = open(&directory);
        for ops in &all_writes {
            on_disk.write(ops.clone());
            in_memory.write(ops.clone());
        }
        // A file of this format version from before these tables has neither of them.
        let transaction = on_disk.database.begin_write().unwrap();
        assert!(transaction.delete_table(PROVEN_TXS).unwrap());
        assert!(transaction.delete_table(TX_BODIES).unwrap());
        transaction.commit().unwrap();
    }
    let mut reopened = open(&directory);
    assert_eq!(contents(&reopened), contents(&in_memory));
    // The tables it gained take the body writes.
    for ops in body_writes {
        reopened.write(ops.clone());
        in_memory.write(ops);
    }
    assert_eq!(contents(&reopened), contents(&in_memory));
    assert_eq!(
        reopened.proven_by(transaction(1, 0).tx_hash()),
        in_memory.proven_by(transaction(1, 0).tx_hash())
    );
    assert!(reopened.proven_by(transaction(1, 0).tx_hash()).is_some());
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
fn test_a_file_written_before_the_queue_s_tables_opens_with_them_empty_and_its_state_kept() {
    let directory = TempDir::new().unwrap();
    let address = Address::from([0xa1; 32]);
    {
        let mut on_disk = open(&directory);
        on_disk.write(vec![WriteOp::PutStateRow(StateRow::Account(
            address,
            account(1_000, 3),
        ))]);
        // A file of this format version from before the queue has neither of its tables.
        let transaction = on_disk.database.begin_write().unwrap();
        assert!(transaction.delete_table(DELAYED_TRANSFERS).unwrap());
        assert!(transaction.delete_table(DELAYED_META).unwrap());
        transaction.commit().unwrap();
    }
    let mut reopened = open(&directory);
    assert_eq!(reopened.account(address), account(1_000, 3));
    assert_eq!(reopened.first_delayed_transfer(queue_key(0, 0)), None);
    assert_eq!(reopened.next_delayed_sequence_number(), 0);
    // The tables it gained take writes.
    reopened.write(vec![
        WriteOp::PutStateRow(StateRow::DelayedTransfer(
            queue_key(120, 0),
            Some(queued_transfer(1)),
        )),
        WriteOp::PutStateRow(StateRow::DelayedSequence(1)),
    ]);
    drop(reopened);
    let reopened = open(&directory);
    assert_eq!(
        reopened.first_delayed_transfer(queue_key(0, 0)),
        Some((queue_key(120, 0), queued_transfer(1)))
    );
    assert_eq!(reopened.next_delayed_sequence_number(), 1);
    assert_eq!(reopened.account(address), account(1_000, 3));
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
        Some(account_config(1)),
    ))]);
    drop(reopened);
    let reopened = open(&directory);
    assert_eq!(reopened.account_config(address_a), Some(account_config(1)));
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
            any::<u64>(),
        )
            .prop_map(
                |(balance, nonce, alert_level, alert_raised_at)| AccountRecord {
                    balance: Amount(balance),
                    nonce: Nonce(nonce),
                    alert_level,
                    alert_raised_at,
                },
            ),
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
            proptest::option::weighted(0.75, generated_account_config())
        )
            .prop_map(|(index, config)| StateRow::AccountConfig(generated_address(index), config)),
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
        (
            generated_queue_key(),
            proptest::option::weighted(0.75, generated_queued_transfer())
        )
            .prop_map(|(key, delayed_transfer)| StateRow::DelayedTransfer(key, delayed_transfer)),
        // No transfer was ever queued, which is no row, or any number of them were.
        prop_oneof![1 => Just(0), 3 => any::<u64>()].prop_map(StateRow::DelayedSequence),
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

/// The rows of the state tables, as key and value bytes, each table in its own order.
#[derive(Debug, Default, PartialEq, Eq)]
struct StateTablesBytes {
    /// `accounts`, `account_configs`, `delayed_actions` and `delayed_by_account`.
    keyed_by_32_bytes: [TableBytes; 4],
    delayed_transfers: Vec<([u8; DELAYED_TRANSFER_KEY_BYTES], Vec<u8>)>,
    /// The rows of `delayed_meta`: the next sequence number, or none.
    delayed_meta: Vec<(String, u64)>,
}

/// The rows of the state tables as the file holds them.
fn state_tables_bytes(storage: &RedbStorage) -> StateTablesBytes {
    let read = storage.database.begin_read().unwrap();
    StateTablesBytes {
        keyed_by_32_bytes: [
            table_bytes(storage, ACCOUNTS),
            table_bytes(storage, ACCOUNT_CONFIGS),
            table_bytes(storage, DELAYED_ACTIONS),
            table_bytes(storage, DELAYED_BY_ACCOUNT),
        ],
        delayed_transfers: read
            .open_table(DELAYED_TRANSFERS)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (*key.value(), value.value().to_vec())
            })
            .collect(),
        delayed_meta: read
            .open_table(DELAYED_META)
            .unwrap()
            .iter()
            .unwrap()
            .map(|row| {
                let (key, value) = row.unwrap();
                (key.value().to_owned(), value.value())
            })
            .collect(),
    }
}

/// The rows of the state tables that hold `in_memory`'s state: one per row, none for an
/// absent one, each table in key order, which is the table's.
fn expected_state_tables_bytes(in_memory: &MemoryStorage) -> StateTablesBytes {
    let mut tables = StateTablesBytes::default();
    for row in in_memory.state_rows() {
        match row {
            StateRow::Account(address, record) => {
                tables.keyed_by_32_bytes[0].push((*address.as_bytes(), encode_account(&record)));
            }
            StateRow::AccountConfig(address, definition) => {
                let definition = definition.expect("a row that is there is not absent");
                tables.keyed_by_32_bytes[1].push((*address.as_bytes(), definition.encode()));
            }
            StateRow::DelayedAction(request_hash, delayed_action) => {
                let delayed_action = delayed_action.expect("a row that is there is not absent");
                tables.keyed_by_32_bytes[2]
                    .push((*request_hash.as_bytes(), delayed_action.encode()));
            }
            StateRow::DelayedByAccount(address, slots) => {
                tables.keyed_by_32_bytes[3].push((*address.as_bytes(), slots.encode()));
            }
            StateRow::DelayedTransfer(key, delayed_transfer) => {
                let delayed_transfer = delayed_transfer.expect("a row that is there is not absent");
                tables
                    .delayed_transfers
                    .push((key.to_bytes(), delayed_transfer.encode()));
            }
            StateRow::DelayedSequence(next_sequence_number) => {
                tables
                    .delayed_meta
                    .push((NEXT_SEQUENCE_NUMBER_KEY.to_owned(), next_sequence_number));
            }
        }
    }
    tables
}

/// Checks that the two storages read the same state and the same undo records, and that the
/// file's state tables are the memory storage's state, row for row and byte for byte.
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
    // The ordered read, from every generated key: one that holds a row, one between rows, and
    // one past the last.
    for release_time in GENERATED_KEY_PARTS {
        for sequence_number in GENERATED_KEY_PARTS {
            let from = queue_key(release_time, sequence_number);
            assert_eq!(
                on_disk.first_delayed_transfer(from),
                in_memory.first_delayed_transfer(from),
                "the first queued transfer from {from:?}"
            );
        }
    }
    assert_eq!(queue_rows(on_disk), queue_rows(in_memory));
    assert_eq!(
        on_disk.next_delayed_sequence_number(),
        in_memory.next_delayed_sequence_number()
    );
    for block_hash in block_hashes {
        assert_eq!(
            on_disk.block_undo(*block_hash),
            in_memory.block_undo(*block_hash),
            "the undo record of {block_hash:?}"
        );
    }
    assert_eq!(
        state_tables_bytes(on_disk),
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
                version: TransactionVersion::V1,
                network: NetworkId(1),
                sender: generated_address(*sender),
                nonce: Nonce(nonce),
                price: Amount(4),
                priority: Amount(1),
                signer_set: SignerSet::Owner,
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
    /// memory storage does, its state tables hold that state byte for byte, with no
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
        let alert_delays = AlertDelays::new(&[86_400, 172_800, 604_800]).unwrap();
        let delay_bounds = DelayBounds::new(60, 604_800, 31_536_000, 31_536_000, 60).unwrap();
        let params = ExecutionParams {
            network: NetworkId(1),
            gas_max: KIND_GAS_MAX,
            delay_params: DelayParams::new(
                4,
                delay_bounds,
                alert_delays,
                WatchtowerWhitelist::EMPTY,
                TipCaps {
                    max_config_change_tip: Amount(1_000),
                    max_alert_tip: Amount(1_000),
                },
                BLOCK_GAS_LIMIT,
            )
            .unwrap(),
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
                let config =
                    AccountConfig::new(AccountDefinition::single_key(generated_key_hash(index)));
                [
                    StateRow::Account(address, account(1_000_000_000_000, u64::from(index) + 1)),
                    StateRow::AccountConfig(address, Some(config)),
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
                release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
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
