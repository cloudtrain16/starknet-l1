//! [`Storage`] in a redb database file.
//!
//! One [`Storage::write`] call is one redb write transaction, so it is applied whole or not at
//! all, also across a crash. A write that changes the chain or the execution state, or deletes an
//! authorization proof, is synced to disk before the call returns. A write that only changes the
//! transaction pool or the bans, adds an authorization proof, or holds a transaction taken on
//! one, is not: it reaches the disk with the next synced write, and a crash before that loses
//! it, which costs a pooled transaction its place, or a proof or a proven body a fetch again
//! (the restart rebuilds the pairs of the proofs it holds), and nothing else. Any block written
//! later is synced, and with it the rows its transactions were held in. A deleted proof is one
//! the node judged wrong or gave up on (design §8.5); back after a crash, it would be served
//! again.
//!
//! redb is enough for the demo's load: one writer, tens of writes a second, few deletes. A
//! production network may want another engine (for example RocksDB, for its write throughput
//! and compression); it would be another implementation of the same trait.
//!
//! The trait's reads and writes are infallible. A failure of the file or a row that does not
//! decode leaves nothing to continue on, so the process is aborted.

use core::fmt;
use std::net::IpAddr;
use std::path::Path;

use ledger_core::encoding::{Decode, DecodeError, Encode, Reader, decode_exact};
use ledger_core::{
    AccountDefinition, AccountRecord, DelayedAction, DelayedSlots, Transaction, TxBody,
};
use redb::{
    Database, Durability, MultimapTableDefinition, ReadableDatabase, ReadableTable, TableDefinition,
};
use starknet_pq_p2p::authorization_proof::{AuthorizationProof, ChainProof};
use starknet_pq_p2p::hash::{Address, BlockHash, TxHash};
use starknet_pq_p2p::seal::Seal;
use starknet_pq_p2p::storage::{
    BlockUndo, ChainTip, StateRow, StateStorage, Storage, StoredHeader, WriteOp,
};
use starknet_pq_p2p::units::Height;
use tracing::error;

use crate::table_rows::{
    ban_key, decode_account, decode_block_undo, decode_chain_tip, decode_stored_header,
    decode_tx_ids, encode_account, encode_block_undo, encode_chain_tip, encode_stored_header,
    encode_tx_ids,
};

type HashKey = &'static [u8; 32];

const TXS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("txs");
const POOL_MEMBERS: TableDefinition<HashKey, u64> = TableDefinition::new("pool_members");
const HEADERS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("headers");
/// A block's seal, in its protocol encoding. Genesis has no row.
const SEALS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("seals");
const BLOCK_TXS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("block_txs");
const TX_BLOCKS: MultimapTableDefinition<HashKey, HashKey> =
    MultimapTableDefinition::new("tx_blocks");
const MAIN_CHAIN: TableDefinition<u64, HashKey> = TableDefinition::new("main_chain");
const ACCOUNTS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("accounts");
/// Address → the encoded definition of an account that set one, with each of its keys as the
/// hash of the key (design §4.2); no row for an account that set none. A file written before
/// it gains it empty.
const ACCOUNT_CONFIGS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("account_configs");
/// Request hash → the encoded action that waits out a delay (design §4.2). A file written
/// before it gains it empty.
const DELAYED_ACTIONS: TableDefinition<HashKey, &[u8]> = TableDefinition::new("delayed_actions");
/// Address → the encoded slots of the account's delayed actions (design §4.2); no row for an
/// account with none used. A file written before it gains it empty.
const DELAYED_BY_ACCOUNT: TableDefinition<HashKey, &[u8]> =
    TableDefinition::new("delayed_by_account");
const BLOCK_UNDO: TableDefinition<HashKey, &[u8]> = TableDefinition::new("block_undo");
const BANS: TableDefinition<&str, u64> = TableDefinition::new("bans");
const CHAIN_META: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_meta");
/// `after` → the encoded proof (design §8.6). A file written before it gains it empty.
const AUTHORIZATION_PROOFS: TableDefinition<HashKey, &[u8]> =
    TableDefinition::new("authorization_proofs");
/// `tx_id` → the `after` of the proof that authorized the `txs` row; no row for one authorized
/// by its signature (design §8.6). A file written before it gains it empty.
const PROVEN_TXS: TableDefinition<HashKey, HashKey> = TableDefinition::new("proven_txs");
/// `tx_id` → the encoded body of a `txs` row without an authorization, which a proof
/// authorized (design §8.8): `txs` holds the rows with one. A file written before it gains it
/// empty.
const TX_BODIES: TableDefinition<HashKey, &[u8]> = TableDefinition::new("tx_bodies");

const TIP_KEY: &str = "tip";
const NETWORK_PARAMS_KEY: &str = "network_params";
/// The `chain_meta` row of the node's chain proof (design §8.6); absent while it holds none.
const CHAIN_PROOF_KEY: &str = "chain_proof";
const FORMAT_VERSION_KEY: &str = "format_version";
/// The version of the tables and row encodings. A file of another version is refused.
pub const FORMAT_VERSION: u64 = 4;

/// Why a database file could not be opened.
#[derive(Debug)]
pub enum OpenError {
    /// The file could not be created or opened: an I/O error, a file that is not a redb
    /// database, or one that another process holds open.
    Database(redb::DatabaseError),
    /// The tables could not be created or read.
    Tables(redb::Error),
    /// The file was written with another version of the tables.
    FormatVersion { found: Vec<u8> },
}

impl fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "{error}"),
            Self::Tables(error) => write!(formatter, "{error}"),
            Self::FormatVersion { found } => write!(
                formatter,
                "the storage has format version {found:?}, this build reads version \
                 {FORMAT_VERSION}"
            ),
        }
    }
}

impl std::error::Error for OpenError {}

/// The file holds the chain of a network with other parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherNetwork {
    /// The parameters the file was first bound to.
    pub stored: Vec<u8>,
}

/// The tables in a redb database file.
#[derive(Debug)]
pub struct RedbStorage {
    database: Database,
}

impl RedbStorage {
    /// Opens the database file at `path`, creating it with empty tables if it does not exist.
    ///
    /// # Errors
    ///
    /// See [`OpenError`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, OpenError> {
        let database = Database::create(path).map_err(OpenError::Database)?;
        let found = Self::create_tables(&database).map_err(OpenError::Tables)?;
        if found != FORMAT_VERSION.to_be_bytes() {
            return Err(OpenError::FormatVersion { found });
        }
        Ok(Self { database })
    }

    /// Binds the file to a network: the first call stores `params`, the caller's description
    /// of everything a chain depends on that the tables do not hold themselves, and every
    /// later call, on this open or a later one, must give the same bytes.
    ///
    /// # Errors
    ///
    /// The file is bound to other parameters.
    pub fn bind_to_network(&mut self, params: &[u8]) -> Result<(), OtherNetwork> {
        match or_abort("chain_meta", self.try_bind_to_network(params)) {
            Some(stored) if stored != params => Err(OtherNetwork { stored }),
            _ => Ok(()),
        }
    }

    /// The parameters the file was bound to before this call, storing `params` if none.
    fn try_bind_to_network(&self, params: &[u8]) -> Result<Option<Vec<u8>>, redb::Error> {
        let transaction = self.database.begin_write()?;
        let stored = {
            let mut chain_meta = transaction.open_table(CHAIN_META)?;
            let stored = chain_meta
                .get(NETWORK_PARAMS_KEY)?
                .map(|row| row.value().to_vec());
            if stored.is_none() {
                chain_meta.insert(NETWORK_PARAMS_KEY, params)?;
            }
            stored
        };
        transaction.commit()?;
        Ok(stored)
    }

    /// Creates the tables a new file lacks, so that reads never meet a missing table, and
    /// returns the file's format version, which a new file gets from this build.
    fn create_tables(database: &Database) -> Result<Vec<u8>, redb::Error> {
        let transaction = database.begin_write()?;
        let found = {
            transaction.open_table(TXS)?;
            transaction.open_table(POOL_MEMBERS)?;
            transaction.open_table(HEADERS)?;
            transaction.open_table(SEALS)?;
            transaction.open_table(BLOCK_TXS)?;
            transaction.open_multimap_table(TX_BLOCKS)?;
            transaction.open_table(MAIN_CHAIN)?;
            transaction.open_table(ACCOUNTS)?;
            transaction.open_table(ACCOUNT_CONFIGS)?;
            transaction.open_table(DELAYED_ACTIONS)?;
            transaction.open_table(DELAYED_BY_ACCOUNT)?;
            transaction.open_table(BLOCK_UNDO)?;
            transaction.open_table(BANS)?;
            transaction.open_table(AUTHORIZATION_PROOFS)?;
            // A file written before `tx_bodies` kept a transaction a proof authorized whole in
            // `txs`, with authorization bytes nothing verified. Such a row becomes its body
            // alone, as a row a proof authorizes now is (design §8.8).
            {
                let proven_txs = transaction.open_table(PROVEN_TXS)?;
                let mut txs = transaction.open_table(TXS)?;
                let mut tx_bodies = transaction.open_table(TX_BODIES)?;
                for mark in proven_txs.iter()? {
                    let tx_id: [u8; 32] = *mark?.0.value();
                    let Some(row) = txs.remove(&tx_id)? else {
                        continue;
                    };
                    let whole: Transaction = or_abort("txs", decode_exact(row.value()));
                    drop(row);
                    tx_bodies.insert(&tx_id, whole.body.encode().as_slice())?;
                }
            }
            let mut chain_meta = transaction.open_table(CHAIN_META)?;
            let stored = chain_meta
                .get(FORMAT_VERSION_KEY)?
                .map(|row| row.value().to_vec());
            match stored {
                Some(found) => found,
                None => {
                    let version = FORMAT_VERSION.to_be_bytes();
                    chain_meta.insert(FORMAT_VERSION_KEY, version.as_slice())?;
                    version.to_vec()
                }
            }
        };
        transaction.commit()?;
        Ok(found)
    }

    fn try_write(&self, ops: Vec<WriteOp>) -> Result<(), redb::Error> {
        let mut transaction = self.database.begin_write()?;
        let durability = if ops.iter().any(must_survive_a_crash) {
            Durability::Immediate
        } else {
            Durability::None
        };
        transaction.set_durability(durability)?;
        {
            let mut txs = transaction.open_table(TXS)?;
            let mut pool_members = transaction.open_table(POOL_MEMBERS)?;
            let mut headers = transaction.open_table(HEADERS)?;
            let mut seals = transaction.open_table(SEALS)?;
            let mut block_txs = transaction.open_table(BLOCK_TXS)?;
            let mut tx_blocks = transaction.open_multimap_table(TX_BLOCKS)?;
            let mut main_chain = transaction.open_table(MAIN_CHAIN)?;
            let mut accounts = transaction.open_table(ACCOUNTS)?;
            let mut account_configs = transaction.open_table(ACCOUNT_CONFIGS)?;
            let mut delayed_actions = transaction.open_table(DELAYED_ACTIONS)?;
            let mut delayed_by_account = transaction.open_table(DELAYED_BY_ACCOUNT)?;
            let mut block_undo = transaction.open_table(BLOCK_UNDO)?;
            let mut bans = transaction.open_table(BANS)?;
            let mut chain_meta = transaction.open_table(CHAIN_META)?;
            let mut authorization_proofs = transaction.open_table(AUTHORIZATION_PROOFS)?;
            let mut proven_txs = transaction.open_table(PROVEN_TXS)?;
            let mut tx_bodies = transaction.open_table(TX_BODIES)?;
            for op in ops {
                match op {
                    WriteOp::PutTx { transaction } => {
                        let tx_id = transaction.tx_hash();
                        proven_txs.remove(tx_id.as_bytes())?;
                        tx_bodies.remove(tx_id.as_bytes())?;
                        txs.insert(tx_id.as_bytes(), transaction.encode().as_slice())?;
                    }
                    WriteOp::PutProvenBody { body, after } => {
                        let tx_id = body.tx_hash();
                        proven_txs.insert(tx_id.as_bytes(), after.as_bytes())?;
                        txs.remove(tx_id.as_bytes())?;
                        tx_bodies.insert(tx_id.as_bytes(), body.encode().as_slice())?;
                    }
                    WriteOp::DeleteTx { tx_id } => {
                        txs.remove(tx_id.as_bytes())?;
                        tx_bodies.remove(tx_id.as_bytes())?;
                        proven_txs.remove(tx_id.as_bytes())?;
                    }
                    WriteOp::PutPoolMember { tx_id, first_seen } => {
                        pool_members.insert(tx_id.as_bytes(), first_seen)?;
                    }
                    WriteOp::DeletePoolMember { tx_id } => {
                        pool_members.remove(tx_id.as_bytes())?;
                    }
                    WriteOp::PutBlock {
                        block_hash,
                        stored,
                        seal,
                        tx_ids,
                    } => {
                        for tx_id in &tx_ids {
                            tx_blocks.insert(tx_id.as_bytes(), block_hash.as_bytes())?;
                        }
                        if let Some(seal) = seal {
                            seals.insert(block_hash.as_bytes(), seal.encode().as_slice())?;
                        }
                        headers.insert(
                            block_hash.as_bytes(),
                            encode_stored_header(&stored).as_slice(),
                        )?;
                        block_txs
                            .insert(block_hash.as_bytes(), encode_tx_ids(&tx_ids).as_slice())?;
                    }
                    WriteOp::SetBlockStatus { block_hash, status } => {
                        let stored = headers
                            .get(block_hash.as_bytes())?
                            .map(|row| decoded("headers", row.value(), decode_stored_header));
                        if let Some(stored) = stored {
                            let stored = StoredHeader { status, ..stored };
                            headers.insert(
                                block_hash.as_bytes(),
                                encode_stored_header(&stored).as_slice(),
                            )?;
                        }
                    }
                    WriteOp::ConnectTip { tip } => {
                        main_chain.insert(tip.height.0, tip.hash.as_bytes())?;
                        chain_meta.insert(TIP_KEY, encode_chain_tip(&tip).as_slice())?;
                    }
                    WriteOp::DisconnectTip { new_tip } => {
                        main_chain.remove(new_tip.height.0 + 1)?;
                        chain_meta.insert(TIP_KEY, encode_chain_tip(&new_tip).as_slice())?;
                    }
                    WriteOp::PutStateRow(row) => {
                        let absent = row.is_absent();
                        match row {
                            StateRow::Account(address, _) if absent => {
                                accounts.remove(address.as_bytes())?;
                            }
                            StateRow::Account(address, record) => {
                                accounts.insert(
                                    address.as_bytes(),
                                    encode_account(&record).as_slice(),
                                )?;
                            }
                            StateRow::AccountConfig(address, None) => {
                                account_configs.remove(address.as_bytes())?;
                            }
                            StateRow::AccountConfig(address, Some(definition)) => {
                                account_configs
                                    .insert(address.as_bytes(), definition.encode().as_slice())?;
                            }
                            StateRow::DelayedAction(request_hash, None) => {
                                delayed_actions.remove(request_hash.as_bytes())?;
                            }
                            StateRow::DelayedAction(request_hash, Some(delayed_action)) => {
                                delayed_actions.insert(
                                    request_hash.as_bytes(),
                                    delayed_action.encode().as_slice(),
                                )?;
                            }
                            StateRow::DelayedByAccount(address, _) if absent => {
                                delayed_by_account.remove(address.as_bytes())?;
                            }
                            StateRow::DelayedByAccount(address, slots) => {
                                delayed_by_account
                                    .insert(address.as_bytes(), slots.encode().as_slice())?;
                            }
                        }
                    }
                    WriteOp::PutBlockUndo { block_hash, undo } => {
                        block_undo
                            .insert(block_hash.as_bytes(), encode_block_undo(&undo).as_slice())?;
                    }
                    WriteOp::DeleteBlockUndo { block_hash } => {
                        block_undo.remove(block_hash.as_bytes())?;
                    }
                    WriteOp::PutBan { ip, banned_at } => {
                        bans.insert(ban_key(ip).as_str(), banned_at)?;
                    }
                    WriteOp::PutAuthorizationProof { proof } => {
                        authorization_proofs
                            .insert(proof.after.as_bytes(), proof.encode().as_slice())?;
                    }
                    WriteOp::DeleteAuthorizationProof { after } => {
                        authorization_proofs.remove(after.as_bytes())?;
                    }
                    WriteOp::PutChainProof { chain_proof } => {
                        chain_meta.insert(CHAIN_PROOF_KEY, chain_proof.encode().as_slice())?;
                    }
                    WriteOp::DeleteChainProof => {
                        chain_meta.remove(CHAIN_PROOF_KEY)?;
                    }
                }
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// The row of `key` in a table of encoded rows, decoded.
    fn row<T, E: From<DecodeError> + fmt::Display>(
        &self,
        table: TableDefinition<HashKey, &[u8]>,
        name: &'static str,
        key: &[u8; 32],
        decode: impl FnOnce(&mut Reader<'_>) -> Result<T, E>,
    ) -> Option<T> {
        or_abort(name, self.try_row(table, key)).map(|bytes| decoded(name, &bytes, decode))
    }

    fn try_row(
        &self,
        table: TableDefinition<HashKey, &[u8]>,
        key: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, redb::Error> {
        let table = self.database.begin_read()?.open_table(table)?;
        Ok(table.get(key)?.map(|row| row.value().to_vec()))
    }

    fn try_rows(
        &self,
        table: TableDefinition<HashKey, &[u8]>,
        keys: impl Iterator<Item = [u8; 32]>,
    ) -> Result<Vec<Option<Vec<u8>>>, redb::Error> {
        let table = self.database.begin_read()?.open_table(table)?;
        let mut rows = Vec::new();
        for key in keys {
            rows.push(table.get(&key)?.map(|row| row.value().to_vec()));
        }
        Ok(rows)
    }

    /// The body of each of `tx_ids`, from `txs` or from `tx_bodies`, in one read transaction.
    fn try_tx_bodies(&self, tx_ids: &[TxHash]) -> Result<Vec<Option<TxBody>>, redb::Error> {
        let read = self.database.begin_read()?;
        let (txs, tx_bodies) = (read.open_table(TXS)?, read.open_table(TX_BODIES)?);
        let mut bodies = Vec::with_capacity(tx_ids.len());
        for tx_id in tx_ids {
            let body = match txs.get(tx_id.as_bytes())? {
                Some(row) => {
                    let transaction: Transaction = or_abort("txs", decode_exact(row.value()));
                    Some(transaction.body)
                }
                None => tx_bodies
                    .get(tx_id.as_bytes())?
                    .map(|row| or_abort("tx_bodies", decode_exact(row.value()))),
            };
            bodies.push(body);
        }
        Ok(bodies)
    }

    fn try_has_tx(&self, tx_id: TxHash) -> Result<bool, redb::Error> {
        let read = self.database.begin_read()?;
        Ok(read.open_table(TXS)?.get(tx_id.as_bytes())?.is_some()
            || read.open_table(TX_BODIES)?.get(tx_id.as_bytes())?.is_some())
    }

    fn try_headers(&self) -> Result<Vec<(BlockHash, Vec<u8>)>, redb::Error> {
        let table = self.database.begin_read()?.open_table(HEADERS)?;
        let mut rows = Vec::new();
        for row in table.iter()? {
            let (block_hash, stored) = row?;
            rows.push((
                BlockHash::from(*block_hash.value()),
                stored.value().to_vec(),
            ));
        }
        Ok(rows)
    }

    fn try_tx_ids(&self) -> Result<Vec<TxHash>, redb::Error> {
        let read = self.database.begin_read()?;
        let mut tx_ids = Vec::new();
        for table in [TXS, TX_BODIES] {
            for row in read.open_table(table)?.iter()? {
                tx_ids.push(TxHash::from(*row?.0.value()));
            }
        }
        Ok(tx_ids)
    }

    fn try_pool_members(&self) -> Result<Vec<(TxHash, u64)>, redb::Error> {
        let table = self.database.begin_read()?.open_table(POOL_MEMBERS)?;
        let mut members = Vec::new();
        for row in table.iter()? {
            let (tx_id, first_seen) = row?;
            members.push((TxHash::from(*tx_id.value()), first_seen.value()));
        }
        Ok(members)
    }

    fn try_blocks_including(&self, tx_id: TxHash) -> Result<Vec<BlockHash>, redb::Error> {
        let table = self.database.begin_read()?.open_multimap_table(TX_BLOCKS)?;
        let mut blocks = Vec::new();
        for block_hash in table.get(tx_id.as_bytes())? {
            blocks.push(BlockHash::from(*block_hash?.value()));
        }
        Ok(blocks)
    }

    fn try_chain_meta(&self, key: &str) -> Result<Option<Vec<u8>>, redb::Error> {
        let table = self.database.begin_read()?.open_table(CHAIN_META)?;
        Ok(table.get(key)?.map(|row| row.value().to_vec()))
    }

    fn try_main_chain_at(&self, height: Height) -> Result<Option<BlockHash>, redb::Error> {
        let table = self.database.begin_read()?.open_table(MAIN_CHAIN)?;
        Ok(table
            .get(height.0)?
            .map(|row| BlockHash::from(*row.value())))
    }

    fn try_tip(&self) -> Result<Option<Vec<u8>>, redb::Error> {
        let table = self.database.begin_read()?.open_table(CHAIN_META)?;
        Ok(table.get(TIP_KEY)?.map(|row| row.value().to_vec()))
    }

    fn try_proven_by(&self, tx_id: TxHash) -> Result<Option<BlockHash>, redb::Error> {
        let table = self.database.begin_read()?.open_table(PROVEN_TXS)?;
        Ok(table
            .get(tx_id.as_bytes())?
            .map(|after| BlockHash::from(*after.value())))
    }

    fn try_authorization_proofs(&self) -> Result<Vec<Vec<u8>>, redb::Error> {
        let table = self
            .database
            .begin_read()?
            .open_table(AUTHORIZATION_PROOFS)?;
        let mut proofs = Vec::new();
        for row in table.iter()? {
            proofs.push(row?.1.value().to_vec());
        }
        Ok(proofs)
    }

    fn try_bans(&self) -> Result<Vec<(String, u64)>, redb::Error> {
        let table = self.database.begin_read()?.open_table(BANS)?;
        let mut bans = Vec::new();
        for row in table.iter()? {
            let (ip, banned_at) = row?;
            bans.push((ip.value().to_owned(), banned_at.value()));
        }
        Ok(bans)
    }
}

/// Whether a write holding the op is synced to disk before it returns: one that changes the
/// chain or the execution state, or deletes an authorization proof, which a crash must not bring
/// back to be served again. The pool, the bans, an added proof and a body taken on one cost only
/// a fetch when lost.
const fn must_survive_a_crash(op: &WriteOp) -> bool {
    match op {
        WriteOp::PutTx { .. }
        | WriteOp::PutProvenBody { .. }
        | WriteOp::DeleteTx { .. }
        | WriteOp::PutPoolMember { .. }
        | WriteOp::DeletePoolMember { .. }
        | WriteOp::PutBan { .. }
        | WriteOp::PutAuthorizationProof { .. }
        | WriteOp::PutChainProof { .. } => false,
        WriteOp::PutBlock { .. }
        | WriteOp::SetBlockStatus { .. }
        | WriteOp::ConnectTip { .. }
        | WriteOp::DisconnectTip { .. }
        | WriteOp::PutStateRow(_)
        | WriteOp::PutBlockUndo { .. }
        | WriteOp::DeleteBlockUndo { .. }
        | WriteOp::DeleteAuthorizationProof { .. }
        | WriteOp::DeleteChainProof => true,
    }
}

fn or_abort<T, E: fmt::Display>(doing: &str, result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            error!(target: "storage", %error, "storage failed on {doing}; aborting");
            std::process::abort()
        }
    }
}

/// A whole row, decoded.
fn decoded<T, E: From<DecodeError> + fmt::Display>(
    table: &str,
    bytes: &[u8],
    decode: impl FnOnce(&mut Reader<'_>) -> Result<T, E>,
) -> T {
    let mut reader = Reader::new(bytes);
    let row = decode(&mut reader).and_then(|row| match reader.remaining_len() {
        0 => Ok(row),
        num_bytes => Err(DecodeError::TrailingBytes { num_bytes }.into()),
    });
    or_abort(table, row)
}

impl StateStorage for RedbStorage {
    fn account(&self, address: Address) -> AccountRecord {
        self.row(ACCOUNTS, "accounts", address.as_bytes(), decode_account)
            .unwrap_or_default()
    }

    fn account_config(&self, address: Address) -> Option<AccountDefinition> {
        self.row(
            ACCOUNT_CONFIGS,
            "account_configs",
            address.as_bytes(),
            AccountDefinition::decode_from,
        )
    }

    fn delayed_action(&self, request_hash: TxHash) -> Option<DelayedAction> {
        self.row(
            DELAYED_ACTIONS,
            "delayed_actions",
            request_hash.as_bytes(),
            DelayedAction::decode_from,
        )
    }

    fn delayed_by_account(&self, address: Address) -> DelayedSlots {
        self.row(
            DELAYED_BY_ACCOUNT,
            "delayed_by_account",
            address.as_bytes(),
            DelayedSlots::decode_from,
        )
        .unwrap_or_default()
    }
}

impl Storage for RedbStorage {
    fn write(&mut self, ops: Vec<WriteOp>) {
        or_abort("a write", self.try_write(ops));
    }

    fn tx(&self, tx_id: TxHash) -> Option<Transaction> {
        or_abort("txs", self.try_row(TXS, tx_id.as_bytes()))
            .map(|bytes| or_abort("txs", decode_exact(&bytes)))
    }

    /// One read transaction for all of `tx_ids`. Rows without an authorization are in
    /// `tx_bodies`, so they read `None` here.
    fn txs(&self, tx_ids: &[TxHash]) -> Vec<Option<Transaction>> {
        or_abort(
            "txs",
            self.try_rows(TXS, tx_ids.iter().map(|tx_id| *tx_id.as_bytes())),
        )
        .into_iter()
        .map(|row| row.map(|bytes| or_abort("txs", decode_exact(&bytes))))
        .collect()
    }

    /// One read transaction over both tables.
    fn tx_body(&self, tx_id: TxHash) -> Option<TxBody> {
        self.tx_bodies(&[tx_id]).pop().flatten()
    }

    /// One read transaction for all of `tx_ids`.
    fn tx_bodies(&self, tx_ids: &[TxHash]) -> Vec<Option<TxBody>> {
        or_abort("txs and tx_bodies", self.try_tx_bodies(tx_ids))
    }

    /// One read transaction over both tables.
    fn has_tx(&self, tx_id: TxHash) -> bool {
        or_abort("txs and tx_bodies", self.try_has_tx(tx_id))
    }

    fn proven_by(&self, tx_id: TxHash) -> Option<BlockHash> {
        or_abort("proven_txs", self.try_proven_by(tx_id))
    }

    fn pool_members(&self) -> Vec<(TxHash, u64)> {
        or_abort("pool_members", self.try_pool_members())
    }

    fn tx_ids(&self) -> Vec<TxHash> {
        or_abort("txs", self.try_tx_ids())
    }

    fn header(&self, block_hash: BlockHash) -> Option<StoredHeader> {
        self.row(
            HEADERS,
            "headers",
            block_hash.as_bytes(),
            decode_stored_header,
        )
    }

    fn seal(&self, block_hash: BlockHash) -> Option<Seal> {
        self.row(SEALS, "seals", block_hash.as_bytes(), Seal::decode_from)
    }

    fn headers(&self) -> Vec<(BlockHash, StoredHeader)> {
        or_abort("headers", self.try_headers())
            .into_iter()
            .map(|(block_hash, bytes)| {
                (block_hash, decoded("headers", &bytes, decode_stored_header))
            })
            .collect()
    }

    fn block_txs(&self, block_hash: BlockHash) -> Option<Vec<TxHash>> {
        self.row(BLOCK_TXS, "block_txs", block_hash.as_bytes(), decode_tx_ids)
    }

    fn blocks_including(&self, tx_id: TxHash) -> Vec<BlockHash> {
        or_abort("tx_blocks", self.try_blocks_including(tx_id))
    }

    fn main_chain_at(&self, height: Height) -> Option<BlockHash> {
        or_abort("main_chain", self.try_main_chain_at(height))
    }

    fn tip(&self) -> Option<ChainTip> {
        or_abort("chain_meta", self.try_tip())
            .map(|bytes| decoded("chain_meta", &bytes, decode_chain_tip))
    }

    fn block_undo(&self, block_hash: BlockHash) -> Option<BlockUndo> {
        self.row(
            BLOCK_UNDO,
            "block_undo",
            block_hash.as_bytes(),
            decode_block_undo,
        )
    }

    fn bans(&self) -> Vec<(IpAddr, u64)> {
        or_abort("bans", self.try_bans())
            .into_iter()
            .map(|(ip, banned_at)| (or_abort("bans", ip.parse()), banned_at))
            .collect()
    }

    fn authorization_proof(&self, after: BlockHash) -> Option<AuthorizationProof> {
        or_abort(
            "authorization_proofs",
            self.try_row(AUTHORIZATION_PROOFS, after.as_bytes()),
        )
        .map(|bytes| or_abort("authorization_proofs", decode_exact(&bytes)))
    }

    fn chain_proof(&self) -> Option<ChainProof> {
        or_abort("chain_meta", self.try_chain_meta(CHAIN_PROOF_KEY))
            .map(|bytes| or_abort("chain_meta", decode_exact(&bytes)))
    }

    fn authorization_proofs(&self) -> Vec<AuthorizationProof> {
        or_abort("authorization_proofs", self.try_authorization_proofs())
            .iter()
            .map(|bytes| or_abort("authorization_proofs", decode_exact(bytes)))
            .collect()
    }
}

#[cfg(test)]
#[path = "redb_storage_test.rs"]
mod tests;
