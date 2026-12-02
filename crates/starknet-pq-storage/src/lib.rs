//! The block producer's tables on disk.
//!
//! - [`redb_storage`]: [`starknet_pq_p2p::storage::Storage`] in a redb database file.
//! - [`table_rows`]: the byte encoding of the rows.

#[cfg(test)]
mod generated_delayed_rows;
pub mod redb_storage;
pub mod table_rows;
