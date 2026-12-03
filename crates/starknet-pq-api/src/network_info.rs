//! What `spq_getNetwork` answers: facts about the network and the build that do not change
//! while the process runs, which the process supplies when it starts the API.

use serde::Serialize;

use starknet_pq_p2p::hash::BlockHash;

use crate::hex_param::serialize_block_hash;

/// The API's version: its first number changes with the path (`/v0`), the others with what
/// the methods take and return. Until mainnet a release may change the API.
pub const API_VERSION: &str = "0.1.0";

/// The transaction format a node accepts in `spq_submitTransaction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TxFormat {
    /// `ledger_core::transaction::Transaction`: a body of transfers with one authorization,
    /// and no version or network field.
    Transfer,
}

/// The answer of `spq_getNetwork`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkInfo {
    /// [`API_VERSION`].
    pub api_version: &'static str,
    pub network_id: u64,
    /// The hash of the genesis block: with `network_id`, what tells one devnet from another.
    #[serde(serialize_with = "serialize_block_hash")]
    pub genesis_hash: BlockHash,
    /// The name of the signature scheme of the network's accounts.
    pub scheme: &'static str,
    pub tx_format: TxFormat,
    /// The interval the network holds between blocks, in seconds.
    pub block_interval_secs: u64,
    /// How far ahead of a node's clock a block's timestamp may be, in seconds.
    pub max_future_timestamp_secs: u64,
    /// The accounts a devnet's genesis funds, whose keys anyone can derive; `None` (JSON
    /// `null`) on a network that is not a devnet.
    pub funded_accounts: Option<u64>,
    /// The commit the node was built from; `None` (JSON `null`) when the build recorded none.
    pub node_commit: Option<&'static str>,
}
