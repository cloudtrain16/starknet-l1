//! What the methods return, as JSON: field names in snake case, hashes and addresses as hex,
//! amounts and prices as decimal strings.

use serde::Serialize;
use starknet_pq_net::fee_receipt::FeeReceipt;
use starknet_pq_net::service::{AccountAtTip, BlockContents, TipWithHeader, TxStatus};
use starknet_pq_p2p::hash::{Address, TxHash};
use starknet_pq_p2p::storage::{AccountRecord, ChainTip};
use starknet_pq_p2p::transaction::TxBody;
use starknet_pq_p2p::tx_placement::TxPlacement;

use crate::hex_param::to_hex;

/// The tip a read was made at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TipRef {
    pub hash: String,
    pub height: u64,
}

impl From<ChainTip> for TipRef {
    fn from(tip: ChainTip) -> Self {
        Self {
            hash: to_hex(tip.hash.as_bytes()),
            height: tip.height.0,
        }
    }
}

/// The result of `spq_getTip`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TipResult {
    pub hash: String,
    pub height: u64,
    /// The tip block's timestamp, in seconds since the Unix epoch.
    pub timestamp: u64,
    /// The base price the next block will carry, per unit of gas.
    pub next_base_price: String,
}

impl From<TipWithHeader> for TipResult {
    fn from(tip: TipWithHeader) -> Self {
        Self {
            hash: to_hex(tip.tip.hash.as_bytes()),
            height: tip.tip.height.0,
            timestamp: tip.header.timestamp,
            next_base_price: tip.next_base_price.to_string(),
        }
    }
}

/// The result of `spq_getAccount`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountResult {
    pub tip: TipRef,
    pub address: String,
    /// Whether the state holds a record for the address. Without one the balance and the
    /// nonce are zero.
    pub exists: bool,
    pub balance: String,
    pub nonce: u64,
    /// The account's transaction in the pool; `null` when it has none.
    pub pool_tx: Option<String>,
}

impl AccountResult {
    /// The account at `address` as the node read it.
    pub fn new(address: Address, account: &AccountAtTip) -> Self {
        Self {
            tip: account.tip.into(),
            address: to_hex(address.as_bytes()),
            // A record exists exactly when it is not the empty one (design §4.2).
            exists: account.record != AccountRecord::default(),
            balance: account.record.balance.to_string(),
            nonce: account.record.nonce.0,
            pool_tx: account.pool_tx.map(|tx_id| to_hex(tx_id.as_bytes())),
        }
    }
}

/// Where a transaction is, as `spq_submitTransaction` and `spq_getTransactionStatus` name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusName {
    /// The node does not hold it: never seen, refused, dropped, or left behind by a reorg.
    Unknown,
    /// In the pool: a candidate for the next block.
    Pool,
    /// Kept beside the pool: valid, but another transaction of its account has the pool's
    /// place.
    Waiting,
    /// In a block of the current chain.
    Included,
}

/// The result of `spq_submitTransaction`: the transaction's hash and where the node put it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SubmitResult {
    pub hash: String,
    /// [`StatusName::Pool`], [`StatusName::Waiting`] or [`StatusName::Included`].
    pub status: StatusName,
}

impl SubmitResult {
    pub fn new(tx_id: TxHash, status: StatusName) -> Self {
        Self {
            hash: to_hex(tx_id.as_bytes()),
            status,
        }
    }
}

/// Fees actually charged for a transaction. Monetary amounts use decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FeeReceiptResult {
    pub gas: u64,
    pub burned: String,
    pub priority_fee: String,
}

impl From<FeeReceipt> for FeeReceiptResult {
    fn from(receipt: FeeReceipt) -> Self {
        Self {
            gas: receipt.gas,
            burned: receipt.burned.to_string(),
            priority_fee: receipt.priority_fee.to_string(),
        }
    }
}

/// The result of `spq_getTransactionStatus`. `price_below_base` comes with
/// [`StatusName::Pool`] alone, and `block_hash`, `height`, `position` and `depth` with
/// [`StatusName::Included`] alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TxStatusResult {
    pub tip: TipRef,
    pub status: StatusName,
    /// Whether the transaction's price is below the next block's base price, so that no block
    /// includes it until the base price falls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub price_below_base: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    /// The height of the block that includes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u64>,
    /// Its place in the block's transaction list, counted from 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
    /// The blocks of the current chain from the one that includes it to the tip, both
    /// counted: 1 for a transaction in the tip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depth: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<FeeReceiptResult>,
}

impl From<TxStatus> for TxStatusResult {
    fn from(status: TxStatus) -> Self {
        let mut result = Self {
            tip: status.tip.into(),
            status: StatusName::Unknown,
            price_below_base: None,
            block_hash: None,
            height: None,
            position: None,
            depth: None,
            receipt: None,
        };
        match status.placement {
            TxPlacement::Unknown => {}
            TxPlacement::Pool { price_below_base } => {
                result.status = StatusName::Pool;
                result.price_below_base = Some(price_below_base);
            }
            TxPlacement::Waiting => result.status = StatusName::Waiting,
            TxPlacement::Included {
                block_hash,
                height,
                position,
            } => {
                result.status = StatusName::Included;
                result.block_hash = Some(to_hex(block_hash.as_bytes()));
                result.height = Some(height.0);
                result.position = Some(position);
                result.receipt = status.receipt.map(Into::into);
                // A block of the current chain is at or below the tip.
                result.depth = Some(status.tip.height.0.saturating_sub(height.0) + 1);
            }
        }
        result
    }
}

/// One transfer of a body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TransferResult {
    pub recipient: String,
    pub amount: String,
}

/// A transaction's body, decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BodyResult {
    pub hash: String,
    pub sender: String,
    pub nonce: u64,
    /// The most the transaction pays per unit of gas.
    pub price: String,
    /// The most of `price`, per unit of gas, that goes to the block's producer.
    pub priority: String,
    pub transfers: Vec<TransferResult>,
    /// The new definition the body carries, as hex; `null` for none.
    pub definition: Option<String>,
}

impl From<&TxBody> for BodyResult {
    fn from(body: &TxBody) -> Self {
        Self {
            hash: to_hex(body.tx_hash().as_bytes()),
            sender: to_hex(body.sender.as_bytes()),
            nonce: body.nonce.0,
            price: body.price.to_string(),
            priority: body.priority.to_string(),
            transfers: body
                .transfers
                .as_slice()
                .iter()
                .map(|transfer| TransferResult {
                    recipient: to_hex(transfer.recipient.as_bytes()),
                    amount: transfer.amount.to_string(),
                })
                .collect(),
            definition: body
                .definition
                .as_ref()
                .map(|definition| to_hex(definition.as_slice())),
        }
    }
}

/// The result of `spq_getBlock`: the header and the transaction list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlockResult {
    pub hash: String,
    pub height: u64,
    pub parent_hash: String,
    /// The block's timestamp, in seconds since the Unix epoch.
    pub timestamp: u64,
    /// The gas of the block's transactions.
    pub gas: u64,
    /// The block's base price, per unit of gas.
    pub base_price: String,
    pub reward_address: String,
    pub tx_list_commitment: String,
    /// The block's transactions, in block order.
    pub tx_hashes: Vec<String>,
    /// Their bodies, in the same order: present when `bodies` was asked for, and `null` if the
    /// node does not hold them all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transactions: Option<Option<Vec<BodyResult>>>,
    /// In the same order as `tx_hashes`, for an executed canonical block with its bodies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipts: Option<Vec<FeeReceiptResult>>,
}

impl BlockResult {
    /// `block` as the node read it; `with_bodies` is whether the bodies were asked for.
    pub fn new(block: &BlockContents, with_bodies: bool) -> Self {
        let header = &block.stored.header;
        Self {
            hash: to_hex(block.hash.as_bytes()),
            height: block.stored.height.0,
            parent_hash: to_hex(header.parent_hash.as_bytes()),
            timestamp: header.timestamp,
            gas: header.gas,
            base_price: header.base_price.to_string(),
            reward_address: to_hex(header.reward_address.as_bytes()),
            tx_list_commitment: to_hex(header.tx_list_commitment.as_bytes()),
            tx_hashes: block
                .tx_ids
                .iter()
                .map(|tx_id| to_hex(tx_id.as_bytes()))
                .collect(),
            receipts: block
                .receipts
                .as_ref()
                .filter(|_| with_bodies)
                .map(|fees| fees.iter().copied().map(Into::into).collect()),
            transactions: with_bodies.then(|| {
                block
                    .bodies
                    .as_ref()
                    .map(|bodies| bodies.iter().map(BodyResult::from).collect())
            }),
        }
    }
}

#[cfg(test)]
#[path = "method_results_test.rs"]
mod method_results_test;
