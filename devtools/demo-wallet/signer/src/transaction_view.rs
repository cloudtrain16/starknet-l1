//! A transaction decoded for people to read: its fields, the sizes of its parts, and whether
//! its signature verifies. The wallet's tests read a signed transaction back through it.

use ledger_core::{DecodeError, Transaction, decode_exact};
use serde::Serialize;

use crate::hex_bytes::to_hex;

/// A decoded transaction. Amounts are decimal strings, hashes and keys `0x` hex.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransactionView {
    /// The hash of the body.
    pub hash: String,
    /// The account that pays.
    pub sender: String,
    /// The sender's nonce the transaction uses.
    pub nonce: u64,
    /// The most it pays per unit of gas.
    pub price: String,
    /// The most of `price` per unit of gas that goes to the producer.
    pub priority: String,
    /// The transfers, in order.
    pub transfers: Vec<TransferView>,
    /// Bytes of the definition the body carries; `None` when it carries none.
    pub definition_bytes: Option<usize>,
    /// The signature scheme of the authorization, as its standard names it.
    pub scheme: &'static str,
    /// The public key that signed.
    pub public_key: String,
    /// Bytes of the signature.
    pub signature_bytes: usize,
    /// Whether the key hashes to the sender and the signature verifies on the body's hash.
    pub signature_verifies: bool,
    /// Bytes of the whole encoding.
    pub transaction_bytes: usize,
}

/// One transfer of a [`TransactionView`].
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferView {
    /// The recipient's address.
    pub recipient: String,
    /// The amount, a decimal string.
    pub amount: String,
}

/// The transaction `raw` encodes, read for display.
///
/// # Errors
///
/// The [`DecodeError`] of a truncated, non-canonical or over-long encoding: the node refuses
/// such bytes before any rule runs.
pub fn view_transaction(raw: &[u8]) -> Result<TransactionView, DecodeError> {
    let transaction: Transaction = decode_exact(raw)?;
    let body = &transaction.body;
    let authorization = &transaction.authorization;
    Ok(TransactionView {
        hash: to_hex(transaction.tx_hash().as_bytes()),
        sender: to_hex(body.sender.as_bytes()),
        nonce: *body.nonce,
        price: body.price.to_string(),
        priority: body.priority.to_string(),
        transfers: body
            .transfers
            .as_slice()
            .iter()
            .map(|transfer| TransferView {
                recipient: to_hex(transfer.recipient.as_bytes()),
                amount: transfer.amount.to_string(),
            })
            .collect(),
        definition_bytes: body.definition.as_ref().map(|definition| definition.len()),
        scheme: authorization.scheme().name(),
        public_key: to_hex(authorization.public_key().as_bytes()),
        signature_bytes: authorization.signature().as_bytes().len(),
        signature_verifies: transaction.verify().is_ok(),
        transaction_bytes: raw.len(),
    })
}

#[cfg(test)]
#[path = "transaction_view_test.rs"]
mod transaction_view_test;
