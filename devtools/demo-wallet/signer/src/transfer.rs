//! A transfer in the transaction format the node runs today (`ledger_core::transaction`): its
//! body from the wallet's request, its gas and fee as the node computes them, and its signed
//! canonical encoding, which is what `spq_submitTransaction` takes.

use std::fmt;

use ledger_core::{
    Address, Amount, BalanceError, Encode, Nonce, SigningError, SigningKey, Transaction, Transfer,
    Transfers, TxBody, balance_after, fee_in_block, max_fee, tx_gas,
};
use serde::{Deserialize, Serialize};

use crate::decimal_amount::{AmountError, parse_amount};
use crate::hex_bytes::{HexError, parse_address, to_hex};

/// What the wallet asks to send: the sender's nonce, the two prices per unit of gas, and the
/// transfers, paid in order. Amounts and prices are decimal strings, recipients `0x` hex.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferRequest {
    /// The nonce the sender's account is at: the transaction uses it.
    pub nonce: u64,
    /// The most the transaction pays per unit of gas.
    pub price: String,
    /// The most of `price`, per unit of gas, that goes to the block's producer.
    pub priority: String,
    /// The recipients and their amounts, at least one and at most 16.
    pub transfers: Vec<TransferLine>,
}

/// One recipient of a [`TransferRequest`] and the amount it gets.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferLine {
    /// The recipient's address, `0x` and 64 hex digits.
    pub recipient: String,
    /// The amount, a positive decimal string.
    pub amount: String,
}

/// Why a [`TransferRequest`] gives no transfer the node would take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferError {
    /// The field named `field` (`price`, `priority`, or `amount` of transfer `index`) is not an
    /// amount.
    Amount { field: String, error: AmountError },
    /// The recipient of transfer `index` is not an address.
    Recipient { index: usize, error: HexError },
    /// The request names no recipient.
    NoTransfers,
    /// The request has `num_transfers` transfers, above the 16 a body holds.
    TooManyTransfers { num_transfers: usize },
    /// Transfer `index` moves nothing (the Amount rule).
    ZeroAmount { index: usize },
    /// The total of the amounts, the most the fee can be (the gas times the price), or the
    /// two together do not fit a `u128`.
    Overflow,
}

impl fmt::Display for TransferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Amount { field, error } => write!(formatter, "{field}: {error}"),
            Self::Recipient { index, error } => {
                write!(formatter, "recipient of transfer {index}: {error}")
            }
            Self::NoTransfers => write!(formatter, "the transfer names no recipient"),
            Self::TooManyTransfers { num_transfers } => write!(
                formatter,
                "{num_transfers} transfers, above the 16 a transaction holds"
            ),
            Self::ZeroAmount { index } => write!(formatter, "transfer {index} moves nothing"),
            Self::Overflow => write!(formatter, "an amount or a fee does not fit 128 bits"),
        }
    }
}

impl std::error::Error for TransferError {}

/// The body of the transfer `request` asks for, from `sender`, with no definition.
///
/// # Errors
///
/// A [`TransferError`] for the first field that gives no valid body.
pub fn transfer_body(sender: Address, request: &TransferRequest) -> Result<TxBody, TransferError> {
    let price = amount_field("price", &request.price)?;
    let priority = amount_field("priority", &request.priority)?;
    if request.transfers.is_empty() {
        return Err(TransferError::NoTransfers);
    }
    let mut transfers = Vec::with_capacity(request.transfers.len());
    for (index, line) in request.transfers.iter().enumerate() {
        let recipient = parse_address(&line.recipient)
            .map_err(|error| TransferError::Recipient { index, error })?;
        let amount = amount_field(&format!("amount of transfer {index}"), &line.amount)?;
        if amount == 0 {
            return Err(TransferError::ZeroAmount { index });
        }
        transfers.push(Transfer {
            recipient,
            amount: Amount(amount),
        });
    }
    let num_transfers = transfers.len();
    let transfers =
        Transfers::new(transfers).map_err(|_| TransferError::TooManyTransfers { num_transfers })?;
    let body = TxBody {
        sender,
        nonce: Nonce(request.nonce),
        price: Amount(price),
        priority: Amount(priority),
        transfers,
        definition: None,
    };
    body.total_transferred().ok_or(TransferError::Overflow)?;
    Ok(body)
}

fn amount_field(field: &str, text: &str) -> Result<u128, TransferError> {
    parse_amount(text).map_err(|error| TransferError::Amount {
        field: field.to_owned(),
        error,
    })
}

/// What a transfer costs and leaves, as the node computes it. Amounts are decimal strings.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferPreview {
    /// Bytes of the encoded body.
    pub body_bytes: usize,
    /// The gas the node charges for it ([`tx_gas`]).
    pub gas: u64,
    /// The sum of the amounts.
    pub total_amount: String,
    /// The most the transaction can pay, gas times price: what the pool checks the balance for.
    pub max_fee: String,
    /// The fee in a block at the given base price; `None` when the price is below it, since
    /// such a block cannot include the transaction.
    pub fee_at_base_price: Option<String>,
    /// The part of that fee that is burned: gas times the base price.
    pub burned_at_base_price: Option<String>,
    /// The part of that fee that goes to the block's producer.
    pub tip_at_base_price: Option<String>,
    /// The balance left after the amounts and the most the fee can be; `None` when the balance
    /// does not cover them, and the pool refuses the transaction.
    pub balance_after: Option<String>,
}

/// The cost of sending `body` from an account holding `balance`, where `num_created_records`
/// of its recipients have no account record yet, in a block at `base_price`.
///
/// # Errors
///
/// [`TransferError::Overflow`] when the total, the most the fee can be, or their sum does not
/// fit a `u128`.
pub fn preview_transfer(
    body: &TxBody,
    num_created_records: usize,
    base_price: u128,
    balance: u128,
) -> Result<TransferPreview, TransferError> {
    let gas = tx_gas(body, num_created_records);
    let total_amount = body.total_transferred().ok_or(TransferError::Overflow)?;
    let most_fee = max_fee(gas, body.price).ok_or(TransferError::Overflow)?;
    let fee_at_base = fee_in_block(gas, body.price, body.priority, base_price);
    let burned = fee_at_base.and_then(|_| u128::from(gas).checked_mul(base_price));
    let tip = match (fee_at_base, burned) {
        (Some(fee), Some(burned)) => fee.checked_sub(burned),
        _ => None,
    };
    // A balance that does not cover the transfer is an answer, shown as no balance after it; a
    // sum that does not fit a u128 is an error.
    let left = match balance_after(Amount(balance), Amount(0), total_amount, most_fee) {
        Ok(left) => Some(left),
        Err(BalanceError::NotCovered) => None,
        Err(BalanceError::Overflow) => return Err(TransferError::Overflow),
    };
    Ok(TransferPreview {
        body_bytes: body.encoded_len(),
        gas,
        total_amount: total_amount.to_string(),
        max_fee: most_fee.to_string(),
        fee_at_base_price: fee_at_base.map(|fee| fee.to_string()),
        burned_at_base_price: burned.map(|burned| burned.to_string()),
        tip_at_base_price: tip.map(|tip| tip.to_string()),
        balance_after: left.map(|left| left.to_string()),
    })
}

/// A signed transfer, ready for `spq_submitTransaction`.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedTransfer {
    /// The transaction's hash, `0x` hex: the hash of its body.
    pub hash: String,
    /// The transaction's canonical encoding, body then authorization, `0x` hex.
    pub raw: String,
    /// Bytes of the encoded body.
    pub body_bytes: usize,
    /// Bytes of the whole encoded transaction.
    pub transaction_bytes: usize,
}

/// `body` signed with `signing_key`, which must be the key of `body.sender` for the node to take
/// it. It signs any body, so the Lab can build mismatched transactions.
///
/// # Errors
///
/// What [`SigningKey::authorize_tx`] returns.
pub fn sign_transfer(
    signing_key: &SigningKey,
    body: TxBody,
) -> Result<SignedTransfer, SigningError> {
    let tx_hash = body.tx_hash();
    let authorization = signing_key.authorize_tx(&tx_hash)?;
    let body_bytes = body.encoded_len();
    let transaction = Transaction {
        body,
        authorization,
    };
    let raw = transaction.encode();
    Ok(SignedTransfer {
        hash: to_hex(tx_hash.as_bytes()),
        raw: to_hex(&raw),
        body_bytes,
        transaction_bytes: raw.len(),
    })
}

#[cfg(test)]
#[path = "transfer_test.rs"]
mod transfer_test;
