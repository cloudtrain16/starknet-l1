//! The transaction a wallet sends an aggregator: a body and its authorization (Definition 1).

use crate::authorization::{Authorization, MAX_AUTHORIZATION_BYTES};
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::output::{MAX_TX_BODY_BYTES, TxBody};

/// Longest encoded [`Transaction`], in bytes: the longest body and the longest authorization of
/// any scheme. Every field is capped or fixed by its scheme, so no transaction encodes longer, and
/// code that receives raw requests can reject anything longer before decoding it.
pub const MAX_TRANSACTION_BYTES: usize = MAX_TX_BODY_BYTES + MAX_AUTHORIZATION_BYTES;

/// A transaction: a body and the authorization the sender's definition requires to accept it.
///
/// Identified by `body.tx_hash()`, never by the authorization. The derived equality and `Hash`
/// compare the whole value, authorization included, so two authorizations of one body are unequal
/// values of the same transaction: key maps and deduplication on the tx_hash, not on
/// `Transaction`.
///
/// Encoded as `body || authorization`, with no framing between them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Transaction {
    pub body: TxBody,
    pub authorization: Authorization,
}

impl Encode for Transaction {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.body.encode_to(out);
        self.authorization.encode_to(out);
    }
}

impl Decode for Transaction {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            body: TxBody::decode_from(reader)?,
            authorization: Authorization::decode_from(reader)?,
        })
    }
}

#[cfg(test)]
#[path = "transaction_test.rs"]
mod transaction_test;
