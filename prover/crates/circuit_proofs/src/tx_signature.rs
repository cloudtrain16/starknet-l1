//! One signature for a proof to cover: the transaction it signs, and the key with its signature.

use ledger_core::{Authorization, Decode, DecodeError, Encode, Reader, Transaction, TxHash};
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;

/// A signature on a transaction, as a prover takes it: the transaction's ID, which the
/// signature signs, and the key with its signature. Whose key it is, and whether it may sign
/// for the transaction's account, is not the prover's to say: the proof states that this key
/// signed this transaction ([`Self::entry`]), and a node compares the key's hash with the
/// account's definition in its state (design §8.3).
///
/// Encoded as the transaction ID, then the authorization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxSignature {
    pub tx_id: TxHash,
    pub authorization: Authorization,
}

impl TxSignature {
    /// The one signature of `transaction`, a transaction of the default definition.
    pub fn of_transaction(transaction: &Transaction) -> Self {
        Self {
            tx_id: transaction.body.tx_hash(),
            authorization: transaction.authorization.clone(),
        }
    }

    /// What a proof states of this signature: the transaction ID with the hash of the key.
    pub fn entry(&self) -> AuthorizationEntry {
        AuthorizationEntry {
            tx_id: self.tx_id,
            key_hash: self.authorization.public_key().key_hash(),
        }
    }
}

impl Encode for TxSignature {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.tx_id.encode_to(out);
        self.authorization.encode_to(out);
    }
}

impl Decode for TxSignature {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            tx_id: TxHash::decode_from(reader)?,
            authorization: Authorization::decode_from(reader)?,
        })
    }
}

#[cfg(test)]
#[path = "tx_signature_test.rs"]
mod tx_signature_test;
