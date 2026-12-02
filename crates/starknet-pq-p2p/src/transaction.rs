//! Transactions as the peer protocol relays them: the ledger crate's transaction, a body with
//! the sender's signature on it (design §2.0), in the ledger crate's own encoding.
//!
//! A transaction's ID is the hash of its body alone, so a block commits to which transactions
//! it holds, not to which signature bytes were relayed.

pub use ledger_core::{
    Amount, MAX_TRANSACTION_BYTES, MAX_TX_BODY_BYTES, Nonce, SignatureScheme, Transaction,
    TransactionBody, Transfer, Transfers, TxBody, num_created_records, tx_debit, tx_gas,
    tx_max_cost, tx_max_gas, tx_min_gas,
};

use crate::hash::{AuthorizationDigest, DomainTag, ledger_hash};
use ledger_core::Encode;

/// Domain tag of the digest that keys invalid-signature verdicts.
pub const AUTHORIZATION_DIGEST_TAG: DomainTag = DomainTag::new("SNPQ/AUTHORIZATION-BYTES/v0");

/// `H` over the transaction's authorization bytes: with the transaction hash, the key of an
/// invalid verdict (design §5.2), so that only the exact combination that failed is blocked.
pub fn authorization_digest(transaction: &Transaction) -> AuthorizationDigest {
    let bytes = transaction.authorization.encode();
    AuthorizationDigest(ledger_hash(AUTHORIZATION_DIGEST_TAG, &[&bytes]))
}

/// Encoded size, in bytes: what the pool's byte limit counts.
pub fn size_bytes(transaction: &Transaction) -> usize {
    transaction.body.encoded_len() + transaction.authorization.encode().len()
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Builders for signed transactions in tests across the crate. Test accounts use ML-DSA,
    //! the fastest scheme to sign with.

    use ledger_core::SigningKey;

    use super::*;
    use crate::hash::Address;

    pub const TEST_SCHEME: SignatureScheme = SignatureScheme::MlDsa44;
    /// The highest base price at which a test transaction pays its whole priority: its price
    /// is this plus its priority. The test rules hold the base price at 1.
    pub const MAX_BASE_PRICE: u128 = 3;

    /// The signing key of test account `seed`.
    pub fn signing_key(seed: u8) -> SigningKey {
        SigningKey::ml_dsa_44(&[seed; 32])
    }

    /// The address of test account `seed`.
    pub fn address(seed: u8) -> Address {
        signing_key(seed).address()
    }

    /// A body of account `from` paying `amount` to account `to`, with a `priority` per unit of
    /// gas and a price that leaves room for all of it at any base price up to
    /// [`MAX_BASE_PRICE`].
    pub fn body(from: u8, nonce: u64, priority: u128, to: u8, amount: u128) -> TxBody {
        TxBody {
            sender: address(from),
            nonce: Nonce(nonce),
            price: Amount(MAX_BASE_PRICE + priority),
            priority: Amount(priority),
            transfers: Transfers::new(vec![Transfer {
                recipient: address(to),
                amount: Amount(amount),
            }])
            .unwrap(),
            definition: None,
        }
    }

    /// `body` signed by test account `signer`.
    pub fn signed_by(signer: u8, body: TxBody) -> Transaction {
        let authorization = signing_key(signer).authorize_tx(&body.tx_hash()).unwrap();
        Transaction {
            body,
            authorization,
        }
    }

    /// A transaction of account `from` paying `amount` to account `to`, signed by `from`.
    pub fn transaction(from: u8, nonce: u64, priority: u128, to: u8, amount: u128) -> Transaction {
        signed_by(from, body(from, nonce, priority, to, amount))
    }

    /// `body` under a signature of its sender's that is on another transaction: the key is
    /// the sender's, the signature does not verify.
    pub fn forged(from: u8, body: TxBody) -> Transaction {
        let other = TxBody {
            nonce: Nonce(*body.nonce + 1_000),
            ..body.clone()
        };
        let authorization = signing_key(from).authorize_tx(&other.tx_hash()).unwrap();
        Transaction {
            body,
            authorization,
        }
    }

    /// The gas of a test transaction, one transfer and no definition, where the recipient has
    /// a record already.
    pub fn one_transfer_gas() -> u64 {
        tx_gas(&body(1, 0, 0, 2, 1), 0)
    }

    /// The gas of a test transaction whose transfer creates the recipient's record.
    pub fn one_transfer_gas_creating() -> u64 {
        tx_gas(&body(1, 0, 0, 2, 1), 1)
    }
}

#[cfg(test)]
#[path = "transaction_test.rs"]
mod tests;
