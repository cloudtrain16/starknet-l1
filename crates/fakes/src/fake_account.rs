//! Fake accounts: an ML-DSA signing key from a seed that is not secret.

use core::fmt;

use ledger_core::{Address, SEED_BYTES, SigningError, SigningKey, Transaction, TxBody};

/// An account under the default definition, with its signing key. Its seed comes from fake,
/// non-secret randomness, so the key protects nothing.
pub struct FakeAccount {
    signing_key: SigningKey,
}

impl FakeAccount {
    /// The account whose key ML-DSA derives from `seed`.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        Self {
            signing_key: SigningKey::from_seed(seed),
        }
    }

    /// The account's address: the hash of its public key.
    pub fn address(&self) -> Address {
        self.signing_key.address()
    }

    /// The account's signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// `body` with this account's authorization. It signs whatever body it is given, even one
    /// whose sender is another account, so tests can build mismatched transactions.
    pub fn sign(&self, body: TxBody) -> Result<Transaction, SigningError> {
        let authorization = self.signing_key.authorize_tx(&body.tx_hash())?;
        Ok(Transaction {
            body,
            authorization,
        })
    }
}

/// `FakeAccount(address=<hex>)`.
impl fmt::Debug for FakeAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "FakeAccount(address={})", self.address())
    }
}

#[cfg(test)]
#[path = "fake_account_test.rs"]
mod fake_account_test;
