//! Fake accounts: a signing key of any signature scheme, from a seed that is not secret.

use core::fmt;

use ledger_core::{
    Address, SchemeLengthError, SignatureScheme, SigningError, SigningKey, Transaction, TxBody,
};

/// An account under the default definition, with its signing key. Its seed comes from fake,
/// non-secret randomness, so the key protects nothing.
pub struct FakeAccount {
    signing_key: SigningKey,
}

impl FakeAccount {
    /// The account whose `scheme` key derives from `seed`, which must be `scheme.seed_bytes()`
    /// long.
    pub fn from_seed(scheme: SignatureScheme, seed: &[u8]) -> Result<Self, SchemeLengthError> {
        Ok(Self {
            signing_key: SigningKey::from_seed(scheme, seed)?,
        })
    }

    /// The account's signature scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.signing_key.scheme()
    }

    /// The account's address: H(`ADDRESS_TAG`, scheme tag || public key).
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

/// `FakeAccount(<scheme>, address=<hex>)`.
impl fmt::Debug for FakeAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "FakeAccount({}, address={})",
            self.scheme(),
            self.address()
        )
    }
}

#[cfg(test)]
#[path = "fake_account_test.rs"]
mod fake_account_test;
