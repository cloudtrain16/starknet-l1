//! Fake accounts: a signing key of any signature scheme, from a seed that is not secret.

use core::fmt;

use ledger_core::transaction_kinds;
use ledger_core::{
    AccountAuthorization, AccountDeclaration, AccountDefinition, ActionBody, Address, DomainTag,
    LedgerHash, LedgerHasher, Salt, SchemeLengthError, SignatureScheme, SigningError, SigningKey,
    Transaction, TxBody,
};

/// Domain tag of a fake account's salt: the salt is `H(FAKE_SALT_TAG, seed)`.
pub const FAKE_SALT_TAG: DomainTag = DomainTag::new("SNPQ/FAKE-SALT/v0");

/// A signing key and the two accounts it controls: the original design's, under the default definition,
/// at [`Self::address`], and the account design's, at the address of [`Self::declaration`].
/// Its seed comes from fake, non-secret randomness, so the key protects nothing.
pub struct FakeAccount {
    signing_key: SigningKey,
    declaration: AccountDeclaration,
}

impl FakeAccount {
    /// The account whose `scheme` key derives from `seed`, which must be `scheme.seed_bytes()`
    /// long. Its declaration is a single-key definition of that key
    /// ([`AccountDefinition::single_key`]) with the salt `H(FAKE_SALT_TAG, seed)`.
    pub fn from_seed(scheme: SignatureScheme, seed: &[u8]) -> Result<Self, SchemeLengthError> {
        let signing_key = SigningKey::from_seed(scheme, seed)?;
        let declaration = AccountDeclaration {
            definition: AccountDefinition::single_key(signing_key.public_key().key_hash()),
            salt: Salt(LedgerHasher::hash(FAKE_SALT_TAG, seed).0),
        };
        Ok(Self {
            signing_key,
            declaration,
        })
    }

    /// The account's signature scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.signing_key.scheme()
    }

    /// The account's address under the default definition: H(`ADDRESS_TAG`, scheme tag ||
    /// public key). The account of the account design is at another address, its
    /// declaration's ([`AccountDeclaration::address`]).
    pub fn address(&self) -> Address {
        self.signing_key.address()
    }

    /// The declaration of the account design's account: what its first action carries, and
    /// what its address is the hash of.
    pub fn declaration(&self) -> &AccountDeclaration {
        &self.declaration
    }

    /// The definition the account declares: this account's key signs alone, with no delay and
    /// no guardians.
    pub fn definition(&self) -> &AccountDefinition {
        &self.declaration.definition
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

    /// `body` as a transaction of the account design with this account's authorization as
    /// the owner's, and no custody authorization. Like [`Self::sign`], it signs whatever body
    /// it is given, even one whose sender is another account or one that says it is signed
    /// with the custodian, so tests can build mismatched transactions.
    pub fn sign_action(
        &self,
        body: ActionBody,
    ) -> Result<transaction_kinds::Transaction, SigningError> {
        let owner = self.signing_key.authorize_tx(&body.action_hash())?;
        Ok(transaction_kinds::Transaction::Action {
            body: Box::new(body),
            authorization: AccountAuthorization {
                owner,
                custody: None,
            },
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
