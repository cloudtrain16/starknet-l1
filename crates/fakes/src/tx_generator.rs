//! Fake signed transactions, and the account records that fund them.

use ledger_core::{
    AccountRecord, Address, AlertLevel, Amount, Definition, Nonce, SignatureScheme, SigningError,
    Transaction, Transfer, Transfers, TxBody, tx_max_cost, tx_max_gas,
};

use crate::fake_account::FakeAccount;
use crate::rng::FakeRng;

/// The lowest `price` per unit of gas [`FakeTxGenerator`] generates. A block whose base price
/// is at most this can include every generated body.
pub const MIN_FAKE_PRICE: Amount = Amount(1);
/// The highest `price` per unit of gas [`FakeTxGenerator`] generates.
pub const MAX_FAKE_PRICE: Amount = Amount(10);
/// The highest `priority` per unit of gas [`FakeTxGenerator`] generates; the lowest is zero.
pub const MAX_FAKE_PRIORITY: Amount = Amount(9);

/// A signed fake transaction, with the record that funds its sender in every state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeTx {
    pub transaction: Transaction,
    /// The sender's record in a state where the transaction is valid: see [`funded_record`].
    pub sender_record: AccountRecord,
}

/// The record that funds `body` in every state: the nonce is `body`'s, the balance is the most
/// the transaction can cost where every recipient is a new record, and no alert. `None` if that cost overflows a `u128`.
pub fn funded_record(body: &TxBody) -> Option<AccountRecord> {
    Some(AccountRecord {
        balance: tx_max_cost(body, tx_max_gas(body))?,
        nonce: body.nonce,
        alert_level: AlertLevel::None,
    })
}

/// Generates plausible fake accounts of one signature scheme, and transactions signed by them.
///
/// The shape of a generated body: a nonce of 0 to 3, a price of [`MIN_FAKE_PRICE`] (1) to
/// [`MAX_FAKE_PRICE`] (10), a priority of 0 to [`MAX_FAKE_PRIORITY`] (9), zero to three transfers of 1 to 10,000 to random addresses, and, one time in eight, a new definition of
/// 16 to 128 random bytes. All bounds are inclusive.
#[derive(Clone, Debug)]
pub struct FakeTxGenerator {
    rng: FakeRng,
    scheme: SignatureScheme,
}

impl FakeTxGenerator {
    /// A generator seeded with `seed`, whose accounts sign with ML-DSA-44.
    pub fn new(seed: u64) -> Self {
        Self::with_scheme(seed, SignatureScheme::MlDsa44)
    }

    /// A generator like [`Self::new`] whose accounts sign with `scheme`.
    pub fn with_scheme(seed: u64, scheme: SignatureScheme) -> Self {
        Self {
            rng: FakeRng::from_seed(seed),
            scheme,
        }
    }

    /// The scheme the generated accounts sign with.
    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// A fresh account of this generator's scheme, its key seeded from this generator's stream.
    pub fn account(&mut self) -> FakeAccount {
        let seed = self.rng.bytes(self.scheme.seed_bytes());
        FakeAccount::from_seed(self.scheme, &seed).expect("the stream gives the seed's length")
    }

    /// A random body from `sender`.
    pub fn body(&mut self, sender: Address) -> TxBody {
        let transfers = (0..self.rng.below(4))
            .map(|_| Transfer {
                recipient: Address(self.rng.digest()),
                amount: Amount((1 + self.rng.below(10_000)).into()),
            })
            .collect();
        let definition = (self.rng.below(8) == 0).then(|| {
            let len = usize::try_from(16 + self.rng.below(113)).expect("below 129");
            Definition::new(self.rng.bytes(len)).expect("16 to 128 bytes")
        });
        TxBody {
            sender,
            nonce: Nonce(self.rng.below(4)),
            price: Amount(*MIN_FAKE_PRICE + u128::from(self.rng.below(10))),
            priority: Amount(u128::from(self.rng.below(10))),
            transfers: Transfers::new(transfers).expect("at most 3 transfers"),
            definition,
        }
    }

    /// A transaction from a fresh account, signed by it, with the record that funds it.
    pub fn transaction(&mut self) -> Result<FakeTx, SigningError> {
        let account = self.account();
        let body = self.body(account.address());
        let sender_record =
            funded_record(&body).expect("fake amounts are far too small to overflow");
        Ok(FakeTx {
            transaction: account.sign(body)?,
            sender_record,
        })
    }
}

#[cfg(test)]
#[path = "tx_generator_test.rs"]
mod tx_generator_test;
