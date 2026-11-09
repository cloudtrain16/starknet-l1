//! Fake signed transactions, and the account records that fund them.

use ledger_core::{
    AccountRecord, Address, Amount, Definition, Nonce, SignatureScheme, SigningError, Transaction,
    Transfer, Transfers, TxBody, required_balance,
};

use crate::fake_account::FakeAccount;
use crate::rng::FakeRng;

/// The lowest aggregator fee [`FakeTxGenerator`] generates, in base units. An aggregator whose
/// price per transaction is at most this accepts the aggregator fee of every generated body.
pub const MIN_FAKE_FEE_AGG: Amount = Amount(100);
/// The lowest price per unit of gas [`FakeTxGenerator`] generates. An aggregator that expects a
/// base price of at most this accepts the price of every generated body.
pub const MIN_FAKE_PRICE: Amount = Amount(1);
/// The highest price per unit of gas [`FakeTxGenerator`] generates.
pub const MAX_FAKE_PRICE: Amount = Amount(10);

/// A signed fake transaction, with the record that funds its sender exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeTx {
    pub transaction: Transaction,
    /// The sender's record at an anchor where the transaction is valid: see [`funded_record`].
    pub sender_record: AccountRecord,
}

/// The record that funds `body` exactly: the nonce is `body`'s, the balance is the required
/// balance, and the definition is the default. `None` if the required balance overflows a `u128`.
pub fn funded_record(body: &TxBody) -> Option<AccountRecord> {
    Some(AccountRecord {
        balance: required_balance(body)?,
        nonce: body.nonce,
        definition: None,
    })
}

/// Generates plausible fake accounts of one signature scheme, and signed transactions bound to one
/// aggregator. It makes no proofs.
///
/// The shape of a generated body: a nonce of 0 to 3, an aggregator fee of [`MIN_FAKE_FEE_AGG`]
/// (100) to 999 base units, a price of [`MIN_FAKE_PRICE`] (1) to [`MAX_FAKE_PRICE`] (10), zero to
/// three transfers of 1 to 10,000 to random addresses, and, one time in eight, a new definition of
/// 16 to 128 random bytes. All bounds are inclusive.
#[derive(Clone, Debug)]
pub struct FakeTxGenerator {
    rng: FakeRng,
    aggregator: Address,
    scheme: SignatureScheme,
}

impl FakeTxGenerator {
    /// A generator for transactions bound to `aggregator`, seeded with `seed`, whose accounts sign
    /// with ML-DSA-44.
    pub fn new(seed: u64, aggregator: Address) -> Self {
        Self::with_scheme(seed, aggregator, SignatureScheme::MlDsa44)
    }

    /// A generator like [`Self::new`] whose accounts sign with `scheme`.
    pub fn with_scheme(seed: u64, aggregator: Address, scheme: SignatureScheme) -> Self {
        Self {
            rng: FakeRng::from_seed(seed),
            aggregator,
            scheme,
        }
    }

    /// The scheme the generated accounts sign with.
    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The aggregator [`Self::body`] and [`Self::transaction`] bind to.
    pub fn aggregator(&self) -> Address {
        self.aggregator
    }

    /// A fresh account of this generator's scheme, its key seeded from this generator's stream.
    pub fn account(&mut self) -> FakeAccount {
        let seed = self.rng.bytes(self.scheme.seed_bytes());
        FakeAccount::from_seed(self.scheme, &seed).expect("the stream gives the seed's length")
    }

    /// A random body from `sender`, bound to this generator's aggregator.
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
            aggregator: self.aggregator,
            fee_agg: Amount(*MIN_FAKE_FEE_AGG + u128::from(self.rng.below(900))),
            price: Amount(*MIN_FAKE_PRICE + u128::from(self.rng.below(10))),
            transfers: Transfers::new(transfers).expect("at most 3 transfers"),
            definition,
        }
    }

    /// A transaction from a fresh account, signed by it and bound to this generator's
    /// aggregator, with the record that funds it exactly.
    pub fn transaction(&mut self) -> Result<FakeTx, SigningError> {
        self.transaction_for(self.aggregator)
    }

    /// Like [`Self::transaction`], but bound to `aggregator`.
    pub fn transaction_for(&mut self, aggregator: Address) -> Result<FakeTx, SigningError> {
        let account = self.account();
        let body = TxBody {
            aggregator,
            ..self.body(account.address())
        };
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
