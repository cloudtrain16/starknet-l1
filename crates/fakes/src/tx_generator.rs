//! Fake signed transactions, and the account records that fund them.

use ledger_core::transaction_kinds;
use ledger_core::{
    AccountDefinition, AccountRecord, Action, ActionBody, Address, AlertLevel, Amount, Definition,
    DefinitionChange, NetworkId, Nonce, SignatureScheme, SignerSet, SigningError, Transaction,
    TransactionVersion, Transfer, Transfers, TxBody, action_max_cost, action_max_gas,
    num_required_signatures, tx_max_cost, tx_max_gas,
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

/// The network every generated action is for (ASCII "FAKE"). No devnet runs on it by default.
pub const FAKE_NETWORK: NetworkId = NetworkId(0x4641_4B45);

/// A signed fake transaction, with the record that funds its sender in every state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeTx {
    pub transaction: Transaction,
    /// The sender's record in a state where the transaction is valid: see [`funded_record`].
    pub sender_record: AccountRecord,
}

/// The record that funds `body` in every state: the nonce is `body`'s, the balance is the most
/// the transaction can cost where every recipient is a new record, and no alert. `None` if that
/// cost overflows a `u128`.
pub fn funded_record(body: &TxBody) -> Option<AccountRecord> {
    Some(AccountRecord {
        balance: tx_max_cost(body, tx_max_gas(body))?,
        nonce: body.nonce,
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    })
}

/// A signed fake action of the account design, with what a state must hold of its sender for
/// the action to be valid there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeAction {
    pub transaction: transaction_kinds::Transaction,
    /// The sender's record in a state where the action is valid: see [`funded_action_record`].
    pub sender_record: AccountRecord,
    /// The sender's definition. The action declares it at nonce 0, where the state holds none
    /// for the sender yet; at a later nonce the state must hold it.
    pub sender_definition: AccountDefinition,
}

/// The record that funds `body`, an action of an account whose definition is `definition`
/// and has no guardian, in every state: the nonce is `body`'s, the balance is the
/// most the action can cost ([`action_max_cost`] at [`action_max_gas`], where every recipient
/// is a new record or the action waits, whichever costs more), and no alert. `None` if that
/// cost overflows a `u128`.
pub fn funded_action_record(
    body: &ActionBody,
    definition: &AccountDefinition,
) -> Option<AccountRecord> {
    let max_gas = action_max_gas(body, num_required_signatures(definition, None));
    Some(AccountRecord {
        balance: action_max_cost(body, max_gas)?,
        nonce: body.nonce,
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    })
}

/// Generates plausible fake accounts of one signature scheme, and transactions signed by them.
///
/// The shape of a generated body: a nonce of 0 to 3, a price of [`MIN_FAKE_PRICE`] (1) to
/// [`MAX_FAKE_PRICE`] (10), a priority of 0 to [`MAX_FAKE_PRIORITY`] (9), zero to three transfers
/// of 1 to 10,000 to random addresses, and, one time in eight, a new definition of
/// 16 to 128 random bytes. All bounds are inclusive.
///
/// The shape of a generated action of the account design ([`Self::action_body`]): for
/// [`FAKE_NETWORK`], not signed with the custodian, with the same nonces, prices and
/// priorities, and the account's declaration exactly at nonce 0. One time in eight it changes
/// the account's transfer delay and owner delay, both to the same 16 to 128 seconds; otherwise
/// it holds zero to three transfers of 1 to 10,000 to random addresses.
#[derive(Clone, Debug)]
pub struct FakeTxGenerator {
    rng: FakeRng,
    scheme: SignatureScheme,
}

impl FakeTxGenerator {
    /// A generator seeded with `seed`, whose accounts sign with SLH-BLAKE2s-128s, the
    /// scheme the devnet runs by default.
    pub fn new(seed: u64) -> Self {
        Self::with_scheme(seed, SignatureScheme::SlhBlake2s128s)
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

    /// A random action of the account design from `account`'s declared account.
    pub fn action_body(&mut self, account: &FakeAccount) -> ActionBody {
        let action = if self.rng.below(8) == 0 {
            let delay_seconds = 16 + self.rng.below(113);
            Action::ChangeDefinition(DefinitionChange {
                transfer_delay_seconds: Some(delay_seconds),
                owner_delay_seconds: Some(delay_seconds),
                ..DefinitionChange::default()
            })
        } else {
            let transfers = (0..self.rng.below(4))
                .map(|_| Transfer {
                    recipient: Address(self.rng.digest()),
                    amount: Amount((1 + self.rng.below(10_000)).into()),
                })
                .collect();
            Action::Transfers(Transfers::new(transfers).expect("at most 3 transfers"))
        };
        let nonce = Nonce(self.rng.below(4));
        ActionBody {
            version: TransactionVersion::V1,
            network: FAKE_NETWORK,
            sender: account.declaration().address(),
            nonce,
            price: Amount(*MIN_FAKE_PRICE + u128::from(self.rng.below(10))),
            priority: Amount(u128::from(self.rng.below(10))),
            signer_set: SignerSet::Owner,
            declaration: (*nonce == 0).then(|| account.declaration().clone()),
            action,
        }
    }

    /// An action of the account design from a fresh account, signed by it, with the record
    /// and the definition a state must hold of its sender.
    pub fn action_transaction(&mut self) -> Result<FakeAction, SigningError> {
        let account = self.account();
        let body = self.action_body(&account);
        let sender_record = funded_action_record(&body, account.definition())
            .expect("fake amounts are far too small to overflow");
        Ok(FakeAction {
            transaction: account.sign_action(body)?,
            sender_record,
            sender_definition: account.definition().clone(),
        })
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
