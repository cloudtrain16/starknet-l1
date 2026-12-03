//! Fabricated payments for a development network's wallet: small amounts between the accounts
//! the devnet's genesis funds ([`crate::chain_params`]). They exercise relay, signature
//! verification, the pool, templates and the executor. The `MAX_FAKE_*` bounds shape the
//! fabricated payments; they are not protocol values.

use std::sync::Arc;
use std::time::Duration;

use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::transaction::{Amount, Nonce, Transfer, Transfers, TxBody, tx_min_gas};
use starknet_pq_wallet::wallet::Payment;

use crate::chain_params::{BASE_PRICE, FundedAccounts};

/// Amounts are drawn from `1..=MAX_FAKE_AMOUNT`.
pub const MAX_FAKE_AMOUNT: u64 = 100;
/// Priorities per unit of gas are drawn from `1..=MAX_FAKE_PRIORITY`.
pub const MAX_FAKE_PRIORITY: u64 = 20;
/// The highest base price a fabricated payment can be included at with its whole priority
/// paid: twice the devnet's constant one. Its `price` is this plus its priority.
pub const FAKE_MAX_BASE_PRICE: u128 = 2 * BASE_PRICE as u128;
/// The least time between two payments of a wallet: 6000 a minute.
pub const MIN_PAYMENT_INTERVAL: Duration = Duration::from_millis(10);

/// The gas of every fabricated payment: one transfer, to an account the genesis funds and so
/// creating no record, and no new definition. It is computed on a stand-in body whose sender
/// and recipient are the zero address, with [`tx_min_gas`], which charges no record creation
/// whatever the recipient. The body's encoding is fixed-width, so the sender, the recipient,
/// the nonce, the amount and the priority do not change it.
pub fn fake_payment_gas() -> u64 {
    let body = TxBody {
        sender: Address::default(),
        nonce: Nonce(0),
        price: Amount(FAKE_MAX_BASE_PRICE + 1),
        priority: Amount(1),
        transfers: Transfers::new(vec![Transfer {
            recipient: Address::default(),
            amount: Amount(1),
        }])
        .expect("one transfer is within the limit"),
        definition: None,
    };
    tx_min_gas(&body)
}

/// A deterministic source of fabricated payments: the payment of an account at a nonce is a
/// function of the seed, the account and the nonce.
pub struct FakePayments {
    accounts: Arc<FundedAccounts>,
    /// The first accounts of `accounts`, which pay each other; the rest are never paid.
    num_paying_accounts: usize,
    seed: u64,
}

impl FakePayments {
    /// Payments between the first `num_paying_accounts` of `accounts`; `seed` picks the
    /// amounts, priorities and recipients.
    ///
    /// # Panics
    ///
    /// If `num_paying_accounts` is below 2 or above the number of accounts: a payment needs
    /// another funded account to go to.
    pub fn new(accounts: Arc<FundedAccounts>, num_paying_accounts: usize, seed: u64) -> Self {
        assert!(
            (2..=accounts.len()).contains(&num_paying_accounts),
            "{num_paying_accounts} paying accounts of {} funded",
            accounts.len()
        );
        Self {
            accounts,
            num_paying_accounts,
            seed,
        }
    }

    /// The payment of paying account `account` at `nonce`: one transfer to another paying
    /// account.
    pub fn payment(&self, account: usize, nonce: u64) -> Payment {
        let num_accounts = self.num_paying_accounts as u64;
        let mut generator = SplitMix64(
            self.seed
                ^ (account as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ nonce.wrapping_mul(0xBF58_476D_1CE4_E5B9),
        );
        let recipient = (account as u64 + generator.in_range(1, num_accounts - 1)) % num_accounts;
        let recipient = usize::try_from(recipient).expect("below the account count");
        let priority = u128::from(generator.in_range(1, MAX_FAKE_PRIORITY));
        Payment {
            transfers: Transfers::new(vec![Transfer {
                recipient: self.accounts.address(recipient),
                amount: Amount(u128::from(generator.in_range(1, MAX_FAKE_AMOUNT))),
            }])
            .expect("one transfer is within the limit"),
            price: Amount(FAKE_MAX_BASE_PRICE + priority),
            priority: Amount(priority),
        }
    }
}

/// SplitMix64, the generator of Steele, Lea and Flood (2014); its output is uniform enough
/// for fabricated amounts and priorities.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// A value in `min..=max`, with a slight bias towards low values that does not matter
    /// here.
    const fn in_range(&mut self, min: u64, max: u64) -> u64 {
        min + self.next_u64() % (max - min + 1)
    }
}

#[cfg(test)]
#[path = "fake_payments_test.rs"]
mod fake_payments_test;
