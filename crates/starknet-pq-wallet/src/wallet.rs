//! The wallet's accounts and the transactions it sent, without I/O.
//!
//! The caller feeds it what the node's state says about each account ([`Wallet::observe`]) and
//! asks it to pay ([`Wallet::pay`]) and which transactions to announce again
//! ([`Wallet::due_rebroadcasts`]). Time is passed in as seconds, so it is deterministic.

use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ledger_core::{
    AccountDeclaration, AccountRecord, Address, Amount, KeyHash, Nonce, SigningError, SigningKey,
    Transaction, Transfers, TxBody, tx_max_cost, tx_max_gas,
};
use starknet_pq_metrics::histogram::Histogram;

/// The buckets of [`WalletTimings::inclusion`], in milliseconds: 1 second to 10 minutes.
pub const INCLUSION_BOUNDS_MS: &[u64] = &[
    1_000, 2_000, 5_000, 10_000, 15_000, 20_000, 30_000, 45_000, 60_000, 90_000, 120_000, 180_000,
    300_000, 600_000,
];
/// The buckets of [`WalletTimings::signing`], in milliseconds: 1 millisecond to 10 seconds.
pub const SIGNING_BOUNDS_MS: &[u64] = &[
    1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000,
];

/// How long the wallet's transactions took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletTimings {
    /// From sending a transaction to first observing it included, to the second and no finer
    /// than the wallet observes its accounts. A transaction a reorg takes out of the chain
    /// and a later block includes again is not counted twice.
    pub inclusion: Histogram,
    /// Signing a transaction, as the caller measured it ([`Wallet::record_signing`]).
    pub signing: Histogram,
}

/// What a payment says besides who pays it and at which nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub transfers: Transfers,
    /// The most the transaction pays per unit of gas, base price and priority fee together.
    pub price: Amount,
    /// The most of `price` that goes to the block's producer.
    pub priority: Amount,
}

/// Why the wallet did not send a payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayError {
    /// The account's transaction at its current nonce is not included yet: an account has a
    /// single live transaction.
    Busy,
    /// The balance does not cover the most the transaction can cost.
    BalanceNotCovered,
    /// The scheme's signing failed.
    Signing,
}

impl fmt::Display for PayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => write!(
                formatter,
                "the account's last transaction is not included yet"
            ),
            Self::BalanceNotCovered => write!(formatter, "the balance does not cover the payment"),
            Self::Signing => write!(formatter, "signing failed"),
        }
    }
}

impl std::error::Error for PayError {}

impl From<SigningError> for PayError {
    fn from(_: SigningError) -> Self {
        Self::Signing
    }
}

/// The wallet's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletConfig {
    /// A transaction not included this long after it was last announced is announced again.
    pub rebroadcast_after_secs: u64,
    /// Sent transactions are remembered this many nonces back, so that a reorg that takes one
    /// out of the chain finds it again instead of a new one being signed for the same nonce.
    pub keep_nonces: u64,
}

/// A transaction the wallet sent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sent {
    transaction: Transaction,
    /// When it was sent, in seconds.
    first_sent: u64,
    /// When it was last announced, in seconds.
    last_broadcast: u64,
    /// Whether the account's nonce is past it: some block includes it.
    confirmed: bool,
    /// Whether its time to inclusion is in the wallet's timings.
    inclusion_timed: bool,
}

/// Why a key and a declaration do not make an account the wallet can pay from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletAccountError {
    /// The declaration's definition does not list the hash of the key, `key_hash`.
    KeyNotInDefinition { key_hash: KeyHash },
    /// The definition asks for `threshold` signatures, and the wallet signs with one key.
    ThresholdAboveOne { threshold: u8 },
}

impl fmt::Display for WalletAccountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyNotInDefinition { key_hash } => write!(
                formatter,
                "the declared definition does not list the key, whose hash is {key_hash}"
            ),
            Self::ThresholdAboveOne { threshold } => write!(
                formatter,
                "the declared definition asks for {threshold} signatures, and the wallet signs \
                 with one key"
            ),
        }
    }
}

impl std::error::Error for WalletAccountError {}

/// An account the wallet pays from: a signing key, and the declaration of the account of the
/// account design that the key signs for alone.
pub struct WalletAccount {
    key: Arc<SigningKey>,
    declaration: AccountDeclaration,
}

impl WalletAccount {
    /// The account that `declaration` declares, signed for by `key`.
    ///
    /// # Errors
    ///
    /// The declaration's definition does not list the key's hash, or asks for more than one
    /// signature: the wallet signs with this key alone.
    pub fn new(
        key: impl Into<Arc<SigningKey>>,
        declaration: AccountDeclaration,
    ) -> Result<Self, WalletAccountError> {
        let key = key.into();
        let key_hash = key.public_key().key_hash();
        if !declaration.definition.key_hashes().contains(&key_hash) {
            return Err(WalletAccountError::KeyNotInDefinition { key_hash });
        }
        let threshold = declaration.definition.threshold();
        if threshold != 1 {
            return Err(WalletAccountError::ThresholdAboveOne { threshold });
        }
        Ok(Self { key, declaration })
    }

    /// The account's signing key.
    pub fn key(&self) -> &SigningKey {
        &self.key
    }

    /// The declaration of the account: what its first action carries, and what its address
    /// under the account design is the hash of.
    pub fn declaration(&self) -> &AccountDeclaration {
        &self.declaration
    }
}

/// One account: its key and declaration, what the node's state says about it, and what was
/// sent from it.
struct Account {
    account: WalletAccount,
    /// The address the account pays from: its key's under the default definition, until the
    /// node runs the account design.
    address: Address,
    record: AccountRecord,
    sent: BTreeMap<u64, Sent>,
}

/// A payment the wallet agreed to send, before its signature. Signing takes long under the
/// hash-based schemes, so it is done on this value, away from the wallet.
pub struct UnsignedPayment {
    body: TxBody,
    key: Arc<SigningKey>,
}

/// A signed payment, with the nonce of its account that it was signed at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPayment {
    pub transaction: Transaction,
    pub nonce: Nonce,
}

impl UnsignedPayment {
    /// Signs the payment with its account's key.
    ///
    /// # Errors
    ///
    /// The scheme's signing failed.
    pub fn sign(self) -> Result<SignedPayment, PayError> {
        let authorization = self.key.authorize_tx(&self.body.tx_hash())?;
        let nonce = self.body.nonce;
        Ok(SignedPayment {
            transaction: Transaction {
                body: self.body,
                authorization,
            },
            nonce,
        })
    }
}

/// The wallet's figures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalletStats {
    pub num_accounts: usize,
    /// The sum of the accounts' balances at the node's tip.
    pub balance: u128,
    /// Transactions signed and sent.
    pub sent: u64,
    /// Sent transactions the chain includes now.
    pub confirmed: u64,
    /// Sent transactions waiting for a block.
    pub pending: u64,
    /// Announcements repeated because a transaction was not included in time.
    pub rebroadcasts: u64,
    /// Times a reorg took a confirmed transaction out of the chain.
    pub reverted: u64,
}

impl fmt::Display for WalletStats {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "accounts={} balance={} sent={} confirmed={} pending={} rebroadcasts={} reverted={}",
            self.num_accounts,
            self.balance,
            self.sent,
            self.confirmed,
            self.pending,
            self.rebroadcasts,
            self.reverted,
        )
    }
}

/// Accounts with their keys, and the transactions sent from them.
pub struct Wallet {
    config: WalletConfig,
    accounts: Vec<Account>,
    sent: u64,
    confirmed: u64,
    rebroadcasts: u64,
    reverted: u64,
    timings: WalletTimings,
}

impl Wallet {
    /// A wallet over `accounts`, numbered in that order. Every account starts with the record
    /// of an address the state does not know; [`Self::observe`] sets the real one.
    pub fn new(accounts: impl IntoIterator<Item = WalletAccount>, config: WalletConfig) -> Self {
        let accounts = accounts
            .into_iter()
            .map(|account| Account {
                address: account.key.address(),
                account,
                record: AccountRecord::default(),
                sent: BTreeMap::new(),
            })
            .collect();
        Self {
            config,
            accounts,
            sent: 0,
            confirmed: 0,
            rebroadcasts: 0,
            reverted: 0,
            timings: WalletTimings {
                inclusion: Histogram::new(INCLUSION_BOUNDS_MS),
                signing: Histogram::new(SIGNING_BOUNDS_MS),
            },
        }
    }

    pub fn num_accounts(&self) -> usize {
        self.accounts.len()
    }

    /// The address of account `account`.
    pub fn address(&self, account: usize) -> Address {
        self.accounts[account].address
    }

    /// What the node's state said about account `account` when last observed.
    pub fn record(&self, account: usize) -> &AccountRecord {
        &self.accounts[account].record
    }

    /// Whether the account has no transaction waiting at its current nonce, so that it can pay.
    pub fn is_idle(&self, account: usize) -> bool {
        let account = &self.accounts[account];
        !account.sent.contains_key(&*account.record.nonce)
    }

    /// Takes in the account's record at the node's tip, read at `now` in seconds. A nonce past
    /// a sent transaction confirms it; a nonce back at or before one that was confirmed means
    /// a reorg took it out of the chain, and it is pending again.
    pub fn observe(&mut self, account: usize, record: AccountRecord, now: u64) {
        let keep_nonces = self.config.keep_nonces;
        let state_nonce = *record.nonce;
        let entry = &mut self.accounts[account];
        for (nonce, sent) in &mut entry.sent {
            let included = *nonce < state_nonce;
            if included && !sent.confirmed {
                sent.confirmed = true;
                self.confirmed += 1;
                if !sent.inclusion_timed {
                    sent.inclusion_timed = true;
                    let inclusion_secs = now.saturating_sub(sent.first_sent);
                    self.timings
                        .inclusion
                        .observe_ms(inclusion_secs.saturating_mul(1_000));
                }
            } else if !included && sent.confirmed {
                sent.confirmed = false;
                self.confirmed -= 1;
                self.reverted += 1;
            }
        }
        entry
            .sent
            .retain(|nonce, _| nonce.saturating_add(keep_nonces) >= state_nonce);
        entry.record = record;
    }

    /// Signs a payment from account `account` at its current nonce and records it as sent at
    /// `now`: [`Self::prepare`], [`UnsignedPayment::sign`] and [`Self::record_sent`] in one
    /// call. The caller hands the transaction to the node.
    ///
    /// # Errors
    ///
    /// The account is not idle, its balance does not cover the payment, or signing failed.
    pub fn pay(
        &mut self,
        account: usize,
        payment: Payment,
        now: u64,
    ) -> Result<Transaction, PayError> {
        let signed = self.prepare(account, payment)?.sign()?;
        let transaction = signed.transaction.clone();
        self.record_sent(account, signed, now);
        Ok(transaction)
    }

    /// The payment from account `account` at its current nonce, to be signed. Nothing is
    /// recorded until [`Self::record_sent`].
    ///
    /// # Errors
    ///
    /// The account is not idle, or its balance does not cover the payment.
    pub fn prepare(&self, account: usize, payment: Payment) -> Result<UnsignedPayment, PayError> {
        if !self.is_idle(account) {
            return Err(PayError::Busy);
        }
        let entry = &self.accounts[account];
        let body = TxBody {
            sender: entry.address,
            nonce: entry.record.nonce,
            price: payment.price,
            priority: payment.priority,
            transfers: payment.transfers,
            definition: None,
        };
        // The wallet does not know which recipients have a record: it budgets for all of
        // them being new, which is the most the gas can be.
        match tx_max_cost(&body, tx_max_gas(&body)) {
            Some(max_cost) if max_cost <= entry.record.balance => {}
            _ => return Err(PayError::BalanceNotCovered),
        }
        Ok(UnsignedPayment {
            body,
            key: Arc::clone(&entry.account.key),
        })
    }

    /// Records `signed`, signed from a [`Self::prepare`] of `account`, as sent at `now`.
    pub fn record_sent(&mut self, account: usize, signed: SignedPayment, now: u64) {
        let nonce = *signed.nonce;
        let sent = Sent {
            transaction: signed.transaction,
            first_sent: now,
            last_broadcast: now,
            confirmed: false,
            inclusion_timed: false,
        };
        if self.accounts[account].sent.insert(nonce, sent).is_none() {
            self.sent += 1;
        }
    }

    /// Forgets the transaction sent from `account` at `nonce`: the node did not take it.
    pub fn forget(&mut self, account: usize, nonce: Nonce) {
        if self.accounts[account].sent.remove(&*nonce).is_some() {
            self.sent -= 1;
        }
    }

    /// The transactions to announce again at `now`, each with the number of its account: for
    /// each account, the one sent at its current nonce, if it was last announced at least
    /// `rebroadcast_after_secs` ago. They are marked as announced at `now`.
    pub fn due_rebroadcasts(&mut self, now: u64) -> Vec<(usize, Transaction)> {
        let after = self.config.rebroadcast_after_secs;
        let mut due = Vec::new();
        for (index, account) in self.accounts.iter_mut().enumerate() {
            let Some(sent) = account.sent.get_mut(&*account.record.nonce) else {
                continue;
            };
            if sent.last_broadcast.saturating_add(after) <= now {
                sent.last_broadcast = now;
                due.push((index, sent.transaction.clone()));
            }
        }
        self.rebroadcasts += due.len() as u64;
        due
    }

    /// Makes every pending transaction due for [`Self::due_rebroadcasts`] now: for when a peer
    /// connected that has not heard of them.
    pub fn announce_pending_again(&mut self) {
        for account in &mut self.accounts {
            if let Some(sent) = account.sent.get_mut(&*account.record.nonce) {
                sent.last_broadcast = 0;
            }
        }
    }

    /// Takes in how long signing a transaction took, to the millisecond.
    pub fn record_signing(&mut self, elapsed: Duration) {
        self.timings
            .signing
            .observe_ms(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    }

    /// How long the wallet's transactions took so far.
    pub const fn timings(&self) -> &WalletTimings {
        &self.timings
    }

    pub fn stats(&self) -> WalletStats {
        WalletStats {
            num_accounts: self.accounts.len(),
            balance: self.accounts.iter().fold(0u128, |sum, account| {
                sum.saturating_add(*account.record.balance)
            }),
            sent: self.sent,
            confirmed: self.confirmed,
            pending: self
                .accounts
                .iter()
                .filter(|account| account.sent.contains_key(&*account.record.nonce))
                .count() as u64,
            rebroadcasts: self.rebroadcasts,
            reverted: self.reverted,
        }
    }
}

#[cfg(test)]
#[path = "wallet_test.rs"]
mod tests;
