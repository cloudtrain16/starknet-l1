//! The task that drives a [`Wallet`] against a running node: it reads the accounts from the
//! node's state, sends payments at a steady rate, and announces again what is not included.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starknet_pq_net::service::NodeHandle;
use starknet_pq_p2p::node::{Placement, SubmitOutcome};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::wallet::{PayError, Payment, Wallet, WalletStats};

/// What the wallet pays next from an account: called with the account's number and the nonce
/// the payment will carry.
pub trait PaymentSource: Send + 'static {
    fn next_payment(&mut self, account: usize, nonce: u64) -> Payment;
}

impl<F: FnMut(usize, u64) -> Payment + Send + 'static> PaymentSource for F {
    fn next_payment(&mut self, account: usize, nonce: u64) -> Payment {
        self(account, nonce)
    }
}

/// A wallet shared between its loop and whoever reads its figures.
pub type SharedWallet = Arc<Mutex<Wallet>>;

/// The figures of `wallet` now.
pub fn stats(wallet: &SharedWallet) -> WalletStats {
    wallet
        .lock()
        .expect("the wallet lock is never poisoned")
        .stats()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Runs `wallet` against the node behind `handle` until the node stops: every `interval`, it
/// reads the accounts from the node's state, announces again the transactions that are due,
/// and sends one payment from the next account that has no transaction waiting.
///
/// With no peer there is nobody to send to, so it sends nothing new; when the number of peers
/// grows, it announces every pending transaction again, since the new peer has not heard of
/// them.
pub fn spawn(
    handle: NodeHandle,
    wallet: SharedWallet,
    mut payments: impl PaymentSource,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        info!(
            target: "wallet",
            accounts = lock(&wallet).num_accounts(),
            interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            "wallet started"
        );
        let mut ticker = tokio::time::interval(interval);
        let mut next_account = 0usize;
        let mut num_peers = 0usize;
        loop {
            ticker.tick().await;
            if refresh(&handle, &wallet).await.is_err() {
                break;
            }
            let Ok(num_peers_now) = handle.num_peers().await else {
                break;
            };
            let more_peers = num_peers_now > num_peers;
            if num_peers_now == 0 && num_peers > 0 {
                warn!(target: "wallet", "no peer: payments paused");
            } else if num_peers_now > 0 && num_peers == 0 {
                info!(target: "wallet", peers = num_peers_now, "connected: payments running");
            }
            num_peers = num_peers_now;
            if num_peers == 0 {
                continue;
            }
            if more_peers {
                lock(&wallet).announce_pending_again();
            }
            let now = now_secs();
            let due = lock(&wallet).due_rebroadcasts(now);
            for transaction in due {
                let tx_id = transaction.tx_hash();
                // The node may have dropped it; hand it over again, then announce it.
                if handle.submit_transaction(transaction).await.is_err()
                    || handle.rebroadcast_transaction(tx_id).await.is_err()
                {
                    return;
                }
                info!(target: "wallet", tx_id = %short(tx_id), "transaction announced again");
            }

            // One payment per round, from the next account that is free to pay.
            let num_accounts = lock(&wallet).num_accounts();
            let Some(account) = (0..num_accounts)
                .map(|offset| (next_account + offset) % num_accounts)
                .find(|account| lock(&wallet).is_idle(*account))
            else {
                continue;
            };
            next_account = (account + 1) % num_accounts;
            let nonce = *lock(&wallet).record(account).nonce;
            let payment = payments.next_payment(account, nonce);
            let unsigned = match lock(&wallet).prepare(account, payment) {
                Ok(unsigned) => unsigned,
                Err(PayError::Busy) => continue,
                Err(error) => {
                    warn!(target: "wallet", account, %error, "payment not sent");
                    continue;
                }
            };
            // Signing takes long enough under the hash-based schemes to keep it off the async
            // workers, and outside the wallet's lock, which the status reads take.
            let transaction = match tokio::task::spawn_blocking(move || unsigned.sign()).await {
                Ok(Ok(transaction)) => transaction,
                Ok(Err(error)) => {
                    warn!(target: "wallet", account, %error, "payment not sent");
                    continue;
                }
                Err(_) => break,
            };
            let tx_id = transaction.tx_hash();
            let tx_nonce = transaction.body.nonce;
            lock(&wallet).record_sent(account, transaction.clone(), now);
            match handle.submit_transaction(transaction).await {
                Ok(outcome) if node_holds(outcome) => {
                    debug!(target: "wallet", account, %tx_id, ?outcome, "transaction sent");
                }
                Ok(outcome) => {
                    lock(&wallet).forget(account, tx_nonce);
                    warn!(target: "wallet", account, %tx_id, ?outcome, "the node did not take the transaction");
                }
                Err(_) => break,
            }
        }
        info!(target: "wallet", "wallet stopped");
    })
}

/// Whether the node has the transaction after this answer to its submission: in the pool,
/// waiting behind another transaction of the account at the same nonce, or already in a block.
/// It is then still the account's live transaction, which the wallet tracks until its nonce
/// is used.
fn node_holds(outcome: SubmitOutcome) -> bool {
    match outcome {
        SubmitOutcome::Placed(Placement::Pool | Placement::Waiting)
        | SubmitOutcome::AlreadyIncluded => true,
        SubmitOutcome::Placed(Placement::Refused(_))
        | SubmitOutcome::InvalidSignature
        | SubmitOutcome::NeverIncludable => false,
    }
}

/// The first 12 hex digits of a transaction ID.
fn short(tx_id: impl core::fmt::Display) -> String {
    let mut text = tx_id.to_string();
    text.truncate(12);
    text
}

fn lock(wallet: &SharedWallet) -> std::sync::MutexGuard<'_, Wallet> {
    wallet.lock().expect("the wallet lock is never poisoned")
}

/// Reads every account's record from the node's state into the wallet.
async fn refresh(
    handle: &NodeHandle,
    wallet: &SharedWallet,
) -> Result<(), starknet_pq_net::service::ServiceStopped> {
    let addresses: Vec<_> = {
        let wallet = lock(wallet);
        (0..wallet.num_accounts())
            .map(|account| wallet.address(account))
            .collect()
    };
    for (account, address) in addresses.into_iter().enumerate() {
        let record = handle.account(address).await?;
        lock(wallet).observe(account, record);
    }
    Ok(())
}

#[cfg(test)]
#[path = "wallet_loop_test.rs"]
mod tests;
