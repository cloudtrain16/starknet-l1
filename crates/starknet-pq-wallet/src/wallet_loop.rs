//! The task that drives a [`Wallet`] against a running node: it reads the accounts from the
//! node's state, sends payments at a steady rate, and announces again what is not included.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ledger_core::Transaction;
use starknet_pq_net::service::{NodeHandle, ServiceStopped};
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::node::{Placement, SubmitOutcome};
use starknet_pq_p2p::units::PeerId;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::wallet::{PayError, Payment, Wallet, WalletStats, WalletTimings};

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

/// Which peers the wallet announces a transaction to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Routing {
    /// Every peer that keeps a pool.
    AllPeers,
    /// One peer per account: the accounts are dealt out over the connected pool peers, in
    /// address order, and an account's transactions are announced to its peer alone. The other
    /// peers learn them from that one. When a peer connects or goes away the accounts are
    /// dealt out again over the peers that are there.
    OnePeerPerAccount,
}

/// The peer account `account` announces to among `peers`, the connected pool peers in address
/// order.
fn peer_of(account: usize, peers: &[(PeerId, SocketAddr)]) -> Option<PeerId> {
    (!peers.is_empty()).then(|| peers[account % peers.len()].0)
}

/// Hands `transaction` of account `account` to the node and has it announced as `routing`
/// says, also if the peers were told before.
async fn announce(
    handle: &NodeHandle,
    routing: Routing,
    account: usize,
    transaction: Transaction,
) -> Result<SubmitOutcome, ServiceStopped> {
    if routing == Routing::OnePeerPerAccount
        && let Some(peer) = peer_of(account, &handle.pool_peers().await?)
    {
        return handle.submit_transaction_to(transaction, peer).await;
    }
    let tx_id = transaction.tx_hash();
    // The node may have dropped it; hand it over again, then announce it.
    let outcome = handle.submit_transaction(transaction).await?;
    handle.rebroadcast_transaction(tx_id).await?;
    Ok(outcome)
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

/// How long the transactions of `wallet` took so far.
pub fn timings(wallet: &SharedWallet) -> WalletTimings {
    lock(wallet).timings().clone()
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
/// `routing` says which peers a transaction is announced to.
///
/// With no peer there is nobody to send to, so it sends nothing new; when the number of peers
/// grows, it announces every pending transaction again, since the new peer has not heard of
/// them.
pub fn spawn(
    handle: NodeHandle,
    wallet: SharedWallet,
    mut payments: impl PaymentSource,
    interval: Duration,
    routing: Routing,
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
        let mut refreshed_at_tip = None;
        loop {
            ticker.tick().await;
            if refresh(&handle, &wallet, &mut refreshed_at_tip)
                .await
                .is_err()
            {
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
                let Some(account) = lock(&wallet).account_of(transaction.body.sender) else {
                    continue;
                };
                if announce(&handle, routing, account, transaction)
                    .await
                    .is_err()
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
            let signed = tokio::task::spawn_blocking(move || {
                let started = Instant::now();
                let signed = unsigned.sign();
                (signed, started.elapsed())
            });
            let transaction = match signed.await {
                Ok((Ok(transaction), signing_time)) => {
                    lock(&wallet).record_signing(signing_time);
                    transaction
                }
                Ok((Err(error), _)) => {
                    warn!(target: "wallet", account, %error, "payment not sent");
                    continue;
                }
                Err(_) => break,
            };
            let tx_id = transaction.tx_hash();
            let tx_nonce = transaction.body.nonce;
            // Sent now, not at the start of the round: signing and the announcements before
            // it took time that is not this transaction's wait for a block.
            lock(&wallet).record_sent(account, transaction.clone(), now_secs());
            match announce(&handle, routing, account, transaction).await {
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

/// Reads every account's record from the node's state into the wallet, unless the node's tip
/// is still `refreshed_at_tip`, the one the records were last read at: a record at the tip
/// changes only when the tip does. A round on an unchanged tip then asks the node one thing,
/// not one per account.
///
/// The tip is read before the records. If it moves while they are read, the next round sees
/// another tip and reads them again.
async fn refresh(
    handle: &NodeHandle,
    wallet: &SharedWallet,
    refreshed_at_tip: &mut Option<BlockHash>,
) -> Result<(), ServiceStopped> {
    let tip = handle.tip().await?.hash;
    if *refreshed_at_tip == Some(tip) {
        return Ok(());
    }
    let addresses: Vec<_> = {
        let wallet = lock(wallet);
        (0..wallet.num_accounts())
            .map(|account| wallet.address(account))
            .collect()
    };
    for (account, address) in addresses.into_iter().enumerate() {
        let record = handle.account(address).await?;
        lock(wallet).observe(account, record, now_secs());
    }
    *refreshed_at_tip = Some(tip);
    Ok(())
}

#[cfg(test)]
#[path = "wallet_loop_test.rs"]
mod tests;
