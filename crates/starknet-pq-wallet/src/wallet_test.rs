use ledger_core::{AccountDefinition, AccountDelays, AlertLevel, Salt, Transfer, tx_max_gas};

use super::*;

const CONFIG: WalletConfig = WalletConfig {
    rebroadcast_after_secs: 30,
    keep_nonces: 2,
};
const FUNDS: u128 = 10_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::slh_blake2s_128s(&[seed; 48])
}

/// The declaration of a single-key account of key `seed`, salted with `seed`.
fn declaration(seed: u8) -> AccountDeclaration {
    AccountDeclaration {
        definition: AccountDefinition::single_key(key(seed).public_key().key_hash()),
        salt: Salt([seed; 32]),
    }
}

/// The account of key `seed` under its single-key declaration.
fn account(seed: u8) -> WalletAccount {
    WalletAccount::new(key(seed), declaration(seed)).expect("the declaration lists the key")
}

/// A wallet of accounts 1 and 2, each observed with `FUNDS` at nonce 0.
fn wallet() -> Wallet {
    let mut wallet = Wallet::new(vec![account(1), account(2)], CONFIG);
    wallet.observe(0, record(FUNDS, 0), 1_000);
    wallet.observe(1, record(FUNDS, 0), 1_000);
    wallet
}

fn record(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    }
}

/// A payment of `amount` to account 9 at a price of 3 and a priority of 1.
fn payment(amount: u128) -> Payment {
    Payment {
        transfers: Transfers::new(vec![Transfer {
            recipient: key(9).address(),
            amount: Amount(amount),
        }])
        .unwrap(),
        price: Amount(3),
        priority: Amount(1),
    }
}

#[test]
fn an_account_is_a_key_and_a_declaration_the_key_signs_for_alone() {
    let account = account(1);
    assert_eq!(account.key().public_key(), key(1).public_key());
    assert_eq!(account.declaration(), &declaration(1));
    // A declaration that does not list the key.
    assert_eq!(
        WalletAccount::new(key(1), declaration(2)).err(),
        Some(WalletAccountError::KeyNotInDefinition {
            key_hash: key(1).public_key().key_hash()
        })
    );
    // A declaration that lists the key and asks for a second signature.
    let mut key_hashes = vec![
        key(1).public_key().key_hash(),
        key(2).public_key().key_hash(),
    ];
    key_hashes.sort();
    let two_of_two = AccountDeclaration {
        definition: AccountDefinition::new(
            key_hashes.clone(),
            2,
            AccountDelays::without_recovery(0).unwrap(),
            Vec::new(),
            None,
        )
        .expect("two sorted keys and a threshold of two"),
        salt: Salt([1; 32]),
    };
    assert_eq!(
        WalletAccount::new(key(1), two_of_two).err(),
        Some(WalletAccountError::ThresholdAboveOne { threshold: 2 })
    );
    // One of two keys signs alone: the wallet can pay from it.
    let one_of_two = AccountDeclaration {
        definition: AccountDefinition::new(
            key_hashes,
            1,
            AccountDelays::without_recovery(0).unwrap(),
            Vec::new(),
            None,
        )
        .expect("two sorted keys and a threshold of one"),
        salt: Salt([1; 32]),
    };
    assert!(WalletAccount::new(key(1), one_of_two).is_ok());
    assert_eq!(
        WalletAccountError::ThresholdAboveOne { threshold: 2 }.to_string(),
        "the declared definition asks for 2 signatures, and the wallet signs with one key"
    );
}

#[test]
fn a_payment_is_signed_by_the_account_at_its_nonce() {
    let mut wallet = wallet();
    assert_eq!(wallet.num_accounts(), 2);
    assert_eq!(wallet.address(0), key(1).address());
    wallet.observe(0, record(FUNDS, 7), 1_000);
    let tx = wallet.pay(0, payment(100), 1_000).unwrap();
    assert_eq!(tx.body.sender, key(1).address());
    assert_eq!(tx.body.nonce, Nonce(7));
    assert_eq!(tx.body.price, Amount(3));
    assert_eq!(tx.body.priority, Amount(1));
    assert_eq!(tx.body.definition, None);
    assert_eq!(tx.verify(), Ok(()));
    assert_eq!(wallet.record(0), &record(FUNDS, 7));
}

#[test]
fn an_account_has_a_single_live_transaction() {
    let mut wallet = wallet();
    assert!(wallet.is_idle(0));
    wallet.pay(0, payment(100), 1_000).unwrap();
    assert!(!wallet.is_idle(0));
    assert!(wallet.is_idle(1), "the other account is free");
    assert_eq!(wallet.pay(0, payment(100), 1_001), Err(PayError::Busy));
    // The state shows the transaction included: the account can pay again, at the next nonce.
    wallet.observe(0, record(FUNDS - 500, 1), 1_000);
    assert!(wallet.is_idle(0));
    let next = wallet.pay(0, payment(100), 1_010).unwrap();
    assert_eq!(next.body.nonce, Nonce(1));
}

#[test]
fn the_balance_must_cover_the_most_the_payment_can_cost() {
    let mut wallet = wallet();
    let draft = TxBody {
        sender: wallet.address(0),
        nonce: Nonce(0),
        price: Amount(3),
        priority: Amount(1),
        transfers: payment(100).transfers,
        definition: None,
    };
    // The wallet budgets for the recipient being a new record.
    let max_cost = 100 + 3 * u128::from(tx_max_gas(&draft));
    wallet.observe(0, record(max_cost - 1, 0), 1_000);
    assert_eq!(
        wallet.pay(0, payment(100), 1_000),
        Err(PayError::BalanceNotCovered)
    );
    assert!(wallet.is_idle(0), "nothing was recorded");
    wallet.observe(0, record(max_cost, 0), 1_000);
    assert!(wallet.pay(0, payment(100), 1_000).is_ok());
    assert_eq!(wallet.stats().sent, 1);
}

#[test]
fn stats_follow_sending_confirmation_and_balances() {
    let mut wallet = wallet();
    assert_eq!(
        wallet.stats(),
        WalletStats {
            num_accounts: 2,
            balance: 2 * FUNDS,
            ..WalletStats::default()
        }
    );
    wallet.pay(0, payment(100), 1_000).unwrap();
    wallet.pay(1, payment(100), 1_000).unwrap();
    let stats = wallet.stats();
    assert_eq!((stats.sent, stats.pending, stats.confirmed), (2, 2, 0));
    wallet.observe(0, record(FUNDS - 400, 1), 1_000);
    let stats = wallet.stats();
    assert_eq!((stats.sent, stats.pending, stats.confirmed), (2, 1, 1));
    assert_eq!(stats.balance, 2 * FUNDS - 400);
    // Observing the same state again changes nothing.
    wallet.observe(0, record(FUNDS - 400, 1), 1_000);
    assert_eq!(wallet.stats(), stats);
    assert!(stats.to_string().contains("sent=2 confirmed=1 pending=1"));
}

#[test]
fn a_transaction_not_included_in_time_is_announced_again() {
    let mut wallet = wallet();
    let tx = wallet.pay(0, payment(100), 1_000).unwrap();
    assert!(wallet.due_rebroadcasts(1_029).is_empty());
    assert_eq!(wallet.due_rebroadcasts(1_030), vec![(0, tx.clone())]);
    // The clock starts again from the rebroadcast.
    assert!(wallet.due_rebroadcasts(1_059).is_empty());
    assert_eq!(wallet.due_rebroadcasts(1_060), vec![(0, tx)]);
    assert_eq!(wallet.stats().rebroadcasts, 2);
    // Once included, it is never announced again.
    wallet.observe(0, record(FUNDS - 400, 1), 1_000);
    assert!(wallet.due_rebroadcasts(9_999).is_empty());
}

#[test]
fn a_payment_prepared_and_signed_apart_is_recorded_only_when_handed_back() {
    let mut wallet = wallet();
    let unsigned = wallet.prepare(0, payment(100)).unwrap();
    // Nothing is recorded while it is being signed.
    assert!(wallet.is_idle(0));
    assert_eq!(wallet.stats().sent, 0);
    let signed = unsigned.sign().unwrap();
    assert_eq!(signed.nonce, Nonce(0));
    assert_eq!(signed.transaction.body.nonce, Nonce(0));
    assert_eq!(signed.transaction.verify(), Ok(()));
    wallet.record_sent(0, signed.clone(), 1_000);
    assert!(!wallet.is_idle(0));
    assert_eq!(wallet.stats().sent, 1);
    assert_eq!(wallet.prepare(0, payment(100)).err(), Some(PayError::Busy));
    assert_eq!(
        wallet.due_rebroadcasts(1_030),
        vec![(0, signed.transaction)]
    );
}

#[test]
fn a_new_peer_makes_the_pending_transactions_due_at_once() {
    let mut wallet = wallet();
    let _included = wallet.pay(0, payment(100), 1_000).unwrap();
    let pending = wallet.pay(1, payment(100), 1_000).unwrap();
    wallet.observe(0, record(FUNDS - 400, 1), 1_000);
    assert!(wallet.due_rebroadcasts(1_001).is_empty());
    wallet.announce_pending_again();
    // The transaction comes with the number of its account, the wallet's second.
    assert_eq!(wallet.due_rebroadcasts(1_001), vec![(1, pending)]);
    // The clock starts again from that announcement.
    assert!(wallet.due_rebroadcasts(1_030).is_empty());
}

#[test]
fn a_reorg_makes_a_confirmed_transaction_pending_again_without_signing_a_new_one() {
    let mut wallet = wallet();
    let tx = wallet.pay(0, payment(100), 1_000).unwrap();
    wallet.observe(0, record(FUNDS - 400, 1), 1_000);
    assert_eq!(wallet.stats().confirmed, 1);
    // The block that included it left the chain: the account is back at nonce 0.
    wallet.observe(0, record(FUNDS, 0), 1_000);
    let stats = wallet.stats();
    assert_eq!((stats.confirmed, stats.pending, stats.reverted), (0, 1, 1));
    assert!(!wallet.is_idle(0));
    assert_eq!(wallet.pay(0, payment(100), 1_100), Err(PayError::Busy));
    // The same transaction is announced again, not a new one for the same nonce.
    assert_eq!(wallet.due_rebroadcasts(1_100), vec![(0, tx)]);
    wallet.observe(0, record(FUNDS - 400, 1), 1_000);
    assert_eq!(wallet.stats().confirmed, 1);
}

#[test]
fn sent_transactions_are_remembered_a_few_nonces_back() {
    let mut wallet = wallet();
    for nonce in 0..5u64 {
        wallet.observe(0, record(FUNDS, nonce), 1_000);
        wallet.pay(0, payment(1), 1_000).unwrap();
    }
    wallet.observe(0, record(FUNDS, 5), 1_000);
    assert_eq!(wallet.stats().confirmed, 5);
    // `keep_nonces` is 2: a reorg back to nonce 3 finds the transaction sent there; one back
    // to nonce 1 does not, and the account is free to sign a new one.
    wallet.observe(0, record(FUNDS, 3), 1_000);
    assert!(!wallet.is_idle(0));
    wallet.observe(0, record(FUNDS, 1), 1_000);
    assert!(wallet.is_idle(0));
}

#[test]
fn a_transaction_the_node_refused_is_forgotten() {
    let mut wallet = wallet();
    let tx = wallet.pay(0, payment(100), 1_000).unwrap();
    wallet.forget(0, tx.body.nonce);
    assert!(wallet.is_idle(0));
    assert_eq!(wallet.stats().sent, 0);
    wallet.forget(0, tx.body.nonce);
    assert_eq!(wallet.stats().sent, 0);
    assert_eq!(
        PayError::Busy.to_string(),
        "the account's last transaction is not included yet"
    );
}

fn inclusion_at_or_below(wallet: &Wallet, bound_ms: u64) -> u64 {
    wallet
        .timings()
        .inclusion
        .cumulative_counts()
        .find_map(|(upper_bound_ms, count)| (upper_bound_ms == bound_ms).then_some(count))
        .unwrap()
}

#[test]
fn the_time_to_inclusion_runs_from_sending_to_the_first_observation_past_the_nonce() {
    let mut wallet = wallet();
    assert_eq!(wallet.timings().inclusion.count(), 0);
    wallet.pay(0, payment(100), 1_000).unwrap();
    wallet.pay(1, payment(100), 1_004).unwrap();
    // Not included yet: nothing is timed, however often the account is observed.
    wallet.observe(0, record(FUNDS, 0), 1_005);
    assert_eq!(wallet.timings().inclusion.count(), 0);

    // Account 0's is included 12 seconds after it was sent, account 1's after 46.
    wallet.observe(0, record(FUNDS - 400, 1), 1_012);
    wallet.observe(1, record(FUNDS - 400, 1), 1_050);
    assert_eq!(wallet.timings().inclusion.count(), 2);
    assert_eq!(wallet.timings().inclusion.sum_ms(), 58_000);
    assert_eq!(inclusion_at_or_below(&wallet, 10_000), 0);
    assert_eq!(inclusion_at_or_below(&wallet, 15_000), 1);
    assert_eq!(inclusion_at_or_below(&wallet, 45_000), 1);
    assert_eq!(inclusion_at_or_below(&wallet, 60_000), 2);

    // Observed again, and rebroadcasts in between, do not time it again.
    wallet.observe(0, record(FUNDS - 400, 1), 1_090);
    assert_eq!(wallet.timings().inclusion.count(), 2);
}

#[test]
fn a_reverted_transaction_included_again_is_timed_once() {
    let mut wallet = wallet();
    wallet.pay(0, payment(100), 1_000).unwrap();
    wallet.observe(0, record(FUNDS - 400, 1), 1_003);
    // A reorg takes it out, and a later block includes it again.
    wallet.observe(0, record(FUNDS, 0), 1_010);
    assert_eq!(wallet.stats().reverted, 1);
    wallet.observe(0, record(FUNDS - 400, 1), 1_200);
    assert_eq!(wallet.stats().confirmed, 1);
    assert_eq!(wallet.timings().inclusion.count(), 1);
    assert_eq!(wallet.timings().inclusion.sum_ms(), 3_000);
}

#[test]
fn a_clock_that_went_back_times_an_inclusion_at_zero() {
    let mut wallet = wallet();
    wallet.pay(0, payment(100), 1_000).unwrap();
    wallet.observe(0, record(FUNDS - 400, 1), 990);
    assert_eq!(wallet.timings().inclusion.count(), 1);
    assert_eq!(wallet.timings().inclusion.sum_ms(), 0);
    assert_eq!(inclusion_at_or_below(&wallet, 1_000), 1);
}

#[test]
fn signing_times_are_kept_to_the_millisecond() {
    let mut wallet = wallet();
    wallet.record_signing(Duration::from_micros(90_400));
    wallet.record_signing(Duration::from_millis(3));
    wallet.record_signing(Duration::from_secs(11));
    let signing = &wallet.timings().signing;
    assert_eq!(signing.count(), 3);
    assert_eq!(signing.sum_ms(), 90 + 3 + 11_000);
    assert_eq!(
        signing.cumulative_counts().collect::<Vec<_>>(),
        vec![
            (1, 0),
            (2, 0),
            (5, 1),
            (10, 1),
            (25, 1),
            (50, 1),
            (100, 2),
            (250, 2),
            (500, 2),
            (1_000, 2),
            (2_500, 2),
            (5_000, 2),
            (10_000, 2),
        ]
    );
    // Signing is not sending: the wallet's other figures stand.
    assert_eq!(wallet.stats().sent, 0);
    assert_eq!(wallet.timings().inclusion.count(), 0);
}
