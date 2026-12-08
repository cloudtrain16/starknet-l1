use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::NetworkId;

use super::*;
use crate::chain_params::ChainParams;

fn accounts() -> Arc<FundedAccounts> {
    Arc::new(FundedAccounts::new(&ChainParams {
        network: NetworkId(7),
        difficulty: 1,
        scheme: SignatureScheme::SlhBlake2s128s,
        num_funded_accounts: 32,
        block_interval_secs: 10,
        difficulty_period_blocks: None,
    }))
}

#[test]
fn the_same_seed_account_and_nonce_give_the_same_payment() {
    let accounts = accounts();
    let first = FakePayments::new(Arc::clone(&accounts), accounts.len(), 2026);
    let same = FakePayments::new(Arc::clone(&accounts), accounts.len(), 2026);
    let other = FakePayments::new(Arc::clone(&accounts), accounts.len(), 2027);
    let payment = first.payment(3, 0);
    assert_eq!(same.payment(3, 0), payment);
    assert_ne!(other.payment(3, 0), payment);
    assert_ne!(first.payment(3, 1), payment);
    assert_ne!(first.payment(4, 0), payment);
}

#[test]
fn payments_are_within_the_fake_limits_and_go_to_another_funded_account() {
    let accounts = accounts();
    let payments = FakePayments::new(Arc::clone(&accounts), accounts.len(), 1);
    for account in 0..accounts.len() {
        for nonce in 0..4 {
            let payment = payments.payment(account, nonce);
            assert!((1..=u128::from(MAX_FAKE_PRIORITY)).contains(&*payment.priority));
            // The price leaves room for the whole priority at the highest base price.
            assert_eq!(*payment.price, FAKE_MAX_BASE_PRICE + *payment.priority);
            assert_eq!(payment.transfers.len(), 1);
            let transfer = payment.transfers.as_slice()[0];
            assert!((1..=u128::from(MAX_FAKE_AMOUNT)).contains(&*transfer.amount));
            assert_ne!(
                transfer.recipient,
                accounts.address(account),
                "never to itself"
            );
            assert!((0..accounts.len()).any(|index| accounts.address(index) == transfer.recipient));
        }
    }
}

#[test]
fn every_payment_has_the_fake_payment_gas() {
    // One signature verification, two balance changes, and a body of 80 bytes plus one
    // transfer of 48, at 16 gas a byte.
    assert_eq!(fake_payment_gas(), 50_000 + 2 * 500 + (80 + 48) * 16);
    let accounts = accounts();
    let payments = FakePayments::new(Arc::clone(&accounts), accounts.len(), 5);
    for account in 0..accounts.len() {
        for nonce in [0, 1, 1_000_000] {
            let payment = payments.payment(account, nonce);
            let body = TxBody {
                sender: accounts.address(account),
                nonce: Nonce(nonce),
                price: payment.price,
                priority: payment.priority,
                transfers: payment.transfers,
                definition: None,
            };
            assert_eq!(tx_min_gas(&body), fake_payment_gas());
        }
    }
}

#[test]
fn splitmix_matches_the_reference_sequence() {
    // The first outputs of SplitMix64 from seed 0, as in the reference implementation.
    let mut generator = SplitMix64(0);
    assert_eq!(generator.next_u64(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(generator.next_u64(), 0x6E78_9E6A_A1B9_65F4);
    assert_eq!(generator.next_u64(), 0x06C4_5D18_8009_454F);
}

#[test]
fn in_range_stays_within_bounds() {
    let mut generator = SplitMix64(7);
    for _ in 0..10_000 {
        assert!((3..=5).contains(&generator.in_range(3, 5)));
    }
    assert_eq!(generator.in_range(4, 4), 4);
}

#[test]
fn payments_stay_between_the_paying_accounts() {
    let accounts = accounts();
    let num_paying_accounts = 5;
    let payments = FakePayments::new(Arc::clone(&accounts), num_paying_accounts, 9);
    let paying: Vec<Address> = (0..num_paying_accounts)
        .map(|index| accounts.address(index))
        .collect();
    let mut recipients_seen = vec![false; num_paying_accounts];
    for account in 0..num_paying_accounts {
        for nonce in 0..64 {
            let recipient = payments.payment(account, nonce).transfers.as_slice()[0].recipient;
            assert_ne!(recipient, paying[account], "never to itself");
            let index = paying
                .iter()
                .position(|address| *address == recipient)
                .expect("the recipient is one of the paying accounts");
            recipients_seen[index] = true;
        }
    }
    // Every paying account is paid by some payment, so none is left out by the limit.
    assert_eq!(recipients_seen, vec![true; num_paying_accounts]);
}

#[test]
#[should_panic(expected = "1 paying accounts of 32 funded")]
fn one_paying_account_has_nobody_to_pay() {
    let _ = FakePayments::new(accounts(), 1, 9);
}

#[test]
#[should_panic(expected = "33 paying accounts of 32 funded")]
fn more_paying_accounts_than_funded_ones_are_refused() {
    let _ = FakePayments::new(accounts(), 33, 9);
}
