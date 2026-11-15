use super::*;
use crate::transaction::test_support::{address, transaction};

fn waiting(max_txs: usize) -> Waiting {
    Waiting::new(WaitingLimits {
        max_txs,
        ttl_secs: 30,
    })
}

#[test]
fn senders_are_listed_once_each_until_their_last_transaction_leaves() {
    let mut waiting = waiting(8);
    let (first, second, other) = (
        transaction(1, 0, 3, 2, 10),
        transaction(1, 0, 2, 2, 10),
        transaction(4, 0, 1, 2, 10),
    );
    for tx in [&first, &second, &other] {
        assert!(waiting.insert(tx.clone(), 1));
    }
    let listed = |waiting: &Waiting| {
        let mut senders: Vec<Address> = waiting.senders().collect();
        senders.sort();
        senders
    };
    let mut both = vec![address(1), address(4)];
    both.sort();
    assert_eq!(listed(&waiting), both);
    waiting.remove(first.tx_hash());
    assert_eq!(listed(&waiting), both);
    waiting.remove(second.tx_hash());
    assert_eq!(listed(&waiting), vec![address(4)]);
}

#[test]
fn several_transactions_may_share_a_nonce() {
    let mut waiting = waiting(8);
    let (cheap, cheaper, next) = (
        transaction(1, 0, 3, 2, 10),
        transaction(1, 0, 2, 2, 10),
        transaction(1, 0, 1, 2, 10),
    );
    assert!(waiting.insert(cheap.clone(), 1));
    assert!(waiting.insert(cheaper.clone(), 2));
    assert!(waiting.insert(next.clone(), 3));
    assert!(!waiting.insert(cheap.clone(), 4), "already here");
    assert_eq!(waiting.len(), 3);
    assert!(waiting.contains(cheaper.tx_hash()));
    assert_eq!(waiting.get(cheaper.tx_hash()), Some(&cheaper));
    assert!(waiting.has_sender(address(1)));
    assert!(!waiting.has_sender(address(2)));

    assert_eq!(waiting.remove(cheap.tx_hash()).unwrap().received, 1);
    assert!(
        waiting.contains(cheaper.tx_hash()),
        "the others are still there"
    );
    assert_eq!(
        waiting.remove(cheaper.tx_hash()).unwrap().transaction,
        cheaper
    );
    assert_eq!(waiting.remove(cheaper.tx_hash()), None);
    assert_eq!(waiting.get(cheaper.tx_hash()), None);
    assert!(waiting.has_sender(address(1)));
    waiting.remove(next.tx_hash());
    assert!(!waiting.has_sender(address(1)));
    assert!(waiting.is_empty());
}

#[test]
fn the_size_limit_refuses_new_entries() {
    let mut waiting = waiting(1);
    assert!(waiting.insert(transaction(1, 1, 5, 2, 10), 0));
    assert!(!waiting.insert(transaction(2, 1, 5, 2, 10), 0));
    assert_eq!(waiting.limits().max_txs, 1);
}

#[test]
fn take_sender_returns_its_transactions_in_nonce_order() {
    let mut waiting = waiting(8);
    let (third, second) = (transaction(1, 3, 5, 2, 10), transaction(1, 2, 5, 2, 10));
    waiting.insert(third.clone(), 7);
    waiting.insert(second.clone(), 8);
    waiting.insert(transaction(2, 1, 5, 2, 10), 9);
    let taken = waiting.take_sender(address(1));
    assert_eq!(
        taken
            .iter()
            .map(|waiting| waiting.transaction.tx_hash())
            .collect::<Vec<_>>(),
        vec![second.tx_hash(), third.tx_hash()]
    );
    assert_eq!(taken[0].received, 8);
    assert_eq!(waiting.len(), 1);
    assert!(waiting.take_sender(address(1)).is_empty());
    assert!(!waiting.contains(second.tx_hash()));
}

#[test]
fn old_entries_are_dropped() {
    let mut waiting = waiting(8);
    let (old, fresh) = (transaction(1, 1, 5, 2, 10), transaction(2, 1, 5, 2, 10));
    waiting.insert(old.clone(), 10);
    waiting.insert(fresh.clone(), 20);
    assert_eq!(waiting.drop_received_before(10), 0);
    assert_eq!(waiting.drop_received_before(20), 1);
    assert!(!waiting.contains(old.tx_hash()));
    assert!(waiting.contains(fresh.tx_hash()));
}
