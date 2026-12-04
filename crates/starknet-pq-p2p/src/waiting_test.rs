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
    for (tx, sender) in [(&first, 1), (&second, 1), (&other, 4)] {
        assert!(waiting.insert(tx.clone(), address(sender), 1));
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
    assert!(waiting.insert(cheap.clone(), address(1), 1));
    assert!(waiting.insert(cheaper.clone(), address(1), 2));
    assert!(waiting.insert(next.clone(), address(1), 3));
    assert!(
        !waiting.insert(cheap.clone(), address(1), 4),
        "already here"
    );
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
fn a_transaction_is_listed_under_the_sender_it_was_inserted_with() {
    let mut waiting = waiting(8);
    // The cache does not read the sender from the transaction: account 1's transaction
    // inserted under account 5 is account 5's.
    let listed = transaction(1, 0, 3, 2, 10);
    assert!(waiting.insert(listed.clone(), address(5), 7));
    assert!(waiting.has_sender(address(5)));
    assert!(!waiting.has_sender(address(1)));
    assert_eq!(waiting.senders().collect::<Vec<_>>(), vec![address(5)]);
    assert!(waiting.take_sender(address(1)).is_empty());
    assert_eq!(
        waiting.remove(listed.tx_hash()),
        Some(WaitingTx {
            transaction: listed,
            sender: address(5),
            received: 7,
        })
    );
    assert!(!waiting.has_sender(address(5)));
}

#[test]
fn the_size_limit_refuses_new_entries() {
    let mut waiting = waiting(1);
    assert!(waiting.insert(transaction(1, 1, 5, 2, 10), address(1), 0));
    assert!(!waiting.insert(transaction(2, 1, 5, 2, 10), address(2), 0));
    assert_eq!(waiting.limits().max_txs, 1);
}

#[test]
fn take_sender_removes_and_returns_every_transaction_of_the_sender_and_no_other() {
    let mut waiting = waiting(8);
    let (third, second) = (transaction(1, 3, 5, 2, 10), transaction(1, 2, 5, 2, 10));
    let other_sender = transaction(2, 1, 5, 2, 10);
    waiting.insert(third.clone(), address(1), 7);
    waiting.insert(second.clone(), address(1), 8);
    waiting.insert(other_sender.clone(), address(2), 9);
    // The order is not part of the contract: the caller sorts.
    let mut taken: Vec<(TxHash, u64)> = waiting
        .take_sender(address(1))
        .into_iter()
        .map(|waiting| (waiting.transaction.tx_hash(), waiting.received))
        .collect();
    taken.sort();
    let mut expected = vec![(third.tx_hash(), 7), (second.tx_hash(), 8)];
    expected.sort();
    assert_eq!(taken, expected);
    assert_eq!(waiting.len(), 1);
    assert!(!waiting.has_sender(address(1)));
    assert!(!waiting.contains(second.tx_hash()));
    assert!(waiting.take_sender(address(1)).is_empty());
    assert_eq!(waiting.get(other_sender.tx_hash()), Some(&other_sender));
}

#[test]
fn old_entries_are_dropped() {
    let mut waiting = waiting(8);
    let (old, fresh) = (transaction(1, 1, 5, 2, 10), transaction(2, 1, 5, 2, 10));
    waiting.insert(old.clone(), address(1), 10);
    waiting.insert(fresh.clone(), address(2), 20);
    assert_eq!(waiting.drop_received_before(10), 0);
    assert_eq!(waiting.drop_received_before(20), 1);
    assert!(!waiting.contains(old.tx_hash()));
    assert!(waiting.contains(fresh.tx_hash()));
}

/// A few transactions of three senders, several with one nonce, signed once for every case.
static CANDIDATES: std::sync::LazyLock<Vec<Transaction>> = std::sync::LazyLock::new(|| {
    let mut candidates = Vec::new();
    for sender in 1..=3 {
        for nonce in 0..2 {
            for priority in [2, 3] {
                candidates.push(transaction(sender, nonce, priority, 9, 10));
            }
        }
    }
    candidates
});

/// The addresses of the candidates' senders 1 to 3, at index `sender - 1`, derived once: an
/// address comes from a key that is costly to generate.
static SENDERS: std::sync::LazyLock<[Address; 3]> =
    std::sync::LazyLock::new(|| [address(1), address(2), address(3)]);

fn sender_address(sender: u8) -> Address {
    SENDERS[usize::from(sender) - 1]
}

/// The IDs of [`CANDIDATES`], hashed once.
static CANDIDATE_IDS: std::sync::LazyLock<Vec<TxHash>> =
    std::sync::LazyLock::new(|| CANDIDATES.iter().map(Transaction::tx_hash).collect());

#[derive(Clone, Debug)]
enum Operation {
    Insert { candidate: usize, received: u64 },
    Remove { candidate: usize },
    TakeSender { sender: u8 },
    DropReceivedBefore { cutoff: u64 },
}

fn operation() -> impl proptest::strategy::Strategy<Value = Operation> {
    use proptest::prelude::*;
    let num_candidates = CANDIDATES.len();
    prop_oneof![
        (0..num_candidates, 0..20_u64).prop_map(|(candidate, received)| Operation::Insert {
            candidate,
            received
        }),
        (0..num_candidates).prop_map(|candidate| Operation::Remove { candidate }),
        (1..=3_u8).prop_map(|sender| Operation::TakeSender { sender }),
        (0..20_u64).prop_map(|cutoff| Operation::DropReceivedBefore { cutoff }),
    ]
}

proptest::proptest! {
    /// Differential: after any sequence of operations the cache answers every query as a plain
    /// list of (candidate, received) with the same operations applied does.
    #[test]
    fn the_cache_agrees_with_a_list_after_any_sequence_of_operations(
        operations in proptest::collection::vec(operation(), 0..40),
    ) {
        let mut waiting = waiting(5);
        // (index into `CANDIDATES`, received).
        let mut model: Vec<(usize, u64)> = Vec::new();
        let sender_of = |candidate: usize| {
            CANDIDATES[candidate]
                .sender()
                .expect("every candidate names its sender")
        };
        for operation in operations {
            match operation {
                Operation::Insert { candidate, received } => {
                    let fits = model.len() < 5 && !model.iter().any(|(held, _)| *held == candidate);
                    proptest::prop_assert_eq!(
                        waiting.insert(CANDIDATES[candidate].clone(), sender_of(candidate), received),
                        fits
                    );
                    if fits {
                        model.push((candidate, received));
                    }
                }
                Operation::Remove { candidate } => {
                    let position = model.iter().position(|(held, _)| *held == candidate);
                    let expected = position.map(|position| model.remove(position).1);
                    proptest::prop_assert_eq!(
                        waiting.remove(CANDIDATE_IDS[candidate]).map(|removed| removed.received),
                        expected
                    );
                }
                Operation::TakeSender { sender } => {
                    let mut taken: Vec<(TxHash, u64)> = waiting
                        .take_sender(sender_address(sender))
                        .into_iter()
                        .map(|taken| (taken.transaction.tx_hash(), taken.received))
                        .collect();
                    taken.sort();
                    let mut expected: Vec<(TxHash, u64)> = model
                        .iter()
                        .filter(|(held, _)| sender_of(*held) == sender_address(sender))
                        .map(|(held, received)| (CANDIDATE_IDS[*held], *received))
                        .collect();
                    expected.sort();
                    model.retain(|(held, _)| sender_of(*held) != sender_address(sender));
                    proptest::prop_assert_eq!(taken, expected);
                }
                Operation::DropReceivedBefore { cutoff } => {
                    let num_old = model.iter().filter(|(_, received)| *received < cutoff).count();
                    model.retain(|(_, received)| *received >= cutoff);
                    proptest::prop_assert_eq!(waiting.drop_received_before(cutoff), num_old);
                }
            }
            proptest::prop_assert_eq!(waiting.len(), model.len());
            for (candidate, tx_id) in CANDIDATE_IDS.iter().enumerate() {
                let held = model.iter().any(|(held, _)| *held == candidate);
                proptest::prop_assert_eq!(
                    waiting.get(*tx_id),
                    held.then(|| &CANDIDATES[candidate])
                );
            }
            let mut senders: Vec<Address> = waiting.senders().collect();
            senders.sort();
            let mut expected_senders: Vec<Address> =
                model.iter().map(|(held, _)| sender_of(*held)).collect();
            expected_senders.sort();
            expected_senders.dedup();
            for sender in 1..=3 {
                proptest::prop_assert_eq!(
                    waiting.has_sender(sender_address(sender)),
                    expected_senders.contains(&sender_address(sender))
                );
            }
            proptest::prop_assert_eq!(senders, expected_senders);
        }
    }
}
