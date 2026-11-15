use super::*;
use crate::transaction::test_support::address;

fn id(byte: u8) -> TxHash {
    TxHash::from([byte; 32])
}

fn entry(sender: u8, tip: u128, size_bytes: usize, first_seen: u64) -> PoolEntry {
    PoolEntry {
        sender: address(sender),
        nonce: 0,
        gas: 15,
        max_base_price: 3,
        tip,
        size_bytes,
        first_seen,
        announced_by: BTreeSet::new(),
    }
}

fn pool(max_txs: usize, max_bytes: usize) -> TxPool {
    TxPool::new(PoolLimits { max_txs, max_bytes })
}

#[test]
fn insert_and_remove_keep_the_indexes() {
    let mut pool = pool(8, 1_000);
    assert!(pool.is_empty());
    pool.insert(id(1), entry(1, 5, 100, 0));
    pool.insert(id(2), entry(2, 7, 100, 0));
    assert_eq!(pool.len(), 2);
    assert!(pool.contains(id(1)));
    assert_eq!(pool.of_sender(address(1)), Some(id(1)));
    assert_eq!(pool.of_sender(address(3)), None);
    assert_eq!(pool.get(id(2)).unwrap().tip, 7);
    // The same transaction again is a no-op.
    pool.insert(id(1), entry(1, 5, 100, 0));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.remove(id(1)).unwrap().tip, 5);
    assert_eq!(pool.of_sender(address(1)), None);
    assert_eq!(pool.remove(id(1)), None);
    assert_eq!(pool.iter().count(), 1);
}

#[test]
#[should_panic(expected = "one transaction per sender")]
fn a_second_transaction_of_a_sender_is_refused() {
    let mut pool = pool(8, 1_000);
    pool.insert(id(1), entry(1, 5, 100, 0));
    pool.insert(id(2), entry(1, 9, 100, 0));
}

#[test]
fn room_is_made_by_evicting_strictly_lower_prices_only() {
    let mut pool = pool(2, 1_000);
    pool.insert(id(1), entry(1, 5, 100, 0));
    assert_eq!(pool.room_for(100, 1), Some(vec![]));
    pool.insert(id(2), entry(2, 7, 100, 0));
    // Full by count: a higher price evicts the lowest; an equal or lower one is refused.
    assert_eq!(pool.room_for(100, 6), Some(vec![id(1)]));
    assert_eq!(pool.room_for(100, 5), None);
    assert_eq!(pool.room_for(100, 4), None);
    assert_eq!(pool.evict(id(1)).unwrap().tip, 5);
    assert_eq!(pool.last_evicted_tip(), Some(5));
    pool.insert(id(3), entry(3, 6, 100, 0));
    // Below the last evicted price: refused even though it beats nothing else.
    assert_eq!(pool.room_for(100, 4), None);
    // The eviction price is forgotten once there is room again.
    pool.release_eviction_tip_if_room();
    assert_eq!(pool.last_evicted_tip(), Some(5));
    pool.remove(id(3));
    pool.release_eviction_tip_if_room();
    assert_eq!(pool.last_evicted_tip(), None);
}

#[test]
fn room_by_bytes_may_take_several_evictions() {
    let mut pool = pool(8, 300);
    pool.insert(id(1), entry(1, 1, 100, 0));
    pool.insert(id(2), entry(2, 2, 100, 0));
    pool.insert(id(3), entry(3, 9, 100, 0));
    assert_eq!(pool.room_for(200, 5), Some(vec![id(1), id(2)]));
    // Too large to fit without evicting a higher-priced transaction.
    assert_eq!(pool.room_for(300, 5), None);
    // Larger than the pool itself.
    assert_eq!(pool.room_for(301, 100), None);
}

#[test]
fn old_transactions_are_listed_and_announcers_editable() {
    let mut pool = pool(8, 1_000);
    pool.insert(id(1), entry(1, 5, 100, 10));
    pool.insert(id(2), entry(2, 5, 100, 20));
    assert_eq!(pool.first_seen_before(20), vec![id(1)]);
    assert_eq!(pool.first_seen_before(21), vec![id(1), id(2)]);
    pool.announced_by_mut(id(1)).unwrap().insert(PeerId(4));
    assert!(pool.get(id(1)).unwrap().announced_by.contains(&PeerId(4)));
    assert!(pool.announced_by_mut(id(9)).is_none());
}
