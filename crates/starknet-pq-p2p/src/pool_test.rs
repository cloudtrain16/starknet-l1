use super::*;
use crate::transaction::test_support::address;

fn id(byte: u8) -> TxHash {
    TxHash::from([byte; 32])
}

/// An entry with `priority` and a price 3 above it: its whole priority is paid at any base
/// price up to 3.
fn entry(sender: u8, priority: u128, size_bytes: usize, first_seen: u64) -> PoolEntry {
    PoolEntry {
        sender: address(sender),
        nonce: 0,
        gas: 15,
        price: 3 + priority,
        priority,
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
    assert_eq!(pool.get(id(2)).unwrap().priority, 7);
    // The same transaction again is a no-op.
    pool.insert(id(1), entry(1, 5, 100, 0));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.remove(id(1)).unwrap().priority, 5);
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
fn room_is_made_by_evicting_strictly_lower_priority_fees_only() {
    let mut pool = pool(2, 1_000);
    pool.insert(id(1), entry(1, 5, 100, 0));
    assert_eq!(pool.room_for(100, 1), Some(vec![]));
    pool.insert(id(2), entry(2, 7, 100, 0));
    // Full by count: a higher fee evicts the lowest; an equal or lower one is refused.
    assert_eq!(pool.room_for(100, 6), Some(vec![id(1)]));
    assert_eq!(pool.room_for(100, 5), None);
    assert_eq!(pool.room_for(100, 4), None);
    assert_eq!(pool.evict(id(1)).unwrap().priority, 5);
    assert_eq!(pool.last_evicted_priority_fee(), Some(5));
    pool.insert(id(3), entry(3, 6, 100, 0));
    // Below the last evicted fee: refused even though it beats nothing else.
    assert_eq!(pool.room_for(100, 4), None);
    // The eviction fee is forgotten once there is room again.
    pool.release_eviction_fee_if_room();
    assert_eq!(pool.last_evicted_priority_fee(), Some(5));
    pool.remove(id(3));
    pool.release_eviction_fee_if_room();
    assert_eq!(pool.last_evicted_priority_fee(), None);
}

#[test]
fn the_priority_fee_is_capped_by_what_the_price_leaves_above_the_base_price() {
    // price 10, priority 4.
    assert_eq!(priority_fee(10, 4, 0), Some(4));
    assert_eq!(priority_fee(10, 4, 6), Some(4));
    assert_eq!(priority_fee(10, 4, 7), Some(3));
    assert_eq!(priority_fee(10, 4, 10), Some(0));
    assert_eq!(priority_fee(10, 4, 11), None);
}

#[test]
fn the_order_follows_the_priority_fee_at_the_next_blocks_base_price() {
    let mut pool = pool(2, 1_000);
    // Prices 8 and 6, priorities 5 and 3.
    pool.insert(id(1), entry(1, 5, 100, 0));
    pool.insert(id(2), entry(2, 3, 100, 0));
    assert_eq!(pool.base_price(), 0);
    assert_eq!(pool.eligible_priority_fee(id(1)), Some(5));
    assert_eq!(pool.eligible_priority_fee(id(2)), Some(3));
    // The lowest-paying one is evicted first.
    assert_eq!(pool.room_for(100, 4), Some(vec![id(2)]));

    // At a base price of 5 the fees are 3 and 1.
    pool.set_base_price(5);
    assert_eq!(pool.eligible_priority_fee(id(1)), Some(3));
    assert_eq!(pool.eligible_priority_fee(id(2)), Some(1));
    assert_eq!(pool.priority_fee(8, 5), 3);
    assert_eq!(pool.room_for(100, 2), Some(vec![id(2)]));
    assert_eq!(pool.room_for(100, 1), None);

    // At a base price of 7 the second is not eligible and pays nothing; the first pays 1.
    pool.set_base_price(7);
    assert_eq!(pool.eligible_priority_fee(id(1)), Some(1));
    assert_eq!(pool.eligible_priority_fee(id(2)), None);
    assert_eq!(pool.priority_fee(6, 3), 0);
    assert_eq!(pool.room_for(100, 1), Some(vec![id(2)]));
    // Removal finds the entry under its fee at the current base price.
    assert_eq!(pool.evict(id(2)).unwrap().priority, 3);
    assert_eq!(pool.last_evicted_priority_fee(), Some(0));
    assert_eq!(pool.remove(id(1)).unwrap().priority, 5);
    assert!(pool.is_empty());
    assert_eq!(pool.room_for(1_000, 0), Some(vec![]));
}

#[test]
fn the_last_evicted_fee_moves_with_the_base_price() {
    let mut pool = pool(2, 1_000);
    // Prices 8 and 12, priorities 5 and 9.
    pool.insert(id(1), entry(1, 5, 100, 0));
    pool.insert(id(2), entry(2, 9, 100, 0));
    pool.evict(id(1));
    assert_eq!(pool.last_evicted_priority_fee(), Some(5));
    // Price 9, priority 6: the pool is full again.
    pool.insert(id(3), entry(3, 6, 100, 0));

    // At a base price of 6 the members would pay 6 and 3, and the evicted one 2.
    pool.set_base_price(6);
    assert_eq!(pool.eligible_priority_fee(id(2)), Some(6));
    assert_eq!(pool.eligible_priority_fee(id(3)), Some(3));
    assert_eq!(pool.last_evicted_priority_fee(), Some(2));
    // A newcomer paying 4 is above a member and above what the evicted one would pay now: it
    // enters, although 4 is below the 5 the evicted one paid at the old base price.
    assert_eq!(pool.room_for(100, 4), Some(vec![id(3)]));
    // One paying less than the evicted one would is still refused.
    assert_eq!(pool.room_for(100, 1), None);

    // At a base price above its price the evicted one would pay nothing.
    pool.set_base_price(9);
    assert_eq!(pool.last_evicted_priority_fee(), Some(0));
}

#[test]
fn senders_are_listed_and_the_gas_is_updated() {
    let mut pool = pool(8, 1_000);
    pool.insert(id(1), entry(1, 5, 100, 0));
    pool.insert(id(2), entry(2, 5, 100, 0));
    let mut senders: Vec<Address> = pool.senders().collect();
    senders.sort();
    let mut expected = vec![address(1), address(2)];
    expected.sort();
    assert_eq!(senders, expected);
    pool.set_gas(id(1), 99);
    assert_eq!(pool.get(id(1)).unwrap().gas, 99);
    assert_eq!(pool.get(id(2)).unwrap().gas, 15);
    pool.set_gas(id(9), 1);
    assert!(!pool.contains(id(9)));
}

#[test]
fn room_by_bytes_may_take_several_evictions() {
    let mut pool = pool(8, 300);
    pool.insert(id(1), entry(1, 1, 100, 0));
    pool.insert(id(2), entry(2, 2, 100, 0));
    pool.insert(id(3), entry(3, 9, 100, 0));
    assert_eq!(pool.room_for(200, 5), Some(vec![id(1), id(2)]));
    // Too large to fit without evicting a transaction that pays more.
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
