use super::*;
use crate::block::test_support::header;
use crate::hash::BlockHash;
use crate::rules::test_support::rules;
use crate::storage::MemoryStorage;
use crate::transaction::test_support::{
    MAX_BASE_PRICE, address, body, one_transfer_gas, signed_by, transaction,
};
use crate::transaction::{Transfer, Transfers, TxBody};

const FUNDS: u128 = 10_000_000;
const REWARD: u128 = 1_000_000;

/// The gas of a test transaction, as a `u128`.
fn gas() -> u128 {
    u128::from(one_transfer_gas())
}

fn record(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        definition: None,
    }
}

/// A storage where account `seed` holds `balance`, for each pair.
fn funded(accounts: &[(u8, u128)]) -> MemoryStorage {
    let mut storage = MemoryStorage::new();
    storage.write(
        accounts
            .iter()
            .map(|(seed, balance)| WriteOp::PutAccount {
                address: address(*seed),
                record: record(*balance, 0),
            })
            .collect(),
    );
    storage
}

/// A header at base price 1 rewarding account `reward_to`.
fn block(reward_to: u8) -> BlockHeader {
    BlockHeader {
        reward_address: address(reward_to),
        ..header(BlockHash::default(), 0)
    }
}

fn balance(executor: &Executor, storage: &MemoryStorage, seed: u8) -> u128 {
    *executor.view(storage, address(seed)).balance
}

#[test]
fn apply_moves_amounts_burns_the_base_fee_and_pays_the_producer_the_tip_and_the_reward() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    // Account 1 sends 100 to account 2 at a tip of 2 per gas; account 9 produces the block.
    let tx = transaction(1, 0, 2, 2, 100);
    let ops = executor
        .apply(&storage, &rules(), &block(9), &[tx])
        .unwrap();
    assert_eq!(ops.len(), 3);
    storage.write(ops);
    // The sender pays the amount, the gas at the block's base price of 1 (burned) and the
    // gas at its tip; not at the higher base price it would have accepted.
    assert_eq!(
        balance(&executor, &storage, 1),
        FUNDS - 100 - gas() - 2 * gas()
    );
    assert_eq!(*executor.view(&storage, address(1)).nonce, 1);
    assert_eq!(balance(&executor, &storage, 2), 100);
    assert_eq!(balance(&executor, &storage, 9), REWARD + 2 * gas());
    // The base fee left the supply.
    let total: u128 = [1, 2, 9]
        .iter()
        .map(|seed| balance(&executor, &storage, *seed))
        .sum();
    assert_eq!(total, FUNDS + REWARD - gas());
    // The table agrees with the cache.
    assert_eq!(
        *storage.account(address(1)).balance,
        FUNDS - 100 - 3 * gas()
    );
    assert_eq!(*storage.account(address(9)).balance, REWARD + 2 * gas());
}

#[test]
fn the_base_fee_follows_the_blocks_base_price() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let header = BlockHeader {
        base_price: 3,
        ..block(9)
    };
    executor
        .apply(&storage, &rules(), &header, &[transaction(1, 0, 0, 2, 100)])
        .unwrap();
    assert_eq!(balance(&executor, &storage, 1), FUNDS - 100 - 3 * gas());
    assert_eq!(
        balance(&executor, &storage, 9),
        REWARD,
        "no tip, the reward alone"
    );
}

#[test]
fn revert_restores_the_state_and_deletes_emptied_accounts() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let txs = [transaction(1, 0, 2, 2, 100)];
    let header = block(9);
    storage.write(executor.apply(&storage, &rules(), &header, &txs).unwrap());
    assert_eq!(storage.num_accounts(), 3);
    storage.write(executor.revert(&storage, &rules(), &header, &txs));
    assert_eq!(executor.view(&storage, address(1)), record(FUNDS, 0));
    assert_eq!(
        executor.view(&storage, address(2)),
        AccountRecord::default()
    );
    assert_eq!(
        executor.view(&storage, address(9)),
        AccountRecord::default()
    );
    assert_eq!(storage.num_accounts(), 1);
}

#[test]
fn apply_then_revert_is_the_identity_over_several_blocks() {
    let mut storage = funded(&[(1, FUNDS), (2, FUNDS)]);
    let mut executor = Executor::new(16);
    let first = (
        block(9),
        vec![
            transaction(1, 0, 1, 2, 100),
            transaction(2, 0, 4, 3, FUNDS / 2),
        ],
    );
    let second = (
        BlockHeader {
            base_price: 2,
            ..block(9)
        },
        vec![transaction(2, 1, 1, 1, 200), transaction(3, 0, 0, 1, 10)],
    );
    storage.write(
        executor
            .apply(&storage, &rules(), &first.0, &first.1)
            .unwrap(),
    );
    let after_first: Vec<AccountRecord> = [1, 2, 3, 9]
        .iter()
        .map(|seed| executor.view(&storage, address(*seed)))
        .collect();
    storage.write(
        executor
            .apply(&storage, &rules(), &second.0, &second.1)
            .unwrap(),
    );
    storage.write(executor.revert(&storage, &rules(), &second.0, &second.1));
    let back: Vec<AccountRecord> = [1, 2, 3, 9]
        .iter()
        .map(|seed| executor.view(&storage, address(*seed)))
        .collect();
    assert_eq!(back, after_first);
    storage.write(executor.revert(&storage, &rules(), &first.0, &first.1));
    assert_eq!(balance(&executor, &storage, 1), FUNDS);
    assert_eq!(balance(&executor, &storage, 2), FUNDS);
    assert_eq!(storage.num_accounts(), 2);
}

#[test]
fn a_failing_transaction_leaves_the_state_unchanged() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let good = transaction(1, 0, 1, 2, 100);
    let cases = [
        (
            transaction(1, 5, 1, 2, 1),
            StateFailure::Nonce {
                index: 1,
                expected: 1,
                found: 5,
            },
        ),
        (
            transaction(1, 0, 1, 2, 1),
            StateFailure::Nonce {
                index: 1,
                expected: 1,
                found: 0,
            },
        ),
        (
            transaction(1, 1, 1, 2, FUNDS),
            StateFailure::Balance { index: 1 },
        ),
        (
            transaction(3, 0, 1, 2, 1),
            StateFailure::Balance { index: 1 },
        ),
    ];
    for (bad, failure) in cases {
        assert_eq!(
            executor.apply(&storage, &rules(), &block(9), &[good.clone(), bad]),
            Err(failure)
        );
        assert_eq!(balance(&executor, &storage, 1), FUNDS);
        assert_eq!(balance(&executor, &storage, 2), 0);
        assert_eq!(balance(&executor, &storage, 9), 0);
    }
    // Signed by a key that is not the sender's.
    let wrong_key = signed_by(7, good.body.clone());
    assert_eq!(
        executor.apply(&storage, &rules(), &block(9), &[wrong_key]),
        Err(StateFailure::WrongKey { index: 0 })
    );
}

#[test]
fn the_balance_must_cover_the_highest_base_price_the_transaction_accepts() {
    // Enough for the charge at the block's base price of 1, not for the accepted maximum.
    let amount = 100;
    let charge = amount + gas() * (1 + 2);
    let max_cost = amount + gas() * (MAX_BASE_PRICE + 2);
    let tx = transaction(1, 0, 2, 2, amount);
    let mut executor = Executor::new(16);
    let short = funded(&[(1, max_cost - 1)]);
    assert!(charge < max_cost - 1);
    assert_eq!(
        executor.apply(&short, &rules(), &block(9), std::slice::from_ref(&tx)),
        Err(StateFailure::Balance { index: 0 })
    );
    assert_eq!(
        executor.check_transaction(&short, &tx),
        TxStateCheck::BalanceNotCovered
    );
    let exact = funded(&[(1, max_cost)]);
    assert_eq!(executor.check_transaction(&exact, &tx), TxStateCheck::Valid);
    assert!(executor.apply(&exact, &rules(), &block(9), &[tx]).is_ok());
    assert_eq!(balance(&executor, &exact, 1), max_cost - charge);
}

#[test]
fn the_producers_income_cannot_be_spent_in_its_own_block_but_received_funds_can() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    // Account 9 is the producer and has nothing before the block.
    assert_eq!(
        executor.apply(
            &storage,
            &rules(),
            &block(9),
            &[transaction(1, 0, 50, 2, 1), transaction(9, 0, 1, 2, 1)]
        ),
        Err(StateFailure::Balance { index: 1 })
    );
    // Account 2 spends what account 1 sent it earlier in the block.
    let txs = [
        transaction(1, 0, 1, 2, FUNDS / 2),
        transaction(2, 0, 1, 3, 50),
    ];
    assert!(executor.apply(&storage, &rules(), &block(9), &txs).is_ok());
}

#[test]
fn a_transfer_to_oneself_costs_only_the_fees() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let txs = [transaction(1, 0, 1, 1, 400)];
    let header = block(9);
    storage.write(executor.apply(&storage, &rules(), &header, &txs).unwrap());
    assert_eq!(balance(&executor, &storage, 1), FUNDS - 2 * gas());
    storage.write(executor.revert(&storage, &rules(), &header, &txs));
    assert_eq!(balance(&executor, &storage, 1), FUNDS);
}

#[test]
fn check_transaction_names_each_outcome() {
    let mut storage = funded(&[(1, FUNDS)]);
    let executor = Executor::new(16);
    let check = |storage: &MemoryStorage, tx: &Transaction| executor.check_transaction(storage, tx);
    assert_eq!(
        check(&storage, &transaction(1, 0, 1, 2, 100)),
        TxStateCheck::Valid
    );
    assert_eq!(
        check(&storage, &transaction(1, 0, 1, 2, FUNDS)),
        TxStateCheck::BalanceNotCovered
    );
    assert_eq!(
        check(&storage, &transaction(1, 2, 1, 2, 100)),
        TxStateCheck::NonceAhead { account_nonce: 0 }
    );
    assert_eq!(
        check(&storage, &transaction(3, 0, 1, 2, 1)),
        TxStateCheck::BalanceNotCovered
    );
    storage.write(vec![WriteOp::PutAccount {
        address: address(1),
        record: record(FUNDS, 4),
    }]);
    assert_eq!(
        check(&storage, &transaction(1, 3, 1, 2, 100)),
        TxStateCheck::Expired
    );
    let tx = transaction(1, 4, 1, 2, 100);
    assert_eq!(
        check(&storage, &signed_by(7, tx.body.clone())),
        TxStateCheck::WrongKey
    );
    let overflowing = TxBody {
        transfers: Transfers::new(vec![
            Transfer {
                recipient: address(2),
                amount: Amount(u128::MAX),
            },
            Transfer {
                recipient: address(3),
                amount: Amount(1),
            },
        ])
        .unwrap(),
        ..body(1, 4, 1, 2, 0)
    };
    assert_eq!(
        check(&storage, &signed_by(1, overflowing)),
        TxStateCheck::BalanceNotCovered
    );
}

#[test]
fn a_full_cache_is_dropped_and_the_table_still_answers() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(2);
    storage.write(
        executor
            .apply(
                &storage,
                &rules(),
                &block(9),
                &[transaction(1, 0, 1, 2, 100)],
            )
            .unwrap(),
    );
    storage.write(
        executor
            .apply(
                &storage,
                &rules(),
                &block(9),
                &[transaction(1, 1, 1, 3, 100)],
            )
            .unwrap(),
    );
    assert_eq!(balance(&executor, &storage, 2), 100);
    assert_eq!(balance(&executor, &storage, 3), 100);
    assert_eq!(balance(&executor, &storage, 1), FUNDS - 200 - 4 * gas());
    assert_eq!(balance(&executor, &storage, 9), 2 * REWARD + 2 * gas());
}
