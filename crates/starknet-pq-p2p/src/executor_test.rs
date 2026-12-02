use super::*;
use crate::block::test_support::header;
use crate::hash::{BlockHash, TxHash};
use crate::rules::test_support::rules;
use crate::storage::{
    AccountDefinition, AlertLevel, DelayedAction, DelayedSlots, MemoryStorage, Storage,
};
use crate::transaction::test_support::{
    MAX_BASE_PRICE, address, body, one_transfer_gas, one_transfer_gas_creating, signed_by,
    transaction,
};
use crate::transaction::{Transfer, Transfers, TxBody};

const FUNDS: u128 = 10_000_000;
const REWARD: u128 = 1_000_000;
const LIMITS: GasLimits = GasLimits {
    gas_max: ledger_core::GAS_MAX,
    block_gas_limit: ledger_core::BLOCK_GAS_LIMIT,
};

/// The gas of a test transaction whose recipient has a record, as a `u128`.
fn gas_updating() -> u128 {
    u128::from(one_transfer_gas())
}

/// The gas of a test transaction whose transfer creates the recipient's record, as a `u128`.
fn gas_creating() -> u128 {
    u128::from(one_transfer_gas_creating())
}

fn record(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
    }
}

/// A storage where account `seed` holds `balance`, for each pair.
fn funded(accounts: &[(u8, u128)]) -> MemoryStorage {
    let mut storage = MemoryStorage::new();
    storage.write(
        accounts
            .iter()
            .map(|(seed, balance)| {
                WriteOp::PutStateRow(StateRow::Account(address(*seed), record(*balance, 0)))
            })
            .collect(),
    );
    storage
}

/// A header at base price 1 rewarding account `reward_to`, whose transactions have `gas` in
/// all.
fn block(reward_to: u8, gas: u128) -> BlockHeader {
    BlockHeader {
        reward_address: address(reward_to),
        gas: u64::try_from(gas).unwrap(),
        ..header(BlockHash::default(), 0)
    }
}

fn balance(executor: &Executor, storage: &MemoryStorage, seed: u8) -> u128 {
    *executor.view(storage, address(seed)).balance
}

fn apply(
    executor: &mut Executor,
    storage: &MemoryStorage,
    header: &BlockHeader,
    transactions: &[Transaction],
) -> Result<Vec<WriteOp>, StateFailure> {
    let bodies: Vec<TxBody> = transactions
        .iter()
        .map(|transaction| transaction.body.clone())
        .collect();
    executor.apply(storage, &rules(), LIMITS, header, &bodies)
}

/// The writes that revert the block of `header`, the tip, from the undo record `storage`
/// holds for it: the executor reads no node storage, so the record is read here, as the node
/// does.
fn revert(executor: &mut Executor, storage: &MemoryStorage, header: &BlockHeader) -> Vec<WriteOp> {
    let undo = storage
        .block_undo(header.hash())
        .expect("the block was applied: it has an undo record");
    executor.revert(header, undo)
}

#[test]
fn a_table_in_a_block_reads_the_tip_once_and_then_what_the_block_wrote() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    let mut num_reads_at_tip = 0;
    let mut read_at_tip = |value: u32| {
        num_reads_at_tip += 1;
        value
    };
    // The first read of a row is the tip's, and the next is not asked of the tip again.
    assert_eq!(table.read(1, || read_at_tip(10)), 10);
    assert_eq!(table.read(1, || read_at_tip(99)), 10);
    // A written row reads as written, however often it is written.
    table.write(1, 11);
    assert_eq!(table.read(1, || read_at_tip(99)), 11);
    table.write(1, 12);
    assert_eq!(table.read(1, || read_at_tip(99)), 12);
    // Another row, read and never written.
    assert_eq!(table.read(2, || read_at_tip(20)), 20);
    assert_eq!(num_reads_at_tip, 2);
    // What the block wrote: the row once, as it is now and as it was at the tip. The row
    // it only read is no part of it.
    assert_eq!(table.into_written().collect::<Vec<_>>(), vec![(1, 12, 10)]);
}

#[test]
fn a_table_in_a_block_that_wrote_nothing_has_written_nothing() {
    let mut table: TableInBlock<u8, u32> = TableInBlock::new();
    assert_eq!(table.read(1, || 10), 10);
    assert_eq!(table.into_written().count(), 0);
}

#[test]
fn apply_moves_amounts_burns_the_base_fee_and_pays_the_producer_the_priority_fee_and_the_reward() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    // Account 1 sends 100 to account 2, which has no record, at a priority of 2 per gas;
    // account 9 produces the block.
    let tx = transaction(1, 0, 2, 2, 100);
    let header = block(9, gas_creating());
    let ops = apply(&mut executor, &storage, &header, &[tx]).unwrap();
    // Three account rows and the undo record.
    assert_eq!(ops.len(), 4);
    assert_eq!(
        ops[3],
        WriteOp::PutBlockUndo {
            block_hash: header.hash(),
            undo: {
                // The sender as it was, and the two rows the block created as absent ones.
                let mut rows_before = vec![
                    StateRow::Account(address(1), record(FUNDS, 0)),
                    StateRow::Account(address(2), AccountRecord::default()),
                    StateRow::Account(address(9), AccountRecord::default()),
                ];
                rows_before.sort_by_key(StateRow::key);
                BlockUndo { rows_before }
            },
        }
    );
    storage.write(ops);
    // The sender pays the amount, the gas at the block's base price of 1 (burned) and the
    // gas at its priority; not at the price it would have accepted.
    assert_eq!(
        balance(&executor, &storage, 1),
        FUNDS - 100 - gas_creating() - 2 * gas_creating()
    );
    assert_eq!(*executor.view(&storage, address(1)).nonce, 1);
    assert_eq!(balance(&executor, &storage, 2), 100);
    assert_eq!(balance(&executor, &storage, 9), REWARD + 2 * gas_creating());
    // The base fee left the supply.
    let total: u128 = [1, 2, 9]
        .iter()
        .map(|seed| balance(&executor, &storage, *seed))
        .sum();
    assert_eq!(total, FUNDS + REWARD - gas_creating());
    // The table agrees with the cache.
    assert_eq!(
        *storage.account(address(1)).balance,
        FUNDS - 100 - 3 * gas_creating()
    );
    assert_eq!(
        *storage.account(address(9)).balance,
        REWARD + 2 * gas_creating()
    );
}

#[test]
fn the_base_fee_follows_the_blocks_base_price() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let header = BlockHeader {
        base_price: 3,
        ..block(9, gas_creating())
    };
    apply(
        &mut executor,
        &storage,
        &header,
        &[transaction(1, 0, 0, 2, 100)],
    )
    .unwrap();
    assert_eq!(
        balance(&executor, &storage, 1),
        FUNDS - 100 - 3 * gas_creating()
    );
    assert_eq!(
        balance(&executor, &storage, 9),
        REWARD,
        "no priority, the reward alone"
    );
}

#[test]
fn the_priority_fee_is_what_the_price_leaves_above_the_base_price() {
    // A priority of 2 under a price of MAX_BASE_PRICE + 2 = 5.
    let tx = transaction(1, 0, 2, 2, 100);
    assert_eq!(*tx.body.price, MAX_BASE_PRICE + 2);

    // At a base price of 4 the price leaves 1 for the producer.
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let header = BlockHeader {
        base_price: 4,
        ..block(9, gas_creating())
    };
    apply(&mut executor, &storage, &header, std::slice::from_ref(&tx)).unwrap();
    assert_eq!(
        balance(&executor, &storage, 1),
        FUNDS - 100 - 5 * gas_creating()
    );
    assert_eq!(balance(&executor, &storage, 9), REWARD + gas_creating());

    // At a base price above the price the block is invalid.
    let mut executor = Executor::new(16);
    let header = BlockHeader {
        base_price: 6,
        ..block(9, gas_creating())
    };
    assert_eq!(
        apply(&mut executor, &storage, &header, &[tx]),
        Err(StateFailure::PriceBelowBase { index: 0 })
    );
}

#[test]
fn gas_charges_for_a_record_only_where_the_transfer_creates_it() {
    let mut storage = funded(&[(1, FUNDS), (2, FUNDS), (3, FUNDS)]);
    let mut executor = Executor::new(16);
    // To an account that has a record.
    assert_eq!(
        u128::from(executor.gas_at_tip(&storage, &body(1, 0, 0, 2, 5))),
        gas_updating()
    );
    // To one that has none.
    assert_eq!(
        u128::from(executor.gas_at_tip(&storage, &body(1, 0, 0, 7, 5))),
        gas_creating()
    );
    // Two transactions paying the same new address: only the first creates it.
    let txs = [transaction(1, 0, 0, 7, 5), transaction(2, 0, 0, 7, 5)];
    let bodies: Vec<&TxBody> = txs.iter().map(|tx| &tx.body).collect();
    let in_order = u128::from(executor.gas_in_order(&storage, &bodies));
    assert_eq!(in_order, gas_creating() + gas_updating());
    // A header carrying the sum of the gas at the tip is refused; the exact one is applied.
    assert_eq!(
        apply(&mut executor, &storage, &block(9, 2 * gas_creating()), &txs),
        Err(StateFailure::GasMismatch {
            header_gas: u64::try_from(2 * gas_creating()).unwrap(),
            found: in_order,
        })
    );
    let header = block(9, in_order);
    storage.write(apply(&mut executor, &storage, &header, &txs).unwrap());
    assert_eq!(balance(&executor, &storage, 1), FUNDS - 5 - gas_creating());
    assert_eq!(balance(&executor, &storage, 2), FUNDS - 5 - gas_updating());
    // The record exists now: a transfer to it no longer pays for one.
    assert_eq!(
        u128::from(executor.gas_at_tip(&storage, &body(3, 0, 0, 7, 5))),
        gas_updating()
    );
    // Reverting the block removes the record, and the gas is back up.
    storage.write(revert(&mut executor, &storage, &header));
    assert_eq!(
        u128::from(executor.gas_at_tip(&storage, &body(3, 0, 0, 7, 5))),
        gas_creating()
    );
}

#[test]
fn two_transfers_of_one_transaction_to_a_new_address_create_it_once() {
    let storage = funded(&[(1, FUNDS)]);
    let executor = Executor::new(16);
    let twice = TxBody {
        transfers: Transfers::new(vec![
            Transfer {
                recipient: address(7),
                amount: Amount(1),
            },
            Transfer {
                recipient: address(7),
                amount: Amount(2),
            },
        ])
        .unwrap(),
        ..body(1, 0, 0, 7, 1)
    };
    assert_eq!(
        executor.gas_at_tip(&storage, &twice),
        tx_gas(&twice, 1),
        "one record"
    );
}

#[test]
fn revert_restores_the_state_and_deletes_the_created_records() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let txs = [transaction(1, 0, 2, 2, 100)];
    let header = block(9, gas_creating());
    storage.write(apply(&mut executor, &storage, &header, &txs).unwrap());
    assert_eq!(storage.num_accounts(), 3);
    assert_eq!(storage.num_block_undos(), 1);
    storage.write(revert(&mut executor, &storage, &header));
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
    assert_eq!(storage.num_block_undos(), 0);
}

#[test]
fn apply_then_revert_is_the_identity_over_several_blocks() {
    let mut storage = funded(&[(1, FUNDS), (2, FUNDS)]);
    let mut executor = Executor::new(16);
    // 1 pays 2, which exists; 2 pays 3, which does not.
    let first = (
        block(9, gas_updating() + gas_creating()),
        vec![
            transaction(1, 0, 1, 2, 100),
            transaction(2, 0, 4, 3, FUNDS / 2),
        ],
    );
    // 2 and 3 each pay 1, which exists.
    let second = (
        BlockHeader {
            base_price: 2,
            ..block(9, 2 * gas_updating())
        },
        vec![transaction(2, 1, 1, 1, 200), transaction(3, 0, 0, 1, 10)],
    );
    storage.write(apply(&mut executor, &storage, &first.0, &first.1).unwrap());
    let after_first: Vec<AccountRecord> = [1, 2, 3, 9]
        .iter()
        .map(|seed| executor.view(&storage, address(*seed)))
        .collect();
    storage.write(apply(&mut executor, &storage, &second.0, &second.1).unwrap());
    assert_eq!(storage.num_block_undos(), 2);
    storage.write(revert(&mut executor, &storage, &second.0));
    let back: Vec<AccountRecord> = [1, 2, 3, 9]
        .iter()
        .map(|seed| executor.view(&storage, address(*seed)))
        .collect();
    assert_eq!(back, after_first);
    storage.write(revert(&mut executor, &storage, &first.0));
    assert_eq!(executor.view(&storage, address(1)), record(FUNDS, 0));
    assert_eq!(executor.view(&storage, address(2)), record(FUNDS, 0));
    assert_eq!(storage.num_accounts(), 2);
    assert_eq!(storage.num_block_undos(), 0);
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
        let header = block(9, gas_creating() + gas_updating());
        assert_eq!(
            apply(&mut executor, &storage, &header, &[good.clone(), bad]),
            Err(failure)
        );
        assert_eq!(balance(&executor, &storage, 1), FUNDS);
        assert_eq!(balance(&executor, &storage, 2), 0);
        assert_eq!(balance(&executor, &storage, 9), 0);
    }
}

#[test]
fn the_gas_rule_is_checked_against_the_state() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let tx = transaction(1, 0, 1, 2, 100);
    let exact = u64::try_from(gas_creating()).unwrap();
    // The header's gas must be the sum, to the unit.
    for wrong in [exact - 1, exact + 1, 0] {
        assert_eq!(
            apply(
                &mut executor,
                &storage,
                &block(9, u128::from(wrong)),
                std::slice::from_ref(&tx)
            ),
            Err(StateFailure::GasMismatch {
                header_gas: wrong,
                found: gas_creating(),
            })
        );
    }
    // A transaction above `gas_max` in the state it executes against.
    let tight = GasLimits {
        gas_max: exact - 1,
        ..LIMITS
    };
    let header = block(9, gas_creating());
    assert_eq!(
        executor.apply(
            &storage,
            &rules(),
            tight,
            &header,
            std::slice::from_ref(&tx.body)
        ),
        Err(StateFailure::GasAboveMax { index: 0 })
    );
    // A block above the limit.
    let small_block = GasLimits {
        block_gas_limit: exact - 1,
        ..LIMITS
    };
    assert_eq!(
        executor.apply(&storage, &rules(), small_block, &header, &[tx.body]),
        Err(StateFailure::GasAboveLimit)
    );
    assert_eq!(balance(&executor, &storage, 1), FUNDS);
}

#[test]
fn a_block_needs_the_debit_covered_and_admission_the_most_the_transaction_can_cost() {
    let amount = 100;
    let debit = amount + gas_creating() * (1 + 2);
    let max_cost = amount + gas_creating() * (MAX_BASE_PRICE + 2);
    assert!(debit < max_cost - 1);
    let tx = transaction(1, 0, 2, 2, amount);
    let header = block(9, gas_creating());

    // Below the most it can cost: not admitted, but valid in a block at base price 1.
    let short_of_the_bound = funded(&[(1, max_cost - 1)]);
    let mut executor = Executor::new(16);
    assert_eq!(
        executor.check_transaction(&short_of_the_bound, &tx, LIMITS.gas_max),
        TxStateCheck::BalanceNotCovered
    );
    assert!(
        apply(
            &mut executor,
            &short_of_the_bound,
            &header,
            std::slice::from_ref(&tx)
        )
        .is_ok()
    );
    assert_eq!(
        balance(&executor, &short_of_the_bound, 1),
        max_cost - 1 - debit
    );

    // Exactly the bound: admitted.
    let exact = funded(&[(1, max_cost)]);
    let mut executor = Executor::new(16);
    assert_eq!(
        executor.check_transaction(&exact, &tx, LIMITS.gas_max),
        TxStateCheck::Valid {
            gas: one_transfer_gas_creating()
        }
    );

    // Below the debit: the block is invalid; exactly the debit: valid.
    let short_of_the_debit = funded(&[(1, debit - 1)]);
    assert_eq!(
        apply(
            &mut executor,
            &short_of_the_debit,
            &header,
            std::slice::from_ref(&tx)
        ),
        Err(StateFailure::Balance { index: 0 })
    );
    let the_debit = funded(&[(1, debit)]);
    assert!(apply(&mut executor, &the_debit, &header, &[tx]).is_ok());
    assert_eq!(balance(&executor, &the_debit, 1), 0);
}

#[test]
fn a_block_may_hold_several_transactions_of_one_account_with_consecutive_nonces() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let txs = [
        transaction(1, 0, 1, 2, 100),
        transaction(1, 1, 1, 2, 100),
        transaction(1, 2, 1, 3, 100),
    ];
    let header = block(9, gas_creating() + gas_updating() + gas_creating());
    assert!(apply(&mut executor, &storage, &header, &txs).is_ok());
    assert_eq!(*executor.view(&storage, address(1)).nonce, 3);
    assert_eq!(balance(&executor, &storage, 2), 200);
    assert_eq!(balance(&executor, &storage, 3), 100);
    // Out of order, the second one's nonce does not match.
    let mut executor = Executor::new(16);
    let swapped = [txs[1].clone(), txs[0].clone()];
    assert_eq!(
        apply(&mut executor, &storage, &header, &swapped),
        Err(StateFailure::Nonce {
            index: 0,
            expected: 0,
            found: 1
        })
    );
}

#[test]
fn the_producers_income_cannot_be_spent_in_its_own_block_but_received_funds_can() {
    let storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    // Account 9 is the producer and has nothing before the block.
    assert_eq!(
        apply(
            &mut executor,
            &storage,
            &block(9, 2 * gas_creating()),
            &[transaction(1, 0, 50, 2, 1), transaction(9, 0, 1, 2, 1)]
        ),
        Err(StateFailure::Balance { index: 1 })
    );
    // Account 2 spends what account 1 sent it earlier in the block.
    let txs = [
        transaction(1, 0, 1, 2, FUNDS / 2),
        transaction(2, 0, 1, 3, 50),
    ];
    assert!(apply(&mut executor, &storage, &block(9, 2 * gas_creating()), &txs).is_ok());
}

#[test]
fn a_transfer_to_oneself_costs_only_the_fees() {
    let mut storage = funded(&[(1, FUNDS)]);
    let mut executor = Executor::new(16);
    let txs = [transaction(1, 0, 1, 1, 400)];
    let header = block(9, gas_updating());
    storage.write(apply(&mut executor, &storage, &header, &txs).unwrap());
    assert_eq!(balance(&executor, &storage, 1), FUNDS - 2 * gas_updating());
    storage.write(revert(&mut executor, &storage, &header));
    assert_eq!(balance(&executor, &storage, 1), FUNDS);
}

#[test]
fn check_transaction_names_each_outcome() {
    let mut storage = funded(&[(1, FUNDS), (4, FUNDS)]);
    let executor = Executor::new(16);
    let check = |storage: &MemoryStorage, tx: &Transaction| {
        executor.check_transaction(storage, tx, LIMITS.gas_max)
    };
    assert_eq!(
        check(&storage, &transaction(1, 0, 1, 2, 100)),
        TxStateCheck::Valid {
            gas: one_transfer_gas_creating()
        }
    );
    assert_eq!(
        check(&storage, &transaction(1, 0, 1, 4, 100)),
        TxStateCheck::Valid {
            gas: one_transfer_gas()
        }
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
    // The gas at the tip is above `gas_max` only where the transfer creates a record.
    let between = one_transfer_gas();
    assert_eq!(
        executor.check_transaction(&storage, &transaction(1, 0, 1, 2, 100), between),
        TxStateCheck::GasAboveMax
    );
    assert_eq!(
        executor.check_transaction(&storage, &transaction(1, 0, 1, 4, 100), between),
        TxStateCheck::Valid { gas: between }
    );
    // The authorization is not looked at: a body signed by another key passes the state checks.
    assert_eq!(
        check(&storage, &signed_by(7, body(1, 0, 1, 2, 100))),
        TxStateCheck::Valid {
            gas: one_transfer_gas_creating()
        }
    );
    storage.write(vec![WriteOp::PutStateRow(StateRow::Account(
        address(1),
        record(FUNDS, 4),
    ))]);
    assert_eq!(
        check(&storage, &transaction(1, 3, 1, 2, 100)),
        TxStateCheck::Expired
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
        ..body(1, 4, 1, 2, 1)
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
    let first = block(9, gas_creating());
    storage.write(
        apply(
            &mut executor,
            &storage,
            &first,
            &[transaction(1, 0, 1, 2, 100)],
        )
        .unwrap(),
    );
    let second = BlockHeader {
        parent_hash: first.hash(),
        ..first
    };
    storage.write(
        apply(
            &mut executor,
            &storage,
            &second,
            &[transaction(1, 1, 1, 3, 100)],
        )
        .unwrap(),
    );
    assert_eq!(balance(&executor, &storage, 2), 100);
    assert_eq!(balance(&executor, &storage, 3), 100);
    assert_eq!(
        balance(&executor, &storage, 1),
        FUNDS - 200 - 4 * gas_creating()
    );
    assert_eq!(
        balance(&executor, &storage, 9),
        2 * REWARD + 2 * gas_creating()
    );
}

#[test]
fn rows_the_cache_does_not_hold_take_no_room_in_it() {
    // A cache of two records that holds one. A block's rows are then one account and two rows
    // of the delayed tables, which the cache does not take: the two records fit, so the first
    // is kept. Nothing is written to the storage, so a kept record shows as itself and a
    // dropped one as the empty record.
    let storage = MemoryStorage::new();
    let mut executor = Executor::new(2);
    let header = block(9, 0);
    executor.revert(
        &header,
        BlockUndo {
            rows_before: vec![StateRow::Account(address(1), record(700, 3))],
        },
    );
    assert_eq!(executor.view(&storage, address(1)), record(700, 3));
    executor.revert(
        &header,
        BlockUndo {
            rows_before: vec![
                StateRow::Account(address(2), record(500, 1)),
                StateRow::AccountConfig(address(2), None),
                StateRow::DelayedAction(TxHash::from([4; 32]), None),
                StateRow::DelayedByAccount(address(2), DelayedSlots::default()),
            ],
        },
    );
    assert_eq!(executor.view(&storage, address(1)), record(700, 3));
    assert_eq!(executor.view(&storage, address(2)), record(500, 1));
    // A third record does not fit, and the cache is dropped before it takes it.
    executor.revert(
        &header,
        BlockUndo {
            rows_before: vec![StateRow::Account(address(3), record(100, 0))],
        },
    );
    assert_eq!(
        executor.view(&storage, address(1)),
        AccountRecord::default()
    );
    assert_eq!(executor.view(&storage, address(3)), record(100, 0));
}

/// The execution state alone, with no table of node storage behind it.
struct AccountsOnly(HashMap<Address, AccountRecord>);

impl StateStorage for AccountsOnly {
    fn account(&self, address: Address) -> AccountRecord {
        self.0.get(&address).cloned().unwrap_or_default()
    }
    fn account_config(&self, _address: Address) -> Option<AccountDefinition> {
        None
    }
    fn delayed_action(&self, _request_hash: TxHash) -> Option<DelayedAction> {
        None
    }
    fn delayed_by_account(&self, _address: Address) -> DelayedSlots {
        DelayedSlots::default()
    }
}

#[test]
fn apply_and_revert_need_the_execution_state_and_no_node_storage() {
    // A state that is no `Storage`: this compiles only while the executor asks for nothing
    // but the state reads.
    let state = AccountsOnly(HashMap::from([(address(1), record(FUNDS, 0))]));
    let mut executor = Executor::new(16);
    let header = block(9, gas_creating());
    let mut ops = executor
        .apply(&state, &rules(), LIMITS, &header, &[body(1, 0, 2, 2, 100)])
        .unwrap();
    assert_eq!(
        executor.gas_at_tip(&state, &body(3, 0, 0, 2, 5)),
        one_transfer_gas()
    );
    let Some(WriteOp::PutBlockUndo { block_hash, undo }) = ops.pop() else {
        panic!("the last write of an applied block is its undo record");
    };
    assert_eq!(block_hash, header.hash());
    // Reverting takes the record and reads nothing: its writes are the record's rows, then
    // the deletion of the record.
    let mut expected: Vec<WriteOp> = undo
        .rows_before
        .iter()
        .cloned()
        .map(WriteOp::PutStateRow)
        .collect();
    expected.push(WriteOp::DeleteBlockUndo { block_hash });
    assert_eq!(executor.revert(&header, undo), expected);
    assert_eq!(executor.view(&state, address(1)), record(FUNDS, 0));
    assert_eq!(executor.view(&state, address(2)), AccountRecord::default());
}

#[test]
fn the_undo_record_holds_a_row_once_however_many_times_the_block_wrote_it() {
    let storage = funded(&[(1, FUNDS), (2, FUNDS)]);
    let mut executor = Executor::new(16);
    // Account 1 is debited twice and credited once; account 2 is credited once and debited
    // once; account 9 is the producer.
    let txs = [
        transaction(1, 0, 1, 2, 100),
        transaction(2, 0, 1, 1, 30),
        transaction(1, 1, 1, 2, 7),
    ];
    let header = block(9, 3 * gas_updating());
    let ops = apply(&mut executor, &storage, &header, &txs).unwrap();
    let mut rows_before = vec![
        StateRow::Account(address(1), record(FUNDS, 0)),
        StateRow::Account(address(2), record(FUNDS, 0)),
        StateRow::Account(address(9), AccountRecord::default()),
    ];
    rows_before.sort_by_key(StateRow::key);
    assert_eq!(ops.len(), 4);
    assert_eq!(
        ops[3],
        WriteOp::PutBlockUndo {
            block_hash: header.hash(),
            undo: BlockUndo { rows_before },
        }
    );
}

/// The address of generated account `index`. Executing reads no key, so it need not be the
/// hash of one.
fn generated_address(index: u8) -> Address {
    Address::from([index; 32])
}

const NUM_GENERATED_ACCOUNTS: u8 = 6;

/// A generated transaction: accounts by index, and `nonce_offset` above the sender's nonce at
/// the transaction's point in the block, so zero is the valid nonce.
#[derive(Clone, Debug)]
struct GeneratedTx {
    sender: u8,
    nonce_offset: u64,
    priority: u128,
    /// (recipient, amount) of each transfer.
    transfers: Vec<(u8, u128)>,
}

#[derive(Clone, Debug)]
struct GeneratedBlock {
    reward_to: u8,
    base_price: u64,
    txs: Vec<GeneratedTx>,
}

fn generated_tx() -> impl proptest::strategy::Strategy<Value = GeneratedTx> {
    use proptest::prelude::*;
    (
        0..NUM_GENERATED_ACCOUNTS,
        // Mostly the valid nonce; sometimes one that fails the block.
        prop_oneof![9 => Just(0u64), 1 => Just(1u64)],
        0u128..4,
        proptest::collection::vec((0..NUM_GENERATED_ACCOUNTS, 1u128..10_000), 0..4),
    )
        .prop_map(|(sender, nonce_offset, priority, transfers)| GeneratedTx {
            sender,
            nonce_offset,
            priority,
            transfers,
        })
}

fn generated_block() -> impl proptest::strategy::Strategy<Value = GeneratedBlock> {
    use proptest::prelude::*;
    (
        0..NUM_GENERATED_ACCOUNTS,
        1u64..=3,
        proptest::collection::vec(generated_tx(), 0..5),
    )
        .prop_map(|(reward_to, base_price, txs)| GeneratedBlock {
            reward_to,
            base_price,
            txs,
        })
}

/// A record of a generated account before the first block: none, or one that can pay for
/// many transactions, with a small nonce and any alert level.
fn generated_record() -> impl proptest::strategy::Strategy<Value = AccountRecord> {
    use proptest::prelude::*;
    prop_oneof![
        1 => Just(AccountRecord::default()),
        4 => (
            1_000_000_000u128..1_000_000_000_000,
            0u64..5,
            proptest::sample::select(AlertLevel::ALL.to_vec()),
        )
            .prop_map(|(balance, nonce, alert_level)| AccountRecord {
                balance: Amount(balance),
                nonce: Nonce(nonce),
                alert_level,
            }),
    ]
}

/// The bodies of `block` against the state at the tip: each nonce is the sender's at that
/// point of the block, plus the generated offset.
fn generated_bodies(
    executor: &Executor,
    storage: &MemoryStorage,
    block: &GeneratedBlock,
) -> Vec<TxBody> {
    let mut num_sent: HashMap<u8, u64> = HashMap::new();
    block
        .txs
        .iter()
        .map(|tx| {
            let sent = num_sent.entry(tx.sender).or_default();
            let nonce = *executor.view(storage, generated_address(tx.sender)).nonce
                + *sent
                + tx.nonce_offset;
            *sent += 1;
            TxBody {
                sender: generated_address(tx.sender),
                nonce: Nonce(nonce),
                price: Amount(MAX_BASE_PRICE + tx.priority),
                priority: Amount(tx.priority),
                transfers: Transfers::new(
                    tx.transfers
                        .iter()
                        .map(|(recipient, amount)| Transfer {
                            recipient: generated_address(*recipient),
                            amount: Amount(*amount),
                        })
                        .collect(),
                )
                .expect("fewer transfers than the cap"),
                definition: None,
            }
        })
        .collect()
}

/// Every generated account as the executor sees it at the tip.
fn generated_views(executor: &Executor, storage: &MemoryStorage) -> Vec<AccountRecord> {
    (0..NUM_GENERATED_ACCOUNTS)
        .map(|index| executor.view(storage, generated_address(index)))
        .collect()
}

/// Every generated account as the `accounts` table holds it.
fn generated_rows(storage: &MemoryStorage) -> Vec<AccountRecord> {
    (0..NUM_GENERATED_ACCOUNTS)
        .map(|index| storage.account(generated_address(index)))
        .collect()
}

fn total_balance(storage: &MemoryStorage) -> u128 {
    storage
        .state_rows()
        .iter()
        .map(|row| match row {
            StateRow::Account(_, record) => *record.balance,
            // No generated block writes these: the rules that do come with the
            // transactions that declare or change a definition and those that request,
            // release and cancel a delayed action.
            StateRow::AccountConfig(..)
            | StateRow::DelayedAction(..)
            | StateRow::DelayedByAccount(..) => 0,
        })
        .sum()
}

proptest::proptest! {
    /// Undo: after any generated blocks are applied, reverting them newest first leaves the
    /// whole `accounts` table, row for row, as it was before each of them, and no undo record.
    /// On the way: a block that fails changes nothing; the undo record of one that passes
    /// holds exactly the rows it wrote, once each and in key order, as the table held them
    /// before; the supply moves by the reward less the burned base fee; and the executor's
    /// cache, of any size, agrees with the table.
    #[test]
    fn apply_then_revert_leaves_the_accounts_table_as_it_was(
        records in proptest::collection::vec(
            generated_record(),
            usize::from(NUM_GENERATED_ACCOUNTS),
        ),
        blocks in proptest::collection::vec(generated_block(), 1..6),
        cache_capacity in proptest::sample::select(vec![0usize, 1, 3, 64]),
    ) {
        use proptest::{prop_assert, prop_assert_eq};

        let mut storage = MemoryStorage::new();
        storage.write(
            (0..NUM_GENERATED_ACCOUNTS)
                .zip(records)
                .map(|(index, record)| {
                    WriteOp::PutStateRow(StateRow::Account(generated_address(index), record))
                })
                .collect(),
        );
        let mut executor = Executor::new(cache_capacity);
        // Each applied block's header, with the table as it was before the block.
        let mut applied: Vec<(BlockHeader, Vec<StateRow>)> = Vec::new();
        let mut parent_hash = BlockHash::default();
        for block in &blocks {
            let rows_at_tip = storage.state_rows();
            let bodies = generated_bodies(&executor, &storage, block);
            let mut header = BlockHeader {
                parent_hash,
                reward_address: generated_address(block.reward_to),
                base_price: block.base_price,
                ..header(parent_hash, 0)
            };
            // The header's gas is a function of the state: a first attempt without it names
            // the sum, unless a transaction fails or the block is empty.
            let mut outcome = executor.apply(&storage, &rules(), LIMITS, &header, &bodies);
            if let Err(StateFailure::GasMismatch { found, .. }) = outcome {
                prop_assert_eq!(&generated_views(&executor, &storage), &generated_rows(&storage));
                header.gas = u64::try_from(found).expect("the gas of a few transactions");
                outcome = executor.apply(&storage, &rules(), LIMITS, &header, &bodies);
            }
            let Ok(mut ops) = outcome else {
                // A failed block changed neither the table, which got no write, nor the cache.
                prop_assert_eq!(&generated_views(&executor, &storage), &generated_rows(&storage));
                continue;
            };
            let Some(WriteOp::PutBlockUndo { block_hash, undo }) = ops.last().cloned() else {
                panic!("the last write of an applied block is its undo record");
            };
            prop_assert_eq!(block_hash, header.hash());
            let written: Vec<StateRow> = ops[..ops.len() - 1]
                .iter()
                .map(|op| match op {
                    WriteOp::PutStateRow(row) => row.clone(),
                    other => panic!("a write of an applied block that is no state row: {other:?}"),
                })
                .collect();
            // One entry per written row, in strictly rising key order.
            let written_keys: Vec<_> = written.iter().map(StateRow::key).collect();
            let undo_keys: Vec<_> = undo.rows_before.iter().map(StateRow::key).collect();
            prop_assert_eq!(&undo_keys, &written_keys);
            prop_assert!(undo_keys.windows(2).all(|pair| pair[0] < pair[1]), "{undo_keys:?}");
            // Each entry is the row as the table held it before the block.
            for row_before in &undo.rows_before {
                let StateRow::Account(address, record_before) = row_before else {
                    panic!("a generated block writes account rows alone: {row_before:?}");
                };
                prop_assert_eq!(record_before, &storage.account(*address));
            }
            let total_before = total_balance(&storage);
            storage.write(std::mem::take(&mut ops));
            prop_assert_eq!(
                total_balance(&storage),
                total_before + REWARD - u128::from(header.gas) * u128::from(header.base_price)
            );
            prop_assert_eq!(&generated_views(&executor, &storage), &generated_rows(&storage));
            applied.push((header, rows_at_tip));
            parent_hash = header.hash();
        }
        prop_assert_eq!(storage.num_block_undos(), applied.len());
        while let Some((header, rows_before_block)) = applied.pop() {
            storage.write(revert(&mut executor, &storage, &header));
            prop_assert_eq!(&storage.state_rows(), &rows_before_block);
            prop_assert_eq!(&generated_views(&executor, &storage), &generated_rows(&storage));
            prop_assert_eq!(storage.num_block_undos(), applied.len());
        }
    }
}

#[test]
fn revert_writes_back_the_rows_of_every_state_table() {
    use std::num::NonZeroU64;

    use ledger_core::{Action, DelayedSlot, Digest, KeyHash};

    let mut executor = Executor::new(16);
    let header = block(9, 0);
    let (waiting_hash, created_hash) = (TxHash::from([4; 32]), TxHash::from([5; 32]));
    let lowering = DelayedAction::new(
        address(1),
        false,
        Amount(1),
        Amount(0),
        Action::Alert(AlertLevel::None),
    )
    .unwrap();
    let slots = DelayedSlots::new(
        vec![],
        vec![],
        DelayedSlot::Waiting {
            requested_at: NonZeroU64::new(5).expect("5 is above zero"),
            request_hash: waiting_hash,
        },
    )
    .unwrap();
    // One key, a delay of an hour, no guardian.
    let definition =
        AccountDefinition::new(vec![KeyHash(Digest([8; 32]))], 1, 3_600, vec![], None).unwrap();
    // What a block that released one action and requested another would leave behind: the
    // account as it was, its definition as it was, the definition of an account that set its
    // first (absent before), the action it removed, the one it created (absent before), and
    // the account's slots as they were.
    let mut rows_before = vec![
        StateRow::Account(address(1), record(FUNDS, 2)),
        StateRow::AccountConfig(address(1), Some(definition.clone())),
        StateRow::AccountConfig(address(2), None),
        StateRow::DelayedAction(waiting_hash, Some(lowering.clone())),
        StateRow::DelayedAction(created_hash, None),
        StateRow::DelayedByAccount(address(1), slots.clone()),
    ];
    rows_before.sort_by_key(StateRow::key);

    let ops = executor.revert(
        &header,
        BlockUndo {
            rows_before: rows_before.clone(),
        },
    );
    let mut expected: Vec<WriteOp> = rows_before.into_iter().map(WriteOp::PutStateRow).collect();
    expected.push(WriteOp::DeleteBlockUndo {
        block_hash: header.hash(),
    });
    assert_eq!(ops, expected);

    // On a state where the block's own rows stand, the writes put every table back.
    let mut storage = MemoryStorage::new();
    storage.write(vec![
        WriteOp::PutStateRow(StateRow::Account(address(1), record(1, 3))),
        WriteOp::PutStateRow(StateRow::AccountConfig(address(1), None)),
        WriteOp::PutStateRow(StateRow::AccountConfig(
            address(2),
            Some(definition.clone()),
        )),
        WriteOp::PutStateRow(StateRow::DelayedAction(
            created_hash,
            Some(lowering.clone()),
        )),
    ]);
    storage.write(ops);
    assert_eq!(executor.view(&storage, address(1)), record(FUNDS, 2));
    assert_eq!(storage.account(address(1)), record(FUNDS, 2));
    assert_eq!(storage.account_config(address(1)), Some(definition));
    assert_eq!(storage.account_config(address(2)), None);
    assert_eq!(storage.delayed_action(waiting_hash), Some(lowering));
    assert_eq!(storage.delayed_action(created_hash), None);
    assert_eq!(storage.delayed_by_account(address(1)), slots);
}
