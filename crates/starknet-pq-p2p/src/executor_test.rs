use super::*;
use crate::block::test_support::header;
use crate::hash::BlockHash;
use crate::rules::test_support::rules;
use crate::storage::MemoryStorage;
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
                let mut created = vec![address(2), address(9)];
                created.sort();
                BlockUndo {
                    overwritten: vec![(address(1), record(FUNDS, 0))],
                    created,
                }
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
    storage.write(executor.revert(&storage, &header));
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
    storage.write(executor.revert(&storage, &header));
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
#[should_panic(expected = "has an undo record")]
fn revert_of_a_block_that_was_not_applied_panics() {
    let storage = funded(&[(1, FUNDS)]);
    Executor::new(16).revert(&storage, &block(9, 0));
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
    storage.write(executor.revert(&storage, &second.0));
    let back: Vec<AccountRecord> = [1, 2, 3, 9]
        .iter()
        .map(|seed| executor.view(&storage, address(*seed)))
        .collect();
    assert_eq!(back, after_first);
    storage.write(executor.revert(&storage, &first.0));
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
    storage.write(executor.revert(&storage, &header));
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
    storage.write(vec![WriteOp::PutAccount {
        address: address(1),
        record: record(FUNDS, 4),
    }]);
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
