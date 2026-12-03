use proptest::prelude::*;

use super::*;

#[test]
fn the_priority_fee_is_what_the_price_leaves_up_to_the_priority() {
    // The price leaves 5 above the base price, more than the priority of 3.
    assert_eq!(
        priority_fee_per_gas(Amount(10), Amount(3), 5),
        Some(Amount(3))
    );
    // The price leaves 1, less than the priority.
    assert_eq!(
        priority_fee_per_gas(Amount(6), Amount(3), 5),
        Some(Amount(1))
    );
    // A price at the base price leaves nothing for the producer.
    assert_eq!(
        priority_fee_per_gas(Amount(5), Amount(3), 5),
        Some(Amount(0))
    );
    assert_eq!(
        priority_fee_per_gas(Amount(10), Amount(0), 5),
        Some(Amount(0))
    );
}

#[test]
fn a_price_below_the_base_price_pays_no_fee_at_all() {
    assert_eq!(priority_fee_per_gas(Amount(4), Amount(3), 5), None);
    assert_eq!(fee_in_block(100, Amount(4), Amount(3), 5), None);
    assert_eq!(fee_in_block(0, Amount(4), Amount(3), 5), None);
}

#[test]
fn the_fee_is_the_gas_at_the_base_price_and_the_priority_fee() {
    assert_eq!(
        fee_in_block(100, Amount(10), Amount(3), 5),
        Some(Amount(800))
    );
    assert_eq!(
        fee_in_block(100, Amount(6), Amount(3), 5),
        Some(Amount(600))
    );
    assert_eq!(
        fee_in_block(100, Amount(5), Amount(3), 5),
        Some(Amount(500))
    );
    assert_eq!(fee_in_block(0, Amount(10), Amount(3), 5), Some(Amount(0)));
    assert_eq!(
        fee_in_block(100, Amount(10), Amount(3), 0),
        Some(Amount(300))
    );
}

#[test]
fn the_most_a_transaction_pays_is_its_gas_at_its_price() {
    assert_eq!(max_fee(100, Amount(10)), Some(Amount(1_000)));
    assert_eq!(max_fee(0, Amount(10)), Some(Amount(0)));
    assert_eq!(max_fee(100, Amount(0)), Some(Amount(0)));
}

#[test]
fn a_fee_that_overflows_is_no_fee() {
    assert_eq!(max_fee(2, Amount(u128::MAX)), None);
    assert_eq!(max_fee(1, Amount(u128::MAX)), Some(Amount(u128::MAX)));
    assert_eq!(
        fee_in_block(2, Amount(u128::MAX), Amount(u128::MAX), 1),
        None
    );
    assert_eq!(
        fee_in_block(1, Amount(u128::MAX), Amount(u128::MAX), 1),
        Some(Amount(u128::MAX))
    );
}

#[test]
fn the_balance_covers_what_is_sent_and_the_fee() {
    assert_eq!(
        balance_after(Amount(1_000), Amount(0), Amount(300), Amount(50)),
        Ok(Amount(650))
    );
    // To the last unit.
    assert_eq!(
        balance_after(Amount(350), Amount(0), Amount(300), Amount(50)),
        Ok(Amount(0))
    );
    assert_eq!(
        balance_after(Amount(349), Amount(0), Amount(300), Amount(50)),
        Err(BalanceError::NotCovered)
    );
    assert_eq!(
        balance_after(Amount(0), Amount(0), Amount(0), Amount(0)),
        Ok(Amount(0))
    );
}

#[test]
fn returned_amounts_count_before_the_fee_is_taken() {
    // A cancel of a transfer that holds the whole balance pays its fee from what returns.
    assert_eq!(
        balance_after(Amount(0), Amount(100), Amount(0), Amount(10)),
        Ok(Amount(90))
    );
    assert_eq!(
        balance_after(Amount(5), Amount(100), Amount(0), Amount(105)),
        Ok(Amount(0))
    );
    assert_eq!(
        balance_after(Amount(5), Amount(100), Amount(0), Amount(106)),
        Err(BalanceError::NotCovered)
    );
    // With nothing returned and no balance, no fee can be paid.
    assert_eq!(
        balance_after(Amount(0), Amount(0), Amount(0), Amount(1)),
        Err(BalanceError::NotCovered)
    );
}

#[test]
fn a_sum_that_does_not_fit_is_an_overflow() {
    // The largest balance with the returned amounts, and the first past it, even where the fee
    // would bring the balance left back under the top.
    assert_eq!(
        balance_after(Amount(u128::MAX - 100), Amount(100), Amount(0), Amount(5)),
        Ok(Amount(u128::MAX - 5))
    );
    assert_eq!(
        balance_after(Amount(u128::MAX - 100), Amount(101), Amount(0), Amount(5)),
        Err(BalanceError::Overflow)
    );
    // The largest amounts sent with the fee, and the first past them.
    assert_eq!(
        balance_after(Amount(u128::MAX), Amount(0), Amount(u128::MAX), Amount(0)),
        Ok(Amount(0))
    );
    assert_eq!(
        balance_after(Amount(u128::MAX), Amount(0), Amount(u128::MAX), Amount(1)),
        Err(BalanceError::Overflow)
    );
}

/// An amount anywhere, or near 0, 2^127 or `u128::MAX`: where the sums of the Balance rule
/// cross zero or the top.
fn any_balance_amount() -> impl Strategy<Value = u128> {
    prop_oneof![
        any::<u128>(),
        0u128..=1_000,
        (u128::MAX - 1_000)..=u128::MAX,
        ((1u128 << 127) - 1_000)..=((1u128 << 127) + 1_000),
    ]
}

proptest! {
    /// What admission holds a transaction to still holds in every block that includes it
    /// (original design §2.4): the fee is at most the gas at `price`.
    #[test]
    fn the_fee_never_exceeds_the_gas_at_the_price(
        gas in any::<u64>(),
        price in 0u128..(1 << 60),
        priority in 0u128..(1 << 60),
        base_price in 0u128..(1 << 60),
    ) {
        let paid = fee_in_block(gas, Amount(price), Amount(priority), base_price);
        prop_assert_eq!(paid.is_some(), price >= base_price);
        if let Some(paid) = paid {
            let most = max_fee(gas, Amount(price)).unwrap();
            prop_assert!(paid <= most);
            let priority_fee = priority_fee_per_gas(Amount(price), Amount(priority), base_price)
                .unwrap();
            prop_assert!(*priority_fee <= priority);
            prop_assert!(base_price + *priority_fee <= price);
            prop_assert_eq!(*paid, u128::from(gas) * (base_price + *priority_fee));
        }
    }

    #[test]
    fn the_balance_rule_is_exact(
        balance in 0u128..(1 << 100),
        amounts_returned in 0u128..(1 << 100),
        amounts_sent in 0u128..(1 << 100),
        fee in 0u128..(1 << 100),
    ) {
        let after = balance_after(
            Amount(balance),
            Amount(amounts_returned),
            Amount(amounts_sent),
            Amount(fee),
        );
        let available = balance + amounts_returned;
        let taken = amounts_sent + fee;
        let expected = if available >= taken {
            Ok(Amount(available - taken))
        } else {
            Err(BalanceError::NotCovered)
        };
        prop_assert_eq!(after, expected);
    }

    /// Over every amount, up to the top: an overflow exactly when a sum passes `u128::MAX`,
    /// stated by subtraction so that the expectation itself cannot overflow.
    #[test]
    fn the_balance_rule_is_exact_up_to_the_top(
        balance in any_balance_amount(),
        amounts_returned in any_balance_amount(),
        amounts_sent in any_balance_amount(),
        fee in any_balance_amount(),
    ) {
        let expected = if amounts_returned > u128::MAX - balance || fee > u128::MAX - amounts_sent {
            Err(BalanceError::Overflow)
        } else if balance + amounts_returned < amounts_sent + fee {
            Err(BalanceError::NotCovered)
        } else {
            Ok(Amount(balance + amounts_returned - amounts_sent - fee))
        };
        prop_assert_eq!(
            balance_after(
                Amount(balance),
                Amount(amounts_returned),
                Amount(amounts_sent),
                Amount(fee),
            ),
            expected
        );
    }
}
