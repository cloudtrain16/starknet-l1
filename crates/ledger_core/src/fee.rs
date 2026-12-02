//! What a transaction pays for its gas (original design §2.4, §5.2), and the Balance rule on the account
//! that pays it.
//!
//! A transaction names two prices per unit of gas: `price`, the most it pays, and `priority`,
//! the most of `price` that goes to the block's producer. In a block at `base_price` it pays
//! the base price, which is burned, and its priority fee, which is the producer's. A block
//! includes it only if `price` is at least `base_price`.
//!
//! The prices are those of whoever pays: of an action's or a cancel's own body, and for a
//! release the ones its request left in the delayed action.

use crate::transaction::Amount;

/// The priority fee per unit of gas in a block at `base_price`: what `price` leaves above the
/// base price, up to `priority`. `None` if `price` is below `base_price`: such a block cannot
/// include the transaction.
pub fn priority_fee_per_gas(price: Amount, priority: Amount, base_price: u128) -> Option<Amount> {
    let above_base = price.checked_sub(base_price)?;
    Some(Amount(above_base.min(*priority)))
}

/// What a transaction of `gas` units pays in a block at `base_price`: `gas` times the base
/// price and its priority fee per unit ([`priority_fee_per_gas`]). `None` if `price` is below
/// `base_price`, or on overflow of a `u128`, which no balance covers.
pub fn fee_in_block(gas: u64, price: Amount, priority: Amount, base_price: u128) -> Option<Amount> {
    let priority_fee = priority_fee_per_gas(price, priority, base_price)?;
    let paid_per_gas = base_price.checked_add(*priority_fee)?;
    paid_per_gas.checked_mul(u128::from(gas)).map(Amount)
}

/// The most a transaction of `gas` units can pay for it in any block that includes it: `gas`
/// times `price`, which [`fee_in_block`] never exceeds. What the pool holds a transaction to,
/// since it does not know the base price of the block that will include it. `None` on overflow
/// of a `u128`, which no balance covers.
pub fn max_fee(gas: u64, price: Amount) -> Option<Amount> {
    price.checked_mul(u128::from(gas)).map(Amount)
}

/// The Balance rule: the balance a transaction leaves its payer with, where the payer's balance
/// is `balance` before it. `amounts_returned` come back to the payer by this same transaction
/// (the amounts of a delayed transfer that a cancel or a definition change drops) and count
/// before anything is taken: `amounts_sent`, what the transaction moves out of the balance,
/// and `fee`, which is [`fee_in_block`] in a block and [`max_fee`] in the pool.
///
/// `None` when the balance with the returned amounts does not cover the amounts sent and the
/// fee, or on overflow of a `u128`: the transaction is then invalid.
pub fn balance_after(
    balance: Amount,
    amounts_returned: Amount,
    amounts_sent: Amount,
    fee: Amount,
) -> Option<Amount> {
    let available = balance.checked_add(*amounts_returned)?;
    let taken = amounts_sent.checked_add(*fee)?;
    available.checked_sub(taken).map(Amount)
}

#[cfg(test)]
#[path = "fee_test.rs"]
mod fee_test;
