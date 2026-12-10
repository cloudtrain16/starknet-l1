//! Fee receipts for the transfer format served by the devnet RPC.

use std::collections::HashSet;

use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::Address;
use starknet_pq_p2p::storage::{BlockUndo, StateRow};
use starknet_pq_p2p::transaction::{TxBody, num_created_records, tx_gas};

/// Amounts charged for a transfer in its inclusion block, in base units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeReceipt {
    pub gas: u64,
    pub burned: u128,
    pub priority_fee: u128,
}

/// The undo contains the pre-block value of every credited account. A transfer credits a
/// positive amount, so the first payment to an absent recipient creates it. Later payments
/// find its record, including repeated recipients within one body.
pub(crate) fn for_block(
    header: &BlockHeader,
    bodies: &[TxBody],
    undo: Option<BlockUndo>,
) -> Option<Vec<FeeReceipt>> {
    if bodies.is_empty() {
        return (header.gas == 0).then(Vec::new);
    }
    let mut absent: HashSet<Address> = undo?
        .rows_before
        .iter()
        .filter_map(|row| match row {
            StateRow::Account(address, _) if row.is_absent() => Some(*address),
            _ => None,
        })
        .collect();
    let base_price = u128::from(header.base_price);
    let mut gas_sum = 0u64;
    let mut receipts = Vec::with_capacity(bodies.len());
    for body in bodies {
        let created = num_created_records(body, |address| !absent.remove(address));
        let gas = tx_gas(body, created);
        gas_sum = gas_sum.checked_add(gas)?;
        receipts.push(FeeReceipt {
            gas,
            burned: u128::from(gas) * base_price,
            priority_fee: body
                .priority_fee(base_price)?
                .checked_mul(u128::from(gas))?,
        });
    }
    (gas_sum == header.gas).then_some(receipts)
}
