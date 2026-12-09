//! The release phase of a block (`docs/agents/ACCOUNT_TX_DESIGN.md`, 4.1 and 4.2): what a
//! block does with the queue of delayed transfers before its first transaction.
//!
//! The phase is a function of the state the block's parent left and of the block's timestamp:
//! nothing in the block's body is for it. It reads the rows of the queue in order while they
//! are ready and fit its budget, and each row it examines is released, rescheduled or
//! dropped. The outcomes, in order, are what the header's `release_commitment` commits to
//! ([`crate::release_outcome`]). It charges nothing: the request of each transfer paid for
//! the weight of its row.

use ledger_core::{DelayedTransferKey, delayed_transfer_weight, transfer_wait_seconds};

use crate::block_state::BlockState;
use crate::release_outcome::{ReleaseEffect, ReleaseOutcome};
use crate::storage::StateStorage;
use crate::transaction::Amount;
use crate::tx_execution::{
    ExecutionParams, TxFailure, config_in_force, delayed_total_of,
    longest_active_alert_step_seconds, pay,
};

/// The least key: the head of the queue is the first row at or after it.
const LEAST_KEY: DelayedTransferKey = DelayedTransferKey {
    release_time: 0,
    sequence_number: 0,
};

/// Runs the release phase of a block stamped `now`, in seconds since the Unix epoch, on
/// `state`, which holds what the block's parent left, and returns the outcome of each row it
/// examined, in order.
///
/// With a budget that starts at the network's `block_release_gas_limit`, it reads the head of
/// the queue until there is none, the head's release time is above `now`, or the head's
/// weight is above what is left of the budget: it stops at the first row that does not fit,
/// and looks for no lighter one behind it. Each row it examines counts its whole weight,
/// whatever becomes of it:
///
/// - a row whose cancel count is not its sender's is deleted: the sender requested a config
///   change since;
/// - a row whose release point, under the sender's config in force and the alerts active at
///   this block among the watchtowers it names, is above `now`, is deleted and written again
///   under that release point;
/// - a row whose sender's balance is below the sum of its amounts is deleted, and nothing of
///   it is paid;
/// - any other row is paid: the sender is debited, each recipient credited, and the row
///   deleted.
///
/// # Errors
///
/// A [`TxFailure`] that names a broken invariant of the state: a row whose sender has no
/// config row ([`TxFailure::DelayedTransferSenderHasNoConfig`]), a config row or a
/// watchtower's record no rule writes, amounts or a release point that do not fit their
/// type, a write the queue refuses. So is a credit that overflows a balance
/// ([`TxFailure::Overflow`]). The block is then invalid and `state` is to be dropped: the
/// phase may have written part of its rows.
pub(crate) fn run_release_phase(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    now: u64,
) -> Result<Vec<ReleaseOutcome>, TxFailure> {
    let time_grid = params.delay_params.delay_bounds().time_grid();
    let mut budget = params.delay_params.block_release_gas_limit();
    let mut outcomes = Vec::new();
    // The walk passes the successor of the key it read last, so it steps over the rows it
    // deleted without reading them again. A row it reschedules is written above `now`, where
    // the walk stops.
    let mut next_key = Some(LEAST_KEY);
    while let Some((key, delayed_transfer)) =
        next_key.and_then(|from| state.first_delayed_transfer(from))
    {
        if key.release_time > now {
            break;
        }
        next_key = key.successor();
        let Some(budget_left) = budget.checked_sub(delayed_transfer_weight(&delayed_transfer))
        else {
            break;
        };
        budget = budget_left;
        let tx_id = delayed_transfer.tx_id();
        let sender_address = delayed_transfer.sender();
        let config = config_in_force(state, params, now, sender_address)?
            .ok_or(TxFailure::DelayedTransferSenderHasNoConfig { tx_id })?;
        state
            .delete_delayed_transfer(key)
            .map_err(TxFailure::DelayedQueue)?;
        let effect = if delayed_transfer.cancel_count() != config.cancel_count {
            ReleaseEffect::DroppedCanceled
        } else {
            let active_alert_step_seconds =
                longest_active_alert_step_seconds(state, params, now, &config.definition)?;
            let release_point = time_grid
                .due(
                    delayed_transfer.requested_at(),
                    transfer_wait_seconds(&config.definition, active_alert_step_seconds),
                )
                .map_err(|_| TxFailure::ReleasePointOverflow)?;
            if release_point > now {
                state
                    .push_delayed_transfer(release_point, delayed_transfer)
                    .map_err(TxFailure::DelayedQueue)?;
                ReleaseEffect::Rescheduled {
                    release_time: release_point,
                }
            } else {
                let total = delayed_total_of(delayed_transfer.transfers())?;
                let mut sender = state.account(sender_address);
                match sender.balance.checked_sub(*total) {
                    Some(balance_left) => {
                        sender.balance = Amount(balance_left);
                        state.set_account(sender_address, sender);
                        pay(state, delayed_transfer.transfers())?;
                        ReleaseEffect::Released
                    }
                    // Nothing is paid, not a part.
                    None => ReleaseEffect::DroppedInsufficientFunds,
                }
            }
        };
        outcomes.push(ReleaseOutcome { tx_id, effect });
    }
    Ok(outcomes)
}

#[cfg(test)]
#[path = "release_phase_test.rs"]
mod release_phase_test;
