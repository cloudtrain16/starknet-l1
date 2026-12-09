//! How long a transfer and a config change wait (`docs/agents/ACCOUNT_TX_DESIGN.md`, parts 1,
//! 3.2 and 4.1), as arithmetic with no state: the caller computes the account's config in
//! force and reads the alerts of its watchtowers, and passes them in.
//!
//! Waits are in seconds of block time. The time something is due is
//! [`TimeGrid::due`](crate::TimeGrid::due) of the timestamp of its request and its wait.

use crate::account_definition::AccountDefinition;
use crate::account_delays::RecoveryDelay;
use crate::alert_delays::AlertDelays;
use crate::signer_set::SignerSet;

/// How long a transfer of the account with `definition`, its config in force, waits from its
/// request, in seconds: the longer of the account's transfer delay and
/// `active_alert_step_seconds`, never their sum. The transfer pays in its block exactly when
/// this is 0.
///
/// `active_alert_step_seconds` is the longest step among the alerts of the account's
/// watchtowers that are active at the block that asks, 0 when none is. It counts whoever
/// signed the transfer.
pub fn transfer_wait_seconds(
    definition: &AccountDefinition,
    active_alert_step_seconds: u64,
) -> u64 {
    definition
        .transfer_delay_seconds()
        .max(active_alert_step_seconds)
}

/// The longest a transfer of the account with `definition` can wait from its request, in
/// seconds, whatever alerts its watchtowers raise meanwhile: the longer of the account's
/// transfer delay and the longest step of `alert_delays`. A transfer whose due time under
/// this wait does not fit a `u64` is refused at its request, so every release point it can
/// get fits one.
pub fn longest_transfer_wait_seconds(
    definition: &AccountDefinition,
    alert_delays: &AlertDelays,
) -> u64 {
    definition
        .transfer_delay_seconds()
        .max(alert_delays.longest_step_seconds())
}

/// The delay of a config change that `signer_set` signed, on the account with `definition`,
/// its stored config, in seconds: the transfer delay for [`SignerSet::Both`], the owner delay
/// for [`SignerSet::Owner`] and the recovery delay for [`SignerSet::Guardian`]. `None` for a
/// guardian's change on an account whose recovery delay is "never": no such change is valid.
pub fn change_delay_seconds(definition: &AccountDefinition, signer_set: SignerSet) -> Option<u64> {
    match signer_set {
        SignerSet::Both => Some(definition.transfer_delay_seconds()),
        SignerSet::Owner => Some(definition.owner_delay_seconds()),
        SignerSet::Guardian => match definition.recovery_delay() {
            RecoveryDelay::Never => None,
            RecoveryDelay::After(recovery_delay_seconds) => Some(recovery_delay_seconds),
        },
    }
}

#[cfg(test)]
#[path = "action_wait_test.rs"]
mod action_wait_test;
