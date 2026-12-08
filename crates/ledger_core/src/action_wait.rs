//! How long an action waits before it takes effect (P2P design item 30), as arithmetic with no
//! state: the caller reads the account's definition and the alert levels from the state at the
//! moment it asks, and passes them in. No time at which an action may take effect is stored:
//! it is decided when the action is released, so the same request can have another release
//! point after an alert is raised or lowered.
//!
//! Times are block timestamps, in seconds since the Unix epoch, and waits are in seconds. The
//! alert delay of an account is [`AlertDelays::longest_delay_seconds`] of the levels of its
//! watchtowers.
//!
//! A release point moves with the alert levels, but never past the request's timestamp plus
//! its longest wait ([`longest_action_wait_seconds`], [`longest_lowering_wait_seconds`]). A
//! request whose latest release point does not fit a `u64` is invalid, so every release point
//! of an action in the state, and every time a canceled slot is free from, fits one.

use core::num::NonZeroU64;

use crate::account_definition::AccountDefinition;
use crate::alert_delays::AlertDelays;
use crate::transaction_kinds::AlertLevel;

/// The delay of its own that a transfer or a definition change of the account with
/// `definition` has, in seconds: none when the guardian signed the request beside the
/// account's keys (`signed_with_custodian`), otherwise the account's transfer delay.
pub fn own_delay_seconds(definition: &AccountDefinition, signed_with_custodian: bool) -> u64 {
    if signed_with_custodian {
        0
    } else {
        definition.transfer_delay_seconds()
    }
}

/// How long a transfer or a definition change waits from its request, in seconds: the longer
/// of its own delay ([`own_delay_seconds`]) and `alert_delay_seconds`, never their sum. The
/// action executes at once exactly when this is 0.
///
/// `alert_delay_seconds` is the delay of the highest alert level among the account's
/// watchtowers, 0 when all of them are at no alert. An alert holds every transfer and definition
/// change, one the guardian signed included.
pub fn action_wait_seconds(
    definition: &AccountDefinition,
    signed_with_custodian: bool,
    alert_delay_seconds: u64,
) -> u64 {
    own_delay_seconds(definition, signed_with_custodian).max(alert_delay_seconds)
}

/// How long a canceled slot of transfers or of definition changes stays taken from the request
/// of the canceled action, in seconds: what [`crate::DelayedSlot::is_free`] is asked with. It
/// is what an action waits when the account's keys alone request it, whoever signed the
/// canceled request: the slot does not keep that.
pub fn canceled_slot_wait_seconds(definition: &AccountDefinition, alert_delay_seconds: u64) -> u64 {
    action_wait_seconds(definition, false, alert_delay_seconds)
}

/// How long an alert lowering waits from its request, in seconds, and how long its canceled
/// slot stays taken: the delay of `current_level`, the alert level of the account that lowers
/// it, and nothing else. Neither the account's delay, nor a guardian, nor the alerts
/// of the account's own watchtowers change it.
pub const fn lowering_wait_seconds(alert_delays: &AlertDelays, current_level: AlertLevel) -> u64 {
    alert_delays.delay_seconds(current_level)
}

/// The longest a transfer or a definition change of the account with `definition` can wait
/// from its request, and its slot stay taken once it is canceled, in seconds, whatever the
/// alert levels of the account's watchtowers do meanwhile: the longer of the account's transfer
/// delay and the delay of the highest alert level. The definition cannot change in that time:
/// a change that takes effect drops every delayed action of the account and frees all its
/// slots.
pub fn longest_action_wait_seconds(
    definition: &AccountDefinition,
    alert_delays: &AlertDelays,
) -> u64 {
    definition
        .transfer_delay_seconds()
        .max(alert_delays.highest_delay_seconds())
}

/// The longest an alert lowering can wait from its request, and its slot stay taken once it is
/// canceled, in seconds, whatever the account's level does meanwhile: the delay of the highest
/// alert level.
pub const fn longest_lowering_wait_seconds(alert_delays: &AlertDelays) -> u64 {
    alert_delays.highest_delay_seconds()
}

/// The first block timestamp at which an action requested in a block of timestamp
/// `requested_at` may be released, where it waits `wait_seconds`: their sum. `None` when the
/// sum does not fit a `u64`.
///
/// A request whose latest release point does not fit is invalid, so for an action in the
/// state `None` means that the state breaks its own rule. It is never a time that does not
/// come: a caller does not read it as "not due".
pub const fn release_point(requested_at: NonZeroU64, wait_seconds: u64) -> Option<u64> {
    requested_at.get().checked_add(wait_seconds)
}

#[cfg(test)]
#[path = "action_wait_test.rs"]
mod action_wait_test;
