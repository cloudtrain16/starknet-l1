//! The config row of an account: what the state table `account_configs` holds for an account
//! that set a definition, and the one function that says which config is in force
//! (`docs/agents/ACCOUNT_TX_DESIGN.md`, 3.2 and 3.6).
//!
//! Nothing happens when a pending change becomes due, and nothing ever applies it: the config
//! in force is computed from the row, the records of the watchtowers the stored config names
//! and a block's timestamp ([`AccountConfig::in_force`]). Every rule reads a config through
//! that function. The stored config is rewritten at one point alone, when the account's next
//! change is requested ([`ConfigInForce::with_change_requested`]), and no rule outside this
//! module reads it.

use core::fmt;

use crate::account::AccountRecord;
use crate::account_definition::{AccountDefinition, AccountDefinitionError, DefinitionChange};
use crate::action_wait::change_delay_seconds;
use crate::active_alert::{AlertRecordError, active_alert};
use crate::delay_params::DelayParams;
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::pending_change::PendingChange;
use crate::signer_set::SignerSet;
use crate::time_grid::DueTimeOverflow;
use crate::transaction::Address;

const PENDING_CHANGE_NONE: u8 = 0;
const PENDING_CHANGE_SOME: u8 = 1;

/// Why a config row gives no config in force: the state breaks its own rule, since each of
/// these is refused when the row's pending change is requested, and nothing moves the stored
/// config while a change is pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigRowError {
    /// The pending change was signed by the guardian alone, and the stored config has no
    /// recovery delay.
    GuardianChangeWithoutRecoveryDelay,
    /// The time the pending change is due does not fit a `u64`.
    OwnDueTimeOverflow(DueTimeOverflow),
    /// The end of the spacing after the pending change does not fit a `u64`.
    SpacingEndOverflow(DueTimeOverflow),
    /// The pending change does not apply to the stored config.
    ChangeDoesNotApply(AccountDefinitionError),
    /// The record of `watchtower`, which the stored config names, holds an alert that no
    /// alert action writes.
    WatchtowerAlert {
        watchtower: Address,
        error: AlertRecordError,
    },
}

impl fmt::Display for ConfigRowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GuardianChangeWithoutRecoveryDelay => formatter.write_str(
                "a pending change of the guardian on a config that has no recovery delay",
            ),
            Self::OwnDueTimeOverflow(overflow) => {
                write!(formatter, "a pending change: {overflow}")
            }
            Self::SpacingEndOverflow(overflow) => {
                write!(formatter, "the spacing after a pending change: {overflow}")
            }
            Self::ChangeDoesNotApply(error) => {
                write!(formatter, "a pending change does not apply: {error}")
            }
            Self::WatchtowerAlert { watchtower, error } => {
                write!(formatter, "the watchtower {watchtower}: {error}")
            }
        }
    }
}

impl std::error::Error for ConfigRowError {}

/// A pending change that is not due at a block: it blocks the account's transfers, and a new
/// change is held against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PendingNotDue {
    /// Who signed the pending change. A new change of a weaker set is invalid.
    pub signer_set: SignerSet,
    /// The change's own due time: the first block timestamp, in seconds, at which it is due
    /// unless an alert holds it. A timestamp below it, or one at which an alert holds the
    /// change, is why the change is not due.
    pub own_due_time: u64,
    /// The end of the spacing after the pending change: the first block timestamp, in
    /// seconds, at which a new change of the same signer set may replace it.
    pub spacing_end: u64,
}

/// An account's config as a block reads it: the config in force at the block's timestamp,
/// with what the rules need of the rest of the row.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConfigInForce {
    /// The config in force: the stored config, with the pending change applied when that
    /// change is due.
    pub definition: AccountDefinition,
    /// How many times the account's delayed transfers were canceled. A row of the queue
    /// carries the count it was requested under, and is dead once the two differ.
    pub cancel_count: u64,
    /// The account's pending change when it is not due; `None` when the account has no
    /// pending change or its change is due, which counts as an empty slot.
    pub pending_change: Option<PendingNotDue>,
}

impl ConfigInForce {
    /// The account's row after it requests `change`, signed by `signer_set`, in a block
    /// stamped `requested_at`, in seconds. The stored config becomes the config in force,
    /// which folds in a change that was due; the cancel count grows by one, which cancels
    /// every delayed transfer of the account; and the slot holds the new change, in place of
    /// one that was pending. `None` when the cancel count does not fit a `u64`.
    ///
    /// That the change is valid against this config is for the caller to have checked.
    pub fn with_change_requested(
        self,
        change: DefinitionChange,
        signer_set: SignerSet,
        requested_at: u64,
    ) -> Option<AccountConfig> {
        Some(AccountConfig {
            definition: self.definition,
            cancel_count: self.cancel_count.checked_add(1)?,
            pending_change: Some(PendingChange {
                change,
                signer_set,
                requested_at,
            }),
        })
    }
}

/// An account's config row: the definition it set, how many times its delayed transfers were
/// canceled, and the config change it has pending, if any. An account that set no definition
/// has no row.
///
/// Encoded as its fields in declaration order; the pending change is one byte, 0 for none or
/// 1, then the change.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountConfig {
    /// The stored definition: the account's config as its last folded change left it. A
    /// pending change that is due is in force without being written here.
    definition: AccountDefinition,
    /// How many times the account's delayed transfers were canceled.
    cancel_count: u64,
    /// The config change the account requested last, until its next request folds it into
    /// `definition` or replaces it. `None` for an account that has none.
    pending_change: Option<PendingChange>,
}

impl AccountConfig {
    /// The row of an account that just set `definition`: nothing canceled, nothing pending.
    pub const fn new(definition: AccountDefinition) -> Self {
        Self {
            definition,
            cancel_count: 0,
            pending_change: None,
        }
    }

    /// The row with these fields, as a storage decodes it or a test seeds it. No rule builds
    /// a row this way: a declaration gives [`Self::new`] and a change request
    /// [`ConfigInForce::with_change_requested`].
    pub const fn from_parts(
        definition: AccountDefinition,
        cancel_count: u64,
        pending_change: Option<PendingChange>,
    ) -> Self {
        Self {
            definition,
            cancel_count,
            pending_change,
        }
    }

    /// The stored config, for display alone: what the API shows beside the config in force.
    /// No rule reads it: a rule reads a config through [`Self::in_force`].
    pub const fn stored_definition_for_display(&self) -> &AccountDefinition {
        &self.definition
    }

    /// How many times the account's delayed transfers were canceled.
    pub const fn cancel_count(&self) -> u64 {
        self.cancel_count
    }

    /// The config change in the row's slot, due or not; `None` for an empty slot.
    pub const fn pending_change(&self) -> Option<&PendingChange> {
        self.pending_change.as_ref()
    }

    /// The account's config in force in a block stamped `timestamp`, in seconds, on a network
    /// with `params`: the stored config when the slot is empty or its change is not due, and
    /// the stored config with the change's fields replaced when the change is due.
    ///
    /// A pending change is due at a timestamp that has reached its own due time,
    /// `due(requested at, delay)` with the delay its signer set has in the stored config,
    /// unless an alert holds it. An alert holds a change while it is active, if it is of a
    /// watchtower the stored config names and was raised in a block stamped before the
    /// change's own due time.
    ///
    /// `watchtower_record` gives the record of an address. It is called only for a row whose
    /// slot holds a change, at a timestamp from the change's own due time to less than the
    /// network's longest alert step plus its time grid after it, once per watchtower of the
    /// stored config at most: no alert raised before the own due time is active later.
    /// Nothing is written.
    ///
    /// # Errors
    ///
    /// [`ConfigRowError`] for a row no rule writes.
    pub fn in_force(
        &self,
        timestamp: u64,
        params: &DelayParams,
        watchtower_record: impl FnMut(Address) -> AccountRecord,
    ) -> Result<ConfigInForce, ConfigRowError> {
        let stored = |pending_change| ConfigInForce {
            definition: self.definition.clone(),
            cancel_count: self.cancel_count,
            pending_change,
        };
        let Some(pending_change) = &self.pending_change else {
            return Ok(stored(None));
        };
        let delay_bounds = params.delay_bounds();
        let time_grid = delay_bounds.time_grid();
        let delay_seconds = change_delay_seconds(&self.definition, pending_change.signer_set)
            .ok_or(ConfigRowError::GuardianChangeWithoutRecoveryDelay)?;
        let own_due_time = time_grid
            .due(pending_change.requested_at, delay_seconds)
            .map_err(ConfigRowError::OwnDueTimeOverflow)?;
        if timestamp >= own_due_time
            && !self.is_held(timestamp, own_due_time, params, watchtower_record)?
        {
            return Ok(ConfigInForce {
                definition: self
                    .definition
                    .with_change(&pending_change.change)
                    .map_err(ConfigRowError::ChangeDoesNotApply)?,
                cancel_count: self.cancel_count,
                pending_change: None,
            });
        }
        let spacing_end = time_grid
            .due(
                pending_change.requested_at,
                delay_bounds.min_transfer_delay_seconds(),
            )
            .map_err(ConfigRowError::SpacingEndOverflow)?;
        Ok(stored(Some(PendingNotDue {
            signer_set: pending_change.signer_set,
            own_due_time,
            spacing_end,
        })))
    }

    /// Whether an alert holds the row's pending change, whose own due time `own_due_time` the
    /// block's `timestamp` has reached: an alert of a watchtower the stored config names that
    /// is active at `timestamp` and was raised before `own_due_time`.
    fn is_held(
        &self,
        timestamp: u64,
        own_due_time: u64,
        params: &DelayParams,
        mut watchtower_record: impl FnMut(Address) -> AccountRecord,
    ) -> Result<bool, ConfigRowError> {
        let time_grid = params.delay_bounds().time_grid();
        // An alert raised before the own due time expires less than the longest step plus
        // the grid after it: past that, no record is read.
        let longest_hold_seconds = params
            .alert_delays()
            .longest_step_seconds()
            .checked_add(time_grid.seconds())
            .expect(
                "a network's longest alert step and its time grid are each at most its longest \
                 transfer delay, which is at most 365 days",
            );
        let seconds_past_own_due_time = timestamp
            .checked_sub(own_due_time)
            .expect("the caller checked that the timestamp has reached the own due time");
        if seconds_past_own_due_time >= longest_hold_seconds {
            return Ok(false);
        }
        for watchtower in self.definition.watchtowers() {
            let record = watchtower_record(*watchtower);
            let alert = active_alert(&record, params.alert_delays(), time_grid, timestamp)
                .map_err(|error| ConfigRowError::WatchtowerAlert {
                    watchtower: *watchtower,
                    error,
                })?;
            if alert.is_some_and(|alert| alert.raised_at < own_due_time) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl Encode for AccountConfig {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.definition.encode_to(out);
        self.cancel_count.encode_to(out);
        match &self.pending_change {
            None => out.push(PENDING_CHANGE_NONE),
            Some(pending_change) => {
                out.push(PENDING_CHANGE_SOME);
                pending_change.encode_to(out);
            }
        }
    }
}

impl Decode for AccountConfig {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let definition = AccountDefinition::decode_from(reader)?;
        let cancel_count = reader.read_u64()?;
        let pending_change = match reader.read_u8()? {
            PENDING_CHANGE_NONE => None,
            PENDING_CHANGE_SOME => Some(PendingChange::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "AccountConfig.pending_change",
                    tag,
                });
            }
        };
        Ok(Self {
            definition,
            cancel_count,
            pending_change,
        })
    }
}

#[cfg(test)]
#[path = "account_config_test.rs"]
mod account_config_test;
