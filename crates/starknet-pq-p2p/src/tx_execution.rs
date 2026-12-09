//! Executing one transaction of the account design against the state
//! (`docs/agents/ACCOUNT_TX_DESIGN.md`, parts 3, 4.1 and 6; `docs/agents/WORKING_DESIGN.md`,
//! item 30): the checks that make it valid at its point, and the rows it writes.
//!
//! One function serves a block being applied ([`Executor::apply_kinds`]) and a transaction
//! being checked against the tip ([`Executor::check_kind_at_tip`]), so the two cannot come to
//! disagree. A transaction that fails writes nothing.
//!
//! [`Executor::apply_kinds`]: crate::executor::Executor::apply_kinds
//! [`Executor::check_kind_at_tip`]: crate::executor::Executor::check_kind_at_tip
//!
//! A transaction is an action: a transfer, a config change or an alert. The cancel and the
//! execute of the earlier rules are refused as unknown kinds. Every action is checked in one
//! order:
//!
//! 1. on the body alone: its kind, the network, [`ActionBody::check`], and that a transfer
//!    names a recipient;
//! 2. the nonce;
//! 3. the sender's config in force at the block's timestamp
//!    ([`AccountConfig::in_force`](ledger_core::AccountConfig::in_force)): the config its
//!    first action declares, or the one its row gives. Every rule below reads this config,
//!    and none reads the stored one;
//! 4. the signers: the body's signer set is one the action may have on this account, the
//!    owner's keys sign under the config in force, and for `both` the guardian's keys sign
//!    under the guardian's own config in force;
//! 5. what its kind asks;
//! 6. the gas, then the price;
//! 7. the balance.
//!
//! A transfer pays in its block when its wait is zero, and otherwise becomes a row of the
//! queue of delayed transfers, which a later block's release phase
//! ([`crate::release_phase`]) pays. A config change is written to the one slot of the
//! account's config row, and is in force once it is due without anything being written then.
//! An alert writes the level and the time it was raised to the sender's record.

use ledger_core::transaction::total_amount;
use ledger_core::{
    AccountDefinitionError, Action, ActionBody, ActionBodyError, AlertLevel, AlertRecordError,
    BalanceError, ConfigInForce, ConfigRowError, DefinitionChange, DefinitionDelayError,
    DelayParams, DelayedTransfer, GasEffect, KeyHash, NetworkId, NumRequiredSignatures,
    SignerKeyHashes, SignerSet, TransactionBody, action_gas, active_alert, balance_after,
    change_delay_seconds, fee_in_block, longest_transfer_wait_seconds, max_fee, num_new_recipients,
    num_required_signatures, priority_fee_per_gas, transfer_wait_seconds,
};

use crate::block_state::BlockState;
pub use crate::delayed_queue_in_block::DelayedQueueError;
use crate::hash::{Address, TxHash};
use crate::storage::{AccountConfig, AccountDefinition, AccountRecord, StateStorage};
use crate::transaction::{Amount, Nonce, Transfers};

/// The hashes of the keys whose signatures on a transaction were verified, or proven: what
/// execution compares with the configs in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Signers<'a> {
    /// The keys that signed for the account.
    pub owner: &'a [KeyHash],
    /// The keys that signed for the account's guardian: none unless the body's signer set is
    /// `both`.
    pub custodian: &'a [KeyHash],
}

impl<'a> From<&'a SignerKeyHashes> for Signers<'a> {
    /// The signers of a transaction whose signatures carry `key_hashes`: none, or one key per
    /// role.
    fn from(key_hashes: &'a SignerKeyHashes) -> Self {
        Self {
            owner: key_hashes.owner.as_slice(),
            custodian: key_hashes.custodian.as_slice(),
        }
    }
}

/// What a network fixes for the execution of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionParams {
    /// The network the node is on: a transaction for another is invalid.
    pub network: NetworkId,
    /// The most gas one transaction may have, in the state it executes against.
    pub gas_max: u64,
    /// The network's parameters of delays, alerts and releases.
    pub delay_params: DelayParams,
}

/// What a transaction is charged for its gas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pricing {
    /// In a block at `base_price`: the gas at the base price and at the priority fee.
    InBlock { base_price: u128 },
    /// Before any block: the most the transaction can pay, its gas at its `price`. What
    /// admission holds a transaction to.
    AtMost,
}

/// Whose signers a [`TxFailure`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerRole {
    /// The account's own keys.
    Owner,
    /// The keys of the account's guardian.
    Custodian,
}

/// Why a transaction is invalid at its point: the first check it fails, in the order of the
/// module's list. The release phase of a block reports its broken invariants with the same
/// type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxFailure {
    /// The transaction is a cancel or an execute, which no rule knows.
    UnknownKind,
    /// The body is for `network`, which is not the node's.
    WrongNetwork { network: NetworkId },
    /// An action's body is invalid on its own.
    Body(ActionBodyError),
    /// A transfer names no recipient.
    NoRecipient,
    /// An action's nonce is not its sender's.
    Nonce { expected: u64, found: u64 },
    /// A config has a delay outside the network's bounds: the config an account's first
    /// action declares, or the one a config change gives.
    DelayNotAllowed(DefinitionDelayError),
    /// A config names its own account as its guardian or among its watchtowers: the config an
    /// account's first action declares, or the one a config change gives.
    ConfigNamesItself,
    /// A config names `watchtower`, which is not on the network's whitelist; or an alert was
    /// sent by `watchtower`, which is not on it.
    WatchtowerNotOnWhitelist { watchtower: Address },
    /// The sender set no config: an account past its first action that never declared one.
    NoDefinition,
    /// The config row of `account` gives no config in force: the state breaks its own rule.
    ConfigRow {
        account: Address,
        error: ConfigRowError,
    },
    /// The record of `watchtower`, which a config in force names, holds an alert that no
    /// alert action writes: the state breaks its own rule.
    AlertRecord {
        watchtower: Address,
        error: AlertRecordError,
    },
    /// The body's `signer_set` is not one this action may have on the sender's account: on an
    /// account with a guardian a transfer is signed by both, a config change by the owner or
    /// by both, and an alert by the owner; on an account with none everything is signed by
    /// the owner.
    SignerSetNotAllowed { signer_set: SignerSet },
    /// A signer is not a key of the config it signs under.
    NotAKey { role: SignerRole, key_hash: KeyHash },
    /// A key is among the signers twice.
    SignerTwice { role: SignerRole, key_hash: KeyHash },
    /// The config asks for `threshold` signers, and `num_signers` signed.
    ThresholdNotMet {
        role: SignerRole,
        threshold: u8,
        num_signers: usize,
    },
    /// The body's signer set is the owner alone, and guardian signers came with it.
    UnexpectedCustodianSigners,
    /// The guardian set no config, so nothing says which keys sign for it.
    CustodianHasNoDefinition,
    /// A transfer of an account that has a pending config change which is not due.
    TransferBlockedByPendingChange,
    /// A config change gives no config: its result breaks this rule of the field table.
    ChangeInvalid(AccountDefinitionError),
    /// A config change signed by a weaker signer set than the account's pending change, which
    /// is not due and was signed by `pending_signer_set`.
    ChangeWeakerThanPending { pending_signer_set: SignerSet },
    /// A config change signed by the signer set of the account's pending change, which is not
    /// due, in a block stamped before `spacing_end`, in seconds: the first timestamp at which
    /// it may replace that change.
    ChangeInsideSpacing { spacing_end: u64 },
    /// A config change or an alert whose `priority`, the most it gives the producer per unit
    /// of gas, is above `cap`, the network's cap for its kind.
    PriorityFeeAboveCap { priority: Amount, cap: Amount },
    /// An alert to `level`, which names no step of the network's table.
    AlertLevelNamesNoStep { level: AlertLevel },
    /// An alert whose step is not above the step of the sender's active alert, which is at
    /// `active_level`.
    AlertStepNotAboveActive { active_level: AlertLevel },
    /// An alert whose expiry does not fit a `u64`.
    AlertExpiryOverflow,
    /// A transfer that waits or a config change, in a block so late that a time it needs does
    /// not fit a `u64`. For a transfer: the due time of its timestamp and the longest wait it
    /// can get, whatever alerts are raised meanwhile ([`longest_transfer_wait_seconds`]).
    /// For a config change: the time it is due, or the end of the spacing after it. Refusing
    /// the request is what keeps every release point of a row of the queue, and every time
    /// computed from a config row, within a `u64`.
    RequestTooLate,
    /// The queue of delayed transfers refused a write.
    DelayedQueue(DelayedQueueError),
    /// The release phase read the delayed transfer `tx_id`, whose sender has no config row:
    /// the state breaks its own rule, since a transfer waits only once its account has one.
    DelayedTransferSenderHasNoConfig { tx_id: TxHash },
    /// The amounts of a delayed transfer do not sum to a `u128`: the state breaks its own
    /// rule, since a transfer whose amounts do not is refused at its request
    /// ([`Self::Overflow`]).
    DelayedAmountsOverflow,
    /// The release point of a delayed transfer does not fit a `u64`: the state breaks its own
    /// rule, since a request whose latest release point does not fit is refused
    /// ([`Self::RequestTooLate`]).
    ReleasePointOverflow,
    /// The price is below the block's base price.
    PriceBelowBase,
    /// The gas, in the state the transaction executes against, is above `gas_max`.
    GasAboveMax { gas: u64 },
    /// The sender's balance does not cover what the transaction sends and its fee. A transfer
    /// that waits must cover its amounts too, though only its fee is taken then.
    Balance,
    /// An amount, a fee, a balance, a nonce or a cancel count does not fit its type.
    Overflow,
}

impl From<ActionBodyError> for TxFailure {
    fn from(error: ActionBodyError) -> Self {
        Self::Body(error)
    }
}

impl From<BalanceError> for TxFailure {
    fn from(error: BalanceError) -> Self {
        match error {
            BalanceError::NotCovered => Self::Balance,
            BalanceError::Overflow => Self::Overflow,
        }
    }
}

/// What a transaction that executed took, beside what it wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOutcome {
    /// Its gas, in the state it executed against.
    pub gas: u64,
    /// The part of its fee that is the block producer's: its gas at its priority fee. Zero
    /// under [`Pricing::AtMost`], where no block gives a priority fee.
    pub priority_fee: u128,
    /// Whether it is a transfer that waits: it became a row of the queue of delayed
    /// transfers. A block's validity does not read it.
    pub waits: bool,
}

/// The fee of a transaction of `gas` units under `pricing`, and the producer's part of it.
struct Fee {
    total: Amount,
    priority_fee: u128,
}

impl Fee {
    /// What a transaction of `gas` units that pays this fee took, where `waits` says whether
    /// it became a row of the queue.
    const fn outcome(&self, gas: u64, waits: bool) -> TxOutcome {
        TxOutcome {
            gas,
            priority_fee: self.priority_fee,
            waits,
        }
    }
}

/// Checks 6 of the module's list: the gas against `gas_max`, the price against the base price,
/// and what the gas costs at the prices of whoever pays.
fn fee_of(
    params: &ExecutionParams,
    pricing: Pricing,
    gas: u64,
    price: Amount,
    priority: Amount,
) -> Result<Fee, TxFailure> {
    if gas > params.gas_max {
        return Err(TxFailure::GasAboveMax { gas });
    }
    match pricing {
        Pricing::InBlock { base_price } => {
            let priority_fee_per_gas = priority_fee_per_gas(price, priority, base_price)
                .ok_or(TxFailure::PriceBelowBase)?;
            let total =
                fee_in_block(gas, price, priority, base_price).ok_or(TxFailure::Overflow)?;
            let priority_fee = u128::from(gas)
                .checked_mul(*priority_fee_per_gas)
                .ok_or(TxFailure::Overflow)?;
            Ok(Fee {
                total,
                priority_fee,
            })
        }
        Pricing::AtMost => Ok(Fee {
            total: max_fee(gas, price).ok_or(TxFailure::Overflow)?,
            priority_fee: 0,
        }),
    }
}

/// Whether `signers` sign for the account with `definition`, its config in force: each is one
/// of its keys, none twice, and they are as many as its threshold at least.
fn check_keys(
    role: SignerRole,
    signers: &[KeyHash],
    definition: &AccountDefinition,
) -> Result<(), TxFailure> {
    for (index, key_hash) in signers.iter().enumerate() {
        if !definition.key_hashes().contains(key_hash) {
            return Err(TxFailure::NotAKey {
                role,
                key_hash: *key_hash,
            });
        }
        if signers[..index].contains(key_hash) {
            return Err(TxFailure::SignerTwice {
                role,
                key_hash: *key_hash,
            });
        }
    }
    let threshold = definition.threshold();
    if signers.len() < usize::from(threshold) {
        return Err(TxFailure::ThresholdNotMet {
            role,
            threshold,
            num_signers: signers.len(),
        });
    }
    Ok(())
}

/// The config in force of the account at `address` in a block stamped `now`, with what the
/// rules read of the rest of its row; `None` for an account with no config row. The one way a
/// rule reads a config.
pub(crate) fn config_in_force(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    now: u64,
    address: Address,
) -> Result<Option<ConfigInForce>, TxFailure> {
    let Some(config) = state.account_config(address) else {
        return Ok(None);
    };
    config
        .in_force(now, &params.delay_params, |watchtower| {
            state.account(watchtower)
        })
        .map(Some)
        .map_err(|error| TxFailure::ConfigRow {
            account: address,
            error,
        })
}

/// The longest step, in seconds, among the alerts that are active in a block stamped `now`
/// of the watchtowers `definition` names, where `definition` is a config in force; 0 when
/// none is active.
pub(crate) fn longest_active_alert_step_seconds(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    now: u64,
    definition: &AccountDefinition,
) -> Result<u64, TxFailure> {
    let delay_params = &params.delay_params;
    let mut longest_step_seconds = 0;
    for watchtower in definition.watchtowers() {
        let record = state.account(*watchtower);
        let alert = active_alert(
            &record,
            delay_params.alert_delays(),
            delay_params.delay_bounds().time_grid(),
            now,
        )
        .map_err(|error| TxFailure::AlertRecord {
            watchtower: *watchtower,
            error,
        })?;
        if let Some(alert) = alert {
            longest_step_seconds = longest_step_seconds.max(alert.step_seconds);
        }
    }
    Ok(longest_step_seconds)
}

/// Whether the account at `address` may hold `definition` as its config
/// (`docs/agents/ACCOUNT_TX_DESIGN.md`, 3.1): what a declaration and the config a change
/// gives are held to. Its delays are within the network's bounds, it names its own account
/// neither as its guardian nor among its watchtowers, and every watchtower it names is on the
/// network's whitelist.
fn check_config(
    params: &ExecutionParams,
    address: Address,
    definition: &AccountDefinition,
) -> Result<(), TxFailure> {
    let delay_params = &params.delay_params;
    delay_params
        .delay_bounds()
        .check_definition(definition)
        .map_err(TxFailure::DelayNotAllowed)?;
    if definition.guardian() == Some(address) || definition.watchtowers().contains(&address) {
        return Err(TxFailure::ConfigNamesItself);
    }
    for watchtower in definition.watchtowers() {
        if !delay_params.watchtower_whitelist().contains(watchtower) {
            return Err(TxFailure::WatchtowerNotOnWhitelist {
                watchtower: *watchtower,
            });
        }
    }
    Ok(())
}

/// Whether an action of the kind of `action` may be signed by `signer_set` on an account
/// whose config in force is `definition` (`docs/agents/ACCOUNT_TX_DESIGN.md`, part 1).
fn is_signer_set_allowed(
    definition: &AccountDefinition,
    action: &Action,
    signer_set: SignerSet,
) -> bool {
    if definition.guardian().is_none() {
        return signer_set == SignerSet::Owner;
    }
    match action {
        Action::Transfers(_) => signer_set == SignerSet::Both,
        Action::ChangeDefinition(_) => {
            matches!(signer_set, SignerSet::Owner | SignerSet::Both)
        }
        Action::Alert(_) => signer_set == SignerSet::Owner,
    }
}

/// Check 4 of the module's list for an action whose sender has the config in force
/// `definition`. Returns the guardian's config in force for an action signed by both, which
/// the gas counts the threshold of.
fn check_signers(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    now: u64,
    definition: &AccountDefinition,
    body: &ActionBody,
    signers: Signers<'_>,
) -> Result<Option<AccountDefinition>, TxFailure> {
    let signer_set = body.signer_set;
    if !is_signer_set_allowed(definition, &body.action, signer_set) {
        return Err(TxFailure::SignerSetNotAllowed { signer_set });
    }
    check_keys(SignerRole::Owner, signers.owner, definition)?;
    let guardian = match (signer_set, definition.guardian()) {
        (SignerSet::Both, Some(guardian)) => guardian,
        (SignerSet::Owner, _) => {
            if !signers.custodian.is_empty() {
                return Err(TxFailure::UnexpectedCustodianSigners);
            }
            return Ok(None);
        }
        // `is_signer_set_allowed` let neither through: both on an account with no guardian,
        // and the guardian alone.
        (SignerSet::Both, None) | (SignerSet::Guardian, _) => {
            return Err(TxFailure::SignerSetNotAllowed { signer_set });
        }
    };
    let guardian_definition = config_in_force(state, params, now, guardian)?
        .ok_or(TxFailure::CustodianHasNoDefinition)?
        .definition;
    check_keys(
        SignerRole::Custodian,
        signers.custodian,
        &guardian_definition,
    )?;
    Ok(Some(guardian_definition))
}

/// The sum of the amounts of `transfers` ([`total_amount`], as the original transaction has it):
/// a sum that overflows is invalid.
fn total_of(transfers: &Transfers) -> Result<Amount, TxFailure> {
    total_amount(transfers.as_slice()).ok_or(TxFailure::Overflow)
}

/// The sum of the amounts of a delayed transfer's `transfers`, which its request found to fit a
/// `u128` ([`total_of`]): a sum that does not is the state breaking its own rule.
pub(crate) fn delayed_total_of(transfers: &Transfers) -> Result<Amount, TxFailure> {
    total_amount(transfers.as_slice()).ok_or(TxFailure::DelayedAmountsOverflow)
}

/// Credits each recipient of `transfers` its amount, creating the record of one that has
/// none.
pub(crate) fn pay(
    state: &mut BlockState<'_, impl StateStorage>,
    transfers: &Transfers,
) -> Result<(), TxFailure> {
    for transfer in transfers.as_slice() {
        let mut recipient = state.account(transfer.recipient);
        recipient.balance = Amount(
            recipient
                .balance
                .checked_add(*transfer.amount)
                .ok_or(TxFailure::Overflow)?,
        );
        state.set_account(transfer.recipient, recipient);
    }
    Ok(())
}

/// Executes the transaction with `body`, signed by `signers`, against `state` in a block whose
/// timestamp is `now`, in seconds since the Unix epoch, and returns what it took. On a failure
/// `state` is as it was before.
pub(crate) fn execute_tx(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    body: &TransactionBody,
    signers: Signers<'_>,
) -> Result<TxOutcome, TxFailure> {
    // Check 1 of the module's list: the kind, then the network. Nothing is written before
    // them.
    let TransactionBody::Action(body) = body else {
        return Err(TxFailure::UnknownKind);
    };
    if body.network != params.network {
        return Err(TxFailure::WrongNetwork {
            network: body.network,
        });
    }
    state.checkpoint();
    let outcome = execute_action(state, params, pricing, now, body, signers);
    if outcome.is_err() {
        state.rollback();
    }
    outcome
}

/// An action that passed the checks every kind of action shares (1 to 4 of the module's list),
/// with what the rest of its checks read.
struct CheckedAction<'a> {
    body: &'a ActionBody,
    /// The sender's record, with its nonce raised already.
    sender: AccountRecord,
    /// The sender's config in force, with what the rules read of the rest of its row.
    config: ConfigInForce,
    /// `S` of the gas table: the signatures the state asks of it.
    num_signatures: NumRequiredSignatures,
}

impl CheckedAction<'_> {
    const fn address(&self) -> Address {
        self.body.sender
    }

    /// The fee of the action at `gas` units, at the prices of its body.
    fn fee(&self, params: &ExecutionParams, pricing: Pricing, gas: u64) -> Result<Fee, TxFailure> {
        fee_of(params, pricing, gas, self.body.price, self.body.priority)
    }

    /// The tip cap of a config change and of an alert: the body's `priority` is at most
    /// `cap`. What the body signs is what it may pay, so the cap is held against the field
    /// and not against what a block's base price leaves of it.
    fn check_tip_cap(&self, cap: Amount) -> Result<(), TxFailure> {
        let priority = self.body.priority;
        if priority > cap {
            return Err(TxFailure::PriorityFeeAboveCap { priority, cap });
        }
        Ok(())
    }
}

fn execute_action(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    body: &ActionBody,
    signers: Signers<'_>,
) -> Result<TxOutcome, TxFailure> {
    body.check()?;
    if matches!(&body.action, Action::Transfers(transfers) if transfers.is_empty()) {
        return Err(TxFailure::NoRecipient);
    }
    let mut sender = state.account(body.sender);
    if body.nonce != sender.nonce {
        return Err(TxFailure::Nonce {
            expected: *sender.nonce,
            found: *body.nonce,
        });
    }
    // An account's first action declares its config, which is written whatever the action
    // then does, and is in force from this transaction on. The body's own check bound it to
    // the sender.
    let config = match &body.declaration {
        Some(declaration) => {
            let definition = &declaration.definition;
            check_config(params, body.sender, definition)?;
            let config = AccountConfig::new(definition.clone());
            state.set_account_config(body.sender, Some(config));
            ConfigInForce {
                definition: definition.clone(),
                cancel_count: 0,
                pending_change: None,
            }
        }
        None => config_in_force(state, params, now, body.sender)?.ok_or(TxFailure::NoDefinition)?,
    };
    let guardian_definition = check_signers(state, params, now, &config.definition, body, signers)?;
    let num_signatures = num_required_signatures(&config.definition, guardian_definition.as_ref());
    sender.nonce = Nonce(sender.nonce.checked_add(1).ok_or(TxFailure::Overflow)?);
    let action = CheckedAction {
        body,
        sender,
        config,
        num_signatures,
    };
    match &body.action {
        Action::Transfers(transfers) => {
            request_transfers(state, params, pricing, now, action, transfers)
        }
        Action::ChangeDefinition(change) => {
            request_change(state, params, pricing, now, action, change)
        }
        Action::Alert(level) => request_alert(state, params, pricing, now, action, *level),
    }
}

/// A transfer is refused while its account has a pending change that is not due. Otherwise
/// it waits the longer of the account's transfer delay and the longest alert step active
/// among its watchtowers. With no wait it pays its recipients in its block. With one it
/// becomes a row of the queue under the time it is due: its balance must cover its fee and
/// its amounts, the fee alone is taken, and the amounts move when a block releases the row.
fn request_transfers(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    mut action: CheckedAction<'_>,
    transfers: &Transfers,
) -> Result<TxOutcome, TxFailure> {
    if action.config.pending_change.is_some() {
        return Err(TxFailure::TransferBlockedByPendingChange);
    }
    let definition = &action.config.definition;
    let active_alert_step_seconds =
        longest_active_alert_step_seconds(state, params, now, definition)?;
    let wait_seconds = transfer_wait_seconds(definition, active_alert_step_seconds);
    let total = total_of(transfers)?;
    if wait_seconds == 0 {
        // Its gas is in the state it executes against: before it changes anything.
        let effect = GasEffect::pays(transfers, |address| state.account_exists(*address));
        let gas = action_gas(action.body, action.num_signatures, effect);
        let fee = action.fee(params, pricing, gas)?;
        action.sender.balance = balance_after(action.sender.balance, Amount(0), total, fee.total)?;
        state.set_account(action.address(), action.sender);
        pay(state, transfers)?;
        return Ok(fee.outcome(gas, false));
    }
    let delay_params = &params.delay_params;
    let time_grid = delay_params.delay_bounds().time_grid();
    // The latest release point the row can get, whatever alerts are raised while it waits.
    time_grid
        .due(
            now,
            longest_transfer_wait_seconds(definition, delay_params.alert_delays()),
        )
        .map_err(|_| TxFailure::RequestTooLate)?;
    let release_time = time_grid.due(now, wait_seconds).expect(
        "the wait is at most the longest wait of the transfer, whose due time was just found \
         to fit a u64",
    );
    let num_records_paid_for = num_new_recipients(transfers.as_slice(), |address| {
        state.account_exists(*address)
    });
    let delayed_transfer = DelayedTransfer::new(
        action.body.action_hash(),
        action.address(),
        now,
        action.config.cancel_count,
        u8::try_from(num_records_paid_for).expect("at most MAX_RECIPIENTS, which fits a u8"),
        transfers.clone(),
    )
    .expect("the new recipients of a list of transfers are no more than its transfers");
    let gas = action_gas(
        action.body,
        action.num_signatures,
        GasEffect::delays(&delayed_transfer),
    );
    let fee = action.fee(params, pricing, gas)?;
    // The balance covers the fee and the amounts, and only the fee is taken: nothing is
    // reserved for the release.
    balance_after(action.sender.balance, Amount(0), total, fee.total)?;
    action.sender.balance = balance_after(action.sender.balance, Amount(0), Amount(0), fee.total)?;
    state.set_account(action.address(), action.sender);
    state
        .push_delayed_transfer(release_time, delayed_transfer)
        .map_err(TxFailure::DelayedQueue)?;
    Ok(fee.outcome(gas, true))
}

/// A config change is written to the one slot of the account's row, in place of a change
/// that was pending, and raises the account's cancel count, which cancels its delayed
/// transfers. A change that was due is folded into the stored config first. Nothing else is
/// written, now or when the change becomes due. There is no special case for a delay of zero
/// and none for a change that changes nothing.
fn request_change(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    mut action: CheckedAction<'_>,
    change: &DefinitionChange,
) -> Result<TxOutcome, TxFailure> {
    let delay_params = &params.delay_params;
    let signer_set = action.body.signer_set;
    let definition = &action.config.definition;
    let changed = definition
        .with_change(change)
        .map_err(TxFailure::ChangeInvalid)?;
    check_config(params, action.address(), &changed)?;
    if let Some(pending_change) = action.config.pending_change {
        let pending_signer_set = pending_change.signer_set;
        if signer_set.strength() < pending_signer_set.strength() {
            return Err(TxFailure::ChangeWeakerThanPending { pending_signer_set });
        }
        if signer_set == pending_signer_set && now < pending_change.spacing_end {
            return Err(TxFailure::ChangeInsideSpacing {
                spacing_end: pending_change.spacing_end,
            });
        }
    }
    // The time the change is due and the end of the spacing after it both fit a `u64`, so
    // every later read of the row computes them.
    let delay_seconds = change_delay_seconds(definition, signer_set)
        .expect("the signers were checked: a change is signed by the owner or by both, and each has a delay");
    let delay_bounds = delay_params.delay_bounds();
    let time_grid = delay_bounds.time_grid();
    for seconds in [delay_seconds, delay_bounds.min_transfer_delay_seconds()] {
        time_grid
            .due(now, seconds)
            .map_err(|_| TxFailure::RequestTooLate)?;
    }
    action.check_tip_cap(delay_params.tip_caps().max_config_change_tip)?;
    let gas = action_gas(
        action.body,
        action.num_signatures,
        GasEffect::writes(&changed),
    );
    let fee = action.fee(params, pricing, gas)?;
    action.sender.balance = balance_after(action.sender.balance, Amount(0), Amount(0), fee.total)?;
    let address = action.address();
    let config = action
        .config
        .with_change_requested(change.clone(), signer_set, now)
        .ok_or(TxFailure::Overflow)?;
    state.set_account(address, action.sender);
    state.set_account_config(address, Some(config));
    Ok(fee.outcome(gas, false))
}

/// An alert is raised by an address on the network's whitelist, at a level that names a step
/// of the network's table. It only rises: while the sender's alert is active the new step
/// must be above it, and the alert keeps the time it was first raised. It expires at the due
/// time of that time and its step, and nothing lowers it. It writes the sender's record and
/// nothing else.
fn request_alert(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    mut action: CheckedAction<'_>,
    level: AlertLevel,
) -> Result<TxOutcome, TxFailure> {
    let delay_params = &params.delay_params;
    let watchtower = action.address();
    if !delay_params.watchtower_whitelist().contains(&watchtower) {
        return Err(TxFailure::WatchtowerNotOnWhitelist { watchtower });
    }
    let alert_delays = delay_params.alert_delays();
    let time_grid = delay_params.delay_bounds().time_grid();
    let step_seconds = alert_delays
        .step_seconds(level)
        .ok_or(TxFailure::AlertLevelNamesNoStep { level })?;
    let active_alert = active_alert(&action.sender, alert_delays, time_grid, now)
        .map_err(|error| TxFailure::AlertRecord { watchtower, error })?;
    let raised_at = match active_alert {
        Some(active_alert) => {
            if step_seconds <= active_alert.step_seconds {
                return Err(TxFailure::AlertStepNotAboveActive {
                    active_level: active_alert.level,
                });
            }
            active_alert.raised_at
        }
        None => now,
    };
    time_grid
        .due(raised_at, step_seconds)
        .map_err(|_| TxFailure::AlertExpiryOverflow)?;
    action.check_tip_cap(delay_params.tip_caps().max_alert_tip)?;
    let gas = action_gas(action.body, action.num_signatures, GasEffect::NOTHING);
    let fee = action.fee(params, pricing, gas)?;
    action.sender.balance = balance_after(action.sender.balance, Amount(0), Amount(0), fee.total)?;
    action.sender.alert_level = level;
    action.sender.alert_raised_at = raised_at;
    state.set_account(watchtower, action.sender);
    Ok(fee.outcome(gas, false))
}

#[cfg(test)]
#[path = "tx_execution_test.rs"]
mod tx_execution_test;
