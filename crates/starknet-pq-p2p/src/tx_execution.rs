//! Executing one transaction of the account design against the state (design §4.2; item 30 of
//! the list of differences from the original design): the checks that make it valid at its point, and
//! the rows it writes.
//!
//! One function serves a block being applied ([`Executor::apply_kinds`]) and a transaction
//! being checked against the tip ([`Executor::check_kind_at_tip`]), so the two cannot come to
//! disagree. A transaction that fails writes nothing.
//!
//! [`Executor::apply_kinds`]: crate::executor::Executor::apply_kinds
//! [`Executor::check_kind_at_tip`]: crate::executor::Executor::check_kind_at_tip
//!
//! Every transaction is checked in one order:
//!
//! 1. on the body alone: the network, and for an action [`ActionBody::check`];
//! 2. the payer: the sender of an action, or the account of the delayed action a cancel or an
//!    execute names;
//! 3. the nonce, for an action;
//! 4. the signers, for an action and a cancel, against the payer's definition, and against the
//!    custody guardian's own for a transaction signed with the custodian; for a cancel, its
//!    form first: signed with the custodian exactly when the action it names was;
//! 5. what its kind asks;
//! 6. the gas, then the price;
//! 7. the balance.
//!
//! Every kind is built: a transfer, which pays at once or waits; a definition change, which
//! takes effect at once or waits, and drops every other delayed action of its account when it
//! takes effect; an alert, which raises the account's level at once or waits as a lowering; the
//! execute that releases any of them; and a cancel of any of them.

use core::num::NonZeroU64;

use ledger_core::{
    AccountDefinitionError, Action, ActionBody, ActionBodyError, ActionTag, AlertLevel,
    BalanceError, CancelBody, DefinitionChange, DelayParams, DelayedSlot, DelayedSlots,
    ExecuteBody, GasEffect, KeyHash, NetworkId, NumRequiredSignatures, SignerKeyHashes,
    TakeSlotError, TransactionBody, action_gas, action_wait_seconds, balance_after, cancel_gas,
    canceled_slot_wait_seconds, fee_in_block, longest_action_wait_seconds,
    longest_lowering_wait_seconds, lowering_wait_seconds, max_fee, num_required_signatures,
    priority_fee_per_gas, release_gas, release_point,
};

use ledger_core::transaction::total_amount;

use crate::block_state::BlockState;
use crate::hash::{Address, TxHash};
use crate::storage::{AccountDefinition, AccountRecord, DelayedAction, StateStorage};
use crate::transaction::{Amount, Nonce, Transfers};

/// The hashes of the keys whose signatures on a transaction were verified, or proven: what
/// execution compares with the definitions in the state. An execute has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Signers<'a> {
    /// The keys that signed for the account.
    pub owner: &'a [KeyHash],
    /// The keys that signed for the account's custody guardian: none unless the transaction
    /// is signed with the custodian.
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
    /// The network's parameters of delayed actions.
    pub delay_params: DelayParams,
}

/// What a transaction is charged for its gas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pricing {
    /// In a block at `base_price`: the gas at the base price and at the priority fee.
    InBlock { base_price: u128 },
    /// Before any block: the most the transaction can pay, its gas at its `price`. What
    /// admission holds a transaction to (original design §2.4).
    AtMost,
}

/// Whose signers a [`TxFailure`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerRole {
    /// The account's own keys.
    Owner,
    /// The keys of the account's custody guardian.
    Custodian,
}

/// Why a transaction is invalid at its point: the first check it fails, in the order of the
/// module's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxFailure {
    /// The body is for `network`, which is not the node's.
    WrongNetwork { network: NetworkId },
    /// An action's body is invalid on its own.
    Body(ActionBodyError),
    /// A cancel or an execute names a request under which no action waits.
    NoDelayedAction,
    /// An action's nonce is not its sender's.
    Nonce { expected: u64, found: u64 },
    /// A definition has a delay of `delay_seconds`, which is neither none nor at least the
    /// network's shortest: the one an account's first action declares, or the one a definition
    /// change gives, at its request.
    DelayNotAllowed { delay_seconds: u64 },
    /// The payer set no definition: for an action, an account past its first action that
    /// never declared one; for a cancel or an execute, the state breaks its own rule, since an
    /// action waits only once its account has a definition.
    NoDefinition,
    /// A signer is not a key of the definition it signs under.
    NotAKey { role: SignerRole, key_hash: KeyHash },
    /// A key is among the signers twice.
    SignerTwice { role: SignerRole, key_hash: KeyHash },
    /// The definition asks for `threshold` signers, and `num_signers` signed.
    ThresholdNotMet {
        role: SignerRole,
        threshold: u8,
        num_signers: usize,
    },
    /// The transaction is not signed with the custodian, and custodian signers came with it.
    UnexpectedCustodianSigners,
    /// The transaction is signed with the custodian, and the account's definition names no
    /// custody guardian.
    NoCustodyGuardian,
    /// The custody guardian set no definition, so nothing says which keys sign for it.
    CustodianHasNoDefinition,
    /// A definition change gives no definition: its result breaks this rule of the field
    /// table. Checked when the request executes, so only a change that applies ever waits.
    ChangeInvalid(AccountDefinitionError),
    /// A definition change gives the definition it changes (open question 7 of the
    /// transactions design, decided provisionally as recommended: invalid, like an alert at the
    /// current level).
    ChangesNothing,
    /// A definition change makes the account its own custody guardian, which would let its
    /// keys alone co-sign and so skip its delay (open question 13, decided provisionally as
    /// recommended: invalid).
    CustodianIsSelf,
    /// An alert to `level`, the level the account is at.
    AlertAtCurrentLevel { level: AlertLevel },
    /// A request must wait and its list has no free slot, or the slots refuse it otherwise.
    Slot(TakeSlotError),
    /// A request must wait, in a block whose timestamp is 0: a slot's time is above 0.
    WaitsAtTimeZero,
    /// A request must wait, in a block so late that its latest release point does not fit a
    /// `u64`: the block's timestamp plus the longest it can wait, whatever the alert levels do
    /// meanwhile ([`longest_action_wait_seconds`], or [`longest_lowering_wait_seconds`] for an
    /// alert lowering). Refusing it is what keeps every release point of an action in the
    /// state, and every time a canceled slot is free from, within a `u64`.
    RequestTooLate,
    /// A cancel is not in the form of the action it names, which was signed with the
    /// custodian exactly when `action_signed_with_custodian`.
    CancelFormMismatch { action_signed_with_custodian: bool },
    /// A delayed action has no slot of its account: the state breaks its own rule.
    NoSlotOfAction,
    /// A slot of an account names a request under which no action waits: the state breaks
    /// its own rule.
    NoActionOfSlot,
    /// The amounts of a delayed transfer do not sum to a `u128`: the state breaks its own
    /// rule, since a transfer whose amounts do not is refused at its request
    /// ([`Self::Overflow`]).
    DelayedAmountsOverflow,
    /// A delayed definition change does not apply to the account's definition at its release,
    /// for the reason the error gives: the state breaks its own rule, since a change that does
    /// not apply is refused at its request ([`Self::ChangeInvalid`]) and nothing changes the
    /// definition while the change waits: a change that takes effect drops it.
    DelayedChangeInvalid(AccountDefinitionError),
    /// An execute names an action whose release point does not fit a `u64`: the state breaks
    /// its own rule, since a request whose latest release point does not fit is refused
    /// ([`Self::RequestTooLate`]).
    ReleasePointOverflow,
    /// An execute before the action's release point: `release_point`, the first block
    /// timestamp at which the action is due, in seconds since the Unix epoch.
    NotDue { release_point: u64 },
    /// The price is below the block's base price.
    PriceBelowBase,
    /// The gas, in the state the transaction executes against, is above `gas_max`.
    GasAboveMax { gas: u64 },
    /// The payer's balance, with what the transaction returns to it, does not cover what it
    /// sends and its fee.
    Balance,
    /// An amount, a fee, a balance or a nonce does not fit its type.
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
    /// Whether it became a delayed action of its account: a transfer, a definition change or
    /// an alert lowering that waits for its execute. A block's validity does not read it.
    pub waits: bool,
}

/// The fee of a transaction of `gas` units under `pricing`, and the producer's part of it.
struct Fee {
    total: Amount,
    priority_fee: u128,
}

impl Fee {
    /// What a transaction of `gas` units that pays this fee took, where `waits` says whether
    /// it became a delayed action.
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

/// Whether `signers` sign for the account with `definition`: each is one of its keys, none
/// twice, and they are as many as its threshold at least.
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

/// Check 4 of the module's list for an action or a cancel of the account with `definition`.
/// Returns the definition of the custody guardian for a transaction signed with the custodian,
/// which the gas counts the threshold of.
fn check_signers(
    state: &mut BlockState<'_, impl StateStorage>,
    definition: &AccountDefinition,
    signed_with_custodian: bool,
    signers: Signers<'_>,
) -> Result<Option<AccountDefinition>, TxFailure> {
    check_keys(SignerRole::Owner, signers.owner, definition)?;
    if !signed_with_custodian {
        if !signers.custodian.is_empty() {
            return Err(TxFailure::UnexpectedCustodianSigners);
        }
        return Ok(None);
    }
    let custodian = definition
        .custody_guardian()
        .ok_or(TxFailure::NoCustodyGuardian)?;
    let custodian_definition = state
        .account_config(custodian)
        .ok_or(TxFailure::CustodianHasNoDefinition)?;
    check_keys(
        SignerRole::Custodian,
        signers.custodian,
        &custodian_definition,
    )?;
    Ok(Some(custodian_definition))
}

/// The alert delay of the account with `definition` now, in seconds: the delay of the highest
/// alert level among its AI guardians.
fn alert_delay_seconds(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    definition: &AccountDefinition,
) -> u64 {
    params.delay_params.alert_delays().longest_delay_seconds(
        definition
            .ai_guardians()
            .iter()
            .map(|guardian| state.account(*guardian).alert_level),
    )
}

/// The sum of the amounts of `transfers` ([`total_amount`], as the original design's transaction has it):
/// a sum that overflows is invalid.
fn total_of(transfers: &Transfers) -> Result<Amount, TxFailure> {
    total_amount(transfers.as_slice()).ok_or(TxFailure::Overflow)
}

/// The sum of the amounts of a delayed transfer's `transfers`, which its request found to fit a
/// `u128` ([`total_of`]): a sum that does not is the state breaking its own rule.
fn delayed_total_of(transfers: &Transfers) -> Result<Amount, TxFailure> {
    total_amount(transfers.as_slice()).ok_or(TxFailure::DelayedAmountsOverflow)
}

/// Credits each recipient of `transfers` its amount, creating the record of one that has
/// none.
fn pay(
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
    // Check 1 of the module's list for every kind: the network. Nothing is written before it.
    let network = body.network();
    if network != params.network {
        return Err(TxFailure::WrongNetwork { network });
    }
    state.checkpoint();
    let outcome = match body {
        TransactionBody::Action(body) => execute_action(state, params, pricing, now, body, signers),
        TransactionBody::Cancel(body) => execute_cancel(state, params, pricing, body, signers),
        TransactionBody::Execute(body) => execute_release(state, params, pricing, now, body),
    };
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
    /// The sender's definition: the one in the state, or the one its first action declares.
    definition: AccountDefinition,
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
    let mut sender = state.account(body.sender);
    if body.nonce != sender.nonce {
        return Err(TxFailure::Nonce {
            expected: *sender.nonce,
            found: *body.nonce,
        });
    }
    // An account's first action declares its definition, which is written whether the action
    // then takes effect or waits. The body's own check bound it to the sender.
    let definition = match &body.declaration {
        Some(declaration) => {
            let definition = &declaration.definition;
            if !params.delay_params.allows(definition) {
                return Err(TxFailure::DelayNotAllowed {
                    delay_seconds: definition.delay_seconds(),
                });
            }
            state.set_account_config(body.sender, Some(definition.clone()));
            definition.clone()
        }
        None => state
            .account_config(body.sender)
            .ok_or(TxFailure::NoDefinition)?,
    };
    let custodian_definition =
        check_signers(state, &definition, body.signed_with_custodian, signers)?;
    let num_signatures = num_required_signatures(&definition, custodian_definition.as_ref());
    sender.nonce = Nonce(sender.nonce.checked_add(1).ok_or(TxFailure::Overflow)?);
    let action = CheckedAction {
        body,
        sender,
        definition,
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

/// A transfer pays its recipients at once when its wait is 0. Otherwise its amounts leave the
/// balance now and stay in the delayed action until its release pays them, or its cancel or a
/// drop returns them.
fn request_transfers(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    mut action: CheckedAction<'_>,
    transfers: &Transfers,
) -> Result<TxOutcome, TxFailure> {
    let alert_delay_seconds = alert_delay_seconds(state, params, &action.definition);
    let wait_seconds = action_wait_seconds(
        &action.definition,
        action.body.signed_with_custodian,
        alert_delay_seconds,
    );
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
    let slots = take_request_slot(
        state,
        params,
        now,
        &action,
        ActionTag::Transfers,
        canceled_slot_wait_seconds(&action.definition, alert_delay_seconds),
        longest_action_wait_seconds(&action.definition, params.delay_params.alert_delays()),
    )?;
    let gas = action_gas(action.body, action.num_signatures, GasEffect::WAITS);
    let fee = action.fee(params, pricing, gas)?;
    action.sender.balance = balance_after(action.sender.balance, Amount(0), total, fee.total)?;
    write_request(state, action, slots);
    Ok(fee.outcome(gas, true))
}

/// A definition change takes effect at once when its wait is 0: it replaces the definition
/// and drops every other delayed action of the account. Otherwise it waits in a slot of its
/// own list. Either way it must apply to the definition now, which nothing can alter while it
/// waits: a change that takes effect drops it.
fn request_change(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    mut action: CheckedAction<'_>,
    change: &DefinitionChange,
) -> Result<TxOutcome, TxFailure> {
    let changed = changed_definition(params, &action.definition, change, action.address())?;
    let alert_delay_seconds = alert_delay_seconds(state, params, &action.definition);
    let wait_seconds = action_wait_seconds(
        &action.definition,
        action.body.signed_with_custodian,
        alert_delay_seconds,
    );
    if wait_seconds == 0 {
        let gas = action_gas(
            action.body,
            action.num_signatures,
            GasEffect::writes(&changed),
        );
        let fee = action.fee(params, pricing, gas)?;
        let returned = drop_delayed_actions(state, action.address())?;
        action.sender.balance =
            balance_after(action.sender.balance, returned, Amount(0), fee.total)?;
        let address = action.address();
        state.set_account(address, action.sender);
        state.set_account_config(address, Some(changed));
        return Ok(fee.outcome(gas, false));
    }
    let slots = take_request_slot(
        state,
        params,
        now,
        &action,
        ActionTag::ChangeDefinition,
        canceled_slot_wait_seconds(&action.definition, alert_delay_seconds),
        longest_action_wait_seconds(&action.definition, params.delay_params.alert_delays()),
    )?;
    let gas = action_gas(action.body, action.num_signatures, GasEffect::WAITS);
    let fee = action.fee(params, pricing, gas)?;
    action.sender.balance = balance_after(action.sender.balance, Amount(0), Amount(0), fee.total)?;
    write_request(state, action, slots);
    Ok(fee.outcome(gas, true))
}

/// An alert that raises the account's level takes effect at once, and drops a lowering that
/// waits. One that lowers it waits in the account's lowering slot for the delay of the level
/// it is at, and for nothing else: neither the account's own delay, nor its custody guardian,
/// nor its own AI guardians count. One at the account's level is invalid.
fn request_alert(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    mut action: CheckedAction<'_>,
    level: AlertLevel,
) -> Result<TxOutcome, TxFailure> {
    let current_level = action.sender.alert_level;
    if level == current_level {
        return Err(TxFailure::AlertAtCurrentLevel { level });
    }
    if level > current_level {
        let gas = action_gas(action.body, action.num_signatures, GasEffect::NOTHING);
        let fee = action.fee(params, pricing, gas)?;
        action.sender.balance =
            balance_after(action.sender.balance, Amount(0), Amount(0), fee.total)?;
        action.sender.alert_level = level;
        drop_waiting_lowering(state, action.address())?;
        state.set_account(action.address(), action.sender);
        return Ok(fee.outcome(gas, false));
    }
    let alert_delays = params.delay_params.alert_delays();
    let slots = take_request_slot(
        state,
        params,
        now,
        &action,
        ActionTag::Alert,
        lowering_wait_seconds(alert_delays, current_level),
        longest_lowering_wait_seconds(alert_delays),
    )?;
    let gas = action_gas(action.body, action.num_signatures, GasEffect::WAITS);
    let fee = action.fee(params, pricing, gas)?;
    action.sender.balance = balance_after(action.sender.balance, Amount(0), Amount(0), fee.total)?;
    write_request(state, action, slots);
    Ok(fee.outcome(gas, true))
}

/// The definition `change` gives the account at `address`, whose definition is `definition`:
/// a definition, one the network allows, other than `definition`, and one that does not make
/// the account its own custody guardian.
fn changed_definition(
    params: &ExecutionParams,
    definition: &AccountDefinition,
    change: &DefinitionChange,
    address: Address,
) -> Result<AccountDefinition, TxFailure> {
    let changed = definition
        .with_change(change)
        .map_err(TxFailure::ChangeInvalid)?;
    if !params.delay_params.allows(&changed) {
        return Err(TxFailure::DelayNotAllowed {
            delay_seconds: changed.delay_seconds(),
        });
    }
    if changed == *definition {
        return Err(TxFailure::ChangesNothing);
    }
    if changed.custody_guardian() == Some(address) {
        return Err(TxFailure::CustodianIsSelf);
    }
    Ok(changed)
}

/// Gives the request `action`, included in a block of timestamp `now`, the leftmost free slot
/// of the list of `tag` among its sender's slots, where a canceled slot is free once
/// `canceled_wait_seconds` have passed since its request. Returns the slots to write.
///
/// The request is refused unless `now` plus `longest_wait_seconds`, the longest it can wait
/// or its slot stay taken once it is canceled, fits a `u64`. Every later time of the request
/// is at most that, so none of them overflows.
fn take_request_slot(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    now: u64,
    action: &CheckedAction<'_>,
    tag: ActionTag,
    canceled_wait_seconds: u64,
    longest_wait_seconds: u64,
) -> Result<DelayedSlots, TxFailure> {
    let requested_at = NonZeroU64::new(now).ok_or(TxFailure::WaitsAtTimeZero)?;
    if release_point(requested_at, longest_wait_seconds).is_none() {
        return Err(TxFailure::RequestTooLate);
    }
    let mut slots = state.delayed_by_account(action.address());
    slots
        .take_slot(
            tag,
            action.body.action_hash(),
            requested_at,
            params.delay_params.max_pending_transfers(),
            canceled_wait_seconds,
        )
        .map_err(TxFailure::Slot)?;
    Ok(slots)
}

/// Writes a request that waits: the sender's record, the delayed action under the request's
/// hash, and the sender's `slots`, which hold the slot it took.
fn write_request(
    state: &mut BlockState<'_, impl StateStorage>,
    action: CheckedAction<'_>,
    slots: DelayedSlots,
) {
    let body = action.body;
    let request_hash = body.action_hash();
    let delayed_action = DelayedAction::new(
        body.sender,
        body.signed_with_custodian,
        body.price,
        body.priority,
        body.action.clone(),
    )
    .expect("an alert is never signed with the custodian: the body's own check refused it");
    state.set_account(body.sender, action.sender);
    state.set_delayed_action(request_hash, Some(delayed_action));
    state.set_delayed_by_account(body.sender, slots);
}

/// Drops every delayed action of the account at `address`, as a definition change that takes
/// effect does: deletes each action that waits and frees every slot, canceled ones too.
/// Returns the amounts of the dropped transfers, which go back to the account's balance; the
/// caller writes that balance.
fn drop_delayed_actions(
    state: &mut BlockState<'_, impl StateStorage>,
    address: Address,
) -> Result<Amount, TxFailure> {
    let slots = state.delayed_by_account(address);
    if slots.is_empty() {
        return Ok(Amount(0));
    }
    let mut returned = 0u128;
    let waiting: Vec<TxHash> = slots
        .waiting()
        .map(|(request_hash, _)| request_hash)
        .collect();
    for request_hash in waiting {
        let dropped = state
            .delayed_action(request_hash)
            .ok_or(TxFailure::NoActionOfSlot)?;
        if let Action::Transfers(transfers) = dropped.action() {
            returned = returned
                .checked_add(*delayed_total_of(transfers)?)
                .ok_or(TxFailure::Overflow)?;
        }
        state.set_delayed_action(request_hash, None);
    }
    state.set_delayed_by_account(address, DelayedSlots::default());
    Ok(Amount(returned))
}

/// Drops the alert lowering that waits of the account at `address`, if one does: deletes the
/// action and empties its slot, as a raise does. A canceled lowering slot stays as it is.
fn drop_waiting_lowering(
    state: &mut BlockState<'_, impl StateStorage>,
    address: Address,
) -> Result<(), TxFailure> {
    let mut slots = state.delayed_by_account(address);
    let Some(DelayedSlot::Waiting { request_hash, .. }) =
        slots.list(ActionTag::Alert).first().copied()
    else {
        return Ok(());
    };
    state
        .delayed_action(request_hash)
        .ok_or(TxFailure::NoActionOfSlot)?;
    slots
        .empty_slot(request_hash)
        .expect("the lowering's slot was read from these slots just above");
    state.set_delayed_action(request_hash, None);
    state.set_delayed_by_account(address, slots);
    Ok(())
}

fn execute_cancel(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    body: &CancelBody,
    signers: Signers<'_>,
) -> Result<TxOutcome, TxFailure> {
    let delayed_action = state
        .delayed_action(body.pending)
        .ok_or(TxFailure::NoDelayedAction)?;
    let account_address = delayed_action.account();
    let mut account = state.account(account_address);
    let definition = state
        .account_config(account_address)
        .ok_or(TxFailure::NoDefinition)?;
    // A cancel has one valid form: that of the action it names.
    if body.signed_with_custodian != delayed_action.signed_with_custodian() {
        return Err(TxFailure::CancelFormMismatch {
            action_signed_with_custodian: delayed_action.signed_with_custodian(),
        });
    }
    let custodian_definition =
        check_signers(state, &definition, body.signed_with_custodian, signers)?;
    let num_signatures = num_required_signatures(&definition, custodian_definition.as_ref());
    let mut slots = state.delayed_by_account(account_address);
    slots
        .cancel_slot(body.pending)
        .ok_or(TxFailure::NoSlotOfAction)?;
    let gas = cancel_gas(num_signatures);
    let fee = fee_of(params, pricing, gas, body.price, body.priority)?;
    // A transfer's amounts return to the account, and count before the fee is taken. A
    // definition change and a lowering hold no coins.
    let returned = match delayed_action.action() {
        Action::Transfers(transfers) => delayed_total_of(transfers)?,
        Action::ChangeDefinition(_) | Action::Alert(_) => Amount(0),
    };
    account.balance = balance_after(account.balance, returned, Amount(0), fee.total)?;
    state.set_account(account_address, account);
    state.set_delayed_action(body.pending, None);
    state.set_delayed_by_account(account_address, slots);
    Ok(fee.outcome(gas, false))
}

/// A delayed action whose execute passed its checks up to its kind's own: what the release of
/// each kind reads and writes.
struct DueAction {
    request_hash: TxHash,
    delayed_action: DelayedAction,
    /// The account's record.
    account: AccountRecord,
    /// The account's slots, with the action's slot in them.
    slots: DelayedSlots,
}

impl DueAction {
    const fn address(&self) -> Address {
        self.delayed_action.account()
    }

    /// The fee of the release at `gas` units, at the prices its request left.
    fn fee(&self, params: &ExecutionParams, pricing: Pricing, gas: u64) -> Result<Fee, TxFailure> {
        fee_of(
            params,
            pricing,
            gas,
            self.delayed_action.price(),
            self.delayed_action.priority(),
        )
    }
}

fn execute_release(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    now: u64,
    body: &ExecuteBody,
) -> Result<TxOutcome, TxFailure> {
    let delayed_action = state
        .delayed_action(body.pending)
        .ok_or(TxFailure::NoDelayedAction)?;
    let address = delayed_action.account();
    let account = state.account(address);
    let definition = state
        .account_config(address)
        .ok_or(TxFailure::NoDefinition)?;
    let slots = state.delayed_by_account(address);
    let slot = slots
        .slot_of(body.pending)
        .ok_or(TxFailure::NoSlotOfAction)?;
    // The wait is the one of now: the account's alert level, or its AI guardians' levels, as
    // they are at this point of this block, not as they were at the request.
    let wait_seconds = match delayed_action.action() {
        Action::Alert(_) => {
            lowering_wait_seconds(params.delay_params.alert_delays(), account.alert_level)
        }
        Action::Transfers(_) | Action::ChangeDefinition(_) => {
            let alert_delay_seconds = alert_delay_seconds(state, params, &definition);
            action_wait_seconds(
                &definition,
                delayed_action.signed_with_custodian(),
                alert_delay_seconds,
            )
        }
    };
    let release_point =
        release_point(slot.requested_at, wait_seconds).ok_or(TxFailure::ReleasePointOverflow)?;
    if now < release_point {
        return Err(TxFailure::NotDue { release_point });
    }
    let action = delayed_action.action().clone();
    let due = DueAction {
        request_hash: body.pending,
        delayed_action,
        account,
        slots,
    };
    match &action {
        Action::Transfers(transfers) => release_transfers(state, params, pricing, due, transfers),
        Action::ChangeDefinition(change) => {
            release_change(state, params, pricing, due, &definition, change)
        }
        Action::Alert(level) => release_lowering(state, params, pricing, due, *level),
    }
}

/// The release of a transfer pays its recipients the amounts that left the account at the
/// request, creating the record of one that has none, and empties its slot.
fn release_transfers(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    mut due: DueAction,
    transfers: &Transfers,
) -> Result<TxOutcome, TxFailure> {
    let address = due.address();
    let effect = GasEffect::pays(transfers, |address| state.account_exists(*address));
    let gas = release_gas(effect);
    let fee = due.fee(params, pricing, gas)?;
    due.account.balance = balance_after(due.account.balance, Amount(0), Amount(0), fee.total)?;
    state.set_account(address, due.account);
    pay(state, transfers)?;
    due.slots
        .empty_slot(due.request_hash)
        .expect("execute_release found the request's slot in these slots");
    state.set_delayed_action(due.request_hash, None);
    state.set_delayed_by_account(address, due.slots);
    Ok(fee.outcome(gas, false))
}

/// The release of a definition change replaces the definition, and drops every delayed action
/// of the account, itself included. The change applied at its request, and the definition has
/// not changed since: any change that took effect would have dropped it. So a change that does
/// not apply is the state breaking its own rule.
fn release_change(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    mut due: DueAction,
    definition: &AccountDefinition,
    change: &DefinitionChange,
) -> Result<TxOutcome, TxFailure> {
    let address = due.address();
    let changed = definition
        .with_change(change)
        .map_err(TxFailure::DelayedChangeInvalid)?;
    let gas = release_gas(GasEffect::writes(&changed));
    let fee = due.fee(params, pricing, gas)?;
    let returned = drop_delayed_actions(state, address)?;
    due.account.balance = balance_after(due.account.balance, returned, Amount(0), fee.total)?;
    state.set_account(address, due.account);
    state.set_account_config(address, Some(changed));
    Ok(fee.outcome(gas, false))
}

/// The release of an alert lowering sets the account's level to the one it names, and empties
/// its slot.
fn release_lowering(
    state: &mut BlockState<'_, impl StateStorage>,
    params: &ExecutionParams,
    pricing: Pricing,
    mut due: DueAction,
    level: AlertLevel,
) -> Result<TxOutcome, TxFailure> {
    let address = due.address();
    let gas = release_gas(GasEffect::NOTHING);
    let fee = due.fee(params, pricing, gas)?;
    due.account.balance = balance_after(due.account.balance, Amount(0), Amount(0), fee.total)?;
    due.account.alert_level = level;
    state.set_account(address, due.account);
    due.slots
        .empty_slot(due.request_hash)
        .expect("execute_release found the request's slot in these slots");
    state.set_delayed_action(due.request_hash, None);
    state.set_delayed_by_account(address, due.slots);
    Ok(fee.outcome(gas, false))
}

#[cfg(test)]
#[path = "tx_execution_test.rs"]
mod tx_execution_test;
