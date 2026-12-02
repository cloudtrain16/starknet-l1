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
//! Built so far: a transfer, which pays at once or waits; the execute that releases a transfer;
//! and a cancel. A definition change and an alert are refused as
//! [`TxFailure::KindNotBuilt`].

use core::num::NonZeroU64;

use ledger_core::{
    Action, ActionBody, ActionBodyError, ActionTag, CancelBody, DelayParams, ExecuteBody,
    GasEffect, KeyHash, NetworkId, TakeSlotError, TransactionBody, action_gas, action_wait_seconds,
    balance_after, cancel_gas, canceled_slot_wait_seconds, fee_in_block, is_due, max_fee,
    num_required_signatures, priority_fee_per_gas, release_gas, release_point,
};

use ledger_core::transaction::total_amount;

use crate::block_state::BlockState;
use crate::storage::{AccountDefinition, DelayedAction, StateStorage};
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
    /// The definition an action declares has a delay of `delay_seconds`, which is neither
    /// none nor at least the network's shortest.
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
    /// The kind of transaction is not built yet: a definition change, an alert, or the
    /// execute or cancel of one.
    KindNotBuilt,
    /// A request must wait and its list has no free slot, or the slots refuse it otherwise.
    Slot(TakeSlotError),
    /// A request must wait, in a block whose timestamp is 0: a slot's time is above 0.
    WaitsAtTimeZero,
    /// A cancel is not in the form of the action it names, which was signed with the
    /// custodian exactly when `action_signed_with_custodian`.
    CancelFormMismatch { action_signed_with_custodian: bool },
    /// A delayed action has no slot of its account: the state breaks its own rule.
    NoSlotOfAction,
    /// An execute before the action's release point: `release_point`, the first block
    /// timestamp at which the action is due, in seconds since the Unix epoch; `None` for one
    /// that never comes.
    NotDue { release_point: Option<u64> },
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

/// What a transaction that executed took, beside what it wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOutcome {
    /// Its gas, in the state it executed against.
    pub gas: u64,
    /// The part of its fee that is the block producer's: its gas at its priority fee. Zero
    /// under [`Pricing::AtMost`], where no block gives a priority fee.
    pub priority_fee: u128,
}

/// The fee of a transaction of `gas` units under `pricing`, and the producer's part of it.
struct Fee {
    total: Amount,
    priority_fee: u128,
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
    let Action::Transfers(transfers) = &body.action else {
        return Err(TxFailure::KindNotBuilt);
    };
    let alert_delay_seconds = alert_delay_seconds(state, params, &definition);
    let wait_seconds =
        action_wait_seconds(&definition, body.signed_with_custodian, alert_delay_seconds);
    let total = total_of(transfers)?;
    sender.nonce = Nonce(sender.nonce.checked_add(1).ok_or(TxFailure::Overflow)?);
    if wait_seconds == 0 {
        // Its gas is in the state it executes against: before it changes anything.
        let effect = GasEffect::pays(transfers, |address| state.account_exists(*address));
        let gas = action_gas(body, num_signatures, effect);
        let fee = fee_of(params, pricing, gas, body.price, body.priority)?;
        sender.balance =
            balance_after(sender.balance, Amount(0), total, fee.total).ok_or(TxFailure::Balance)?;
        state.set_account(body.sender, sender);
        pay(state, transfers)?;
        return Ok(TxOutcome {
            gas,
            priority_fee: fee.priority_fee,
        });
    }
    // The transfer waits: its amounts leave the balance now and stay in the delayed action
    // until its release pays them or its cancel returns them.
    let requested_at = NonZeroU64::new(now).ok_or(TxFailure::WaitsAtTimeZero)?;
    let request_hash = body.action_hash();
    let mut slots = state.delayed_by_account(body.sender);
    slots
        .take_slot(
            ActionTag::Transfers,
            request_hash,
            requested_at,
            params.delay_params.max_pending_transfers(),
            canceled_slot_wait_seconds(&definition, alert_delay_seconds),
        )
        .map_err(TxFailure::Slot)?;
    let gas = action_gas(body, num_signatures, GasEffect::Waits);
    let fee = fee_of(params, pricing, gas, body.price, body.priority)?;
    sender.balance =
        balance_after(sender.balance, Amount(0), total, fee.total).ok_or(TxFailure::Balance)?;
    let delayed_action = DelayedAction::new(
        body.sender,
        body.signed_with_custodian,
        body.price,
        body.priority,
        body.action.clone(),
    )
    .expect("a transfer is a delayed action whoever signed it");
    state.set_account(body.sender, sender);
    state.set_delayed_action(request_hash, Some(delayed_action));
    state.set_delayed_by_account(body.sender, slots);
    Ok(TxOutcome {
        gas,
        priority_fee: fee.priority_fee,
    })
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
    let Action::Transfers(transfers) = delayed_action.action() else {
        return Err(TxFailure::KindNotBuilt);
    };
    let mut slots = state.delayed_by_account(account_address);
    slots
        .cancel_slot(body.pending)
        .ok_or(TxFailure::NoSlotOfAction)?;
    let gas = cancel_gas(num_signatures);
    let fee = fee_of(params, pricing, gas, body.price, body.priority)?;
    // The transfer's amounts return to the account, and count before the fee is taken.
    account.balance = balance_after(account.balance, total_of(transfers)?, Amount(0), fee.total)
        .ok_or(TxFailure::Balance)?;
    state.set_account(account_address, account);
    state.set_delayed_action(body.pending, None);
    state.set_delayed_by_account(account_address, slots);
    Ok(TxOutcome {
        gas,
        priority_fee: fee.priority_fee,
    })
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
    let account_address = delayed_action.account();
    let mut account = state.account(account_address);
    let definition = state
        .account_config(account_address)
        .ok_or(TxFailure::NoDefinition)?;
    let Action::Transfers(transfers) = delayed_action.action() else {
        return Err(TxFailure::KindNotBuilt);
    };
    let mut slots = state.delayed_by_account(account_address);
    let slot = slots
        .empty_slot(body.pending)
        .ok_or(TxFailure::NoSlotOfAction)?;
    // The wait is the one of now: the levels of the account's AI guardians as they are in
    // this block, not as they were at the request.
    let alert_delay_seconds = alert_delay_seconds(state, params, &definition);
    let wait_seconds = action_wait_seconds(
        &definition,
        delayed_action.signed_with_custodian(),
        alert_delay_seconds,
    );
    if !is_due(slot.requested_at, wait_seconds, now) {
        return Err(TxFailure::NotDue {
            release_point: release_point(slot.requested_at, wait_seconds),
        });
    }
    // The release pays at the prices its request left, from the account's balance. The
    // amounts it pays out left that balance at the request.
    let effect = GasEffect::pays(transfers, |address| state.account_exists(*address));
    let gas = release_gas(effect);
    let fee = fee_of(
        params,
        pricing,
        gas,
        delayed_action.price(),
        delayed_action.priority(),
    )?;
    account.balance = balance_after(account.balance, Amount(0), Amount(0), fee.total)
        .ok_or(TxFailure::Balance)?;
    state.set_account(account_address, account);
    pay(state, transfers)?;
    state.set_delayed_action(body.pending, None);
    state.set_delayed_by_account(account_address, slots);
    Ok(TxOutcome {
        gas,
        priority_fee: fee.priority_fee,
    })
}

#[cfg(test)]
#[path = "tx_execution_test.rs"]
mod tx_execution_test;
