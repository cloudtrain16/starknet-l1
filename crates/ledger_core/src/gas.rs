//! A block header commits to the sum of its transactions' gas. Today the node charges a flat
//! rate per required signature.
//!
//! TODO: If signature schemes have different costs, multisig pricing needs more than the
//! threshold from account state. The threshold tells us how many keys must sign, but not
//! which schemes signed.
//!
//! The running node charges [`tx_gas`] for a [`TxBody`]. Each transaction requires one
//! signature and pays for any account records it creates.
//!
//! The account design, pending integration into the node, uses [`action_gas`], [`cancel_gas`] and
//! [`release_gas`]. Account thresholds determine the signature charge. An action may
//! take effect immediately or pay to store a request for later execution
//! (`docs/agents/WORKING_DESIGN.md`, item 30). Without the state, [`least_gas`] and
//! [`action_max_gas`] bound that gas from below and above.
//!
//! Gas costs and limits are provisional.

use crate::account_definition::{AccountDefinition, MAX_ACCOUNT_DEFINITION_BYTES, MAX_KEYS};
use crate::delayed_transfer::DelayedTransfer;
use crate::fee::{fee_in_block, max_fee};
use crate::transaction::{
    Address, Amount, MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TX_BODY_BYTES, Transfer, Transfers,
    TxBody, total_amount,
};
use crate::transaction_kinds::{
    Action, ActionBody, CANCEL_BODY_BYTES, EXECUTE_BODY_BYTES, MAX_ACTION_BODY_BYTES,
    TransactionBody,
};

/// Authorization gas per signature the sender's definition requires: one under the default
/// definition. The size of the authorization is not charged for separately.
pub const SIGNATURE_VERIFICATION_GAS: u64 = 50_000;
/// Execution gas per balance change: the sender's debit and each recipient's credit.
pub const BALANCE_CHANGE_GAS: u64 = 500;
/// Transaction-data gas per byte of the encoded body.
pub const BODY_BYTE_GAS: u64 = 16;
/// State-diff gas per account record the transaction creates.
pub const RECORD_CREATE_GAS: u64 = 20_000;
/// State-diff gas per byte of a new definition.
pub const DEFINITION_BYTE_GAS: u64 = 64;

/// The largest gas a transaction can have, `gas_max`: the gas of a body with
/// [`MAX_RECIPIENTS`] transfers, each creating a record, and a definition of
/// [`MAX_DEFINITION_BYTES`]. Every body is within it in every state, since every field is capped.
pub const GAS_MAX: u64 = SIGNATURE_VERIFICATION_GAS
    + (1 + MAX_RECIPIENTS as u64) * BALANCE_CHANGE_GAS
    + MAX_TX_BODY_BYTES as u64 * BODY_BYTE_GAS
    + MAX_RECIPIENTS as u64 * RECORD_CREATE_GAS
    + MAX_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS;

/// The most gas one block holds, `block_gas_limit`.
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
const _: () = assert!(
    GAS_MAX <= BLOCK_GAS_LIMIT,
    "a maximal transaction fits a block"
);

/// Counts new records for `body` using [`num_new_recipients`].
pub fn num_created_records(body: &TxBody, record_exists: impl FnMut(&Address) -> bool) -> usize {
    num_new_recipients(body.transfers.as_slice(), record_exists)
}

/// Gas for `body` when it creates `num_created_records` account records.
/// Pass the count from [`num_created_records`], which keeps the result within [`GAS_MAX`].
pub fn tx_gas(body: &TxBody, num_created_records: usize) -> u64 {
    // Lengths are capped far below u64::MAX, so these casts and sums cannot overflow.
    let num_transfers = body.transfers.len() as u64;
    let num_definition_bytes = body
        .definition
        .as_ref()
        .map_or(0, |definition| definition.len());
    let execution = (1 + num_transfers) * BALANCE_CHANGE_GAS;
    let data = body.encoded_len() as u64 * BODY_BYTE_GAS;
    let state_diff = (num_created_records as u64).saturating_mul(RECORD_CREATE_GAS)
        + num_definition_bytes as u64 * DEFINITION_BYTE_GAS;
    SIGNATURE_VERIFICATION_GAS
        .saturating_add(execution)
        .saturating_add(data)
        .saturating_add(state_diff)
}

/// The least gas the transaction with `body` can have: its gas where every recipient has a
/// record.
pub fn tx_min_gas(body: &TxBody) -> u64 {
    tx_gas(body, 0)
}

/// The most gas the transaction with `body` can have: its gas where every distinct recipient
/// is a new record.
pub fn tx_max_gas(body: &TxBody) -> u64 {
    tx_gas(body, num_created_records(body, |_| false))
}

/// The most the transaction with `body` can cost its sender where its gas is `gas`: the
/// transfers, plus the gas at `price`. A producer admits it only if the sender's
/// balance covers this. `None` if that overflows a `u128`, which no balance covers.
pub fn tx_max_cost(body: &TxBody, gas: u64) -> Option<Amount> {
    let fees = max_fee(gas, body.price)?;
    body.total_transferred()?.checked_add(*fees).map(Amount)
}

/// What the transaction with `body` takes from its sender in a block at `base_price`, where
/// its gas is `gas`: the transfers, plus the gas at the base price and at its priority fee.
/// `None` if `price` is below `base_price`, or on overflow.
pub fn tx_debit(body: &TxBody, gas: u64, base_price: u128) -> Option<Amount> {
    let fees = fee_in_block(gas, body.price, body.priority, base_price)?;
    body.total_transferred()?.checked_add(*fees).map(Amount)
}

/// State-diff gas of the row a transfer that waits adds to the queue of delayed transfers
/// (`docs/agents/WORKING_DESIGN.md`, item 30). Set to the gas of creating an account record.
pub const DELAYED_ROW_GAS: u64 = 20_000;

/// The weight of `delayed_transfer` (`docs/agents/ACCOUNT_TX_DESIGN.md`, 4.2): what examining
/// it costs the block that reads it as ready, and what its request pays for beside the gas of
/// being included. It is the row the request adds to the queue, a balance change per transfer,
/// and a record for each recipient the request paid to create: [`DELAYED_ROW_GAS`] and
/// [`BALANCE_CHANGE_GAS`] for one recipient that has a record, and [`RECORD_CREATE_GAS`] more
/// for one that has none. At most [`MAX_DELAYED_TRANSFER_WEIGHT`]. The request is charged it
/// ([`GasEffect::delays`]) and the release phase of a block counts it against the block's
/// limit.
pub fn delayed_transfer_weight(delayed_transfer: &DelayedTransfer) -> u64 {
    // Exact: at most `MAX_RECIPIENTS` transfers, and no more records than transfers.
    DELAYED_ROW_GAS
        + delayed_transfer.transfers().len() as u64 * BALANCE_CHANGE_GAS
        + delayed_transfer.num_records_paid_for() as u64 * RECORD_CREATE_GAS
}

/// The weight of the heaviest delayed transfer ([`delayed_transfer_weight`]):
/// [`MAX_RECIPIENTS`] transfers, each to a recipient the request paid to create. A network's
/// limit on the weight a block releases is at least this, so that every transfer can be
/// released.
pub const MAX_DELAYED_TRANSFER_WEIGHT: u64 =
    DELAYED_ROW_GAS + MAX_RECIPIENTS as u64 * (BALANCE_CHANGE_GAS + RECORD_CREATE_GAS);

/// The gas of the dearest [`GasEffect`]: the larger of the heaviest delayed transfer and the
/// longest definition written.
const MAX_EFFECT_GAS: u64 = {
    let writes = MAX_ACCOUNT_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS;
    if MAX_DELAYED_TRANSFER_WEIGHT > writes {
        MAX_DELAYED_TRANSFER_WEIGHT
    } else {
        writes
    }
};

/// The largest gas a transaction of the account design can have ([`action_gas`],
/// [`cancel_gas`], [`release_gas`]): an account's first action, with the longest declaration
/// and the longest payload, signed by every key of the account and of its guardian,
/// with the dearest effect. Every such transaction is within it in every state, since every
/// field is capped. It takes the place of [`GAS_MAX`] when the node moves to these
/// transactions.
pub const KIND_GAS_MAX: u64 = 2 * MAX_KEYS as u64 * SIGNATURE_VERIFICATION_GAS
    + MAX_ACTION_BODY_BYTES as u64 * BODY_BYTE_GAS
    + BALANCE_CHANGE_GAS
    + MAX_ACCOUNT_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS
    + MAX_EFFECT_GAS;
const _: () = assert!(
    KIND_GAS_MAX <= BLOCK_GAS_LIMIT,
    "a maximal transaction of the account design fits a block"
);

// The gas of a transaction of the account design is summed in a `u64` from counts held in
// narrower types: a signature count in a `u16`, the counts of a list of transfers in a `u8`,
// and the bytes of a body or of a definition in a `u16`. Every cap fits its type, so each count
// is exact; and even at the widest values of the types, whatever the caps, the terms of the gas
// table sum to a `u64`, so no sum below overflows.
const _: () = assert!(
    MAX_RECIPIENTS <= u8::MAX as usize,
    "the counts of a list of transfers fit a u8"
);
const _: () = assert!(
    MAX_ACCOUNT_DEFINITION_BYTES <= u16::MAX as usize,
    "the length of a definition fits a u16"
);
const _: () = assert!(
    CANCEL_BODY_BYTES <= MAX_ACTION_BODY_BYTES
        && EXECUTE_BODY_BYTES <= MAX_ACTION_BODY_BYTES
        && MAX_ACTION_BODY_BYTES <= u16::MAX as usize,
    "the length of every body of the account design fits a u16"
);
const _: () = assert!(
    u16::MAX as u128
        * (SIGNATURE_VERIFICATION_GAS + BODY_BYTE_GAS + 2 * DEFINITION_BYTE_GAS) as u128
        + u8::MAX as u128 * (BALANCE_CHANGE_GAS + RECORD_CREATE_GAS) as u128
        + (BALANCE_CHANGE_GAS + DELAYED_ROW_GAS) as u128
        <= u64::MAX as u128,
    "the gas of the widest counts the types hold fits a u64"
);

/// Counts distinct recipients in `transfers` for which `record_exists` returns false.
/// Multiple transfers to the same new address create one account record.
pub fn num_new_recipients(
    transfers: &[Transfer],
    mut record_exists: impl FnMut(&Address) -> bool,
) -> usize {
    transfers
        .iter()
        .enumerate()
        .filter(|(index, transfer)| {
            let paid_earlier = transfers[..*index]
                .iter()
                .any(|earlier| earlier.recipient == transfer.recipient);
            !paid_earlier && !record_exists(&transfer.recipient)
        })
        .count()
}

/// `S` of the gas table: how many signatures the state asks of an action or a cancel. Built
/// only inside this module: by [`num_required_signatures`], from at most two thresholds of at
/// most [`MAX_KEYS`] each, and by the fewest a body allows, at most `MAX_KEYS + 1`. So it is at
/// most `2 × MAX_KEYS`.
///
/// ```compile_fail,E0423
/// // A count past the cap cannot be built outside the gas module.
/// let _ = ledger_core::NumRequiredSignatures(17);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumRequiredSignatures(u16);

/// Signature count for an action or cancel (gas table, item 30). Add the account's threshold
/// to the guardian's threshold when `custodian_definition` is present.
pub fn num_required_signatures(
    definition: &AccountDefinition,
    custodian_definition: Option<&AccountDefinition>,
) -> NumRequiredSignatures {
    // Two `u8` thresholds sum to at most 510, which a `u16` holds.
    NumRequiredSignatures(
        u16::from(definition.threshold())
            + custodian_definition.map_or(0, |custodian| u16::from(custodian.threshold())),
    )
}

const _: () = assert!(
    MAX_KEYS < 2 * MAX_KEYS,
    "MAX_KEYS + 1, the most NumRequiredSignatures::fewest builds, fits the cap of 2 × MAX_KEYS"
);

impl NumRequiredSignatures {
    /// Fewest signatures any state can require of an action or cancel whose body declares
    /// `declared` (`None` if it declares none): the declared threshold or 1, plus 1 when
    /// `signed_with_custodian`, since every threshold is at least 1. At most `MAX_KEYS + 1`,
    /// within the cap.
    fn fewest(declared: Option<&AccountDefinition>, signed_with_custodian: bool) -> Self {
        // A `u8` threshold and one more fit a `u16`.
        Self(
            u16::from(declared.map_or(1, AccountDefinition::threshold))
                + u16::from(signed_with_custodian),
        )
    }
}

/// What a transaction of the account design does to the state when it executes, as far as gas
/// measures it (the gas table of `docs/agents/WORKING_DESIGN.md`, item 30). The block that
/// includes the transaction decides which, not the signer: one transfer pays at once in one
/// state and waits in another.
///
/// Its counts are built only by [`Self::pays`], [`Self::delays`] and [`Self::writes`], from a
/// list of transfers, a delayed transfer and a definition, so none is past the cap of what it
/// counts.
///
/// ```compile_fail,E0423
/// // Its counts cannot be built outside `pays`, `delays` and `writes`.
/// let _ = ledger_core::GasEffect(todo!());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GasEffect(Effect);

/// The cases of a [`GasEffect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    Nothing,
    /// A row of the queue holds `num_transfers` transfers, of which the request pays for
    /// `num_records_paid_for` records.
    DelaysTransfers {
        num_transfers: u8,
        num_records_paid_for: u8,
    },
    /// `num_transfers` credits, of which `num_created_records` create their recipient's
    /// record.
    PaysTransfers {
        num_transfers: u8,
        num_created_records: u8,
    },
    /// The changed definition, of `num_definition_bytes` encoded bytes, is written.
    WritesDefinition {
        num_definition_bytes: u16,
    },
}

impl GasEffect {
    /// Nothing beyond what every transaction pays for: an alert.
    pub const NOTHING: Self = Self(Effect::Nothing);

    /// A transfer that waits: the effect of adding `delayed_transfer` to the queue, which is
    /// its weight ([`delayed_transfer_weight`]). The request pays now for the block that
    /// releases the row, which charges nothing.
    pub fn delays(delayed_transfer: &DelayedTransfer) -> Self {
        Self::delays_counts(
            delayed_transfer.transfers().len(),
            usize::from(delayed_transfer.num_records_paid_for()),
        )
    }

    /// A transfer that waits and pays for a record for every distinct recipient: the dearest
    /// effect `transfers` can have.
    fn delays_every_new_recipient(transfers: &Transfers) -> Self {
        Self::delays_counts(
            transfers.len(),
            num_new_recipients(transfers.as_slice(), |_| false),
        )
    }

    /// A row of the queue that holds `num_transfers` transfers, of which the request pays for
    /// `num_records_paid_for` records. Both are counts of one list of transfers.
    fn delays_counts(num_transfers: usize, num_records_paid_for: usize) -> Self {
        let narrow =
            |count: usize| u8::try_from(count).expect("at most MAX_RECIPIENTS, which fits a u8");
        Self(Effect::DelaysTransfers {
            num_transfers: narrow(num_transfers),
            num_records_paid_for: narrow(num_records_paid_for),
        })
    }

    /// A transfer that pays in its block: the effect of paying `transfers` in
    /// a state where `record_exists` says which addresses have an account record. A credit per
    /// transfer, of which those to a distinct recipient with no record create it.
    pub fn pays(transfers: &Transfers, record_exists: impl FnMut(&Address) -> bool) -> Self {
        // A list holds at most `MAX_RECIPIENTS` transfers, and creates at most one record for
        // each.
        let narrow =
            |count: usize| u8::try_from(count).expect("at most MAX_RECIPIENTS, which fits a u8");
        Self(Effect::PaysTransfers {
            num_transfers: narrow(transfers.len()),
            num_created_records: narrow(num_new_recipients(transfers.as_slice(), record_exists)),
        })
    }

    /// A config change: the effect of writing a pending change that gives `definition` when
    /// it is in force.
    pub fn writes(definition: &AccountDefinition) -> Self {
        Self(Effect::WritesDefinition {
            num_definition_bytes: u16::try_from(definition.encoded_len()).expect(
                "a definition encodes to at most MAX_ACCOUNT_DEFINITION_BYTES, which fits a u16",
            ),
        })
    }

    /// Writes a definition of [`MAX_ACCOUNT_DEFINITION_BYTES`], the most any change can write:
    /// the fields it leaves unchanged come from the state.
    // Exact: the longest definition's length fits a `u16`, asserted with the caps above.
    const WRITES_LONGEST: Self = Self(Effect::WritesDefinition {
        num_definition_bytes: MAX_ACCOUNT_DEFINITION_BYTES as u16,
    });

    /// The gas the effect adds to what every transaction pays for.
    const fn gas(self) -> u64 {
        match self.0 {
            Effect::Nothing => 0,
            Effect::DelaysTransfers {
                num_transfers,
                num_records_paid_for,
            } => {
                DELAYED_ROW_GAS
                    + num_transfers as u64 * BALANCE_CHANGE_GAS
                    + num_records_paid_for as u64 * RECORD_CREATE_GAS
            }
            Effect::PaysTransfers {
                num_transfers,
                num_created_records,
            } => {
                num_transfers as u64 * BALANCE_CHANGE_GAS
                    + num_created_records as u64 * RECORD_CREATE_GAS
            }
            Effect::WritesDefinition {
                num_definition_bytes,
            } => num_definition_bytes as u64 * DEFINITION_BYTE_GAS,
        }
    }
}

/// What every transaction of the account design pays for: `num_signatures` signature
/// verifications, the `num_body_bytes` of its encoded body, and the balance change of the
/// account that pays its fee.
const fn base_gas(num_signatures: u16, num_body_bytes: u16) -> u64 {
    num_signatures as u64 * SIGNATURE_VERIFICATION_GAS
        + num_body_bytes as u64 * BODY_BYTE_GAS
        + BALANCE_CHANGE_GAS
}

/// Gas for `body` with the signature count from [`num_required_signatures`] and the
/// [`GasEffect`] determined by the block state. Writing a declared definition costs gas
/// whatever the action does. At most [`KIND_GAS_MAX`]: every count it reads is within its
/// cap.
pub fn action_gas(
    body: &ActionBody,
    num_signatures: NumRequiredSignatures,
    effect: GasEffect,
) -> u64 {
    let num_body_bytes = u16::try_from(body.encoded_len())
        .expect("an action body encodes to at most MAX_ACTION_BODY_BYTES, which fits a u16");
    let declared_gas = body.declaration.as_ref().map_or(0, |declaration| {
        GasEffect::writes(&declaration.definition).gas()
    });
    base_gas(num_signatures.0, num_body_bytes) + declared_gas + effect.gas()
}

/// The gas of a cancel, where the state asks for `num_signatures` signatures
/// ([`num_required_signatures`]): what every transaction pays for, and nothing else. The
/// amounts a cancel returns go to the account that pays its fee, in the one balance change.
pub const fn cancel_gas(num_signatures: NumRequiredSignatures) -> u64 {
    // Exact: the body's length fits a `u16`, asserted with the caps above.
    base_gas(num_signatures.0, CANCEL_BODY_BYTES as u16)
}

/// The gas of an execute, which releases a delayed action that has `effect` now: what every
/// transaction pays for, with no signature, and the effect. The release of a transfer has
/// [`GasEffect::pays`], the release of a definition change has [`GasEffect::writes`] of the
/// definition it gives, and the release of an alert lowering has [`GasEffect::NOTHING`].
pub const fn release_gas(effect: GasEffect) -> u64 {
    // Exact: the body's length fits a `u16`, asserted with the caps above.
    base_gas(0, EXECUTE_BODY_BYTES as u16) + effect.gas()
}

/// Lower bound on the gas of `body` in any state: no state charges less, so a body above the
/// gas maximum is never valid. Replaces [`tx_min_gas`] once the node runs the account design.
///
/// - Action: the fewest signatures (the declared threshold or 1, plus 1 if signed with the
///   custodian) and its cheapest effect. Transfers pay in the block to records that exist,
///   which costs less than waiting; an alert has no effect. A config change counts no effect,
///   since what it writes depends on the state.
/// - Cancel: 1 signature, plus 1 if signed with the custodian.
/// - Execute: a release with no effect.
///
/// Exact for transfers, cancels and executes: some state charges this much.
pub fn least_gas(body: &TransactionBody) -> u64 {
    match body {
        TransactionBody::Action(action) => {
            let declared = action
                .declaration
                .as_ref()
                .map(|declaration| &declaration.definition);
            let num_signatures =
                NumRequiredSignatures::fewest(declared, action.signed_with_custodian());
            let effect = match &action.action {
                Action::Transfers(transfers) => GasEffect::pays(transfers, |_| true),
                Action::ChangeDefinition(_) | Action::Alert(_) => GasEffect::NOTHING,
            };
            action_gas(action, num_signatures, effect)
        }
        TransactionBody::Cancel(cancel) => cancel_gas(NumRequiredSignatures::fewest(
            None,
            cancel.signed_with_custodian,
        )),
        TransactionBody::Execute(_) => release_gas(GasEffect::NOTHING),
    }
}

/// Upper bound on the gas of `body` in any state that requires `num_signatures`
/// ([`num_required_signatures`]). Counts the dearest effect: transfers that wait and pay for a
/// record for every distinct recipient; for a change, a definition of
/// [`MAX_ACCOUNT_DEFINITION_BYTES`]; for an alert, nothing. Pass the result to
/// [`action_max_cost`]. Replaces [`tx_max_gas`] once the node runs the account design.
pub fn action_max_gas(body: &ActionBody, num_signatures: NumRequiredSignatures) -> u64 {
    let effect = match &body.action {
        Action::Transfers(transfers) => GasEffect::delays_every_new_recipient(transfers),
        Action::ChangeDefinition(_) => GasEffect::WRITES_LONGEST,
        Action::Alert(_) => GasEffect::NOTHING,
    };
    action_gas(body, num_signatures, effect)
}

/// The most the sender's balance must cover for a block to include `body` at `gas` units: its
/// transfers, whether they pay in the block or wait, plus `gas` at its `price`. A transfer
/// that waits is debited the fee alone, and its amounts when it is released. A change or an
/// alert transfers nothing.
/// `None` if the sum overflows a `u128`, which no balance covers. Replaces [`tx_max_cost`]
/// once the node runs the account design.
pub fn action_max_cost(body: &ActionBody, gas: u64) -> Option<Amount> {
    let fees = max_fee(gas, body.price)?;
    let transferred = match &body.action {
        Action::Transfers(transfers) => total_amount(transfers.as_slice())?,
        Action::ChangeDefinition(_) | Action::Alert(_) => Amount(0),
    };
    transferred.checked_add(*fees).map(Amount)
}

#[cfg(test)]
#[path = "gas_test.rs"]
mod gas_test;
