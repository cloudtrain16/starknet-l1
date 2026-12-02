//! Gas (original design §3): the block space a transaction takes, a function of its body and of the state
//! it executes against, and the most a transaction can cost its sender.
//!
//! Two transactions are measured here. The one the node runs on today ([`tx_gas`]): what the
//! state decides is how many account records it creates, since a transfer to an address with
//! no record creates one and pays for it (original design §3.2), and its sender's definition is the
//! default one, so its authorization always costs one signature verification. And the
//! transaction of the account design ([`action_gas`], [`cancel_gas`], [`release_gas`]), by the
//! gas table of `docs/P2P_DESIGN.md`, item 30: there the state also decides how many
//! signatures are asked for, and whether an action takes effect or waits. The node does not
//! use the second yet.
//!
//! A block's header commits to the sum of its transactions' gas, so every case has one
//! formula, computed from the body and the state and never from the signatures that were
//! relayed.
//!
//! The design fixes what gas measures, not its values: every cost and limit here is a
//! placeholder (original design §8).

use crate::account_definition::{AccountDefinition, MAX_ACCOUNT_DEFINITION_BYTES, MAX_KEYS};
use crate::fee::{fee_in_block, max_fee};
use crate::transaction::{
    Address, Amount, MAX_DEFINITION_BYTES, MAX_RECIPIENTS, MAX_TX_BODY_BYTES, Transfer, Transfers,
    TxBody,
};
use crate::transaction_kinds::{
    ActionBody, CANCEL_BODY_BYTES, EXECUTE_BODY_BYTES, MAX_ACTION_BODY_BYTES,
};

/// Authorization gas per signature the sender's definition requires: one under the default
/// definition (original design §3.1). The size of the authorization is not charged for separately.
pub const SIGNATURE_VERIFICATION_GAS: u64 = 50_000;
/// Execution gas per balance change: the sender's debit and each recipient's credit (original design
/// §3.1).
pub const BALANCE_CHANGE_GAS: u64 = 500;
/// Transaction-data gas per byte of the encoded body (original design §3.1).
pub const BODY_BYTE_GAS: u64 = 16;
/// State-diff gas per account record the transaction creates (original design §3.1).
pub const RECORD_CREATE_GAS: u64 = 20_000;
/// State-diff gas per byte of a new definition (original design §3.1).
pub const DEFINITION_BYTE_GAS: u64 = 64;

/// The largest gas a transaction can have, `gas_max`: the gas of a body with
/// [`MAX_RECIPIENTS`] transfers, each creating a record, and a definition of
/// [`MAX_DEFINITION_BYTES`]. Every body is within it in every state, since every field is capped.
pub const GAS_MAX: u64 = SIGNATURE_VERIFICATION_GAS
    + (1 + MAX_RECIPIENTS as u64) * BALANCE_CHANGE_GAS
    + MAX_TX_BODY_BYTES as u64 * BODY_BYTE_GAS
    + MAX_RECIPIENTS as u64 * RECORD_CREATE_GAS
    + MAX_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS;

/// The most gas one block holds, `block_gas_limit` (original design §4.1).
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
const _: () = assert!(
    GAS_MAX <= BLOCK_GAS_LIMIT,
    "a maximal transaction fits a block"
);

/// How many account records the transaction with `body` creates in a state where
/// `record_exists` says which addresses have one: its distinct recipients that have none. Two
/// transfers to one new address create it once.
pub fn num_created_records(body: &TxBody, record_exists: impl FnMut(&Address) -> bool) -> usize {
    num_new_recipients(body.transfers.as_slice(), record_exists)
}

/// The gas of the transaction with `body` in a state where it creates `num_created_records`
/// account records (original design §3.1): one signature verification; one balance change for the sender
/// and one per transfer; the encoded body's bytes; the records it creates and the new
/// definition's bytes. At most [`GAS_MAX`] when `num_created_records` is at most the number of
/// transfers.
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
/// transfers, plus the gas at `price` (original design §2.4). A producer admits it only if the sender's
/// balance covers this. `None` if that overflows a `u128`, which no balance covers.
pub fn tx_max_cost(body: &TxBody, gas: u64) -> Option<Amount> {
    let fees = max_fee(gas, body.price)?;
    body.total_transferred()?.checked_add(*fees).map(Amount)
}

/// What the transaction with `body` takes from its sender in a block at `base_price`, where
/// its gas is `gas`: the transfers, plus the gas at the base price and at its priority fee
/// (original design §5.2). `None` if `price` is below `base_price`, or on overflow.
pub fn tx_debit(body: &TxBody, gas: u64, base_price: u128) -> Option<Amount> {
    let fees = fee_in_block(gas, body.price, body.priority, base_price)?;
    body.total_transferred()?.checked_add(*fees).map(Amount)
}

/// State-diff gas per row a request that waits adds to `delayed_actions` (`docs/P2P_DESIGN.md`,
/// item 30). Set to the gas of creating an account record.
pub const DELAYED_ROW_GAS: u64 = 20_000;

/// The gas of the dearest [`GasEffect`]: the larger of a waiting row, a full list of transfers
/// that each create a record, and the longest definition written.
const MAX_EFFECT_GAS: u64 = {
    let pays = MAX_RECIPIENTS as u64 * (BALANCE_CHANGE_GAS + RECORD_CREATE_GAS);
    let writes = MAX_ACCOUNT_DEFINITION_BYTES as u64 * DEFINITION_BYTE_GAS;
    let dearer = if pays > writes { pays } else { writes };
    if dearer > DELAYED_ROW_GAS {
        dearer
    } else {
        DELAYED_ROW_GAS
    }
};

/// The largest gas a transaction of the account design can have ([`action_gas`],
/// [`cancel_gas`], [`release_gas`]): an account's first action, with the longest declaration
/// and the longest payload, signed by every key of the account and of its custody guardian,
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

/// How many account records paying `transfers` creates in a state where `record_exists` says
/// which addresses have one: their distinct recipients that have none. Two transfers to one
/// new address create it once.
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

/// `S` of the gas table: the signatures the state asks of an action or a cancel of the account
/// with `definition`. That is its threshold, plus the threshold of `custodian_definition`, the
/// custody guardian's own definition, for a transaction that is signed with the custodian and
/// `None` for one that is not.
///
/// Gas charges what the state asks for and not what an authorization carries: a block commits
/// to bodies, and two nodes can hold different signatures for one transaction.
pub fn num_required_signatures(
    definition: &AccountDefinition,
    custodian_definition: Option<&AccountDefinition>,
) -> usize {
    usize::from(definition.threshold())
        + custodian_definition.map_or(0, |custodian| usize::from(custodian.threshold()))
}

/// What a transaction of the account design does to the state when it executes, as far as gas
/// measures it (the gas table of `docs/P2P_DESIGN.md`, item 30). The block that includes the
/// transaction decides which, not the signer: one transfer pays at once in one state and waits
/// in another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GasEffect {
    /// Nothing beyond what every transaction pays for: an alert that raises the level, a
    /// cancel, the release of an alert lowering.
    Nothing,
    /// A request that waits: a transfer, a definition change or an alert lowering that becomes
    /// a row of `delayed_actions`.
    Waits,
    /// A transfer that pays now, at once or by its release: `num_transfers` credits, of which
    /// `num_created_records` create their recipient's record ([`Self::pays`]).
    PaysTransfers {
        num_transfers: usize,
        num_created_records: usize,
    },
    /// A definition change that takes effect, at once or by its release: the changed
    /// definition, of `num_definition_bytes` encoded bytes, is written ([`Self::writes`]).
    WritesDefinition { num_definition_bytes: usize },
}

impl GasEffect {
    /// The effect of paying `transfers` in a state where `record_exists` says which addresses
    /// have an account record.
    pub fn pays(transfers: &Transfers, record_exists: impl FnMut(&Address) -> bool) -> Self {
        Self::PaysTransfers {
            num_transfers: transfers.len(),
            num_created_records: num_new_recipients(transfers.as_slice(), record_exists),
        }
    }

    /// The effect of writing `definition`, the definition a change gives, to the state.
    pub fn writes(definition: &AccountDefinition) -> Self {
        Self::WritesDefinition {
            num_definition_bytes: definition.encoded_len(),
        }
    }

    /// The gas the effect adds to what every transaction pays for.
    const fn gas(self) -> u64 {
        match self {
            Self::Nothing => 0,
            Self::Waits => DELAYED_ROW_GAS,
            Self::PaysTransfers {
                num_transfers,
                num_created_records,
            } => (num_transfers as u64)
                .saturating_mul(BALANCE_CHANGE_GAS)
                .saturating_add((num_created_records as u64).saturating_mul(RECORD_CREATE_GAS)),
            Self::WritesDefinition {
                num_definition_bytes,
            } => (num_definition_bytes as u64).saturating_mul(DEFINITION_BYTE_GAS),
        }
    }
}

/// What every transaction of the account design pays for: `num_signatures` signature
/// verifications, the `num_body_bytes` of its encoded body, and the balance change of the
/// account that pays its fee.
const fn base_gas(num_signatures: usize, num_body_bytes: usize) -> u64 {
    (num_signatures as u64)
        .saturating_mul(SIGNATURE_VERIFICATION_GAS)
        .saturating_add((num_body_bytes as u64).saturating_mul(BODY_BYTE_GAS))
        .saturating_add(BALANCE_CHANGE_GAS)
}

/// The gas of the action with `body`, where the state asks for `num_signatures` signatures
/// ([`num_required_signatures`]) and the action has `effect` in the block that includes it:
/// what every transaction pays for, the bytes of the definition it declares, which is written
/// to the state whether the action then takes effect or waits, and the effect. At most
/// [`KIND_GAS_MAX`] for an effect the body can have and up to [`MAX_KEYS`] signatures of the
/// account and of its custody guardian each.
///
/// An alert that raises the level has [`GasEffect::Nothing`]; a transfer, a definition change
/// or a lowering that waits has [`GasEffect::Waits`]; a transfer that pays at once has
/// [`GasEffect::pays`] and a definition change that takes effect at once has
/// [`GasEffect::writes`] of the definition it gives.
pub fn action_gas(body: &ActionBody, num_signatures: usize, effect: GasEffect) -> u64 {
    let num_declared_bytes = body
        .declaration
        .as_ref()
        .map_or(0, |declaration| declaration.definition.encoded_len());
    base_gas(num_signatures, body.encoded_len())
        .saturating_add((num_declared_bytes as u64).saturating_mul(DEFINITION_BYTE_GAS))
        .saturating_add(effect.gas())
}

/// The gas of a cancel, where the state asks for `num_signatures` signatures
/// ([`num_required_signatures`]): what every transaction pays for, and nothing else. The
/// amounts a cancel returns go to the account that pays its fee, in the one balance change.
pub const fn cancel_gas(num_signatures: usize) -> u64 {
    base_gas(num_signatures, CANCEL_BODY_BYTES)
}

/// The gas of an execute, which releases a delayed action that has `effect` now: what every
/// transaction pays for, with no signature, and the effect. The release of a transfer has
/// [`GasEffect::pays`], the release of a definition change has [`GasEffect::writes`] of the
/// definition it gives, and the release of an alert lowering has [`GasEffect::Nothing`].
pub const fn release_gas(effect: GasEffect) -> u64 {
    base_gas(0, EXECUTE_BODY_BYTES).saturating_add(effect.gas())
}

#[cfg(test)]
#[path = "gas_test.rs"]
mod gas_test;
