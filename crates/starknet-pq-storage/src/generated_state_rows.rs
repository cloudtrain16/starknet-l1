//! Rows of the state tables `account_configs`, `delayed_actions`, `delayed_by_account` and
//! `delayed_transfers` for the tests of this crate: fixed ones, and generators that cover every
//! shape a row takes.

use std::num::NonZeroU64;

use ledger_core::transaction::{MAX_RECIPIENTS, Transfer, Transfers};
use ledger_core::{
    AccountConfig, AccountDefinition, AccountDelays, Action, AlertLevel, Amount, DefinitionChange,
    DelayedAction, DelayedSlot, DelayedSlots, DelayedTransfer, DelayedTransferKey, Digest, KeyHash,
    MAX_DELAY_BOUND_SECONDS, MAX_KEYS, MAX_WATCHTOWERS, PendingChange, RecoveryDelay, SignerSet,
};
use proptest::prelude::*;
use starknet_pq_p2p::hash::{Address, TxHash};

/// A definition of two keys, whose hashes are 32 bytes `key_byte` and the byte after it, of
/// which one signs; a delay of an hour, one watchtower and a guardian.
pub fn account_definition(key_byte: u8) -> AccountDefinition {
    AccountDefinition::new(
        vec![
            KeyHash(Digest([key_byte; 32])),
            KeyHash(Digest([key_byte + 1; 32])),
        ],
        1,
        AccountDelays::without_recovery(3_600).unwrap(),
        vec![Address(Digest([0xa1; 32]))],
        Some(Address(Digest([0xc5; 32]))),
    )
    .expect("two sorted keys with a threshold of one are a definition")
}

/// Delays within a definition's rules: a transfer delay at most the owner delay, an owner delay
/// at most the longest, and a recovery delay of never or from the owner delay to the longest.
fn generated_delays() -> impl Strategy<Value = AccountDelays> {
    (0..=MAX_DELAY_BOUND_SECONDS)
        .prop_flat_map(|owner_delay_seconds| {
            (
                0..=owner_delay_seconds,
                Just(owner_delay_seconds),
                prop_oneof![
                    Just(RecoveryDelay::Never),
                    (owner_delay_seconds..=MAX_DELAY_BOUND_SECONDS).prop_map(RecoveryDelay::After),
                ],
            )
        })
        .prop_map(
            |(transfer_delay_seconds, owner_delay_seconds, recovery_delay)| {
                AccountDelays::new(transfer_delay_seconds, owner_delay_seconds, recovery_delay)
                    .expect("generated within the rules")
            },
        )
}

/// A definition in every shape a row takes: from one key to the most, any threshold they
/// allow, delays from none to the longest in every order the rules allow, from no watchtower to
/// the most, with or without a guardian, which has a recovery delay or none.
pub fn generated_account_definition() -> impl Strategy<Value = AccountDefinition> {
    (
        proptest::collection::btree_set(any::<[u8; 32]>(), 1..=MAX_KEYS),
        any::<proptest::sample::Index>(),
        generated_delays(),
        proptest::collection::btree_set(any::<[u8; 32]>(), 0..=MAX_WATCHTOWERS),
        proptest::option::of(any::<[u8; 32]>()),
    )
        .prop_map(|(key_hashes, threshold, delays, watchtowers, guardian)| {
            let threshold = u8::try_from(threshold.index(key_hashes.len()) + 1)
                .expect("at most MAX_KEYS, which fits a byte");
            // Only an account with a guardian has a recovery delay.
            let delays = if guardian.is_some() {
                delays
            } else {
                AccountDelays::new(
                    delays.transfer_delay_seconds(),
                    delays.owner_delay_seconds(),
                    RecoveryDelay::Never,
                )
                .expect("the same delays without the recovery delay")
            };
            AccountDefinition::new(
                key_hashes
                    .into_iter()
                    .map(|hash| KeyHash(Digest(hash)))
                    .collect(),
                threshold,
                delays,
                watchtowers
                    .into_iter()
                    .map(|address| Address(Digest(address)))
                    .collect(),
                guardian.map(|address| Address(Digest(address))),
            )
            .expect("sorted sets within the bounds, a threshold within the keys")
        })
}

/// The config row of an account that set [`account_definition`] of `key_byte`: its delayed
/// transfers were canceled `key_byte` times, and a change of its delay that its owner signed
/// is pending.
pub fn account_config(key_byte: u8) -> AccountConfig {
    AccountConfig {
        definition: account_definition(key_byte),
        cancel_count: u64::from(key_byte),
        pending_change: Some(PendingChange {
            change: DefinitionChange {
                transfer_delay_seconds: Some(7_200),
                owner_delay_seconds: Some(7_200),
                ..DefinitionChange::default()
            },
            signer_set: SignerSet::Owner,
            requested_at: 1_000,
        }),
    }
}

/// A config row in every shape a row takes: any definition, any cancel count, and no pending
/// change or one of any signer set that names no field, the delay, or the guardian.
pub fn generated_account_config() -> impl Strategy<Value = AccountConfig> {
    let pending_change = (
        (
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(prop_oneof![
                Just(RecoveryDelay::Never),
                any::<u64>().prop_map(RecoveryDelay::After),
            ]),
        ),
        proptest::option::of(proptest::option::of(any::<[u8; 32]>())),
        proptest::sample::select(SignerSet::ALL.to_vec()),
        any::<u64>(),
    )
        .prop_map(
            |(
                (transfer_delay_seconds, owner_delay_seconds, recovery_delay),
                guardian,
                signer_set,
                requested_at,
            )| PendingChange {
                change: DefinitionChange {
                    transfer_delay_seconds,
                    owner_delay_seconds,
                    recovery_delay,
                    guardian: guardian
                        .map(|guardian| guardian.map(|address| Address(Digest(address)))),
                    ..DefinitionChange::default()
                },
                signer_set,
                requested_at,
            },
        );
    (
        generated_account_definition(),
        any::<u64>(),
        proptest::option::of(pending_change),
    )
        .prop_map(|(definition, cancel_count, pending_change)| AccountConfig {
            definition,
            cancel_count,
            pending_change,
        })
}

/// A transfer of account `account_byte` that waits, signed with its guardian.
pub fn delayed_transfer(account_byte: u8) -> DelayedAction {
    DelayedAction::new(
        Address(Digest([account_byte; 32])),
        true,
        Amount(9),
        Amount(2),
        Action::Transfers(
            Transfers::new(vec![Transfer {
                recipient: Address(Digest([0xee; 32])),
                amount: Amount(500),
            }])
            .expect("one transfer is a list of transfers"),
        ),
    )
    .expect("a transfer may be signed with the custodian")
}

/// Slots of transfers that wait under the request hashes of 32 bytes `hash_bytes`, each above
/// zero and all distinct, requested at second 1,000. The storage keeps the rows it is given:
/// which action may sit in which slot is the executor's rule.
pub fn slots_of(hash_bytes: &[u8]) -> DelayedSlots {
    let transfers = hash_bytes
        .iter()
        .map(|byte| waiting_slot(1_000, *byte))
        .collect();
    DelayedSlots::new(transfers, vec![], DelayedSlot::Empty)
        .expect("distinct hashes above zero are slots")
}

fn waiting_slot(seconds: u64, hash_byte: u8) -> DelayedSlot {
    DelayedSlot::Waiting {
        requested_at: NonZeroU64::new(seconds).expect("the tests use times above zero"),
        request_hash: TxHash::from([hash_byte; 32]),
    }
}

/// A delayed action of any of the three kinds, signed with the custodian or not where its
/// kind allows.
pub fn generated_delayed_action() -> impl Strategy<Value = DelayedAction> {
    let action = prop_oneof![
        Just(delayed_transfer(1).action().clone()),
        proptest::sample::select(AlertLevel::ALL.to_vec()).prop_map(Action::Alert),
        any::<u64>().prop_map(|delay_seconds| {
            Action::ChangeDefinition(DefinitionChange {
                transfer_delay_seconds: Some(delay_seconds),
                owner_delay_seconds: Some(delay_seconds),
                ..DefinitionChange::default()
            })
        }),
    ];
    (any::<[u8; 32]>(), any::<bool>(), any::<u128>(), action).prop_map(
        |(account, with_custodian, price, action)| {
            // An alert is never signed with the custodian.
            let signed_with_custodian = with_custodian && !matches!(action, Action::Alert(_));
            DelayedAction::new(
                Address(Digest(account)),
                signed_with_custodian,
                Amount(price),
                Amount(price / 2),
                action,
            )
            .expect("no generated alert is signed with the custodian")
        },
    )
}

/// A slot of any state; one that waits does so under the request hash of 32 bytes `hash_byte`.
fn generated_slot(hash_byte: u8) -> impl Strategy<Value = DelayedSlot> {
    prop_oneof![
        Just(DelayedSlot::Empty),
        (1_u64..).prop_map(move |seconds| waiting_slot(seconds, hash_byte)),
        (1_u64..).prop_map(|seconds| DelayedSlot::Canceled {
            requested_at: NonZeroU64::new(seconds).expect("the range starts at one"),
        }),
    ]
}

/// A list of up to four slots that ends at its last used one; its waiting slots take the hash
/// bytes from `first_hash_byte` on.
fn generated_list(first_hash_byte: u8) -> impl Strategy<Value = Vec<DelayedSlot>> {
    (0_u8..=4)
        .prop_flat_map(move |num_slots| {
            (0..num_slots)
                .map(|index| generated_slot(first_hash_byte + index))
                .collect::<Vec<_>>()
        })
        .prop_map(|mut list| {
            while list.last() == Some(&DelayedSlot::Empty) {
                list.pop();
            }
            list
        })
}

/// The slots of an account in every shape a row takes: slots that wait, canceled ones and
/// holes in both lists, with or without a lowering. It can be the slots with none used, which
/// is no row.
pub fn generated_slots() -> impl Strategy<Value = DelayedSlots> {
    (generated_list(1), generated_list(11), generated_slot(21)).prop_map(
        |(transfers, changes, lowering)| {
            DelayedSlots::new(transfers, changes, lowering)
                .expect("lists that end at a used slot, with distinct hashes above zero")
        },
    )
}

/// The key of the queued transfer that is released at second `release_time` and took
/// `sequence_number`.
pub const fn queue_key(release_time: u64, sequence_number: u64) -> DelayedTransferKey {
    DelayedTransferKey {
        release_time,
        sequence_number,
    }
}

/// A transfer of 500 that account `sender_byte` requested at second 1,000, which waits in the
/// queue; it paid to create its recipient's record.
pub fn queued_transfer(sender_byte: u8) -> DelayedTransfer {
    DelayedTransfer::new(
        TxHash::from([sender_byte; 32]),
        Address(Digest([sender_byte; 32])),
        1_000,
        u64::from(sender_byte),
        1,
        Transfers::new(vec![Transfer {
            recipient: Address(Digest([0xee; 32])),
            amount: Amount(500),
        }])
        .expect("one transfer is a list of transfers"),
    )
    .expect("one record for one transfer")
}

/// The release times and the sequence numbers of the generated keys: the least, the greatest
/// and two between, so that generated writes meet on the same rows and the ends of the key
/// space are among them.
pub const GENERATED_KEY_PARTS: [u64; 4] = [0, 1, 1 << 40, u64::MAX];

/// A key of the queue with each part from [`GENERATED_KEY_PARTS`].
pub fn generated_queue_key() -> impl Strategy<Value = DelayedTransferKey> {
    (
        proptest::sample::select(GENERATED_KEY_PARTS.to_vec()),
        proptest::sample::select(GENERATED_KEY_PARTS.to_vec()),
    )
        .prop_map(|(release_time, sequence_number)| queue_key(release_time, sequence_number))
}

/// A queued transfer in every shape a row takes: any request and sender, any time and cancel
/// count, from no transfer to the most, and any number of records paid for that they allow.
pub fn generated_queued_transfer() -> impl Strategy<Value = DelayedTransfer> {
    (
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<u64>(),
        any::<u64>(),
        proptest::collection::vec((any::<[u8; 32]>(), 1_u128..), 0..=MAX_RECIPIENTS),
        any::<proptest::sample::Index>(),
    )
        .prop_map(
            |(tx_id, sender, requested_at, cancel_count, transfers, num_records)| {
                let transfers: Vec<Transfer> = transfers
                    .into_iter()
                    .map(|(recipient, amount)| Transfer {
                        recipient: Address(Digest(recipient)),
                        amount: Amount(amount),
                    })
                    .collect();
                // Any count from none to one per transfer.
                let num_records_paid_for = u8::try_from(num_records.index(transfers.len() + 1))
                    .expect("at most MAX_RECIPIENTS, which fits a byte");
                DelayedTransfer::new(
                    TxHash::from(tx_id),
                    Address(Digest(sender)),
                    requested_at,
                    cancel_count,
                    num_records_paid_for,
                    Transfers::new(transfers).expect("at most MAX_RECIPIENTS transfers"),
                )
                .expect("no more records than transfers")
            },
        )
}
