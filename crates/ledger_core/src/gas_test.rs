//! Gas and the required balance, with the expected values worked out by hand from the
//! documented costs.

use proptest::prelude::*;

use crate::account_definition::{
    AccountDeclaration, AccountDefinition, DefinitionChange, MAX_ACCOUNT_DEFINITION_BYTES,
    MAX_DELAY_SECONDS, SALT_BYTES, Salt,
};
use crate::encoding::{BoundedVec, Encode};
use crate::gas::{
    BALANCE_CHANGE_GAS, BLOCK_GAS_LIMIT, BODY_BYTE_GAS, DEFINITION_BYTE_GAS, DELAYED_ROW_GAS,
    Effect, GAS_MAX, GasEffect, KIND_GAS_MAX, NumRequiredSignatures, RECORD_CREATE_GAS,
    SIGNATURE_VERIFICATION_GAS, action_gas, cancel_gas, num_created_records, num_new_recipients,
    num_required_signatures, release_gas, tx_debit, tx_gas, tx_max_cost, tx_max_gas, tx_min_gas,
};
use crate::transaction::{KeyHash, MAX_DEFINITION_BYTES, MAX_RECIPIENTS};
use crate::transaction_kinds::{
    Action, ActionBody, AlertLevel, MAX_ACTION_BODY_BYTES, NetworkId, TransactionVersion,
};
use crate::{Address, Amount, Definition, Digest, Nonce, Transfer, Transfers, TxBody};

#[test]
fn test_costs_are_the_documented_placeholders() {
    assert_eq!(SIGNATURE_VERIFICATION_GAS, 50_000);
    assert_eq!(BALANCE_CHANGE_GAS, 500);
    assert_eq!(BODY_BYTE_GAS, 16);
    assert_eq!(RECORD_CREATE_GAS, 20_000);
    assert_eq!(DEFINITION_BYTE_GAS, 64);
    assert_eq!(BLOCK_GAS_LIMIT, 30_000_000);
}

#[test]
fn test_gas_of_a_body_with_no_transfers_and_no_definition() {
    // One signature, the sender's debit, and 80 bytes.
    assert_eq!(tx_gas(&body(0, 0), 0), 50_000 + 500 + 80 * 16);
}

#[test]
fn test_gas_charges_for_each_created_record_and_every_definition_byte() {
    // One signature, three balance changes, 80 + 2 * 48 + 3 bytes and three definition bytes.
    let without_records = 50_000 + 3 * 500 + 179 * 16 + 3 * 64;
    let body = body(2, 3);
    assert_eq!(tx_gas(&body, 0), without_records);
    assert_eq!(tx_gas(&body, 1), without_records + 20_000);
    assert_eq!(tx_gas(&body, 2), without_records + 2 * 20_000);
    assert_eq!(tx_min_gas(&body), without_records);
    assert_eq!(tx_max_gas(&body), without_records + 2 * 20_000);
}

#[test]
fn test_created_records_are_the_distinct_recipients_with_no_record() {
    let mut body = body(3, 0);
    assert_eq!(num_created_records(&body, |_| false), 3);
    assert_eq!(num_created_records(&body, |_| true), 0);
    let existing = transfer(2, 0).recipient;
    assert_eq!(
        num_created_records(&body, |address| *address == existing),
        2
    );

    // Two transfers to one new address create it once.
    body.transfers =
        Transfers::new(vec![transfer(1, 5), transfer(1, 7), transfer(2, 1)]).expect("three");
    assert_eq!(num_created_records(&body, |_| false), 2);
    assert_eq!(tx_max_gas(&body), tx_gas(&body, 2));
}

#[test]
fn test_gas_max_is_the_gas_of_a_body_at_every_cap() {
    // One signature, 17 balance changes, 17,232 bytes, 16 new records and 16,384 definition
    // bytes.
    assert_eq!(
        GAS_MAX,
        50_000 + 17 * 500 + 17_232 * 16 + 16 * 20_000 + 16_384 * 64
    );
    assert_eq!(
        tx_max_gas(&body(MAX_RECIPIENTS, MAX_DEFINITION_BYTES)),
        GAS_MAX
    );
}

#[test]
fn test_max_cost_is_the_transfers_and_the_gas_at_the_price() {
    let mut body = body(2, 0);
    body.price = Amount(5);
    body.priority = Amount(2);
    let transferred = *body.total_transferred().expect("no overflow");
    assert_eq!(
        tx_max_cost(&body, 1_000),
        Some(Amount(transferred + 1_000 * 5))
    );
}

#[test]
fn test_max_cost_at_price_zero_is_the_transfers() {
    let body = body(2, 0);
    assert_eq!(tx_max_cost(&body, 1_000), body.total_transferred());
}

#[test]
fn test_debit_is_the_gas_at_the_base_price_and_the_priority_fee() {
    let mut body = body(2, 0);
    body.price = Amount(5);
    body.priority = Amount(2);
    let transferred = *body.total_transferred().expect("no overflow");
    // The whole priority fits under the price: 1 + 2 per unit of gas.
    assert_eq!(
        tx_debit(&body, 1_000, 1),
        Some(Amount(transferred + 1_000 * 3))
    );
    // The price caps the priority fee: 4 + 1.
    assert_eq!(
        tx_debit(&body, 1_000, 4),
        Some(Amount(transferred + 1_000 * 5))
    );
    // At the price itself the producer gets nothing: 5 + 0.
    assert_eq!(
        tx_debit(&body, 1_000, 5),
        Some(Amount(transferred + 1_000 * 5))
    );
    // A base price above the price: no block at it includes the transaction.
    assert_eq!(tx_debit(&body, 1_000, 6), None);
}

#[test]
fn test_max_cost_overflow_is_none() {
    let mut huge_fees = body(0, 0);
    huge_fees.price = Amount(u128::MAX / 2);
    assert_eq!(tx_max_cost(&huge_fees, 3), None);

    let mut huge_transfers = body(0, 0);
    huge_transfers.transfers =
        Transfers::new(vec![transfer(1, u128::MAX), transfer(2, 1)]).expect("two transfers");
    assert_eq!(tx_max_cost(&huge_transfers, 1), None);
    assert_eq!(tx_debit(&huge_transfers, 1, 0), None);
}

fn transfer(index: u8, amount: u128) -> Transfer {
    Transfer {
        recipient: Address(Digest([index; 32])),
        amount: Amount(amount),
    }
}

/// A body with `num_transfers` transfers of 1, 2, … and a definition of `num_definition_bytes`
/// bytes (none for zero), with zero prices.
fn body(num_transfers: usize, num_definition_bytes: usize) -> TxBody {
    TxBody {
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(0),
        price: Amount(0),
        priority: Amount(0),
        transfers: Transfers::new(
            (1..=num_transfers)
                .map(|index| transfer(u8::try_from(index).expect("small"), index as u128))
                .collect(),
        )
        .expect("within the cap"),
        definition: (num_definition_bytes > 0)
            .then(|| Definition::new(vec![0xee; num_definition_bytes]).expect("within the cap")),
    }
}

// The gas of the transactions of the account design: the gas table of the P2P design's
// item 30, each case with its value worked out by hand.

/// A definition with `num_keys` key hashes, of which `threshold` sign, and no guardians: 50
/// bytes with one key.
fn definition(num_keys: u8, threshold: u8) -> AccountDefinition {
    let key_hashes = (1..=num_keys)
        .map(|index| KeyHash(Digest([index; 32])))
        .collect();
    AccountDefinition::new(key_hashes, threshold, 0, vec![], None)
        .expect("sorted key hashes and a threshold within them")
}

/// The body of an action of an account that is declared already: 84 bytes and the action's
/// payload.
fn action_body(action: Action) -> ActionBody {
    ActionBody {
        version: TransactionVersion::V0,
        network: NetworkId(9),
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(7),
        price: Amount(5),
        priority: Amount(3),
        signed_with_custodian: false,
        declaration: None,
        action,
    }
}

/// What the state asks of an account whose threshold is one, for a transaction not signed with
/// the custodian.
const ONE_SIGNATURE: NumRequiredSignatures = NumRequiredSignatures(1);

/// `num_transfers` transfers of 1, 2, … to distinct recipients.
fn transfers(num_transfers: usize) -> Transfers {
    Transfers::new(
        (1..=num_transfers)
            .map(|index| transfer(u8::try_from(index).expect("small"), index as u128))
            .collect(),
    )
    .expect("within the cap")
}

#[test]
fn test_a_waiting_row_costs_what_a_new_record_costs() {
    assert_eq!(DELAYED_ROW_GAS, 20_000);
}

#[test]
fn test_every_transaction_pays_for_its_signatures_its_body_and_one_balance_change() {
    // A cancel's body is 74 bytes.
    assert_eq!(cancel_gas(ONE_SIGNATURE), 50_000 + 74 * 16 + 500);
    assert_eq!(cancel_gas(ONE_SIGNATURE), 51_684);
    // Signed with the custodian: the custodian's signature too.
    assert_eq!(cancel_gas(NumRequiredSignatures(2)), 101_684);
    // An execute's body is 41 bytes, and nobody signs it.
    assert_eq!(release_gas(GasEffect::NOTHING), 41 * 16 + 500);
    assert_eq!(release_gas(GasEffect::NOTHING), 1_156);
    // An alert's body is 85 bytes. A raise does nothing more.
    let alert = action_body(Action::Alert(AlertLevel::High));
    assert_eq!(alert.encoded_len(), 85);
    assert_eq!(
        action_gas(&alert, ONE_SIGNATURE, GasEffect::NOTHING),
        50_000 + 85 * 16 + 500
    );
    assert_eq!(
        action_gas(&alert, ONE_SIGNATURE, GasEffect::NOTHING),
        51_860
    );
}

#[test]
fn test_a_transfer_that_pays_now_pays_for_each_credit_and_each_new_record() {
    // One transfer: a body of 84 + 4 + 48 bytes.
    let body = action_body(Action::Transfers(transfers(1)));
    assert_eq!(body.encoded_len(), 136);
    let base = 50_000 + 136 * 16 + 500;
    assert_eq!(base, 52_676);
    let Action::Transfers(one_transfer) = &body.action else {
        unreachable!("the body was built with transfers");
    };
    // To a recipient with a record, and to one without.
    assert_eq!(
        action_gas(
            &body,
            ONE_SIGNATURE,
            GasEffect::pays(one_transfer, |_| true)
        ),
        base + 500
    );
    assert_eq!(
        action_gas(
            &body,
            ONE_SIGNATURE,
            GasEffect::pays(one_transfer, |_| false)
        ),
        base + 500 + 20_000
    );
    // Three transfers, two of them to one new address, which is created once.
    let repeated = Transfers::new(vec![transfer(1, 5), transfer(1, 7), transfer(2, 1)])
        .expect("three transfers");
    assert_eq!(
        GasEffect::pays(&repeated, |_| false),
        GasEffect(Effect::PaysTransfers {
            num_transfers: 3,
            num_created_records: 2
        })
    );
    let existing = transfer(2, 0).recipient;
    assert_eq!(
        GasEffect::pays(&repeated, |address| *address == existing),
        GasEffect(Effect::PaysTransfers {
            num_transfers: 3,
            num_created_records: 1
        })
    );
    // The release of a transfer pays the same for its credits and records, on an execute's
    // body and with no signature: 1,156 and 3 credits and 2 records.
    assert_eq!(
        release_gas(GasEffect::pays(&repeated, |_| false)),
        1_156 + 3 * 500 + 2 * 20_000
    );
    // No transfers: nothing to pay for.
    assert_eq!(
        GasEffect::pays(&transfers(0), |_| false),
        GasEffect(Effect::PaysTransfers {
            num_transfers: 0,
            num_created_records: 0
        })
    );
    assert_eq!(
        release_gas(GasEffect::pays(&transfers(0), |_| false)),
        1_156
    );
}

#[test]
fn test_a_request_that_waits_pays_for_its_row_whatever_it_asks_for() {
    let transfer = action_body(Action::Transfers(transfers(1)));
    assert_eq!(
        action_gas(&transfer, ONE_SIGNATURE, GasEffect::WAITS),
        52_676 + 20_000
    );
    // A lowering waits on an alert's body.
    let lowering = action_body(Action::Alert(AlertLevel::None));
    assert_eq!(
        action_gas(&lowering, ONE_SIGNATURE, GasEffect::WAITS),
        51_860 + 20_000
    );
    // A change of the delay alone: a payload of five tags and eight bytes, a body of 97.
    let change = action_body(Action::ChangeDefinition(DefinitionChange {
        delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    }));
    assert_eq!(change.encoded_len(), 97);
    assert_eq!(
        action_gas(&change, ONE_SIGNATURE, GasEffect::WAITS),
        50_000 + 97 * 16 + 500 + 20_000
    );
    assert_eq!(action_gas(&change, ONE_SIGNATURE, GasEffect::WAITS), 72_052);
    // Its credits and records are paid for when it is released, not while it waits: a waiting
    // transfer of 16 costs no more than a waiting transfer of one, but for its bytes.
    let sixteen = action_body(Action::Transfers(transfers(16)));
    assert_eq!(
        action_gas(&sixteen, ONE_SIGNATURE, GasEffect::WAITS)
            - action_gas(&transfer, ONE_SIGNATURE, GasEffect::WAITS),
        15 * 48 * 16
    );
}

#[test]
fn test_a_definition_that_is_written_pays_for_its_bytes() {
    // A definition of one key and no guardians is 50 bytes.
    let one_key = definition(1, 1);
    assert_eq!(one_key.encoded_len(), 50);
    assert_eq!(
        GasEffect::writes(&one_key),
        GasEffect(Effect::WritesDefinition {
            num_definition_bytes: 50
        })
    );
    // A change at once: the body of 97 bytes and the 50 bytes of the definition it gives.
    let change = action_body(Action::ChangeDefinition(DefinitionChange {
        delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    }));
    assert_eq!(
        action_gas(&change, ONE_SIGNATURE, GasEffect::writes(&one_key)),
        50_000 + 97 * 16 + 500 + 50 * 64
    );
    assert_eq!(
        action_gas(&change, ONE_SIGNATURE, GasEffect::writes(&one_key)),
        55_252
    );
    // The release of a change writes it then.
    assert_eq!(release_gas(GasEffect::writes(&one_key)), 1_156 + 50 * 64);
    // Three keys: 64 bytes more.
    assert_eq!(
        release_gas(GasEffect::writes(&definition(3, 2))),
        1_156 + 114 * 64
    );

    // An account's first action declares its definition, which is written whether the action
    // takes effect or waits: the declaration's 82 bytes in the body, and the definition's 50
    // in the state.
    let first = ActionBody {
        nonce: Nonce(0),
        declaration: Some(AccountDeclaration {
            definition: one_key.clone(),
            salt: Salt([7; SALT_BYTES]),
        }),
        ..action_body(Action::Transfers(transfers(1)))
    };
    assert_eq!(first.encoded_len(), 218);
    let base = 50_000 + 218 * 16 + 500 + 50 * 64;
    assert_eq!(base, 57_188);
    assert_eq!(
        action_gas(&first, ONE_SIGNATURE, GasEffect::WAITS),
        base + 20_000
    );
    let Action::Transfers(one_transfer) = &first.action else {
        unreachable!("the body was built with transfers");
    };
    assert_eq!(
        action_gas(
            &first,
            ONE_SIGNATURE,
            GasEffect::pays(one_transfer, |_| false)
        ),
        base + 500 + 20_000
    );
    // A first action that changes the declared definition at once writes two.
    let first_change = ActionBody {
        action: Action::ChangeDefinition(DefinitionChange {
            delay_seconds: Some(3_600),
            ..DefinitionChange::default()
        }),
        ..first
    };
    assert_eq!(first_change.encoded_len(), 179);
    assert_eq!(
        action_gas(&first_change, ONE_SIGNATURE, GasEffect::writes(&one_key)),
        50_000 + 179 * 16 + 500 + 50 * 64 + 50 * 64
    );
}

#[test]
fn test_the_signatures_paid_for_are_the_ones_the_state_asks_for() {
    let one_of_one = definition(1, 1);
    let two_of_three = definition(3, 2);
    let eight_of_eight = definition(8, 8);
    assert_eq!(
        num_required_signatures(&one_of_one, None),
        NumRequiredSignatures(1)
    );
    assert_eq!(
        num_required_signatures(&two_of_three, None),
        NumRequiredSignatures(2)
    );
    // Signed with the custodian: the custodian's own threshold beside the account's.
    assert_eq!(
        num_required_signatures(&one_of_one, Some(&two_of_three)),
        NumRequiredSignatures(3)
    );
    assert_eq!(
        num_required_signatures(&eight_of_eight, Some(&eight_of_eight)),
        NumRequiredSignatures(16)
    );
    // Each costs one verification.
    let alert = action_body(Action::Alert(AlertLevel::Low));
    for num_signatures in [1, 2, 3, 16] {
        assert_eq!(
            action_gas(
                &alert,
                NumRequiredSignatures(num_signatures),
                GasEffect::NOTHING
            ),
            u64::from(num_signatures) * 50_000 + 85 * 16 + 500
        );
        assert_eq!(
            cancel_gas(NumRequiredSignatures(num_signatures)),
            u64::from(num_signatures) * 50_000 + 74 * 16 + 500
        );
    }
}

/// An account's first action at every cap: a declaration of eight key hashes, eight AI
/// guardians and a custody guardian, and 16 transfers to distinct recipients.
fn largest_action_body() -> ActionBody {
    let addresses = |first_byte: u8| -> Vec<Address> {
        (0..8)
            .map(|index| Address(Digest([first_byte + index; 32])))
            .collect()
    };
    let definition = AccountDefinition::new(
        (1..=8).map(|index| KeyHash(Digest([index; 32]))).collect(),
        8,
        MAX_DELAY_SECONDS,
        addresses(0xa0),
        Some(Address(Digest([0xc5; 32]))),
    )
    .expect("every list full and sorted");
    assert_eq!(definition.encoded_len(), MAX_ACCOUNT_DEFINITION_BYTES);
    ActionBody {
        nonce: Nonce(0),
        signed_with_custodian: true,
        declaration: Some(AccountDeclaration {
            definition,
            salt: Salt([7; SALT_BYTES]),
        }),
        ..action_body(Action::Transfers(transfers(MAX_RECIPIENTS)))
    }
}

#[test]
fn test_the_gas_max_of_the_kinds_is_the_gas_of_the_largest_action() {
    // Eight signatures of the account and eight of its custody guardian, a body of 1,450
    // bytes, the payer's balance change, a declared definition of 562 bytes, and 16 credits
    // that each create a record.
    let body = largest_action_body();
    assert_eq!(body.encoded_len(), MAX_ACTION_BODY_BYTES);
    assert_eq!(MAX_ACTION_BODY_BYTES, 1_450);
    let Action::Transfers(sixteen) = &body.action else {
        unreachable!("the body was built with transfers");
    };
    let gas = action_gas(
        &body,
        NumRequiredSignatures(16),
        GasEffect::pays(sixteen, |_| false),
    );
    assert_eq!(
        gas,
        16 * 50_000 + 1_450 * 16 + 500 + 562 * 64 + 16 * (500 + 20_000)
    );
    assert_eq!(gas, 1_187_668);
    assert_eq!(KIND_GAS_MAX, 1_187_668);
    // The other kinds are far under it, with as many signatures.
    assert!(cancel_gas(NumRequiredSignatures(16)) < KIND_GAS_MAX);
    assert!(release_gas(GasEffect::pays(sixteen, |_| false)) < KIND_GAS_MAX);
}

/// An effect an action can have in some state: it waits, or does what its kind does at once.
fn arb_effect_of(action: &Action) -> BoxedStrategy<GasEffect> {
    match action {
        Action::Transfers(transfers) => {
            let num_transfers =
                u8::try_from(transfers.len()).expect("at most MAX_RECIPIENTS transfers");
            prop_oneof![
                Just(GasEffect::WAITS),
                (0..=num_transfers).prop_map(move |num_created_records| {
                    GasEffect(Effect::PaysTransfers {
                        num_transfers,
                        num_created_records,
                    })
                }),
            ]
            .boxed()
        }
        Action::ChangeDefinition(_) => {
            let max_definition_bytes = u16::try_from(MAX_ACCOUNT_DEFINITION_BYTES)
                .expect("the longest definition fits a u16");
            prop_oneof![
                Just(GasEffect::WAITS),
                (50..=max_definition_bytes).prop_map(|num_definition_bytes| {
                    GasEffect(Effect::WritesDefinition {
                        num_definition_bytes,
                    })
                }),
            ]
            .boxed()
        }
        Action::Alert(_) => prop_oneof![Just(GasEffect::NOTHING), Just(GasEffect::WAITS)].boxed(),
    }
}

/// An action of every kind and size, with or without a declaration, and an effect it can have.
fn arb_action_and_effect() -> impl Strategy<Value = (ActionBody, GasEffect)> {
    let action = prop_oneof![
        (0..=MAX_RECIPIENTS).prop_map(|num_transfers| Action::Transfers(transfers(num_transfers))),
        (
            prop::option::of(1..=8u8),
            prop::option::of(0..=8u8),
            prop::option::of(1..=8u8),
            any::<bool>()
        )
            .prop_map(|(num_keys, num_guardians, threshold, sets_custodian)| {
                let digests = |count: u8| (1..=count).map(|index| Digest([index; 32]));
                Action::ChangeDefinition(DefinitionChange {
                    key_hashes: num_keys.map(|count| {
                        BoundedVec::new(digests(count).map(KeyHash).collect())
                            .expect("at most eight")
                    }),
                    threshold,
                    delay_seconds: Some(MAX_DELAY_SECONDS),
                    ai_guardians: num_guardians.map(|count| {
                        BoundedVec::new(digests(count).map(Address).collect())
                            .expect("at most eight")
                    }),
                    custody_guardian: sets_custodian.then_some(Some(Address(Digest([0xc5; 32])))),
                })
            }),
        prop::sample::select(AlertLevel::ALL.to_vec()).prop_map(Action::Alert),
    ];
    (action, any::<bool>(), 1..=8u8).prop_flat_map(|(action, declares, num_declared_keys)| {
        let effect = arb_effect_of(&action);
        let body = if declares {
            ActionBody {
                nonce: Nonce(0),
                declaration: Some(AccountDeclaration {
                    definition: definition(num_declared_keys, 1),
                    salt: Salt([7; SALT_BYTES]),
                }),
                ..action_body(action)
            }
        } else {
            action_body(action)
        };
        (Just(body), effect)
    })
}

proptest! {
    /// The Gas rule can hold every transaction to `KIND_GAS_MAX`: no body, no state and no
    /// number of signatures the state can ask for gives more.
    #[test]
    fn test_no_transaction_of_the_kinds_is_above_their_gas_max(
        (body, effect) in arb_action_and_effect(),
        num_signatures in 1u16..=16,
    ) {
        let gas = action_gas(&body, NumRequiredSignatures(num_signatures), effect);
        prop_assert!(gas <= KIND_GAS_MAX, "{gas} for {effect:?}");
        prop_assert!(cancel_gas(NumRequiredSignatures(num_signatures)) <= KIND_GAS_MAX);
        // A release has an effect an action has at once, and is never dearer than that
        // action: it has the shorter body and no signature.
        if effect != GasEffect::WAITS {
            prop_assert!(release_gas(effect) <= gas);
        }
        // The table, written out: the three terms of every transaction, the declared
        // definition, and the effect.
        let declared = body
            .declaration
            .as_ref()
            .map_or(0, |declaration| declaration.definition.encode().len() as u64);
        let of_the_effect = match effect.0 {
            Effect::Nothing => 0,
            Effect::Waits => 20_000,
            Effect::PaysTransfers { num_transfers, num_created_records } => {
                u64::from(num_transfers) * 500 + u64::from(num_created_records) * 20_000
            }
            Effect::WritesDefinition { num_definition_bytes } => {
                u64::from(num_definition_bytes) * 64
            }
        };
        prop_assert_eq!(
            gas,
            u64::from(num_signatures) * 50_000
                + body.encode().len() as u64 * 16
                + 500
                + declared * 64
                + of_the_effect
        );
    }

    /// The records a list of transfers creates, against a count over the set of its
    /// recipients.
    #[test]
    fn test_new_recipients_are_counted_once_each(
        recipients in prop::collection::vec(0u8..6, 0..=MAX_RECIPIENTS),
        existing in prop::collection::hash_set(0u8..6, 0..6),
    ) {
        let list: Vec<Transfer> =
            recipients.iter().map(|recipient| transfer(*recipient, 1)).collect();
        let distinct_new: std::collections::HashSet<u8> = recipients
            .iter()
            .copied()
            .filter(|recipient| !existing.contains(recipient))
            .collect();
        let exists = |address: &Address| existing.contains(&address.as_bytes()[0]);
        prop_assert_eq!(num_new_recipients(&list, exists), distinct_new.len());
    }
}
