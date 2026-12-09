//! Gas and the required balance, with the expected values worked out by hand from the
//! documented costs.

use proptest::prelude::*;

use crate::account_definition::{
    AccountDeclaration, AccountDefinition, DefinitionChange, MAX_ACCOUNT_DEFINITION_BYTES,
    SALT_BYTES, Salt,
};
use crate::account_delays::{AccountDelays, RecoveryDelay};
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::delayed_transfer::DelayedTransfer;
use crate::encoding::{BoundedVec, Encode};
use crate::gas::{
    BALANCE_CHANGE_GAS, BLOCK_GAS_LIMIT, BODY_BYTE_GAS, DEFINITION_BYTE_GAS, DELAYED_ROW_GAS,
    Effect, GAS_MAX, GasEffect, KIND_GAS_MAX, MAX_DELAYED_TRANSFER_WEIGHT, NumRequiredSignatures,
    RECORD_CREATE_GAS, SIGNATURE_VERIFICATION_GAS, action_gas, action_max_cost, action_max_gas,
    cancel_gas, delayed_transfer_weight, least_gas, num_created_records, num_new_recipients,
    num_required_signatures, release_gas, tx_debit, tx_gas, tx_max_cost, tx_max_gas, tx_min_gas,
};
use crate::signer_set::SignerSet;
use crate::transaction::{KeyHash, MAX_DEFINITION_BYTES, MAX_RECIPIENTS, TxHash};
use crate::transaction_kinds::{
    Action, ActionBody, AlertLevel, CancelBody, ExecuteBody, MAX_ACTION_BODY_BYTES, NetworkId,
    TransactionBody, TransactionVersion,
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

/// A definition with `num_keys` key hashes, of which `threshold` sign, and no watchtowers or
/// guardian: 59 bytes with one key.
fn definition(num_keys: u8, threshold: u8) -> AccountDefinition {
    let key_hashes = (1..=num_keys)
        .map(|index| KeyHash(Digest([index; 32])))
        .collect();
    AccountDefinition::new(
        key_hashes,
        threshold,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("sorted key hashes and a threshold within them")
}

/// The body of an action of an account that is declared already: 84 bytes and the action's
/// payload.
fn action_body(action: Action) -> ActionBody {
    ActionBody {
        version: TransactionVersion::V1,
        network: NetworkId(9),
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(7),
        price: Amount(5),
        priority: Amount(3),
        signer_set: SignerSet::Owner,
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

/// A transfer that waits in the queue, of `num_transfers` transfers, whose request paid to
/// create `num_records_paid_for` records.
fn queued_transfer(num_transfers: usize, num_records_paid_for: u8) -> DelayedTransfer {
    DelayedTransfer::new(
        TxHash(Digest([7; 32])),
        Address(Digest([0xa1; 32])),
        1_000,
        0,
        num_records_paid_for,
        transfers(num_transfers),
    )
    .expect("no more records than transfers")
}

#[test]
fn test_the_weight_of_a_delayed_transfer_is_its_row_its_credits_and_its_new_records() {
    // One recipient that has a record, and one that has none.
    assert_eq!(delayed_transfer_weight(&queued_transfer(1, 0)), 20_500);
    assert_eq!(delayed_transfer_weight(&queued_transfer(1, 1)), 40_500);
    // Each transfer adds a balance change, and each record paid for a record.
    assert_eq!(delayed_transfer_weight(&queued_transfer(3, 0)), 21_500);
    assert_eq!(delayed_transfer_weight(&queued_transfer(3, 2)), 61_500);
    // A row with no transfer weighs its row.
    assert_eq!(delayed_transfer_weight(&queued_transfer(0, 0)), 20_000);
}

#[test]
fn test_the_heaviest_delayed_transfer_creates_a_record_for_each_of_the_most_recipients() {
    assert_eq!(MAX_DELAYED_TRANSFER_WEIGHT, 348_000);
    assert_eq!(
        delayed_transfer_weight(&queued_transfer(MAX_RECIPIENTS, 16)),
        MAX_DELAYED_TRANSFER_WEIGHT
    );
    // One record fewer is lighter by a record.
    assert_eq!(
        delayed_transfer_weight(&queued_transfer(MAX_RECIPIENTS, 15)),
        328_000
    );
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
fn test_a_transfer_that_waits_pays_for_its_weight() {
    // One transfer to a recipient that has a record: the row and the credit its release makes.
    let transfer = action_body(Action::Transfers(transfers(1)));
    let to_a_record = GasEffect::delays(&queued_transfer(1, 0));
    assert_eq!(
        to_a_record,
        GasEffect(Effect::DelaysTransfers {
            num_transfers: 1,
            num_records_paid_for: 0
        })
    );
    assert_eq!(
        action_gas(&transfer, ONE_SIGNATURE, to_a_record),
        52_676 + 20_000 + 500
    );
    // To a recipient that has none: the record its release creates, paid for now.
    assert_eq!(
        action_gas(
            &transfer,
            ONE_SIGNATURE,
            GasEffect::delays(&queued_transfer(1, 1))
        ),
        52_676 + 20_000 + 500 + 20_000
    );
    // What the request pays beside the gas of being included is the weight of its row.
    let sixteen = action_body(Action::Transfers(transfers(16)));
    let heaviest = queued_transfer(16, 16);
    assert_eq!(
        action_gas(&sixteen, ONE_SIGNATURE, GasEffect::delays(&heaviest))
            - action_gas(&sixteen, ONE_SIGNATURE, GasEffect::NOTHING),
        delayed_transfer_weight(&heaviest)
    );
    assert_eq!(delayed_transfer_weight(&heaviest), 348_000);
    // A transfer that waits costs the row more than the same transfer paid in its block.
    let Action::Transfers(sixteen_transfers) = &sixteen.action else {
        unreachable!("the body was built with transfers");
    };
    assert_eq!(
        action_gas(&sixteen, ONE_SIGNATURE, GasEffect::delays(&heaviest))
            - action_gas(
                &sixteen,
                ONE_SIGNATURE,
                GasEffect::pays(sixteen_transfers, |_| false)
            ),
        20_000
    );
}

#[test]
fn test_a_definition_that_is_written_pays_for_its_bytes() {
    // A definition of one key and no watchtowers or guardian is 59 bytes.
    let one_key = definition(1, 1);
    assert_eq!(one_key.encoded_len(), 59);
    assert_eq!(
        GasEffect::writes(&one_key),
        GasEffect(Effect::WritesDefinition {
            num_definition_bytes: 59
        })
    );
    // A change at once: the body of 107 bytes and the 59 bytes of the definition it gives.
    let change = action_body(Action::ChangeDefinition(DefinitionChange {
        transfer_delay_seconds: Some(3_600),
        owner_delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    }));
    assert_eq!(
        action_gas(&change, ONE_SIGNATURE, GasEffect::writes(&one_key)),
        50_000 + 107 * 16 + 500 + 59 * 64
    );
    assert_eq!(
        action_gas(&change, ONE_SIGNATURE, GasEffect::writes(&one_key)),
        55_988
    );
    // The release of a change writes it then.
    assert_eq!(release_gas(GasEffect::writes(&one_key)), 1_156 + 59 * 64);
    // Three keys: 64 bytes more.
    assert_eq!(
        release_gas(GasEffect::writes(&definition(3, 2))),
        1_156 + 123 * 64
    );

    // An account's first action declares its definition, which is written whether the action
    // pays in its block or waits: the declaration's 91 bytes in the body, and the definition's 59
    // in the state.
    let first = ActionBody {
        nonce: Nonce(0),
        declaration: Some(AccountDeclaration {
            definition: one_key.clone(),
            salt: Salt([7; SALT_BYTES]),
        }),
        ..action_body(Action::Transfers(transfers(1)))
    };
    assert_eq!(first.encoded_len(), 227);
    let base = 50_000 + 227 * 16 + 500 + 59 * 64;
    assert_eq!(base, 57_908);
    assert_eq!(
        action_gas(
            &first,
            ONE_SIGNATURE,
            GasEffect::delays(&queued_transfer(1, 0))
        ),
        base + 20_000 + 500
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
            transfer_delay_seconds: Some(3_600),
            owner_delay_seconds: Some(3_600),
            ..DefinitionChange::default()
        }),
        ..first
    };
    assert_eq!(first_change.encoded_len(), 198);
    assert_eq!(
        action_gas(&first_change, ONE_SIGNATURE, GasEffect::writes(&one_key)),
        50_000 + 198 * 16 + 500 + 59 * 64 + 59 * 64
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

/// An account's first action at every cap: a declaration of eight key hashes, eight
/// watchtowers and a guardian, and 16 transfers to distinct recipients.
fn largest_action_body() -> ActionBody {
    let addresses = |first_byte: u8| -> Vec<Address> {
        (0..8)
            .map(|index| Address(Digest([first_byte + index; 32])))
            .collect()
    };
    let definition = AccountDefinition::new(
        (1..=8).map(|index| KeyHash(Digest([index; 32]))).collect(),
        8,
        AccountDelays::new(
            MAX_DELAY_BOUND_SECONDS,
            MAX_DELAY_BOUND_SECONDS,
            RecoveryDelay::After(MAX_DELAY_BOUND_SECONDS),
        )
        .expect("every delay at the ceiling"),
        addresses(0xa0),
        Some(Address(Digest([0xc5; 32]))),
    )
    .expect("every list full and sorted");
    assert_eq!(definition.encoded_len(), MAX_ACCOUNT_DEFINITION_BYTES);
    ActionBody {
        nonce: Nonce(0),
        signer_set: SignerSet::Both,
        declaration: Some(AccountDeclaration {
            definition,
            salt: Salt([7; SALT_BYTES]),
        }),
        ..action_body(Action::Transfers(transfers(MAX_RECIPIENTS)))
    }
}

#[test]
fn test_the_gas_max_of_the_kinds_is_the_gas_of_the_largest_action() {
    // Eight signatures of the account and eight of its guardian, a body of 1,467
    // bytes, the payer's balance change, a declared definition of 579 bytes, and a transfer
    // that waits: its row, and 16 credits that each create a record.
    let body = largest_action_body();
    assert_eq!(body.encoded_len(), MAX_ACTION_BODY_BYTES);
    assert_eq!(MAX_ACTION_BODY_BYTES, 1_467);
    let Action::Transfers(sixteen) = &body.action else {
        unreachable!("the body was built with transfers");
    };
    let gas = action_gas(
        &body,
        NumRequiredSignatures(16),
        GasEffect::delays(&queued_transfer(16, 16)),
    );
    assert_eq!(
        gas,
        16 * 50_000 + 1_467 * 16 + 500 + 579 * 64 + 20_000 + 16 * (500 + 20_000)
    );
    assert_eq!(gas, 1_209_028);
    assert_eq!(KIND_GAS_MAX, 1_209_028);
    // The other kinds are far under it, with as many signatures.
    assert!(cancel_gas(NumRequiredSignatures(16)) < KIND_GAS_MAX);
    assert!(release_gas(GasEffect::pays(sixteen, |_| false)) < KIND_GAS_MAX);
}

// The bounds a body puts on its gas, whatever the state: the least gas, which the node holds
// a body to before it reads the state, and the most, which a sender's balance must cover.

/// `body` as the body of a transaction of any kind.
fn of_any_kind(body: &ActionBody) -> TransactionBody {
    TransactionBody::Action(Box::new(body.clone()))
}

/// An account's first action: one transfer, with the declaration of `definition`.
fn first_transfer(definition: AccountDefinition) -> ActionBody {
    ActionBody {
        nonce: Nonce(0),
        declaration: Some(AccountDeclaration {
            definition,
            salt: Salt([7; SALT_BYTES]),
        }),
        ..action_body(Action::Transfers(transfers(1)))
    }
}

/// A cancel's body, signed with the custodian exactly when `signed_with_custodian`.
fn cancel_body(signed_with_custodian: bool) -> TransactionBody {
    TransactionBody::Cancel(CancelBody {
        version: TransactionVersion::V1,
        network: NetworkId(9),
        pending: TxHash(Digest([0x77; 32])),
        price: Amount(5),
        priority: Amount(3),
        signed_with_custodian,
    })
}

/// An execute's body.
fn execute_body() -> TransactionBody {
    TransactionBody::Execute(ExecuteBody {
        version: TransactionVersion::V1,
        network: NetworkId(9),
        pending: TxHash(Digest([0x77; 32])),
    })
}

#[test]
fn test_the_least_gas_of_a_transfer_is_its_gas_where_every_recipient_has_a_record() {
    // A later transfer of one: one signature, its body of 136 bytes, the payer's balance
    // change and one credit.
    let later = action_body(Action::Transfers(transfers(1)));
    assert_eq!(
        least_gas(&of_any_kind(&later)),
        50_000 + 136 * 16 + 500 + 500
    );
    assert_eq!(least_gas(&of_any_kind(&later)), 53_176);
    let Action::Transfers(one_transfer) = &later.action else {
        unreachable!("the body was built with transfers");
    };
    assert_eq!(
        action_gas(
            &later,
            ONE_SIGNATURE,
            GasEffect::pays(one_transfer, |_| true)
        ),
        53_176
    );
    // Paying a new record, or waiting, costs more.
    assert_eq!(
        action_gas(
            &later,
            ONE_SIGNATURE,
            GasEffect::pays(one_transfer, |_| false)
        ),
        73_176
    );
    assert_eq!(
        action_gas(
            &later,
            ONE_SIGNATURE,
            GasEffect::delays(&queued_transfer(1, 0))
        ),
        73_176
    );

    // An account's first transfer: the declaration's 91 bytes in a body of 227, and the
    // definition's 59 bytes written.
    let first = first_transfer(definition(1, 1));
    assert_eq!(first.encoded_len(), 227);
    assert_eq!(
        least_gas(&of_any_kind(&first)),
        50_000 + 227 * 16 + 500 + 59 * 64 + 500
    );
    assert_eq!(least_gas(&of_any_kind(&first)), 58_408);
    // A declaration that asks for two of three keys: two signatures, a definition of 123
    // bytes, and a body of 291.
    let two_of_three = first_transfer(definition(3, 2));
    assert_eq!(two_of_three.encoded_len(), 291);
    assert_eq!(
        least_gas(&of_any_kind(&two_of_three)),
        2 * 50_000 + 291 * 16 + 500 + 123 * 64 + 500
    );
    assert_eq!(least_gas(&of_any_kind(&two_of_three)), 113_528);
    // Signed with the custodian: one signature more, the fewest its guardian's
    // definition can ask for.
    let co_signed = ActionBody {
        signer_set: SignerSet::Both,
        ..later
    };
    assert_eq!(
        least_gas(&of_any_kind(&co_signed)),
        2 * 50_000 + 136 * 16 + 500 + 500
    );
    assert_eq!(least_gas(&of_any_kind(&co_signed)), 103_176);
    // Sixteen credits cost 8,000, less than a waiting row of 20,000: the cheapest effect
    // pays them, in a body of 856 bytes.
    let sixteen = action_body(Action::Transfers(transfers(16)));
    assert_eq!(sixteen.encoded_len(), 856);
    assert_eq!(
        least_gas(&of_any_kind(&sixteen)),
        50_000 + 856 * 16 + 500 + 16 * 500
    );
    assert_eq!(least_gas(&of_any_kind(&sixteen)), 72_196);
    // No transfers, in a body of 88 bytes: nothing beyond what every transaction pays for.
    let none = action_body(Action::Transfers(transfers(0)));
    assert_eq!(none.encoded_len(), 88);
    assert_eq!(least_gas(&of_any_kind(&none)), 50_000 + 88 * 16 + 500);
    assert_eq!(least_gas(&of_any_kind(&none)), 51_908);
}

#[test]
fn test_the_least_gas_of_a_change_an_alert_a_cancel_and_an_execute() {
    // A definition change is counted with no effect: below the 59 bytes or more of the
    // definition it writes when it takes effect, and below the row it adds when it waits.
    let change = action_body(Action::ChangeDefinition(DefinitionChange {
        transfer_delay_seconds: Some(3_600),
        owner_delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    }));
    assert_eq!(least_gas(&of_any_kind(&change)), 50_000 + 107 * 16 + 500);
    assert_eq!(least_gas(&of_any_kind(&change)), 52_212);
    assert_eq!(
        action_gas(&change, ONE_SIGNATURE, GasEffect::writes(&definition(1, 1))),
        55_988
    );
    // An alert, which does nothing more.
    let alert = action_body(Action::Alert(AlertLevel::High));
    assert_eq!(least_gas(&of_any_kind(&alert)), 50_000 + 85 * 16 + 500);
    assert_eq!(least_gas(&of_any_kind(&alert)), 51_860);
    // A cancel: one signature, and one more signed with the custodian.
    assert_eq!(least_gas(&cancel_body(false)), 50_000 + 74 * 16 + 500);
    assert_eq!(least_gas(&cancel_body(false)), 51_684);
    assert_eq!(least_gas(&cancel_body(true)), 2 * 50_000 + 74 * 16 + 500);
    assert_eq!(least_gas(&cancel_body(true)), 101_684);
    // An execute: no signature, and a release that does nothing more.
    assert_eq!(least_gas(&execute_body()), 41 * 16 + 500);
    assert_eq!(least_gas(&execute_body()), 1_156);
}

#[test]
fn test_the_max_gas_of_an_action_counts_its_dearest_effect() {
    // One transfer that waits and pays for a new record: the row, the credit and the record.
    let later = action_body(Action::Transfers(transfers(1)));
    assert_eq!(
        action_max_gas(&later, ONE_SIGNATURE),
        52_676 + 20_000 + 500 + 20_000
    );
    assert_eq!(action_max_gas(&later, ONE_SIGNATURE), 93_176);
    // The signatures are the ones the state asks for: two of them.
    assert_eq!(
        action_max_gas(&later, NumRequiredSignatures(2)),
        93_176 + 50_000
    );
    // No transfers, in a body of 88 bytes: the row alone.
    let none = action_body(Action::Transfers(transfers(0)));
    assert_eq!(
        action_max_gas(&none, ONE_SIGNATURE),
        50_000 + 88 * 16 + 500 + 20_000
    );
    assert_eq!(action_max_gas(&none, ONE_SIGNATURE), 71_908);
    // Three transfers in a body of 232 bytes, two of them to one new address: the row, three
    // credits and two records at most.
    let repeated = action_body(Action::Transfers(
        Transfers::new(vec![transfer(1, 5), transfer(1, 7), transfer(2, 1)])
            .expect("three transfers"),
    ));
    assert_eq!(repeated.encoded_len(), 232);
    assert_eq!(
        action_max_gas(&repeated, ONE_SIGNATURE),
        50_000 + 232 * 16 + 500 + 20_000 + 3 * 500 + 2 * 20_000
    );
    assert_eq!(action_max_gas(&repeated, ONE_SIGNATURE), 115_712);
    // A change: writing the longest definition, of 579 bytes.
    let change = action_body(Action::ChangeDefinition(DefinitionChange {
        transfer_delay_seconds: Some(3_600),
        owner_delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    }));
    assert_eq!(
        action_max_gas(&change, ONE_SIGNATURE),
        50_000 + 107 * 16 + 500 + 579 * 64
    );
    assert_eq!(action_max_gas(&change, ONE_SIGNATURE), 89_268);
    // An alert has one gas: its most is its least.
    let alert = action_body(Action::Alert(AlertLevel::High));
    assert_eq!(
        action_max_gas(&alert, ONE_SIGNATURE),
        50_000 + 85 * 16 + 500
    );
    assert_eq!(action_max_gas(&alert, ONE_SIGNATURE), 51_860);
    // An account's first transfer writes its declared definition of 59 bytes too.
    let first = first_transfer(definition(1, 1));
    assert_eq!(
        action_max_gas(&first, ONE_SIGNATURE),
        57_908 + 20_000 + 500 + 20_000
    );
    assert_eq!(action_max_gas(&first, ONE_SIGNATURE), 98_408);
    // The largest action, with every signature the state can ask for, is the gas max of the
    // kinds.
    assert_eq!(
        action_max_gas(&largest_action_body(), NumRequiredSignatures(16)),
        KIND_GAS_MAX
    );
}

#[test]
fn test_the_max_cost_of_an_action_is_its_transfers_and_its_gas_at_its_price() {
    // Transfers of 1 and 2, at a price of 5.
    let two = action_body(Action::Transfers(transfers(2)));
    assert_eq!(action_max_cost(&two, 1_000), Some(Amount(3 + 1_000 * 5)));
    // At its most gas: a body of 184 bytes, a row, two credits and two new records.
    let gas = action_max_gas(&two, ONE_SIGNATURE);
    assert_eq!(gas, 50_000 + 184 * 16 + 500 + 20_000 + 2 * 500 + 2 * 20_000);
    assert_eq!(gas, 114_444);
    assert_eq!(action_max_cost(&two, gas), Some(Amount(3 + 114_444 * 5)));
    assert_eq!(action_max_cost(&two, gas), Some(Amount(572_223)));
    // A change and an alert move nothing: the gas at the price.
    let change = action_body(Action::ChangeDefinition(DefinitionChange {
        transfer_delay_seconds: Some(3_600),
        owner_delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    }));
    assert_eq!(action_max_cost(&change, 1_000), Some(Amount(5_000)));
    let alert = action_body(Action::Alert(AlertLevel::Low));
    assert_eq!(action_max_cost(&alert, 1_000), Some(Amount(5_000)));
    // At a price of 0: the transfers alone.
    let free = ActionBody {
        price: Amount(0),
        priority: Amount(0),
        ..two
    };
    assert_eq!(action_max_cost(&free, 1_000), Some(Amount(3)));
}

#[test]
fn test_the_max_cost_of_an_action_that_overflows_is_none() {
    // The fees alone overflow.
    let huge_price = ActionBody {
        price: Amount(u128::MAX / 2),
        ..action_body(Action::Alert(AlertLevel::Low))
    };
    assert_eq!(action_max_cost(&huge_price, 3), None);
    // The transfers alone overflow.
    let huge_transfers = action_body(Action::Transfers(
        Transfers::new(vec![transfer(1, u128::MAX), transfer(2, 1)]).expect("two transfers"),
    ));
    assert_eq!(action_max_cost(&huge_transfers, 0), None);
    // Each fits, and their sum does not: u128::MAX transferred and a fee of 5.
    let at_the_limit = action_body(Action::Transfers(
        Transfers::new(vec![transfer(1, u128::MAX)]).expect("one transfer"),
    ));
    assert_eq!(action_max_cost(&at_the_limit, 0), Some(Amount(u128::MAX)));
    assert_eq!(action_max_cost(&at_the_limit, 1), None);
}

/// An effect an action can have in some state: a transfer pays in its block or waits, a
/// change writes a definition, an alert does nothing more.
fn arb_effect_of(action: &Action) -> BoxedStrategy<GasEffect> {
    match action {
        Action::Transfers(transfers) => {
            let num_transfers =
                u8::try_from(transfers.len()).expect("at most MAX_RECIPIENTS transfers");
            prop_oneof![
                (0..=num_transfers).prop_map(move |num_records_paid_for| {
                    GasEffect(Effect::DelaysTransfers {
                        num_transfers,
                        num_records_paid_for,
                    })
                }),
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
            (50..=max_definition_bytes)
                .prop_map(|num_definition_bytes| {
                    GasEffect(Effect::WritesDefinition {
                        num_definition_bytes,
                    })
                })
                .boxed()
        }
        Action::Alert(_) => Just(GasEffect::NOTHING).boxed(),
    }
}

/// An action of every kind and size, with or without a declaration of any threshold, signed
/// with the custodian or not, and an effect it can have.
fn arb_action_and_effect() -> impl Strategy<Value = (ActionBody, GasEffect)> {
    let action = prop_oneof![
        (0..=MAX_RECIPIENTS).prop_map(|num_transfers| Action::Transfers(transfers(num_transfers))),
        (
            prop::option::of(1..=8u8),
            prop::option::of(0..=8u8),
            prop::option::of(1..=8u8),
            any::<bool>()
        )
            .prop_map(|(num_keys, num_watchtowers, threshold, sets_custodian)| {
                let digests = |count: u8| (1..=count).map(|index| Digest([index; 32]));
                Action::ChangeDefinition(DefinitionChange {
                    key_hashes: num_keys.map(|count| {
                        BoundedVec::new(digests(count).map(KeyHash).collect())
                            .expect("at most eight")
                    }),
                    threshold,
                    transfer_delay_seconds: Some(MAX_DELAY_BOUND_SECONDS),
                    owner_delay_seconds: Some(MAX_DELAY_BOUND_SECONDS),
                    recovery_delay: Some(RecoveryDelay::After(MAX_DELAY_BOUND_SECONDS)),
                    watchtowers: num_watchtowers.map(|count| {
                        BoundedVec::new(digests(count).map(Address).collect())
                            .expect("at most eight")
                    }),
                    guardian: sets_custodian.then_some(Some(Address(Digest([0xc5; 32])))),
                })
            }),
        prop::sample::select(AlertLevel::ALL.to_vec()).prop_map(Action::Alert),
    ];
    (
        action,
        any::<bool>(),
        1..=8u8,
        prop::sample::select(vec![SignerSet::Owner, SignerSet::Both]),
    )
        .prop_flat_map(|(action, declares, num_declared_keys, signer_set)| {
            let effect = arb_effect_of(&action);
            (1..=num_declared_keys, effect).prop_map(move |(threshold, effect)| {
                let body = ActionBody {
                    signer_set,
                    ..action_body(action.clone())
                };
                let body = if declares {
                    ActionBody {
                        nonce: Nonce(0),
                        declaration: Some(AccountDeclaration {
                            definition: definition(num_declared_keys, threshold),
                            salt: Salt([7; SALT_BYTES]),
                        }),
                        ..body
                    }
                } else {
                    body
                };
                (body, effect)
            })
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
        prop_assert!(release_gas(effect) <= gas);
        // The table, written out: the three terms of every transaction, the declared
        // definition, and the effect.
        let declared = body
            .declaration
            .as_ref()
            .map_or(0, |declaration| declaration.definition.encode().len() as u64);
        let of_the_effect = match effect.0 {
            Effect::Nothing => 0,
            Effect::DelaysTransfers { num_transfers, num_records_paid_for } => {
                20_000 + u64::from(num_transfers) * 500 + u64::from(num_records_paid_for) * 20_000
            }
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

    /// The least gas and the most gas bound the gas of an action in every state: whatever
    /// effect it has, and however many signatures the state asks for, which are at least the
    /// fewest its body allows.
    #[test]
    fn test_the_gas_of_an_action_is_within_its_bounds_in_every_state(
        (body, effect) in arb_action_and_effect(),
        num_more_signatures in 0u16..=15,
    ) {
        let declared = body.declaration.as_ref().map(|declaration| &declaration.definition);
        let fewest = NumRequiredSignatures::fewest(declared, body.signed_with_custodian());
        // From the fewest up to the cap of 16.
        let num_signatures =
            NumRequiredSignatures(fewest.0 + num_more_signatures % (17 - fewest.0));
        let gas = action_gas(&body, num_signatures, effect);
        let least = least_gas(&of_any_kind(&body));
        let most = action_max_gas(&body, num_signatures);
        prop_assert!(least <= gas, "{least} above {gas} for {effect:?}");
        prop_assert!(gas <= most, "{gas} above {most} for {effect:?}");
        prop_assert!(most <= KIND_GAS_MAX, "{most}");
        // The least gas of a transfer, written out: the fewest signatures, the body, the
        // payer's balance change, the declared definition, and its credits to existing
        // records. Some state gives it exactly this.
        if let Action::Transfers(transfers) = &body.action {
            let fewest_signatures = u64::from(declared.map_or(1, AccountDefinition::threshold))
                + u64::from(body.signed_with_custodian());
            let declared_bytes = declared.map_or(0, |definition| definition.encode().len() as u64);
            let credits = transfers.len() as u64 * 500;
            prop_assert_eq!(
                least,
                fewest_signatures * 50_000
                    + body.encode().len() as u64 * 16
                    + 500
                    + declared_bytes * 64
                    + credits
            );
        }
    }

    /// The least gas of a cancel and of an execute is at most their gas in every state.
    #[test]
    fn test_the_gas_of_a_cancel_or_an_execute_is_at_least_its_least_gas(
        signed_with_custodian in any::<bool>(),
        num_more_signatures in 0u16..=15,
        (_, effect) in arb_action_and_effect(),
    ) {
        let fewest = NumRequiredSignatures::fewest(None, signed_with_custodian);
        let num_signatures =
            NumRequiredSignatures(fewest.0 + num_more_signatures % (17 - fewest.0));
        prop_assert!(
            least_gas(&cancel_body(signed_with_custodian)) <= cancel_gas(num_signatures)
        );
        prop_assert_eq!(least_gas(&cancel_body(signed_with_custodian)), cancel_gas(fewest));
        prop_assert!(least_gas(&execute_body()) <= release_gas(effect));
    }

    /// The weight of every row is its formula, within the heaviest, and a record more is
    /// heavier by a record.
    #[test]
    fn test_no_delayed_transfer_is_heavier_than_the_heaviest(
        num_transfers in 0..=MAX_RECIPIENTS,
        num_records in any::<prop::sample::Index>(),
    ) {
        let num_records_paid_for =
            u8::try_from(num_records.index(num_transfers + 1)).expect("at most the recipients");
        let weight = delayed_transfer_weight(&queued_transfer(num_transfers, num_records_paid_for));
        prop_assert_eq!(
            weight,
            20_000 + 500 * num_transfers as u64 + 20_000 * u64::from(num_records_paid_for)
        );
        prop_assert!(weight <= MAX_DELAYED_TRANSFER_WEIGHT);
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
