use proptest::prelude::*;

use super::*;
use crate::account_definition::DefinitionChange;
use crate::account_delays::RecoveryDelay;
use crate::encoding::{BoundedVec, decode_exact};
use crate::hash::{DIGEST_LEN, Digest};
use crate::transaction::{Transfer, Transfers};
use crate::transaction_kinds::AlertLevel;

fn address(byte: u8) -> Address {
    Address(Digest([byte; DIGEST_LEN]))
}

fn one_transfer() -> Action {
    Action::Transfers(
        Transfers::new(vec![Transfer {
            recipient: address(7),
            amount: Amount(500),
        }])
        .unwrap(),
    )
}

fn delay_change() -> Action {
    Action::ChangeDefinition(DefinitionChange {
        transfer_delay_seconds: Some(3_600),
        owner_delay_seconds: Some(3_600),
        ..DefinitionChange::default()
    })
}

fn delayed(
    signed_with_custodian: bool,
    action: Action,
) -> Result<DelayedAction, DelayedActionError> {
    DelayedAction::new(
        address(1),
        signed_with_custodian,
        Amount(9),
        Amount(2),
        action,
    )
}

#[test]
fn a_delayed_transfer_encodes_as_its_fields_then_the_requests_action() {
    let action = one_transfer();
    let delayed = delayed(true, action.clone()).unwrap();
    let mut expected = vec![1; 32];
    expected.push(1);
    expected.extend_from_slice(&9_u128.to_le_bytes());
    expected.extend_from_slice(&2_u128.to_le_bytes());
    expected.extend_from_slice(&action.encode());
    let bytes = delayed.encode();
    assert_eq!(bytes, expected);
    // The size the storage layout gives for a transfer to one recipient.
    assert_eq!(bytes.len(), 118);
    assert_eq!(decode_exact::<DelayedAction>(&bytes), Ok(delayed));
}

#[test]
fn a_delayed_action_reads_back_its_fields() {
    let delayed = delayed(true, delay_change()).unwrap();
    assert_eq!(delayed.account(), address(1));
    assert!(delayed.signed_with_custodian());
    assert_eq!(delayed.price(), Amount(9));
    assert_eq!(delayed.priority(), Amount(2));
    assert_eq!(delayed.action(), &delay_change());
    assert_eq!(delayed.tag(), ActionTag::ChangeDefinition);
}

#[test]
fn a_transfer_or_a_definition_change_can_be_signed_with_the_custodian() {
    for action in [one_transfer(), delay_change()] {
        for signed_with_custodian in [false, true] {
            let delayed = delayed(signed_with_custodian, action.clone()).unwrap();
            let bytes = delayed.encode();
            // The byte follows the 32-byte account.
            assert_eq!(bytes[32], u8::from(signed_with_custodian));
            assert_eq!(decode_exact::<DelayedAction>(&bytes), Ok(delayed));
        }
    }
}

#[test]
fn an_alert_is_never_signed_with_the_custodian() {
    for level in AlertLevel::ALL {
        let lowering = delayed(false, Action::Alert(level)).unwrap();
        assert!(!lowering.signed_with_custodian());
        assert_eq!(
            delayed(true, Action::Alert(level)),
            Err(DelayedActionError::AlertSignedWithCustodian)
        );
        // The same in bytes: the lowering with its custodian byte set does not decode.
        let mut bytes = lowering.encode();
        assert_eq!(bytes[32], 0);
        bytes[32] = 1;
        assert_eq!(
            decode_exact::<DelayedAction>(&bytes),
            Err(DecodeError::Invalid {
                type_name: "DelayedAction",
                reason: "an alert that is signed with the custodian",
            })
        );
    }
    assert_eq!(
        DelayedActionError::AlertSignedWithCustodian.to_string(),
        "an alert that is signed with the custodian"
    );
}

#[test]
fn a_custodian_byte_that_is_neither_no_nor_yes_is_rejected() {
    let mut bytes = delayed(false, one_transfer()).unwrap().encode();
    for tag in [2, 3, u8::MAX] {
        bytes[32] = tag;
        assert_eq!(
            decode_exact::<DelayedAction>(&bytes),
            Err(DecodeError::UnknownTag {
                type_name: "DelayedAction.signed_with_custodian",
                tag
            })
        );
    }
}

#[test]
fn a_truncated_or_padded_delayed_action_is_rejected() {
    let bytes = delayed(false, one_transfer()).unwrap().encode();
    for len in 0..bytes.len() {
        assert!(
            matches!(
                decode_exact::<DelayedAction>(&bytes[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes did not fail as truncated"
        );
    }
    let mut padded = bytes;
    padded.push(0);
    assert_eq!(
        decode_exact::<DelayedAction>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

#[test]
fn the_tag_is_the_variant_of_the_action() {
    for (action, tag) in [
        (one_transfer(), ActionTag::Transfers),
        (delay_change(), ActionTag::ChangeDefinition),
        (Action::Alert(AlertLevel::None), ActionTag::Alert),
    ] {
        assert_eq!(ActionTag::of(&action), tag);
        assert_eq!(delayed(false, action).unwrap().tag(), tag);
    }
    assert_eq!(
        ActionTag::ALL,
        [
            ActionTag::Transfers,
            ActionTag::ChangeDefinition,
            ActionTag::Alert
        ]
    );
}

fn arbitrary_action() -> impl Strategy<Value = Action> {
    let transfers = proptest::collection::vec((any::<u8>(), 1_u128..), 0..4).prop_map(|pairs| {
        Action::Transfers(
            Transfers::new(
                pairs
                    .into_iter()
                    .map(|(recipient, amount)| Transfer {
                        recipient: address(recipient),
                        amount: Amount(amount),
                    })
                    .collect(),
            )
            .unwrap(),
        )
    });
    let change = (
        proptest::option::of(any::<u8>()),
        (
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(prop_oneof![
                Just(RecoveryDelay::Never),
                any::<u64>().prop_map(RecoveryDelay::After),
            ]),
        ),
        proptest::option::of(proptest::collection::vec(any::<u8>(), 0..4)),
    )
        .prop_map(
            |(
                threshold,
                (transfer_delay_seconds, owner_delay_seconds, recovery_delay),
                watchtowers,
            )| {
                Action::ChangeDefinition(DefinitionChange {
                    threshold,
                    transfer_delay_seconds,
                    owner_delay_seconds,
                    recovery_delay,
                    watchtowers: watchtowers.map(|watchtowers| {
                        BoundedVec::new(watchtowers.into_iter().map(address).collect())
                            .expect("fewer than four watchtowers are under the cap")
                    }),
                    ..DefinitionChange::default()
                })
            },
        );
    let alert = proptest::sample::select(AlertLevel::ALL.to_vec()).prop_map(Action::Alert);
    prop_oneof![transfers, change, alert]
}

fn arbitrary_delayed_action() -> impl Strategy<Value = DelayedAction> {
    (
        any::<u8>(),
        any::<bool>(),
        any::<u128>(),
        any::<u128>(),
        arbitrary_action(),
    )
        .prop_map(|(account, with_custodian, price, priority, action)| {
            // An alert is never signed with the custodian.
            let signed_with_custodian = with_custodian && !matches!(action, Action::Alert(_));
            DelayedAction::new(
                address(account),
                signed_with_custodian,
                Amount(price),
                Amount(priority),
                action,
            )
            .unwrap()
        })
}

proptest! {
    #[test]
    fn every_delayed_action_round_trips(delayed in arbitrary_delayed_action()) {
        prop_assert_eq!(decode_exact::<DelayedAction>(&delayed.encode()), Ok(delayed));
    }

    /// No two byte strings are one delayed action: bytes that decode are the encoding of what
    /// they decode to.
    #[test]
    fn bytes_that_decode_as_a_delayed_action_are_its_encoding(
        delayed in arbitrary_delayed_action(),
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = delayed.encode();
        let position = position.index(bytes.len());
        bytes[position] = byte;
        if let Ok(decoded) = decode_exact::<DelayedAction>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }
}
