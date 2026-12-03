use std::collections::BTreeMap;

use proptest::prelude::*;

use super::*;
use crate::encoding::decode_exact;

fn request_hash(byte: u8) -> TxHash {
    TxHash(Digest([byte; DIGEST_LEN]))
}

fn time(seconds: u64) -> NonZeroU64 {
    NonZeroU64::new(seconds).expect("the tests use times above zero")
}

fn waiting(seconds: u64, hash_byte: u8) -> DelayedSlot {
    DelayedSlot::Waiting {
        requested_at: time(seconds),
        request_hash: request_hash(hash_byte),
    }
}

fn canceled(seconds: u64) -> DelayedSlot {
    DelayedSlot::Canceled {
        requested_at: time(seconds),
    }
}

fn slot_bytes(seconds: u64, hash_byte: u8) -> Vec<u8> {
    let mut bytes = seconds.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[hash_byte; DIGEST_LEN]);
    bytes
}

/// A network's limit of transfer slots in these tests.
const MAX_PENDING_TRANSFERS: usize = 3;

#[test]
fn slots_encode_as_each_list_by_position_then_the_lowering() {
    let slots = DelayedSlots::new(
        vec![
            waiting(0x0102_0304_0506_0708, 5),
            DelayedSlot::Empty,
            canceled(9),
        ],
        vec![waiting(7, 6)],
        waiting(8, 4),
    )
    .unwrap();
    let mut expected = vec![3];
    expected.extend(slot_bytes(0x0102_0304_0506_0708, 5));
    expected.extend(slot_bytes(0, 0));
    expected.extend(slot_bytes(9, 0));
    expected.push(1);
    expected.extend(slot_bytes(7, 6));
    expected.push(1);
    expected.extend(slot_bytes(8, 4));
    let bytes = slots.encode();
    assert_eq!(bytes, expected);
    assert_eq!(bytes.len(), 3 + 5 * DELAYED_SLOT_BYTES);
    assert_eq!(decode_exact::<DelayedSlots>(&bytes), Ok(slots));
}

#[test]
fn the_sizes_are_the_ones_the_storage_layout_gives() {
    assert_eq!(DELAYED_SLOT_BYTES, 40);
    let one_transfer = DelayedSlots::new(vec![waiting(1, 1)], vec![], DelayedSlot::Empty).unwrap();
    assert_eq!(one_transfer.encode().len(), 43);
    // Sixteen transfers, the four definition changes and a lowering.
    assert_eq!(MAX_PENDING_CHANGES, 4);
    let full = DelayedSlots::new(
        (1..=16).map(|byte| waiting(1, byte)).collect(),
        (17..=20).map(|byte| waiting(1, byte)).collect(),
        waiting(1, 21),
    )
    .unwrap();
    assert_eq!(full.encode().len(), 843);
}

#[test]
fn the_slots_of_an_account_with_none_used_are_empty() {
    let empty = DelayedSlots::default();
    assert!(empty.is_empty());
    for tag in ActionTag::ALL {
        assert_eq!(empty.list(tag), []);
    }
    assert_eq!(empty.waiting().count(), 0);
    assert_eq!(
        empty,
        DelayedSlots::new(vec![], vec![], DelayedSlot::Empty).unwrap()
    );
    assert_eq!(empty.encode(), [0, 0, 0]);
    assert_eq!(decode_exact::<DelayedSlots>(&[0, 0, 0]), Ok(empty));
    for used in [
        DelayedSlots::new(vec![canceled(1)], vec![], DelayedSlot::Empty).unwrap(),
        DelayedSlots::new(vec![], vec![waiting(1, 1)], DelayedSlot::Empty).unwrap(),
        DelayedSlots::new(vec![], vec![], canceled(1)).unwrap(),
    ] {
        assert!(!used.is_empty());
    }
}

#[test]
fn slots_that_break_a_rule_are_refused() {
    assert_eq!(
        DelayedSlots::new(
            vec![waiting(1, 1), DelayedSlot::Empty],
            vec![],
            DelayedSlot::Empty
        ),
        Err(DelayedSlotsError::LastSlotEmpty {
            tag: ActionTag::Transfers
        })
    );
    assert_eq!(
        DelayedSlots::new(vec![], vec![DelayedSlot::Empty], DelayedSlot::Empty),
        Err(DelayedSlotsError::LastSlotEmpty {
            tag: ActionTag::ChangeDefinition
        })
    );
    assert_eq!(
        DelayedSlots::new(vec![], vec![waiting(1, 0)], DelayedSlot::Empty),
        Err(DelayedSlotsError::ZeroRequestHash)
    );
    // One request in two slots, in one list or across two.
    assert_eq!(
        DelayedSlots::new(
            vec![waiting(1, 2), waiting(3, 2)],
            vec![],
            DelayedSlot::Empty
        ),
        Err(DelayedSlotsError::RequestTwice)
    );
    assert_eq!(
        DelayedSlots::new(vec![waiting(1, 2)], vec![], waiting(1, 2)),
        Err(DelayedSlotsError::RequestTwice)
    );
    let too_many: Vec<DelayedSlot> = (0..=u8::MAX).map(|_| canceled(1)).collect();
    assert_eq!(too_many.len(), MAX_DELAYED_TRANSFER_SLOTS + 1);
    assert_eq!(
        DelayedSlots::new(too_many.clone(), vec![], DelayedSlot::Empty),
        Err(DelayedSlotsError::TooManySlots {
            tag: ActionTag::Transfers,
            num_slots: 256,
            max_slots: 255
        })
    );
    // Definition changes have four slots.
    assert_eq!(
        DelayedSlots::new(vec![], too_many[..5].to_vec(), DelayedSlot::Empty),
        Err(DelayedSlotsError::TooManySlots {
            tag: ActionTag::ChangeDefinition,
            num_slots: 5,
            max_slots: 4
        })
    );
    let four_changes = DelayedSlots::new(vec![], too_many[..4].to_vec(), DelayedSlot::Empty);
    assert_eq!(
        four_changes.unwrap().list(ActionTag::ChangeDefinition),
        &too_many[..4]
    );
    let most = too_many[1..].to_vec();
    let slots = DelayedSlots::new(most.clone(), vec![], DelayedSlot::Empty).unwrap();
    assert_eq!(slots.list(ActionTag::Transfers), most);
    assert_eq!(decode_exact::<DelayedSlots>(&slots.encode()), Ok(slots));
}

#[test]
fn bytes_of_slots_that_break_a_rule_are_rejected() {
    let not_slots = |reason| {
        Err(DecodeError::Invalid {
            type_name: "DelayedSlots",
            reason,
        })
    };
    // A list that ends in an empty slot.
    let mut bytes = vec![2];
    bytes.extend(slot_bytes(1, 1));
    bytes.extend(slot_bytes(0, 0));
    bytes.extend([0, 0]);
    assert_eq!(
        decode_exact::<DelayedSlots>(&bytes),
        not_slots("a list of slots ends in an empty slot")
    );
    // One request in two slots.
    let mut bytes = vec![1];
    bytes.extend(slot_bytes(1, 1));
    bytes.push(1);
    bytes.extend(slot_bytes(2, 1));
    bytes.push(0);
    assert_eq!(
        decode_exact::<DelayedSlots>(&bytes),
        not_slots("one request hash in two slots")
    );
    // A lowering slot that is marked present and is empty: its list ends in an empty slot.
    let mut bytes = vec![0, 0, 1];
    bytes.extend(slot_bytes(0, 0));
    assert_eq!(
        decode_exact::<DelayedSlots>(&bytes),
        not_slots("a list of slots ends in an empty slot")
    );
    // Five slots of definition changes, or two lowerings: refused at the count, before a slot
    // is read.
    for bytes in [[0, 5, 0], [0, 0, 2], [0, 0, u8::MAX]] {
        assert_eq!(
            decode_exact::<DelayedSlots>(&bytes),
            not_slots("a list of slots is longer than the list holds")
        );
    }
    // A request hash with no time of request.
    let mut bytes = vec![1];
    bytes.extend(slot_bytes(0, 1));
    bytes.extend([0, 0]);
    assert_eq!(
        decode_exact::<DelayedSlots>(&bytes),
        Err(DecodeError::Invalid {
            type_name: "DelayedSlot",
            reason: "a request hash in a slot with no time of request",
        })
    );
}

#[test]
fn truncated_or_padded_slots_are_rejected() {
    let bytes = DelayedSlots::new(vec![waiting(1, 1)], vec![canceled(2)], waiting(3, 3))
        .unwrap()
        .encode();
    for len in 0..bytes.len() {
        assert!(
            matches!(
                decode_exact::<DelayedSlots>(&bytes[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes did not fail as truncated"
        );
    }
    let mut padded = bytes;
    padded.push(0);
    assert_eq!(
        decode_exact::<DelayedSlots>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // A count far beyond the input.
    assert!(matches!(
        decode_exact::<DelayedSlots>(&[u8::MAX, 0, 0]),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
}

#[test]
fn a_canceled_slot_is_free_from_the_end_of_the_wait() {
    assert_eq!(DelayedSlot::Empty.is_free(0, u64::MAX), Ok(true));
    assert_eq!(waiting(1, 1).is_free(u64::MAX, 0), Ok(false));
    let slot = canceled(1_000);
    assert_eq!(slot.is_free(1_099, 100), Ok(false));
    assert_eq!(slot.is_free(1_100, 100), Ok(true));
    assert_eq!(slot.is_free(1_101, 100), Ok(true));
    // With no wait, it is free in the block that canceled it.
    assert_eq!(slot.is_free(1_000, 0), Ok(true));
    // A wait that ends past the last time is an error, not a time that never comes: no valid
    // request leaves such a slot.
    assert_eq!(
        slot.is_free(u64::MAX, u64::MAX),
        Err(TakeSlotError::FreeTimeOverflow)
    );
    assert_eq!(
        canceled(u64::MAX).is_free(u64::MAX, 1),
        Err(TakeSlotError::FreeTimeOverflow)
    );
    assert_eq!(canceled(u64::MAX).is_free(u64::MAX, 0), Ok(true));
}

#[test]
fn a_request_meets_a_canceled_slot_free_past_the_last_time_as_an_error() {
    let mut slots = DelayedSlots::new(
        vec![waiting(1, 1), canceled(u64::MAX - 10)],
        vec![],
        DelayedSlot::Empty,
    )
    .unwrap();
    let before = slots.clone();
    assert_eq!(
        take(&mut slots, ActionTag::Transfers, 3, 1_000),
        Err(TakeSlotError::FreeTimeOverflow)
    );
    assert_eq!(slots, before);
    // A free slot left of it is taken, and the broken one is not asked.
    let mut slots = DelayedSlots::new(
        vec![canceled(1), canceled(u64::MAX - 10)],
        vec![],
        DelayedSlot::Empty,
    )
    .unwrap();
    assert_eq!(take(&mut slots, ActionTag::Transfers, 3, 1_000), Ok(0));
    assert_eq!(
        slots,
        DelayedSlots::new(
            vec![waiting(1_000, 3), canceled(u64::MAX - 10)],
            vec![],
            DelayedSlot::Empty
        )
        .unwrap()
    );
}

/// Takes a slot of `tag` for the request of hash byte `hash_byte`, in a block of time
/// `now`, with the tests' limit of transfer slots and a wait of 100 seconds for canceled ones.
fn take(
    slots: &mut DelayedSlots,
    tag: ActionTag,
    hash_byte: u8,
    now: u64,
) -> Result<usize, TakeSlotError> {
    slots.take_slot(
        tag,
        request_hash(hash_byte),
        time(now),
        MAX_PENDING_TRANSFERS,
        CANCELED_WAIT_SECONDS,
    )
}

const CANCELED_WAIT_SECONDS: u64 = 100;

fn slot_at(tag: ActionTag, position: usize, seconds: u64) -> SlotOfRequest {
    SlotOfRequest {
        tag,
        position,
        requested_at: time(seconds),
    }
}

#[test]
fn a_request_takes_the_leftmost_free_slot_of_its_list() {
    let transfers = ActionTag::Transfers;
    let mut slots = DelayedSlots::default();
    for (byte, position) in [(1, 0), (2, 1), (3, 2)] {
        assert_eq!(
            take(&mut slots, transfers, byte, 10 + u64::from(byte)),
            Ok(position)
        );
    }
    assert_eq!(
        slots.list(transfers),
        [waiting(11, 1), waiting(12, 2), waiting(13, 3)]
    );
    let full = slots.clone();
    assert_eq!(
        take(&mut slots, transfers, 4, 60),
        Err(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(slots, full);
    // The other list has its own slots.
    assert_eq!(take(&mut slots, ActionTag::ChangeDefinition, 4, 60), Ok(0));
    // An emptied slot in the middle is the leftmost free one.
    assert_eq!(
        slots.empty_slot(request_hash(2)),
        Some(slot_at(transfers, 1, 12))
    );
    assert_eq!(
        slots.list(transfers),
        [waiting(11, 1), DelayedSlot::Empty, waiting(13, 3)]
    );
    assert_eq!(take(&mut slots, transfers, 5, 70), Ok(1));
    assert_eq!(
        slots.list(transfers),
        [waiting(11, 1), waiting(70, 5), waiting(13, 3)]
    );
    assert_eq!(slots.list(ActionTag::ChangeDefinition), [waiting(60, 4)]);
}

#[test]
fn a_canceled_slot_is_taken_until_its_wait_has_passed() {
    let transfers = ActionTag::Transfers;
    let mut slots = DelayedSlots::default();
    for byte in 1..=3 {
        take(&mut slots, transfers, byte, 1_000).unwrap();
    }
    assert_eq!(
        slots.cancel_slot(request_hash(2)),
        Some(slot_at(transfers, 1, 1_000))
    );
    assert_eq!(
        slots.list(transfers),
        [waiting(1_000, 1), canceled(1_000), waiting(1_000, 3)]
    );
    // Canceling and requesting again does not get a slot before the wait has passed.
    assert_eq!(
        take(&mut slots, transfers, 4, 1_099),
        Err(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(take(&mut slots, transfers, 4, 1_100), Ok(1));
    assert_eq!(
        slots.list(transfers),
        [waiting(1_000, 1), waiting(1_100, 4), waiting(1_000, 3)]
    );
    // The canceled request has no slot, so it is neither released nor canceled again.
    assert_eq!(slots.slot_of(request_hash(2)), None);
    assert_eq!(slots.empty_slot(request_hash(2)), None);
    assert_eq!(slots.cancel_slot(request_hash(2)), None);
}

#[test]
fn a_release_leaves_every_other_slot_in_its_position() {
    let transfers = ActionTag::Transfers;
    let mut slots = DelayedSlots::default();
    for byte in 1..=3 {
        take(&mut slots, transfers, byte, 1_000).unwrap();
    }
    slots.cancel_slot(request_hash(2)).unwrap();
    slots.cancel_slot(request_hash(3)).unwrap();
    // The release of the first empties its slot and nothing else: the canceled slots to its
    // right stay where they are and stay taken, so the rate limit holds.
    slots.empty_slot(request_hash(1)).unwrap();
    assert_eq!(
        slots.list(transfers),
        [DelayedSlot::Empty, canceled(1_000), canceled(1_000)]
    );
    assert!(!slots.is_empty());
    assert_eq!(take(&mut slots, transfers, 4, 1_050), Ok(0));
    assert_eq!(
        take(&mut slots, transfers, 5, 1_050),
        Err(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(decode_exact::<DelayedSlots>(&slots.encode()), Ok(slots));
}

#[test]
fn emptying_the_last_used_slot_shortens_the_list() {
    let mut slots = DelayedSlots::new(
        vec![waiting(1, 1), DelayedSlot::Empty, waiting(3, 3)],
        vec![],
        DelayedSlot::Empty,
    )
    .unwrap();
    slots.empty_slot(request_hash(3)).unwrap();
    // The empty slot before it goes too: a list ends at its last used slot.
    assert_eq!(slots.list(ActionTag::Transfers), [waiting(1, 1)]);
    slots.empty_slot(request_hash(1)).unwrap();
    assert!(slots.is_empty());
    assert_eq!(slots, DelayedSlots::default());
}

#[test]
fn an_alert_lowering_has_one_slot_whatever_the_limit() {
    let alert = ActionTag::Alert;
    let mut slots = DelayedSlots::default();
    assert_eq!(take(&mut slots, alert, 1, 1_000), Ok(0));
    assert_eq!(slots.list(alert), [waiting(1_000, 1)]);
    assert_eq!(
        take(&mut slots, alert, 2, 2_000),
        Err(TakeSlotError::NoFreeSlot)
    );
    // A raise empties it at once.
    assert_eq!(
        slots.empty_slot(request_hash(1)),
        Some(slot_at(alert, 0, 1_000))
    );
    assert!(slots.is_empty());
    // A cancel holds it for the wait, also with a limit of no transfer slots.
    assert_eq!(
        slots.take_slot(
            alert,
            request_hash(2),
            time(2_000),
            0,
            CANCELED_WAIT_SECONDS
        ),
        Ok(0)
    );
    slots.cancel_slot(request_hash(2)).unwrap();
    assert_eq!(slots.list(alert), [canceled(2_000)]);
    assert_eq!(
        take(&mut slots, alert, 3, 2_099),
        Err(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(take(&mut slots, alert, 3, 2_100), Ok(0));
}

#[test]
fn definition_changes_have_four_slots_whatever_the_networks_limit() {
    let changes = ActionTag::ChangeDefinition;
    for max_transfer_slots in [0, MAX_PENDING_TRANSFERS, usize::MAX] {
        let mut slots = DelayedSlots::default();
        for position in 0..4_u8 {
            assert_eq!(
                slots.take_slot(
                    changes,
                    request_hash(position + 1),
                    time(1),
                    max_transfer_slots,
                    0
                ),
                Ok(usize::from(position))
            );
        }
        assert_eq!(
            slots.take_slot(changes, request_hash(9), time(1), max_transfer_slots, 0),
            Err(TakeSlotError::NoFreeSlot)
        );
        assert_eq!(slots.list(changes).len(), MAX_PENDING_CHANGES);
    }
}

#[test]
fn a_request_with_a_slot_or_with_the_hash_of_zeros_takes_none() {
    let mut slots = DelayedSlots::default();
    take(&mut slots, ActionTag::Transfers, 1, 1).unwrap();
    let before = slots.clone();
    for tag in ActionTag::ALL {
        assert_eq!(
            take(&mut slots, tag, 1, 2),
            Err(TakeSlotError::RequestHasSlot)
        );
        assert_eq!(
            take(&mut slots, tag, 0, 2),
            Err(TakeSlotError::ZeroRequestHash)
        );
    }
    assert_eq!(slots, before);
}

#[test]
fn a_limit_of_no_slots_or_above_the_encoding_is_held() {
    let transfers = ActionTag::Transfers;
    let mut slots = DelayedSlots::default();
    assert_eq!(
        slots.take_slot(transfers, request_hash(1), time(1), 0, 0),
        Err(TakeSlotError::NoFreeSlot)
    );
    // A limit above what the encoding holds stops at what it holds.
    for index in 0..MAX_DELAYED_TRANSFER_SLOTS {
        let mut bytes = [0xaa; DIGEST_LEN];
        bytes[0] = u8::try_from(index).unwrap();
        assert_eq!(
            slots.take_slot(transfers, TxHash(Digest(bytes)), time(1), usize::MAX, 0),
            Ok(index)
        );
    }
    assert_eq!(
        slots.take_slot(transfers, request_hash(0xbb), time(1), usize::MAX, 0),
        Err(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(decode_exact::<DelayedSlots>(&slots.encode()), Ok(slots));
}

#[test]
fn a_free_slot_past_the_limit_is_not_taken() {
    // A row written under a limit of three, read under a limit of two: the third slot is free
    // and beyond the limit, so the request has no slot.
    let transfers = ActionTag::Transfers;
    let mut slots = DelayedSlots::new(
        vec![waiting(1, 1), waiting(1, 2), canceled(1)],
        vec![],
        DelayedSlot::Empty,
    )
    .unwrap();
    let before = slots.clone();
    assert_eq!(canceled(1).is_free(1_000, 0), Ok(true));
    assert_eq!(
        slots.take_slot(transfers, request_hash(3), time(1_000), 2, 0),
        Err(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(slots, before);
    assert_eq!(
        slots.take_slot(transfers, request_hash(3), time(1_000), 3, 0),
        Ok(2)
    );
}

#[test]
fn the_actions_that_wait_are_listed_with_their_slots() {
    let slots = DelayedSlots::new(
        vec![canceled(1), waiting(2, 2)],
        vec![waiting(3, 3)],
        waiting(4, 4),
    )
    .unwrap();
    assert_eq!(
        slots.waiting().collect::<Vec<_>>(),
        [
            (request_hash(2), slot_at(ActionTag::Transfers, 1, 2)),
            (request_hash(3), slot_at(ActionTag::ChangeDefinition, 0, 3)),
            (request_hash(4), slot_at(ActionTag::Alert, 0, 4)),
        ]
    );
    assert_eq!(
        slots.slot_of(request_hash(3)),
        Some(slot_at(ActionTag::ChangeDefinition, 0, 3))
    );
    assert_eq!(slots.slot_of(request_hash(9)), None);
}

#[test]
fn the_errors_say_which_rule_was_broken() {
    assert_eq!(
        DelayedSlotsError::TooManySlots {
            tag: ActionTag::Transfers,
            num_slots: 300,
            max_slots: 255
        }
        .to_string(),
        "300 slots for Transfers, above the 255 the list holds"
    );
    assert_eq!(
        DelayedSlotsError::LastSlotEmpty {
            tag: ActionTag::ChangeDefinition
        }
        .to_string(),
        "the last slot for ChangeDefinition is empty"
    );
    assert_eq!(
        DelayedSlotsError::ZeroRequestHash.to_string(),
        "an action under the request hash of zeros"
    );
    assert_eq!(
        DelayedSlotsError::RequestTwice.to_string(),
        "one request hash in two slots"
    );
    assert_eq!(
        TakeSlotError::NoFreeSlot.to_string(),
        "every slot of the list is taken"
    );
    assert_eq!(
        TakeSlotError::ZeroRequestHash.to_string(),
        "the request hash is all zeros"
    );
    assert_eq!(
        TakeSlotError::RequestHasSlot.to_string(),
        "the request already has a slot"
    );
    assert_eq!(
        TakeSlotError::FreeTimeOverflow.to_string(),
        "a canceled slot is free from a time that does not fit a u64"
    );
}

fn arbitrary_slot(hash_byte: u8) -> impl Strategy<Value = DelayedSlot> {
    prop_oneof![
        Just(DelayedSlot::Empty),
        (1_u64..).prop_map(move |seconds| waiting(seconds, hash_byte)),
        (1_u64..).prop_map(canceled),
    ]
}

/// Slots that keep the rules: every waiting slot has its own hash, above zero, and no list ends
/// in an empty slot.
fn arbitrary_slots() -> impl Strategy<Value = DelayedSlots> {
    let list = |first_hash_byte: u8| {
        (0_usize..5)
            .prop_flat_map(move |num_slots| {
                (0..num_slots)
                    .map(|index| arbitrary_slot(first_hash_byte + u8::try_from(index).unwrap()))
                    .collect::<Vec<_>>()
            })
            .prop_map(|mut list| {
                while list.last() == Some(&DelayedSlot::Empty) {
                    list.pop();
                }
                list
            })
    };
    (list(1), list(11), arbitrary_slot(21)).prop_map(|(transfers, changes, lowering)| {
        DelayedSlots::new(transfers, changes, lowering).unwrap()
    })
}

/// One step an executor takes on an account's slots.
#[derive(Clone, Debug)]
enum Step {
    Take {
        tag: ActionTag,
        hash_byte: u8,
    },
    Empty {
        hash_byte: u8,
    },
    Cancel {
        hash_byte: u8,
    },
    /// Time passes.
    Wait {
        seconds: u64,
    },
}

fn arbitrary_step() -> impl Strategy<Value = Step> {
    let tag = proptest::sample::select(ActionTag::ALL.to_vec());
    prop_oneof![
        (tag, 1_u8..12).prop_map(|(tag, hash_byte)| Step::Take { tag, hash_byte }),
        (1_u8..12).prop_map(|hash_byte| Step::Empty { hash_byte }),
        (1_u8..12).prop_map(|hash_byte| Step::Cancel { hash_byte }),
        (0_u64..150).prop_map(|seconds| Step::Wait { seconds }),
    ]
}

fn limit_of(tag: ActionTag) -> usize {
    match tag {
        ActionTag::Transfers => MAX_PENDING_TRANSFERS,
        ActionTag::ChangeDefinition => MAX_PENDING_CHANGES,
        ActionTag::Alert => 1,
    }
}

proptest! {
    #[test]
    fn every_slots_round_trip(slots in arbitrary_slots()) {
        prop_assert_eq!(decode_exact::<DelayedSlots>(&slots.encode()), Ok(slots));
    }

    /// No two byte strings are the same slots: bytes that decode are the encoding of what they
    /// decode to.
    #[test]
    fn bytes_that_decode_as_slots_are_their_encoding(
        slots in arbitrary_slots(),
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = slots.encode();
        let position = position.index(bytes.len());
        bytes[position] = byte;
        if let Ok(decoded) = decode_exact::<DelayedSlots>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }

    /// Whatever an executor does, the row is the model's: every action that waits and every
    /// canceled slot is where its request put it, until its own release or a request that may
    /// take it. A request takes the leftmost slot that is free, never one whose action waits
    /// or was canceled less than the wait ago, and no list grows past its limit.
    #[test]
    fn steps_keep_every_slot_in_place_and_the_limits(
        steps in proptest::collection::vec(arbitrary_step(), 0..60),
    ) {
        let mut slots = DelayedSlots::default();
        let mut now = 1_000_u64;
        // The model: what each position of each list holds.
        let mut model: BTreeMap<(ActionTag, usize), DelayedSlot> = BTreeMap::new();
        let position_of = |model: &BTreeMap<(ActionTag, usize), DelayedSlot>, hash_byte: u8| {
            model.iter().find_map(|(place, slot)| match slot {
                DelayedSlot::Waiting { request_hash: hash, .. }
                    if *hash == request_hash(hash_byte) => Some(*place),
                _ => None,
            })
        };
        for step in steps {
            let before = slots.clone();
            match step {
                Step::Take { tag, hash_byte } => {
                    let free = |position: usize| {
                        model
                            .get(&(tag, position))
                            .is_none_or(|slot| {
                                slot.is_free(now, CANCELED_WAIT_SECONDS)
                                    .expect("the steps' times are far below the last one")
                            })
                    };
                    let expected = if position_of(&model, hash_byte).is_some() {
                        Err(TakeSlotError::RequestHasSlot)
                    } else {
                        (0..limit_of(tag)).find(|position| free(*position))
                            .ok_or(TakeSlotError::NoFreeSlot)
                    };
                    prop_assert_eq!(take(&mut slots, tag, hash_byte, now), expected);
                    match expected {
                        Ok(position) => {
                            model.insert((tag, position), waiting(now, hash_byte));
                        }
                        Err(_) => prop_assert_eq!(&slots, &before),
                    }
                }
                Step::Empty { hash_byte } => {
                    let place = position_of(&model, hash_byte);
                    let emptied = slots.empty_slot(request_hash(hash_byte));
                    prop_assert_eq!(emptied.map(|slot| (slot.tag, slot.position)), place);
                    if let Some(place) = place {
                        model.remove(&place);
                    }
                }
                Step::Cancel { hash_byte } => {
                    let place = position_of(&model, hash_byte);
                    let canceled_slot = slots.cancel_slot(request_hash(hash_byte));
                    prop_assert_eq!(canceled_slot.map(|slot| (slot.tag, slot.position)), place);
                    if let (Some(place), Some(slot)) = (place, canceled_slot) {
                        model.insert(place, DelayedSlot::Canceled { requested_at: slot.requested_at });
                    }
                }
                Step::Wait { seconds } => now += seconds,
            }
            // The row holds exactly what the model holds, each slot at its position, and
            // nothing after the last used one.
            for tag in ActionTag::ALL {
                let list = slots.list(tag);
                prop_assert!(list.len() <= limit_of(tag));
                let num_used = model
                    .keys()
                    .filter(|(model_tag, _)| *model_tag == tag)
                    .map(|(_, position)| position + 1)
                    .max()
                    .unwrap_or(0);
                prop_assert_eq!(list.len(), num_used);
                for (position, slot) in list.iter().enumerate() {
                    let in_model = model.get(&(tag, position)).copied().unwrap_or_default();
                    prop_assert_eq!(*slot, in_model);
                }
            }
            prop_assert_eq!(decode_exact::<DelayedSlots>(&slots.encode()), Ok(slots.clone()));
        }
    }
}
