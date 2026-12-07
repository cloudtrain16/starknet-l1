//! The slots of one account: one row of the state table `delayed_by_account`.
//!
//! An account has a list of slots for delayed transfers, one for delayed definition changes
//! and one slot for a delayed alert lowering. The list a slot is in says which kind of action
//! it holds, so a slot has no tag, and a slot keeps its position until it is emptied: nothing
//! is sorted and nothing moves. The row is there so that what is asked per account (is a slot
//! free, which actions a definition change drops, when an action was requested) is one read.
//!
//! The operations here are the three a rule needs: a request takes a slot, a release empties
//! one, and a cancel keeps its time. When each applies, and for how long a canceled slot stays
//! taken, is the rule's to say (`docs/agents/WORKING_DESIGN.md`, item 30). The executor's
//! rules for the transaction kinds call them; the node does not call those rules yet.

use core::fmt;
use core::num::NonZeroU64;

use crate::delayed_action::ActionTag;
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::hash::{DIGEST_LEN, Digest};
use crate::transaction::TxHash;

/// Bytes of one encoded [`DelayedSlot`]: the time of the request and the request hash.
pub const DELAYED_SLOT_BYTES: usize = 8 + DIGEST_LEN;

/// The most slots the encoding holds in the list of transfers: the list's count is one byte.
/// How many a network allows is its own parameter, at most this.
pub const MAX_DELAYED_TRANSFER_SLOTS: usize = u8::MAX as usize;

/// The slots an account has for delayed definition changes. A definition change that takes
/// effect drops every other delayed action of its account, so at most one of those that wait
/// ever applies, and more slots would only be more for the owner to cancel.
pub const MAX_PENDING_CHANGES: usize = 4;

/// The request hash that marks a slot with no action: no request hashes to it.
const NO_REQUEST_HASH: TxHash = TxHash(Digest([0; DIGEST_LEN]));

/// One slot of an account.
///
/// Encoded in [`DELAYED_SLOT_BYTES`] bytes: the time of the request as a `u64`, then the
/// request hash. An empty slot is all zeros, and a canceled one has its time and a request
/// hash of zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum DelayedSlot {
    /// No action: the slot is free.
    #[default]
    Empty,
    /// The action under `request_hash` in `delayed_actions` waits. The slot is taken.
    Waiting {
        /// The timestamp, in seconds since the Unix epoch, of the block that included the
        /// request. Every wait is counted from it.
        requested_at: NonZeroU64,
        /// The hash of the request: the key of the action in `delayed_actions`. Never all
        /// zeros.
        request_hash: TxHash,
    },
    /// The action that was here was canceled. The slot is taken until the wait has passed
    /// since `requested_at` ([`Self::is_free`]).
    Canceled {
        /// The timestamp, in seconds since the Unix epoch, of the block that included the
        /// request of the canceled action.
        requested_at: NonZeroU64,
    },
}

impl DelayedSlot {
    /// Whether a request may take the slot in a block of timestamp `now`: it is empty, or its
    /// action was canceled and `canceled_wait_seconds` have passed since the request, both
    /// ends included (free from `requested_at + canceled_wait_seconds` on).
    ///
    /// `canceled_wait_seconds` is what an action of this list waits when the account's keys
    /// alone request it, read when the question is asked. The slot does not keep who signed
    /// the canceled request.
    ///
    /// # Errors
    ///
    /// [`TakeSlotError::FreeTimeOverflow`] for a canceled slot whose `requested_at +
    /// canceled_wait_seconds` does not fit a `u64`. A request whose slot could be free that
    /// late is invalid, so slots that hold one break the rules of the state.
    pub const fn is_free(
        self,
        now: u64,
        canceled_wait_seconds: u64,
    ) -> Result<bool, TakeSlotError> {
        match self {
            Self::Empty => Ok(true),
            Self::Waiting { .. } => Ok(false),
            Self::Canceled { requested_at } => {
                match requested_at.get().checked_add(canceled_wait_seconds) {
                    Some(free_from) => Ok(now >= free_from),
                    None => Err(TakeSlotError::FreeTimeOverflow),
                }
            }
        }
    }

    fn encode_to(self, out: &mut Vec<u8>) {
        let (requested_at, request_hash) = match self {
            Self::Empty => (0, NO_REQUEST_HASH),
            Self::Waiting {
                requested_at,
                request_hash,
            } => (requested_at.get(), request_hash),
            Self::Canceled { requested_at } => (requested_at.get(), NO_REQUEST_HASH),
        };
        requested_at.encode_to(out);
        request_hash.encode_to(out);
    }

    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let requested_at = reader.read_u64()?;
        let request_hash = TxHash::decode_from(reader)?;
        match (NonZeroU64::new(requested_at), request_hash) {
            (None, NO_REQUEST_HASH) => Ok(Self::Empty),
            (None, _) => Err(DecodeError::Invalid {
                type_name: "DelayedSlot",
                reason: "a request hash in a slot with no time of request",
            }),
            (Some(requested_at), NO_REQUEST_HASH) => Ok(Self::Canceled { requested_at }),
            (Some(requested_at), request_hash) => Ok(Self::Waiting {
                requested_at,
                request_hash,
            }),
        }
    }
}

/// Why slots are not the slots of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayedSlotsError {
    /// The list of `tag` has `num_slots` slots, more than the `max_slots` it holds:
    /// [`MAX_DELAYED_TRANSFER_SLOTS`], [`MAX_PENDING_CHANGES`], or one for an alert lowering.
    TooManySlots {
        tag: ActionTag,
        num_slots: usize,
        max_slots: usize,
    },
    /// The last slot of the list of `tag` is empty. A list ends at its last used slot, so the
    /// slots have one encoding.
    LastSlotEmpty { tag: ActionTag },
    /// A slot holds an action under the request hash of zeros, which marks a slot with none.
    ZeroRequestHash,
    /// Two slots hold the action of one request.
    RequestTwice,
}

impl DelayedSlotsError {
    /// The rule the slots broke, for [`DecodeError::Invalid`].
    const fn reason(self) -> &'static str {
        match self {
            Self::TooManySlots { .. } => "a list of slots is longer than the list holds",
            Self::LastSlotEmpty { .. } => "a list of slots ends in an empty slot",
            Self::ZeroRequestHash => "an action under the request hash of zeros",
            Self::RequestTwice => "one request hash in two slots",
        }
    }
}

impl fmt::Display for DelayedSlotsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManySlots {
                tag,
                num_slots,
                max_slots,
            } => write!(
                formatter,
                "{num_slots} slots for {tag:?}, above the {max_slots} the list holds"
            ),
            Self::LastSlotEmpty { tag } => {
                write!(formatter, "the last slot for {tag:?} is empty")
            }
            Self::ZeroRequestHash | Self::RequestTwice => formatter.write_str(self.reason()),
        }
    }
}

impl std::error::Error for DelayedSlotsError {}

/// Why a request did not take a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeSlotError {
    /// Every slot of the list is taken.
    NoFreeSlot,
    /// The request hash is all zeros, which marks a slot with no action.
    ZeroRequestHash,
    /// The request already has a slot.
    RequestHasSlot,
    /// A canceled slot of the list, left of every free one, is free from a time that does not
    /// fit a `u64` ([`DelayedSlot::is_free`]): the slots break the rules of the state.
    FreeTimeOverflow,
}

impl fmt::Display for TakeSlotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoFreeSlot => "every slot of the list is taken",
            Self::ZeroRequestHash => "the request hash is all zeros",
            Self::RequestHasSlot => "the request already has a slot",
            Self::FreeTimeOverflow => "a canceled slot is free from a time that does not fit a u64",
        })
    }
}

impl std::error::Error for TakeSlotError {}

/// Where a request's slot is, and when the request was included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotOfRequest {
    /// The list the slot is in: the tag of the request's action.
    pub tag: ActionTag,
    /// The slot's position in its list, counted from zero. Always 0 for an alert lowering.
    pub position: usize,
    /// The timestamp, in seconds since the Unix epoch, of the block that included the request.
    pub requested_at: NonZeroU64,
}

/// The slots of one account, by position: three lists, one per [`ActionTag`]. Built only
/// through [`Self::new`], decoding or the methods here, which keep four rules: no list is
/// longer than it may be, a list ends at its last used slot, no action is under the request
/// hash of zeros, and no request has two slots. [`Default`] is the slots of an account with
/// none used, which the state does not store.
///
/// Encoded as each list in the order of [`ActionTag::ALL`]: its number of slots in one byte,
/// then those slots. The alert lowering is a list of at most one slot.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct DelayedSlots {
    /// The list of each tag, at the tag's place in [`ActionTag::ALL`].
    lists: [Vec<DelayedSlot>; 3],
}

/// The most slots the list of `tag` holds in a row, whatever the network allows.
const fn max_slots_in_a_row(tag: ActionTag) -> usize {
    match tag {
        ActionTag::Transfers => MAX_DELAYED_TRANSFER_SLOTS,
        ActionTag::ChangeDefinition => MAX_PENDING_CHANGES,
        ActionTag::Alert => 1,
    }
}

impl DelayedSlots {
    /// The slots of an account from its two lists and its lowering slot, which is no slot of
    /// the row when it is empty.
    ///
    /// # Errors
    ///
    /// The first rule the slots break, as a [`DelayedSlotsError`].
    pub fn new(
        transfers: Vec<DelayedSlot>,
        changes: Vec<DelayedSlot>,
        lowering: DelayedSlot,
    ) -> Result<Self, DelayedSlotsError> {
        let lowering = match lowering {
            DelayedSlot::Empty => Vec::new(),
            used => vec![used],
        };
        Self::from_lists([transfers, changes, lowering])
    }

    fn from_lists(lists: [Vec<DelayedSlot>; 3]) -> Result<Self, DelayedSlotsError> {
        for (tag, list) in ActionTag::ALL.into_iter().zip(&lists) {
            let max_slots = max_slots_in_a_row(tag);
            if list.len() > max_slots {
                return Err(DelayedSlotsError::TooManySlots {
                    tag,
                    num_slots: list.len(),
                    max_slots,
                });
            }
            if list.last() == Some(&DelayedSlot::Empty) {
                return Err(DelayedSlotsError::LastSlotEmpty { tag });
            }
        }
        let slots = Self { lists };
        let mut request_hashes: Vec<TxHash> = slots.waiting().map(|(hash, _)| hash).collect();
        if request_hashes.contains(&NO_REQUEST_HASH) {
            return Err(DelayedSlotsError::ZeroRequestHash);
        }
        request_hashes.sort_unstable();
        if request_hashes.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(DelayedSlotsError::RequestTwice);
        }
        Ok(slots)
    }

    /// The slots of the list of `tag`, by position, up to the last used one.
    pub fn list(&self, tag: ActionTag) -> &[DelayedSlot] {
        &self.lists[tag.index()]
    }

    /// Whether no slot is used: no action waits and no canceled slot is left. The state does
    /// not store such a row.
    pub fn is_empty(&self) -> bool {
        self.lists.iter().all(Vec::is_empty)
    }

    /// Every action of the account that waits, as its request hash and where its slot is:
    /// transfers by position, then definition changes, then the alert lowering. What a
    /// definition change that takes effect drops, and what a wallet lists.
    pub fn waiting(&self) -> impl Iterator<Item = (TxHash, SlotOfRequest)> + '_ {
        ActionTag::ALL.into_iter().flat_map(move |tag| {
            self.list(tag)
                .iter()
                .enumerate()
                .filter_map(move |(position, slot)| match *slot {
                    DelayedSlot::Waiting {
                        requested_at,
                        request_hash,
                    } => Some((
                        request_hash,
                        SlotOfRequest {
                            tag,
                            position,
                            requested_at,
                        },
                    )),
                    DelayedSlot::Empty | DelayedSlot::Canceled { .. } => None,
                })
        })
    }

    /// The slot of the action that waits under `request_hash`; `None` when the account has no
    /// such action, which includes one that was canceled.
    pub fn slot_of(&self, request_hash: TxHash) -> Option<SlotOfRequest> {
        self.waiting()
            .find_map(|(hash, slot)| (hash == request_hash).then_some(slot))
    }

    /// Gives the request `request_hash`, included in a block of timestamp `now`, the leftmost
    /// free slot of the list of `tag`, and returns the slot's position.
    ///
    /// A slot is free by [`DelayedSlot::is_free`] at `now` with `canceled_wait_seconds`. The
    /// list of transfers has `max_transfer_slots` slots, the network's `MAX_PENDING_TRANSFERS`
    /// (at most [`MAX_DELAYED_TRANSFER_SLOTS`]). The list of definition changes has
    /// [`MAX_PENDING_CHANGES`] and an alert lowering has one slot, whatever
    /// `max_transfer_slots` is. A slot past the list's limit is never taken, free or not.
    ///
    /// # Errors
    ///
    /// [`TakeSlotError::NoFreeSlot`] when every slot of the list is taken,
    /// [`TakeSlotError::ZeroRequestHash`] for the request hash of zeros,
    /// [`TakeSlotError::RequestHasSlot`] when the request already waits, and
    /// [`TakeSlotError::FreeTimeOverflow`] when a canceled slot met before a free one is free
    /// from a time that does not fit a `u64`. The slots do not change on an error.
    pub fn take_slot(
        &mut self,
        tag: ActionTag,
        request_hash: TxHash,
        now: NonZeroU64,
        max_transfer_slots: usize,
        canceled_wait_seconds: u64,
    ) -> Result<usize, TakeSlotError> {
        if request_hash == NO_REQUEST_HASH {
            return Err(TakeSlotError::ZeroRequestHash);
        }
        if self.slot_of(request_hash).is_some() {
            return Err(TakeSlotError::RequestHasSlot);
        }
        let max_slots = match tag {
            ActionTag::Transfers => max_transfer_slots.min(MAX_DELAYED_TRANSFER_SLOTS),
            ActionTag::ChangeDefinition | ActionTag::Alert => max_slots_in_a_row(tag),
        };
        let list = &mut self.lists[tag.index()];
        let taken = DelayedSlot::Waiting {
            requested_at: now,
            request_hash,
        };
        let mut free_position = None;
        for (position, slot) in list.iter().take(max_slots).enumerate() {
            if slot.is_free(now.get(), canceled_wait_seconds)? {
                free_position = Some(position);
                break;
            }
        }
        match free_position {
            Some(position) => {
                list[position] = taken;
                Ok(position)
            }
            None if list.len() < max_slots => {
                list.push(taken);
                Ok(list.len() - 1)
            }
            None => Err(TakeSlotError::NoFreeSlot),
        }
    }

    /// Empties the slot of the action that waits under `request_hash`, in place, and returns
    /// where it was. What a release does, and a raise of the alert level to a lowering that
    /// waits. No other slot moves: the list only loses the empty slots it then ends in.
    /// `None`, and no change, when the account has no such action.
    pub fn empty_slot(&mut self, request_hash: TxHash) -> Option<SlotOfRequest> {
        let slot = self.slot_of(request_hash)?;
        let list = &mut self.lists[slot.tag.index()];
        list[slot.position] = DelayedSlot::Empty;
        while list.last() == Some(&DelayedSlot::Empty) {
            list.pop();
        }
        Some(slot)
    }

    /// Marks the slot of the action that waits under `request_hash` canceled, in place, and
    /// returns where it is: the slot keeps the time of the request and loses the hash. `None`,
    /// and no change, when the account has no such action.
    pub fn cancel_slot(&mut self, request_hash: TxHash) -> Option<SlotOfRequest> {
        let slot = self.slot_of(request_hash)?;
        self.lists[slot.tag.index()][slot.position] = DelayedSlot::Canceled {
            requested_at: slot.requested_at,
        };
        Some(slot)
    }
}

impl Encode for DelayedSlots {
    fn encode_to(&self, out: &mut Vec<u8>) {
        for list in &self.lists {
            let num_slots = u8::try_from(list.len())
                .expect("no list is longer than MAX_DELAYED_TRANSFER_SLOTS, which a u8 holds");
            out.push(num_slots);
            for slot in list {
                slot.encode_to(out);
            }
        }
    }
}

impl Decode for DelayedSlots {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let invalid = |error: DelayedSlotsError| DecodeError::Invalid {
            type_name: "DelayedSlots",
            reason: error.reason(),
        };
        let mut lists: [Vec<DelayedSlot>; 3] = Default::default();
        for (tag, list) in ActionTag::ALL.into_iter().zip(&mut lists) {
            // Check the count against the list's limit before reading or allocating for it.
            let num_slots = usize::from(reader.read_u8()?);
            let max_slots = max_slots_in_a_row(tag);
            if num_slots > max_slots {
                return Err(invalid(DelayedSlotsError::TooManySlots {
                    tag,
                    num_slots,
                    max_slots,
                }));
            }
            for _ in 0..num_slots {
                list.push(DelayedSlot::decode_from(reader)?);
            }
        }
        Self::from_lists(lists).map_err(invalid)
    }
}

#[cfg(test)]
#[path = "delayed_slots_test.rs"]
mod delayed_slots_test;
