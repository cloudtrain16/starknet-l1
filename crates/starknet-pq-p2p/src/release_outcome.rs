//! What a block's release phase did with each delayed transfer it examined, and the header's
//! commitment to it (`docs/agents/ACCOUNT_TX_DESIGN.md`, 4.1 and 4.3).
//!
//! No released transfer is listed in a block: every node derives the outcomes from its
//! parent's state and the block's timestamp. The header commits to them, so that two nodes
//! whose release phases disagree do not diverge silently: the protocol has no state root.

use ledger_core::Encode;

use crate::hash::{Digest, DomainTag, TxHash};
use crate::merkle::{ListTags, PathSibling, list_path, list_root, root_of_path};

/// Domain tag of a leaf of the release commitment: `H(tag, outcome)`.
pub const RELEASE_LEAF_TAG: DomainTag = DomainTag::new("SNPQ/RELEASE-LIST/LEAF/v0");
/// Domain tag of an inner node of the release commitment: `H(tag, left || right)`.
pub const RELEASE_NODE_TAG: DomainTag = DomainTag::new("SNPQ/RELEASE-LIST/NODE/v0");
/// Domain tag of the release commitment of a block that examined no row: `H(tag)`.
pub const RELEASE_EMPTY_TAG: DomainTag = DomainTag::new("SNPQ/RELEASE-LIST/EMPTY/v0");

const RELEASE_TAGS: ListTags = ListTags {
    leaf: RELEASE_LEAF_TAG,
    node: RELEASE_NODE_TAG,
    empty: RELEASE_EMPTY_TAG,
};

const EFFECT_RELEASED: u8 = 0;
const EFFECT_RESCHEDULED: u8 = 1;
const EFFECT_DROPPED_CANCELED: u8 = 2;
const EFFECT_DROPPED_INSUFFICIENT_FUNDS: u8 = 3;

/// What the release phase did with one row of the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseEffect {
    /// The sender was debited and every recipient credited.
    Released,
    /// An active alert of one of the sender's watchtowers moved the row to `release_time`, the
    /// first block timestamp, in seconds, at which it may be released now.
    Rescheduled { release_time: u64 },
    /// A config change of the sender canceled the transfer: the row was deleted and nothing
    /// was paid.
    DroppedCanceled,
    /// The sender's balance did not cover the amounts: the row was deleted and nothing was
    /// paid, not a part.
    DroppedInsufficientFunds,
}

/// One row the release phase examined: the transfer, and what became of it.
///
/// Encoded as a leaf of the release commitment: the ID of the transaction that requested the
/// transfer, one byte for the effect (0 released, 1 rescheduled, 2 dropped as canceled, 3
/// dropped for insufficient funds), and for a reschedule the new release time as a `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReleaseOutcome {
    /// The ID of the transaction that requested the transfer.
    pub tx_id: TxHash,
    pub effect: ReleaseEffect,
}

impl Encode for ReleaseOutcome {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.tx_id.encode_to(out);
        match self.effect {
            ReleaseEffect::Released => out.push(EFFECT_RELEASED),
            ReleaseEffect::Rescheduled { release_time } => {
                out.push(EFFECT_RESCHEDULED);
                release_time.encode_to(out);
            }
            ReleaseEffect::DroppedCanceled => out.push(EFFECT_DROPPED_CANCELED),
            ReleaseEffect::DroppedInsufficientFunds => {
                out.push(EFFECT_DROPPED_INSUFFICIENT_FUNDS);
            }
        }
    }
}

/// The encoded leaves of `outcomes`, in their order.
fn leaves(outcomes: &[ReleaseOutcome]) -> Vec<Vec<u8>> {
    outcomes.iter().map(Encode::encode).collect()
}

/// A header's `release_commitment` for a block whose release phase gave `outcomes`, in the
/// order they happened: a Merkle root with the shape of the transaction list's tree
/// ([`crate::merkle`]), under tags of its own. A block that examined no row has the constant
/// root of the empty list.
pub fn release_commitment(outcomes: &[ReleaseOutcome]) -> Digest {
    list_root(leaves(outcomes).iter().map(Vec::as_slice), RELEASE_TAGS)
}

/// A proof that one outcome is among those a header's `release_commitment` commits to. It
/// says nothing about the outcome's position: a header does not carry the number of outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReleasePath {
    /// The sibling of each node from the outcome's leaf up to the root, lowest first.
    pub siblings: Vec<PathSibling>,
}

impl ReleasePath {
    /// The path of the outcome at `outcome_index` of `outcomes`; `None` when `outcomes` has
    /// none there.
    pub fn of(outcomes: &[ReleaseOutcome], outcome_index: usize) -> Option<Self> {
        list_path(
            leaves(outcomes).iter().map(Vec::as_slice),
            outcome_index,
            RELEASE_TAGS,
        )
        .map(|siblings| Self { siblings })
    }

    /// Whether the path shows `outcome` to be among the outcomes that `release_commitment`,
    /// the field of a header, commits to.
    pub fn verifies(&self, outcome: &ReleaseOutcome, release_commitment: Digest) -> bool {
        root_of_path(&outcome.encode(), &self.siblings, RELEASE_TAGS) == release_commitment
    }
}

#[cfg(test)]
#[path = "release_outcome_test.rs"]
mod release_outcome_test;
