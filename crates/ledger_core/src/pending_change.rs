//! The pending config change of an account: the one slot its config row has for a change that
//! was requested and is not folded into the config yet (`docs/agents/ACCOUNT_TX_DESIGN.md`,
//! 3.2).
//!
//! Nothing writes a pending change yet: the rule that does is the design's stage 3.

use crate::account_definition::DefinitionChange;
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::signer_set::SignerSet;

/// A config change that an account requested: three fields, and no more.
///
/// The time it is due is not here: it is computed from `requested_at`, `signer_set` and the
/// delays of the config the row holds, so a stored copy could only disagree with them. Nor is
/// the config it gives: the stored config cannot move while a change is pending, so the config
/// with `change` applied is the same value whenever it is computed. That `change` applies to
/// the account's config is for the rule that includes the request to check.
///
/// Encoded as its fields in declaration order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PendingChange {
    /// The fields the change names, as its transaction carried them. A change that names none
    /// is the trivial change, which cancels the account's delayed transfers and changes
    /// nothing else.
    pub change: DefinitionChange,
    /// Who signed the request. It decides which of the config's delays the change waits, and
    /// which later change may replace it at once.
    pub signer_set: SignerSet,
    /// The timestamp, in seconds, of the block that included the request.
    pub requested_at: u64,
}

impl Encode for PendingChange {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.change.encode_to(out);
        self.signer_set.encode_to(out);
        self.requested_at.encode_to(out);
    }
}

impl Decode for PendingChange {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            change: DefinitionChange::decode_from(reader)?,
            signer_set: SignerSet::decode_from(reader)?,
            requested_at: reader.read_u64()?,
        })
    }
}

#[cfg(test)]
#[path = "pending_change_test.rs"]
mod pending_change_test;
