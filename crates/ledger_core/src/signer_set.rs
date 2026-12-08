//! The signer set of an action: which of an account's signers signed it.
//!
//! An account has two signers: its owner, which is its own keys at their threshold, and its
//! guardian, an account its config names (`docs/agents/ACCOUNT_TX_DESIGN.md`, part 1). An
//! action's body names its signer set ([`ActionBody`](crate::ActionBody)), and so does a
//! pending config change ([`PendingChange`](crate::PendingChange)).

use core::fmt;

use crate::encoding::{Decode, DecodeError, Encode, Reader};

const SIGNER_SET_OWNER: u8 = 0;
const SIGNER_SET_BOTH: u8 = 1;
const SIGNER_SET_GUARDIAN: u8 = 2;

/// Who signed an action.
///
/// Encoded as one byte: 0 for [`Self::Owner`], 1 for [`Self::Both`], 2 for [`Self::Guardian`].
/// The first two are the bytes of the flag "signed with the custodian" that this replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignerSet {
    /// The owner's keys at their threshold, and no other.
    Owner,
    /// The owner's keys at their threshold, and the guardian's at its own.
    Both,
    /// The guardian's keys at its own threshold, and no other.
    Guardian,
}

impl SignerSet {
    /// Every signer set, from the weakest to the strongest.
    pub const ALL: [Self; 3] = [Self::Guardian, Self::Owner, Self::Both];

    /// How strong the set is, for comparing two: 1 for the guardian alone, 2 for the owner
    /// alone, 3 for both. A config change replaces a pending one of a weaker set at once
    /// (design 3.4).
    pub const fn strength(self) -> u8 {
        match self {
            Self::Guardian => 1,
            Self::Owner => 2,
            Self::Both => 3,
        }
    }
}

impl fmt::Display for SignerSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Owner => "owner",
            Self::Both => "both",
            Self::Guardian => "guardian",
        })
    }
}

impl Encode for SignerSet {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(match self {
            Self::Owner => SIGNER_SET_OWNER,
            Self::Both => SIGNER_SET_BOTH,
            Self::Guardian => SIGNER_SET_GUARDIAN,
        });
    }
}

impl Decode for SignerSet {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.read_u8()? {
            SIGNER_SET_OWNER => Ok(Self::Owner),
            SIGNER_SET_BOTH => Ok(Self::Both),
            SIGNER_SET_GUARDIAN => Ok(Self::Guardian),
            tag => Err(DecodeError::UnknownTag {
                type_name: "SignerSet",
                tag,
            }),
        }
    }
}

#[cfg(test)]
#[path = "signer_set_test.rs"]
mod signer_set_test;
