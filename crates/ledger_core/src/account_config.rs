//! The config row of an account: what the state table `account_configs` holds for an account
//! that set a definition (`docs/agents/ACCOUNT_TX_DESIGN.md`, 3.2).

use crate::account_definition::AccountDefinition;
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::pending_change::PendingChange;

const PENDING_CHANGE_NONE: u8 = 0;
const PENDING_CHANGE_SOME: u8 = 1;

/// An account's config row: the definition it set, how many times its delayed transfers were
/// canceled, and the config change it has pending, if any. An account that set no definition
/// has no row.
///
/// Until the design's stage 3 nothing raises the count or writes a pending change, so every
/// row is [`Self::new`] of its definition.
///
/// Encoded as its fields in declaration order; the pending change is one byte, 0 for none or
/// 1, then the change.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccountConfig {
    /// The stored definition: the account's config as its last folded change left it. A
    /// pending change that is due is in force without being written here.
    pub definition: AccountDefinition,
    /// How many times the account's delayed transfers were canceled. A row of the queue
    /// carries the count it was requested under, and is dead once the two differ.
    pub cancel_count: u64,
    /// The config change the account requested last, until its next request folds it into
    /// `definition` or replaces it. `None` for an account that has none.
    pub pending_change: Option<PendingChange>,
}

impl AccountConfig {
    /// The row of an account that just set `definition`: nothing canceled, nothing pending.
    pub const fn new(definition: AccountDefinition) -> Self {
        Self {
            definition,
            cancel_count: 0,
            pending_change: None,
        }
    }
}

impl Encode for AccountConfig {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.definition.encode_to(out);
        self.cancel_count.encode_to(out);
        match &self.pending_change {
            None => out.push(PENDING_CHANGE_NONE),
            Some(pending_change) => {
                out.push(PENDING_CHANGE_SOME);
                pending_change.encode_to(out);
            }
        }
    }
}

impl Decode for AccountConfig {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let definition = AccountDefinition::decode_from(reader)?;
        let cancel_count = reader.read_u64()?;
        let pending_change = match reader.read_u8()? {
            PENDING_CHANGE_NONE => None,
            PENDING_CHANGE_SOME => Some(PendingChange::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "AccountConfig.pending_change",
                    tag,
                });
            }
        };
        Ok(Self {
            definition,
            cancel_count,
            pending_change,
        })
    }
}

#[cfg(test)]
#[path = "account_config_test.rs"]
mod account_config_test;
