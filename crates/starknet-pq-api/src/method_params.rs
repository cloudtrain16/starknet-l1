//! What the methods take, by name. A parameter the method does not know is refused, so a
//! misspelled `at` cannot silently read the tip.

use serde::Deserialize;
use serde::de::{Deserializer, Error as _};
use starknet_pq_net::service::BlockSelector;
use starknet_pq_p2p::units::Height;

use crate::hex_param::{DigestParam, digest_from_hex};

/// The parameters of `spq_getAccount`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountParams {
    pub address: DigestParam,
    /// The block the read must be at: the read fails unless it is the tip.
    #[serde(default)]
    pub at: Option<DigestParam>,
}

/// The parameters of `spq_submitTransaction`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitParams {
    /// The transaction's canonical encoding, as hex.
    pub transaction: String,
}

/// The parameters of `spq_getTransactionStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusParams {
    pub hash: DigestParam,
    /// The block the read must be at: the read fails unless it is the tip.
    #[serde(default)]
    pub at: Option<DigestParam>,
}

/// The word that names the tip as a `block_id`.
pub const LATEST: &str = "latest";

/// A `block_id`: a block's hash as hex, a height on the current chain as a number, or
/// `"latest"` for the tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockId(pub BlockSelector);

impl<'de> Deserialize<'de> for BlockId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Height(u64),
            Text(String),
        }
        match Written::deserialize(deserializer) {
            Ok(Written::Height(height)) => Ok(Self(BlockSelector::Height(Height(height)))),
            Ok(Written::Text(text)) if text == LATEST => Ok(Self(BlockSelector::Tip)),
            Ok(Written::Text(text)) => digest_from_hex(&text)
                .map(|digest| Self(BlockSelector::Hash(DigestParam(digest).block_hash())))
                .map_err(|error| D::Error::custom(format!("block_id: {error}"))),
            Err(_) => Err(D::Error::custom(
                "block_id must be a block hash, a height or \"latest\"",
            )),
        }
    }
}

/// The parameters of `spq_getBlock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockParams {
    pub block_id: BlockId,
    /// Whether to return the transactions' bodies beside their hashes.
    #[serde(default)]
    pub bodies: bool,
}

#[cfg(test)]
#[path = "method_params_test.rs"]
mod method_params_test;
