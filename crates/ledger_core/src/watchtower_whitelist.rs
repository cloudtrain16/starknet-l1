//! The network's whitelist of watchtowers (`docs/agents/ACCOUNT_TX_DESIGN.md`, 6.3): the
//! addresses that may raise an alert, and the only ones a config may name as a watchtower.
//!
//! It is a parameter of the network, the same on every node.

use core::fmt;

use crate::hash::{DIGEST_LEN, Digest};
use crate::transaction::Address;

/// The most addresses a network's whitelist holds. A bound of the code on a list a network's
/// configuration gives, so that the parameters stay a value of fixed size.
pub const MAX_WHITELISTED_WATCHTOWERS: usize = 64;

/// The address of 32 zero bytes: what fills the slots a whitelist does not use.
const UNUSED_SLOT: Address = Address(Digest([0; DIGEST_LEN]));

/// Why addresses are not a network's whitelist of watchtowers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchtowerWhitelistError {
    /// The list has `num_addresses` addresses, above [`MAX_WHITELISTED_WATCHTOWERS`].
    TooManyAddresses { num_addresses: usize },
    /// The addresses are not in strictly increasing order: one is repeated or out of place.
    NotSorted,
}

impl fmt::Display for WatchtowerWhitelistError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyAddresses { num_addresses } => write!(
                formatter,
                "{num_addresses} watchtowers on the whitelist: a network allows at most \
                 {MAX_WHITELISTED_WATCHTOWERS}"
            ),
            Self::NotSorted => {
                formatter.write_str("the whitelist of watchtowers is not in increasing order")
            }
        }
    }
}

impl std::error::Error for WatchtowerWhitelistError {}

/// A network's whitelist of watchtowers: at most [`MAX_WHITELISTED_WATCHTOWERS`] addresses in
/// strictly increasing order. Built only through [`Self::new`], which checks both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WatchtowerWhitelist {
    /// The addresses, then the address of zero bytes in every slot past `num_addresses`, so that two
    /// whitelists of the same addresses are equal.
    addresses: [Address; MAX_WHITELISTED_WATCHTOWERS],
    num_addresses: usize,
}

impl WatchtowerWhitelist {
    /// The whitelist of a network that has no watchtower: nobody raises an alert on it, and
    /// no config names a watchtower.
    pub const EMPTY: Self = Self {
        addresses: [UNUSED_SLOT; MAX_WHITELISTED_WATCHTOWERS],
        num_addresses: 0,
    };

    /// The whitelist of `addresses`.
    ///
    /// # Errors
    ///
    /// [`WatchtowerWhitelistError::TooManyAddresses`] for more than
    /// [`MAX_WHITELISTED_WATCHTOWERS`] addresses, and otherwise
    /// [`WatchtowerWhitelistError::NotSorted`] unless they are in strictly increasing order.
    pub fn new(addresses: &[Address]) -> Result<Self, WatchtowerWhitelistError> {
        if addresses.len() > MAX_WHITELISTED_WATCHTOWERS {
            return Err(WatchtowerWhitelistError::TooManyAddresses {
                num_addresses: addresses.len(),
            });
        }
        if !addresses.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(WatchtowerWhitelistError::NotSorted);
        }
        let mut whitelist = Self::EMPTY;
        whitelist.addresses[..addresses.len()].copy_from_slice(addresses);
        whitelist.num_addresses = addresses.len();
        Ok(whitelist)
    }

    /// The addresses on the whitelist, in increasing order.
    pub fn addresses(&self) -> &[Address] {
        &self.addresses[..self.num_addresses]
    }

    /// Whether `address` is on the whitelist.
    pub fn contains(&self, address: &Address) -> bool {
        self.addresses().binary_search(address).is_ok()
    }
}

#[cfg(test)]
#[path = "watchtower_whitelist_test.rs"]
mod watchtower_whitelist_test;
