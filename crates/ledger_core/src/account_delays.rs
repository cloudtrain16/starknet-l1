//! The delays of an account's definition (`docs/agents/ACCOUNT_TX_DESIGN.md`, 3.1): the
//! transfer delay, the owner delay and the recovery delay, in seconds of block time.
//!
//! [`AccountDelays`] keeps the order the design gives them by construction:
//! [`AccountDelays::new`] and decoding refuse anything else. The bounds a network sets on them
//! ([`DelayBounds`](crate::DelayBounds)) are not the type's: a definition is to be held to them
//! where it enters a network's state.
//!
//! Today's rules of how long an action waits read the transfer delay alone. The owner delay
//! and the recovery delay are checked, held to the network's bounds and stored, and no such
//! rule reads them yet.

use core::fmt;

use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::encoding::{Decode, DecodeError, Encode, Reader};

const RECOVERY_NEVER: u8 = 0;
const RECOVERY_AFTER: u8 = 1;

/// Bytes of an encoded [`RecoveryDelay::After`], the longer of the two: the tag and a `u64`.
pub const MAX_RECOVERY_DELAY_BYTES: usize = 1 + 8;
/// Bytes of the longest encoded [`AccountDelays`]: two `u64` and the longest recovery delay.
pub const MAX_ACCOUNT_DELAYS_BYTES: usize = 8 + 8 + MAX_RECOVERY_DELAY_BYTES;

/// How long the guardian alone waits before it changes the account's config, or that it
/// never may.
///
/// Encoded as one byte, 0 for [`Self::Never`] or 1 for [`Self::After`], then the seconds as a
/// `u64` for the latter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryDelay {
    /// The guardian alone changes nothing.
    Never,
    /// The guardian alone waits this many seconds of block time.
    After(u64),
}

impl RecoveryDelay {
    /// The length of the encoding, in bytes, computed without encoding it.
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::Never => 1,
            Self::After(_) => MAX_RECOVERY_DELAY_BYTES,
        }
    }
}

impl fmt::Display for RecoveryDelay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Never => formatter.write_str("never"),
            Self::After(recovery_delay_seconds) => write!(formatter, "{recovery_delay_seconds} s"),
        }
    }
}

impl Encode for RecoveryDelay {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Never => out.push(RECOVERY_NEVER),
            Self::After(recovery_delay_seconds) => {
                out.push(RECOVERY_AFTER);
                recovery_delay_seconds.encode_to(out);
            }
        }
    }
}

impl Decode for RecoveryDelay {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.read_u8()? {
            RECOVERY_NEVER => Ok(Self::Never),
            RECOVERY_AFTER => reader.read_u64().map(Self::After),
            tag => Err(DecodeError::UnknownTag {
                type_name: "RecoveryDelay",
                tag,
            }),
        }
    }
}

/// Why values are not an account's [`AccountDelays`]. Each names the first rule, in the order
/// of [`AccountDelays::new`], that the values break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountDelaysError {
    /// `transfer_delay_seconds` is above `owner_delay_seconds`.
    TransferDelayAboveOwnerDelay {
        transfer_delay_seconds: u64,
        owner_delay_seconds: u64,
    },
    /// `owner_delay_seconds` is above [`MAX_DELAY_BOUND_SECONDS`].
    OwnerDelayTooLong { owner_delay_seconds: u64 },
    /// `recovery_delay_seconds` is below `owner_delay_seconds`.
    RecoveryDelayBelowOwnerDelay {
        owner_delay_seconds: u64,
        recovery_delay_seconds: u64,
    },
    /// `recovery_delay_seconds` is above [`MAX_DELAY_BOUND_SECONDS`].
    RecoveryDelayTooLong { recovery_delay_seconds: u64 },
}

impl AccountDelaysError {
    /// The rule the values broke, for [`DecodeError::Invalid`].
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::TransferDelayAboveOwnerDelay { .. } => {
                "the transfer delay is above the owner delay"
            }
            Self::OwnerDelayTooLong { .. } => "the owner delay is too long",
            Self::RecoveryDelayBelowOwnerDelay { .. } => {
                "the recovery delay is below the owner delay"
            }
            Self::RecoveryDelayTooLong { .. } => "the recovery delay is too long",
        }
    }
}

impl fmt::Display for AccountDelaysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransferDelayAboveOwnerDelay {
                transfer_delay_seconds,
                owner_delay_seconds,
            } => write!(
                formatter,
                "transfer delay {transfer_delay_seconds} s is above the owner delay \
                 {owner_delay_seconds} s"
            ),
            Self::OwnerDelayTooLong {
                owner_delay_seconds,
            } => write!(
                formatter,
                "owner delay {owner_delay_seconds} s is above {MAX_DELAY_BOUND_SECONDS}"
            ),
            Self::RecoveryDelayBelowOwnerDelay {
                owner_delay_seconds,
                recovery_delay_seconds,
            } => write!(
                formatter,
                "recovery delay {recovery_delay_seconds} s is below the owner delay \
                 {owner_delay_seconds} s"
            ),
            Self::RecoveryDelayTooLong {
                recovery_delay_seconds,
            } => write!(
                formatter,
                "recovery delay {recovery_delay_seconds} s is above {MAX_DELAY_BOUND_SECONDS}"
            ),
        }
    }
}

impl std::error::Error for AccountDelaysError {}

/// The three delays of an account's definition, in the order the design gives them:
/// `transfer_delay_seconds ≤ owner_delay_seconds ≤ MAX_DELAY_BOUND_SECONDS`, and a recovery
/// delay that is never or `owner_delay_seconds ≤ recovery ≤ MAX_DELAY_BOUND_SECONDS`. Built
/// only through [`Self::new`] or decoding, which check that order, so every delay of a value
/// of the type is at most [`MAX_DELAY_BOUND_SECONDS`].
///
/// Encoded as the transfer delay as a `u64`, the owner delay as a `u64`, then the recovery
/// delay ([`RecoveryDelay`]): 17 bytes, or 25 with a recovery delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountDelays {
    transfer_delay_seconds: u64,
    owner_delay_seconds: u64,
    recovery_delay: RecoveryDelay,
}

impl AccountDelays {
    /// No delay of a transfer, none of the owner, and no recovery: the delays of an account
    /// whose keys do everything at once.
    pub const NONE: Self = Self {
        transfer_delay_seconds: 0,
        owner_delay_seconds: 0,
        recovery_delay: RecoveryDelay::Never,
    };

    /// The delays from their values, in seconds of block time, if they are in order.
    ///
    /// # Errors
    ///
    /// The first rule broken:
    /// [`AccountDelaysError::TransferDelayAboveOwnerDelay`] unless `transfer_delay_seconds`
    /// is at most `owner_delay_seconds`; [`AccountDelaysError::OwnerDelayTooLong`] unless
    /// `owner_delay_seconds` is at most [`MAX_DELAY_BOUND_SECONDS`]; and for a
    /// [`RecoveryDelay::After`], [`AccountDelaysError::RecoveryDelayBelowOwnerDelay`] unless
    /// it is at least `owner_delay_seconds`, then
    /// [`AccountDelaysError::RecoveryDelayTooLong`] unless it is at most
    /// [`MAX_DELAY_BOUND_SECONDS`].
    pub const fn new(
        transfer_delay_seconds: u64,
        owner_delay_seconds: u64,
        recovery_delay: RecoveryDelay,
    ) -> Result<Self, AccountDelaysError> {
        if transfer_delay_seconds > owner_delay_seconds {
            return Err(AccountDelaysError::TransferDelayAboveOwnerDelay {
                transfer_delay_seconds,
                owner_delay_seconds,
            });
        }
        if owner_delay_seconds > MAX_DELAY_BOUND_SECONDS {
            return Err(AccountDelaysError::OwnerDelayTooLong {
                owner_delay_seconds,
            });
        }
        if let RecoveryDelay::After(recovery_delay_seconds) = recovery_delay {
            if recovery_delay_seconds < owner_delay_seconds {
                return Err(AccountDelaysError::RecoveryDelayBelowOwnerDelay {
                    owner_delay_seconds,
                    recovery_delay_seconds,
                });
            }
            if recovery_delay_seconds > MAX_DELAY_BOUND_SECONDS {
                return Err(AccountDelaysError::RecoveryDelayTooLong {
                    recovery_delay_seconds,
                });
            }
        }
        Ok(Self {
            transfer_delay_seconds,
            owner_delay_seconds,
            recovery_delay,
        })
    }

    /// The delays of an account whose transfers and whose owner wait `delay_seconds` alike,
    /// and whose guardian alone changes nothing.
    ///
    /// # Errors
    ///
    /// [`AccountDelaysError::OwnerDelayTooLong`] unless `delay_seconds` is at most
    /// [`MAX_DELAY_BOUND_SECONDS`].
    pub const fn without_recovery(delay_seconds: u64) -> Result<Self, AccountDelaysError> {
        Self::new(delay_seconds, delay_seconds, RecoveryDelay::Never)
    }

    /// How long a transfer the owner signs alone waits, in seconds; 0 for none.
    pub const fn transfer_delay_seconds(&self) -> u64 {
        self.transfer_delay_seconds
    }

    /// How long a config change the owner signs alone waits, in seconds; 0 for none.
    pub const fn owner_delay_seconds(&self) -> u64 {
        self.owner_delay_seconds
    }

    /// How long a config change the guardian signs alone waits, or that it never may.
    pub const fn recovery_delay(&self) -> RecoveryDelay {
        self.recovery_delay
    }

    /// The length of the encoding, in bytes, computed without encoding it.
    pub const fn encoded_len(&self) -> usize {
        8 + 8 + self.recovery_delay.encoded_len()
    }
}

impl Encode for AccountDelays {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.transfer_delay_seconds.encode_to(out);
        self.owner_delay_seconds.encode_to(out);
        self.recovery_delay.encode_to(out);
    }
}

impl Decode for AccountDelays {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let transfer_delay_seconds = reader.read_u64()?;
        let owner_delay_seconds = reader.read_u64()?;
        let recovery_delay = RecoveryDelay::decode_from(reader)?;
        Self::new(transfer_delay_seconds, owner_delay_seconds, recovery_delay).map_err(|error| {
            DecodeError::Invalid {
                type_name: "AccountDelays",
                reason: error.reason(),
            }
        })
    }
}

#[cfg(test)]
#[path = "account_delays_test.rs"]
mod account_delays_test;
