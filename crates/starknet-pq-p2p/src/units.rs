//! Protocol units: heights, work, targets, and the identifiers of networks, versions and peers.

use core::fmt;
use core::ops::{Add, Sub};

use crate::hash::Digest;
use ledger_core::{Decode, DecodeError, Encode, Reader};

/// A block height: genesis is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Height(pub u64);

impl Height {
    pub const GENESIS: Self = Self(0);

    /// `self + count`, saturating.
    pub const fn plus(self, count: u64) -> Self {
        Self(self.0.saturating_add(count))
    }

    /// `self - count`, or `None` below genesis.
    pub const fn minus(self, count: u64) -> Option<Self> {
        match self.0.checked_sub(count) {
            Some(height) => Some(Self(height)),
            None => None,
        }
    }
}

impl Add<u64> for Height {
    type Output = Self;

    fn add(self, count: u64) -> Self {
        self.plus(count)
    }
}

impl Sub<Height> for Height {
    type Output = u64;

    /// Blocks from `other` up to `self`; saturates at 0 when `other` is above `self`.
    fn sub(self, other: Height) -> u64 {
        self.0.saturating_sub(other.0)
    }
}

impl fmt::Display for Height {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Encode for Height {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for Height {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u64().map(Self)
    }
}

/// Accumulated proof of work: the expected number of hash attempts a chain represents, summed
/// over its blocks from each block's target (design §2.0). Saturating, never wrapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Work(pub u128);

impl Work {
    pub const ZERO: Self = Self(0);

    pub const fn plus(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }
}

impl Encode for Work {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for Work {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u128().map(Self)
    }
}

/// A proof-of-work target: a seal's PoW digest ([`crate::seal::Seal::pow_digest`]) meets it
/// when the digest's first 16 bytes, as a big-endian integer, are at most the target. Larger
/// targets are easier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target(pub u128);

impl Target {
    /// Every hash meets it.
    pub const EASIEST: Self = Self(u128::MAX);

    /// Whether `pow_digest` meets this target.
    pub fn is_met_by(self, pow_digest: &Digest) -> bool {
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&pow_digest.as_bytes()[..16]);
        u128::from_be_bytes(prefix) <= self.0
    }

    /// Expected hash attempts to meet this target: `2^128 / (target + 1)`, computed as
    /// Bitcoin does (`(!target / (target + 1)) + 1`) so it never overflows.
    pub const fn work(self) -> Work {
        if self.0 == u128::MAX {
            return Work(1);
        }
        Work(((u128::MAX - self.0) / (self.0 + 1)).saturating_add(1))
    }
}

impl Encode for Target {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for Target {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u128().map(Self)
    }
}

/// Which StarknetPQ network a node belongs to (the same value as in its discovery record).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetworkId(pub u64);

impl Encode for NetworkId {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for NetworkId {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u64().map(Self)
    }
}

/// A version of the peer protocol. Two peers speak the highest version both support.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// Block candidates sent to miner peers, which answer with seals; a `Handshake` says
    /// whether its sender is a miner. Version 2 had the seal beside the header and no miner
    /// peers; version 1 had the proof of work in the header, as a nonce.
    pub const V3: Self = Self(3);
    /// `GetBodies` and `Bodies` (design §8.8): a node asks a peer for bodies alone only where
    /// the two agreed on this version or a later one, since an earlier peer cannot decode
    /// the request.
    pub const V4: Self = Self(4);
    /// `GetProvenRanges` and `ProvenRanges` (design §8.4): a node asks a peer for its ranges
    /// and their one chain proof only where the two agreed on this version or a later one.
    pub const V5: Self = Self(5);
    /// `GetChainProof` and `ChainProof` (design §8.4 step 8): a node asks a peer for its chain
    /// proof alone only where the two agreed on this version or a later one.
    pub const V6: Self = Self(6);
}

impl Encode for ProtocolVersion {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for ProtocolVersion {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u16().map(Self)
    }
}

/// A connected peer, as the transport layer numbers it. Never reused within one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub u64);

impl fmt::Display for PeerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "peer#{}", self.0)
    }
}

#[cfg(test)]
#[path = "units_test.rs"]
mod tests;
