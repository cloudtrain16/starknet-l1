//! The reply to `GetProvenRanges` (design §8.5): the ranges of the proven chain from where the
//! asker's end, up to the replier's next checkpoint or its latest chain proof, with the records
//! of their transactions, and that proof.

use core::fmt;

use ledger_core::{Decode, DecodeError, Encode, Reader, encode_len};

use crate::authorization_proof::{CHECKPOINT_ENTRIES, ProofBytes};
use crate::authorization_record::AuthorizationRecord;
use crate::hash::BlockHash;

/// Most ranges in one reply. A range holds at least one entry, so the entries of an interval
/// allow as many ranges as entries; the ranges have a lower cap of their own. Provisional
/// (design §8.11).
pub const MAX_PROVEN_RANGES_PER_REPLY: usize = 8_192;

/// Most records in one reply, over all its ranges: one per transaction, and a transaction may
/// add no entry (one the proof does not cover, an execute), so the records need a cap of their
/// own, here twice the entries of an interval. Provisional (design §8.11).
pub const MAX_RECORDS_PER_REPLY: usize = 2 * CHECKPOINT_ENTRIES as usize;

/// One range as a reply lists it: where it ends, and the record of each transaction of its
/// blocks, in chain order and block order. It starts after the range listed before it, and the
/// first after the block the request named. The asker holds the blocks' transaction lists, so
/// it knows which record is which transaction's, and that there is one for each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedRange {
    /// The range's last block.
    pub last: BlockHash,
    /// One record per transaction of the range's blocks.
    pub records: Vec<AuthorizationRecord>,
}

/// Why ranges and a proof do not make a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListingError {
    /// No range: a proof covers at least one.
    NoRanges,
    /// More ranges than [`MAX_PROVEN_RANGES_PER_REPLY`].
    TooManyRanges { num_ranges: usize },
    /// More records than [`MAX_RECORDS_PER_REPLY`], over all the ranges.
    TooManyRecords { num_records: usize },
}

impl fmt::Display for ListingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRanges => write!(formatter, "a listing holds at least one range"),
            Self::TooManyRanges { num_ranges } => write!(
                formatter,
                "{num_ranges} ranges, over the {MAX_PROVEN_RANGES_PER_REPLY} of a reply"
            ),
            Self::TooManyRecords { num_records } => write!(
                formatter,
                "{num_records} records, over the {MAX_RECORDS_PER_REPLY} of a reply"
            ),
        }
    }
}

impl std::error::Error for ListingError {}

/// The ranges a reply lists, with the chain proof that ends at the last of them: at least one
/// range, within the caps of a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeListing {
    ranges: Vec<ListedRange>,
    format: u8,
    proof: ProofBytes,
}

impl RangeListing {
    /// A listing of `ranges`, in chain order, with the chain proof `proof` of format `format`
    /// that ends at the last of them.
    ///
    /// # Errors
    ///
    /// [`ListingError`] for no range, or more ranges or records than a reply holds.
    pub fn new(
        ranges: Vec<ListedRange>,
        format: u8,
        proof: ProofBytes,
    ) -> Result<Self, ListingError> {
        if ranges.is_empty() {
            return Err(ListingError::NoRanges);
        }
        if ranges.len() > MAX_PROVEN_RANGES_PER_REPLY {
            return Err(ListingError::TooManyRanges {
                num_ranges: ranges.len(),
            });
        }
        let num_records: usize = ranges.iter().map(|range| range.records.len()).sum();
        if num_records > MAX_RECORDS_PER_REPLY {
            return Err(ListingError::TooManyRecords { num_records });
        }
        Ok(Self {
            ranges,
            format,
            proof,
        })
    }

    /// The ranges, in chain order; never empty.
    pub fn ranges(&self) -> &[ListedRange] {
        &self.ranges
    }

    /// The format tag of the proof (design §8.1).
    pub const fn format(&self) -> u8 {
        self.format
    }

    /// The chain proof that ends at the last range.
    pub const fn proof(&self) -> &ProofBytes {
        &self.proof
    }
}

/// The reply to `GetProvenRanges(after)`.
///
/// Encoded as a `u32` count of ranges, and for a count above zero: each range as its last
/// block's hash and its `u32`-counted records, then the proof's format byte and its bytes with
/// their length. Decoding enforces [`MAX_PROVEN_RANGES_PER_REPLY`], [`MAX_RECORDS_PER_REPLY`]
/// over all the ranges, and what [`ProofBytes`] asks: at least one byte, at most its cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvenRangesReply {
    /// The replier lists nothing after the block asked from: it holds no range that starts
    /// there on its current chain, or cannot serve what follows within a reply.
    Nothing,
    /// The ranges from the block asked from to the replier's next checkpoint, or to its latest
    /// chain proof if no checkpoint lies ahead, and that proof.
    Ranges(RangeListing),
}

impl Encode for ProvenRangesReply {
    fn encode_to(&self, out: &mut Vec<u8>) {
        let Self::Ranges(listing) = self else {
            encode_len(0, out);
            return;
        };
        encode_len(listing.ranges.len(), out);
        for range in &listing.ranges {
            range.last.encode_to(out);
            encode_len(range.records.len(), out);
            for record in &range.records {
                record.encode_to(out);
            }
        }
        out.push(listing.format);
        listing.proof.encode_to(out);
    }
}

impl Decode for ProvenRangesReply {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let num_ranges = reader.read_len("ProvenRanges.ranges", MAX_PROVEN_RANGES_PER_REPLY)?;
        if num_ranges == 0 {
            return Ok(Self::Nothing);
        }
        // No allocation is larger than the bytes left can fill: a count is a peer's claim
        // until the items it counts are read. A range is at least 36 bytes, a record 1.
        let mut ranges = Vec::with_capacity(num_ranges.min(reader.remaining_len() / 36));
        let mut records_left = MAX_RECORDS_PER_REPLY;
        for _ in 0..num_ranges {
            let last = BlockHash::decode_from(reader)?;
            let num_records = reader.read_len("ProvenRanges.records", records_left)?;
            records_left -= num_records;
            let mut records = Vec::with_capacity(num_records.min(reader.remaining_len()));
            for _ in 0..num_records {
                records.push(AuthorizationRecord::decode_from(reader)?);
            }
            ranges.push(ListedRange { last, records });
        }
        let format = reader.read_u8()?;
        let proof = ProofBytes::decode_named(reader, "ProvenRanges.proof")?;
        Ok(Self::Ranges(RangeListing {
            ranges,
            format,
            proof,
        }))
    }
}

#[cfg(test)]
#[path = "proven_ranges_reply_test.rs"]
mod proven_ranges_reply_test;
