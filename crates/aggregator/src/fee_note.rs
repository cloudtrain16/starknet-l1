//! Fee-note naming.
//!
//! Every batch names the open note that will receive its aggregator fees. The name is part of
//! the batch output, so it is fixed before proving, and it must never be handed out twice: a
//! reused name burns that batch's fees. How real names are chosen is still an open question,
//! so the aggregator only sees this trait.

use core::fmt;
use core::ops::{Deref, DerefMut};

use ledger_core::{Address, CellId, Digest, DomainTag, LedgerHash, LedgerHasher, OpenNoteName};
use zeroize::Zeroizing;

/// The sequence number of a batch, assigned by the namer. Each namer hands them out in strictly
/// increasing order from wherever it starts (see [`FeeNoteNamer::next_name`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BatchSeq(pub u64);

impl fmt::Display for BatchSeq {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", **self)
    }
}

impl Deref for BatchSeq {
    type Target = u64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for BatchSeq {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// A fresh fee-note name for one batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedFeeNote {
    /// The sequence number this name was reserved under; the witness is re-derived from it.
    pub batch_seq: BatchSeq,
    /// The fee note's name, as it appears in the batch output.
    pub name: OpenNoteName,
}

/// Why no name could be produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamerError {
    /// The namer has no sequence number left after the last one it handed out. Numbers below
    /// the one it started from may never have been used.
    SequenceExhausted,
}

impl fmt::Display for NamerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SequenceExhausted => write!(formatter, "batch sequence numbers exhausted"),
        }
    }
}

impl std::error::Error for NamerError {}

/// Chooses fee-note names. Implementations must:
///
/// 1. never return the same name twice from one state, and make every name a function of state
///    that can be persisted, so a restart restored from that state continues without reuse;
/// 2. derive the opening witness again on demand, so no secret beyond that state is persisted;
/// 3. let the batch prover check that the name's owner commitment opens to the aggregator.
///
/// Restoring older state reissues the names given since; only the operator can prevent that.
/// How a different state behaves depends on the namer: [`SeededNamer`] with a different seed gives
/// fresh names but cannot re-derive the witnesses of names it did not give.
pub trait FeeNoteNamer {
    /// Secret opening data: proves the owner commitment opens to the aggregator. Must not
    /// derive `Debug` or `Clone`, and must be zeroized on drop.
    type Witness;

    /// The aggregator whose fee notes this namer names: every owner commitment opens to it.
    fn aggregator(&self) -> Address;

    /// The sequence number the next call to [`next_name`](Self::next_name) reserves, or `None`
    /// once the sequence is exhausted. Persist it, with the rest of the namer's state, before
    /// publishing a batch named with the previous number; a restarted namer must resume from it,
    /// including from `None`.
    fn next_seq(&self) -> Option<BatchSeq>;

    /// Reserves the next batch sequence number and its fee-note name. Successive calls return
    /// strictly increasing sequence numbers, starting from wherever the namer was started or
    /// restored, and [`NamerError::SequenceExhausted`] once none is left.
    fn next_name(&mut self) -> Result<NamedFeeNote, NamerError>;

    /// Re-derives the witness for the name given to `batch_seq`.
    fn witness(&self, batch_seq: BatchSeq) -> Self::Witness;

    /// Whether `witness` shows that `name`'s owner commitment opens to `aggregator`, one of the
    /// two statements a batch proof attests.
    fn verify_opening(aggregator: &Address, name: &OpenNoteName, witness: &Self::Witness) -> bool;
}

/// Domain tag of the seeded namer's fee-note salt.
pub const FEE_NOTE_SALT_TAG: DomainTag = DomainTag::new("SNPQ/FEE-NOTE-SALT/v0");

/// Domain tag of the seeded namer's fee-note owner commitment.
pub const FEE_NOTE_OWNER_TAG: DomainTag = DomainTag::new("SNPQ/FEE-NOTE-OWNER/v0");

/// Domain tag of the seeded namer's fee-note cell.
pub const FEE_NOTE_CELL_TAG: DomainTag = DomainTag::new("SNPQ/FEE-NOTE-CELL/v0");

/// The seeded namer's opening witness: a salt derived from the seed and the batch sequence.
pub struct FeeNoteWitness {
    salt: Zeroizing<[u8; 32]>,
}

impl FeeNoteWitness {
    /// The secret salt that opens the fee note's owner commitment. A batch prover needs it to open
    /// the note inside the batch circuit. The aggregator does not hand it out, but the current batch
    /// proof is not zero-knowledge and can reveal it.
    pub fn salt(&self) -> &[u8; 32] {
        &self.salt
    }
}

/// The placeholder namer, used by tests and the demo until the real derivation is settled. With
/// seed s and aggregator a, batch number q gets
///
/// - salt = H(`FEE_NOTE_SALT_TAG`, s || q)
/// - owner commitment = H(`FEE_NOTE_OWNER_TAG`, a || salt)
/// - cell = H(`FEE_NOTE_CELL_TAG`, a || q || salt)
///
/// where q is 8 bytes, little-endian. The batch number in the cell makes every name fresh. Its
/// state is the seed, the aggregator and the next sequence number; a restart needs all three.
///
/// The seed and salt are zeroized wherever this crate holds them, but not inside the ledger hash:
/// `blake2` 0.10 has no zeroize support, so each derivation leaves the hasher's copy of its input
/// on the stack. That is acceptable for this placeholder; a real namer needs a hash that clears its state.
pub struct SeededNamer {
    seed: Zeroizing<[u8; 32]>,
    aggregator: Address,
    next_seq: Option<u64>,
}

impl SeededNamer {
    /// A namer for `aggregator` whose first name has batch sequence number 0. Only for an
    /// aggregator that has never published a batch: names are a function of the seed and the
    /// sequence number, so starting at 0 again reissues the names already used.
    pub fn new(seed: [u8; 32], aggregator: Address) -> Self {
        Self::starting_at(seed, aggregator, Some(BatchSeq(0)))
    }

    /// A namer that resumes at `next_seq`: the next name it gives has that sequence number, and
    /// `None` restores an exhausted namer. After a restart, `seed` must be the previous namer's
    /// seed and `next_seq` its persisted [`FeeNoteNamer::next_seq`]. A different seed gives
    /// fresh names but cannot re-derive the witnesses of batches already named.
    pub fn starting_at(seed: [u8; 32], aggregator: Address, next_seq: Option<BatchSeq>) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            aggregator,
            next_seq: next_seq.map(|batch_seq| *batch_seq),
        }
    }

    fn salt(&self, batch_seq: BatchSeq) -> Zeroizing<[u8; 32]> {
        let mut preimage = Zeroizing::new(Vec::with_capacity(40));
        preimage.extend_from_slice(self.seed.as_slice());
        preimage.extend_from_slice(&batch_seq.to_le_bytes());
        Zeroizing::new(LedgerHasher::hash(FEE_NOTE_SALT_TAG, &preimage).0)
    }
}

/// The owner commitment: H(`FEE_NOTE_OWNER_TAG`, aggregator || salt).
fn owner_commitment(aggregator: &Address, salt: &[u8; 32]) -> Digest {
    // The preimage holds the salt, so it is zeroized like the salt itself.
    let mut preimage = Zeroizing::new(Vec::with_capacity(64));
    preimage.extend_from_slice(aggregator.0.as_bytes());
    preimage.extend_from_slice(salt);
    LedgerHasher::hash(FEE_NOTE_OWNER_TAG, &preimage)
}

/// The fee-note cell: H(`FEE_NOTE_CELL_TAG`, aggregator || q || salt).
fn note_cell(aggregator: &Address, batch_seq: BatchSeq, salt: &[u8; 32]) -> CellId {
    let mut preimage = Zeroizing::new(Vec::with_capacity(72));
    preimage.extend_from_slice(aggregator.0.as_bytes());
    preimage.extend_from_slice(&batch_seq.to_le_bytes());
    preimage.extend_from_slice(salt);
    CellId(LedgerHasher::hash(FEE_NOTE_CELL_TAG, &preimage))
}

impl fmt::Debug for SeededNamer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SeededNamer")
            .field("seed", &"<redacted>")
            .field("aggregator", &self.aggregator)
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl FeeNoteNamer for SeededNamer {
    type Witness = FeeNoteWitness;

    fn aggregator(&self) -> Address {
        self.aggregator
    }

    fn next_seq(&self) -> Option<BatchSeq> {
        self.next_seq.map(BatchSeq)
    }

    fn next_name(&mut self) -> Result<NamedFeeNote, NamerError> {
        let seq = self.next_seq.ok_or(NamerError::SequenceExhausted)?;
        self.next_seq = seq.checked_add(1);
        let batch_seq = BatchSeq(seq);
        let salt = self.salt(batch_seq);
        Ok(NamedFeeNote {
            batch_seq,
            name: OpenNoteName {
                cell: note_cell(&self.aggregator, batch_seq, &salt),
                owner_commitment: owner_commitment(&self.aggregator, &salt),
            },
        })
    }

    fn witness(&self, batch_seq: BatchSeq) -> FeeNoteWitness {
        FeeNoteWitness {
            salt: self.salt(batch_seq),
        }
    }

    fn verify_opening(aggregator: &Address, name: &OpenNoteName, witness: &FeeNoteWitness) -> bool {
        owner_commitment(aggregator, &witness.salt) == name.owner_commitment
    }
}

#[cfg(test)]
#[path = "fee_note_test.rs"]
mod fee_note_test;
