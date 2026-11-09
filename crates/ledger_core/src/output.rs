//! Transaction bodies, batch outputs and their hashes.
//!
//! A transaction body is what reaches the chain (Definition 1); its authorization never does. A
//! batch output is the public output of a batch proof (Definition 3): the aggregator, the anchor,
//! and the bodies, each without the aggregator address, which the batch names once.

use core::fmt;
use core::ops::{Deref, DerefMut};

use crate::LedgerHasher;
use crate::encoding::{BoundedBytes, BoundedVec, Decode, DecodeError, Encode, Reader, encode_len};
use crate::hash::{DIGEST_LEN, Digest, DomainTag, LedgerHash};

/// Most transfers in one transaction, `max_recipients` (Definition 1): a body holds 0 to 16, and
/// longer lists are rejected when built or decoded. Placeholder: the value is open (Section 8).
pub const MAX_RECIPIENTS: usize = 16;
/// Longest account definition, in bytes. Room for a multisig definition holding several ML-DSA
/// public keys (1,312 to 2,592 bytes each). Placeholder: the definition language and its bound
/// are open (Section 8).
pub const MAX_DEFINITION_BYTES: usize = 16_384;
/// Bytes of an encoded [`Amount`].
pub const AMOUNT_BYTES: usize = 16;
/// Bytes of an encoded [`Nonce`].
pub const NONCE_BYTES: usize = 8;
/// Bytes of an encoded [`Transfer`]: the recipient, then the amount.
pub const TRANSFER_BYTES: usize = DIGEST_LEN + AMOUNT_BYTES;
/// Bytes of an encoded [`TxBody`] with no transfers and no definition: the sender, the nonce, the
/// aggregator, the two amounts, and the two 4-byte length prefixes.
pub const MIN_TX_BODY_BYTES: usize =
    DIGEST_LEN + NONCE_BYTES + DIGEST_LEN + 2 * AMOUNT_BYTES + 4 + 4;
/// Longest encoded [`TxBody`]: [`MAX_RECIPIENTS`] transfers and a definition of
/// [`MAX_DEFINITION_BYTES`]. Every field is capped, so no body encodes longer, whether built or
/// decoded.
pub const MAX_TX_BODY_BYTES: usize =
    MIN_TX_BODY_BYTES + MAX_RECIPIENTS * TRANSFER_BYTES + MAX_DEFINITION_BYTES;
/// Longest body as a batch output encodes it, without the aggregator address.
pub const MAX_BATCH_ENTRY_BYTES: usize = MAX_TX_BODY_BYTES - DIGEST_LEN;
/// The cap on transactions in one batch: a batch output holds 1 to 4,096 bodies, and other
/// counts are rejected when built or decoded.
pub const MAX_BATCH_TXS: usize = 4_096;
/// Bytes of a batch output's encoding before its transaction bodies: the aggregator, the anchor
/// and the 4-byte transaction count. The rest of the encoding is the bodies, back to back.
pub const BATCH_OUTPUT_HEADER_BYTES: usize = DIGEST_LEN * 2 + 4;

/// Domain tag of the transaction hash.
pub const TX_HASH_TAG: DomainTag = DomainTag::new("SNPQ/TX/v0");
/// Domain tag of the batch hash.
pub const BATCH_HASH_TAG: DomainTag = DomainTag::new("SNPQ/BATCH/v0");

macro_rules! digest_newtype {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub Digest);

        impl Deref for $name {
            type Target = Digest;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl Encode for $name {
            fn encode_to(&self, out: &mut Vec<u8>) {
                self.0.encode_to(out);
            }
        }

        impl Decode for $name {
            fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
                Digest::decode_from(reader).map(Self)
            }
        }
    };
}

digest_newtype!(
    /// An account address. Under the default definition it is the hash of the account's public
    /// key (see the `authorization` module).
    Address
);
digest_newtype!(
    /// The root of the ledger state after some block.
    StateRoot
);
digest_newtype!(
    /// A transaction hash. In type names here, `Tx` abbreviates "transaction".
    TxHash
);
digest_newtype!(
    /// A batch hash.
    BatchHash
);
digest_newtype!(
    /// Identity of the program a batch proof is for.
    ProgramId
);

/// An amount of STRK in base units.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Amount(pub u128);

impl Deref for Amount {
    type Target = u128;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Amount {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Display for Amount {
    /// The amount in base units, as a plain integer.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Encode for Amount {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl Decode for Amount {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u128().map(Self)
    }
}

/// An account's sequence number (Section 2.2). It starts at zero and advances by one with every
/// transaction of the account that executes; a transaction carries the nonce it expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Nonce(pub u64);

impl Deref for Nonce {
    type Target = u64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for Nonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Encode for Nonce {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl Decode for Nonce {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u64().map(Self)
    }
}

/// One transfer of a transaction: `amount` to `recipient`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Transfer {
    pub recipient: Address,
    pub amount: Amount,
}

impl Encode for Transfer {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.recipient.encode_to(out);
        self.amount.encode_to(out);
    }
}

impl Decode for Transfer {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            recipient: Address::decode_from(reader)?,
            amount: Amount::decode_from(reader)?,
        })
    }
}

/// The transfers of one transaction, at most [`MAX_RECIPIENTS`].
pub type Transfers = BoundedVec<Transfer, MAX_RECIPIENTS>;

/// An account definition: an authorization program with its parameters (Section 2.1), 1 to
/// [`MAX_DEFINITION_BYTES`] bytes. Opaque here, since the definition language is open (Section 8).
/// Never empty, so a body's empty definition field always means "no change".
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Definition(BoundedBytes<MAX_DEFINITION_BYTES>);

/// Why bytes cannot be a [`Definition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefinitionError {
    /// A definition has at least one byte.
    Empty,
    /// `len` bytes, more than [`MAX_DEFINITION_BYTES`].
    OverCap { len: usize },
}

impl fmt::Display for DefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "a definition cannot be empty"),
            Self::OverCap { len } => write!(
                formatter,
                "a definition of {len} bytes is above the cap {MAX_DEFINITION_BYTES}"
            ),
        }
    }
}

impl std::error::Error for DefinitionError {}

impl Definition {
    /// Wraps `bytes`, rejecting an empty definition or more than [`MAX_DEFINITION_BYTES`] bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DefinitionError> {
        if bytes.is_empty() {
            return Err(DefinitionError::Empty);
        }
        let len = bytes.len();
        BoundedBytes::new(bytes)
            .map(Self)
            .map_err(|_| DefinitionError::OverCap { len })
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Number of bytes; at least 1.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false: a definition has at least one byte.
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Encodes an optional definition as one length-prefixed byte string, empty for `None`. A
/// [`Definition`] is never empty, so every value has exactly one encoding.
fn encode_definition(definition: Option<&Definition>, out: &mut Vec<u8>) {
    match definition {
        Some(definition) => definition.0.encode_to(out),
        None => encode_len(0, out),
    }
}

/// Reads an optional definition: an empty byte string is `None`.
fn decode_definition(reader: &mut Reader<'_>) -> Result<Option<Definition>, DecodeError> {
    let bytes = BoundedBytes::decode_named(reader, "TxBody.definition")?;
    Ok((!bytes.is_empty()).then_some(Definition(bytes)))
}

/// A transaction body (Definition 1): what reaches the chain. Its authorization does not, so it is
/// not part of the body or of its hash.
///
/// Encoded as its fields in declaration order, which is the order of Definition 1: the sender,
/// the nonce, the aggregator, the aggregator fee, the price, the transfers (a `u32` count, then
/// each recipient and amount), and the definition (a `u32` length, then its bytes; length 0 for
/// no definition). A batch output encodes the same fields without the aggregator.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxBody {
    /// The account that pays, and whose nonce the transaction uses.
    pub sender: Address,
    /// The sender's nonce this transaction expects.
    pub nonce: Nonce,
    /// The aggregator the transaction is bound to (Section 2.6).
    pub aggregator: Address,
    /// The aggregator fee, credited to the aggregator's account if the transaction executes.
    pub fee_agg: Amount,
    /// The most the transaction pays per unit of gas for block space; a block includes it only if
    /// its base price is at most this (Section 4.5).
    pub price: Amount,
    /// The transfers, in order.
    pub transfers: Transfers,
    /// A new definition for the sender's account, or `None` to keep the current one.
    pub definition: Option<Definition>,
}

impl TxBody {
    /// tx_hash = H_tx(sender, nonce, aggregator, fee_agg, price, transfers, definition): the
    /// ledger hash under [`TX_HASH_TAG`] of the body's canonical encoding (Definition 2).
    pub fn tx_hash(&self) -> TxHash {
        TxHash(LedgerHasher::hash(TX_HASH_TAG, &self.encode()))
    }

    /// The length of the body's canonical encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        MIN_TX_BODY_BYTES
            + self.transfers.len() * TRANSFER_BYTES
            + self.definition.as_ref().map_or(0, Definition::len)
    }

    /// The length of the body as a batch output encodes it: without the aggregator.
    pub fn encoded_len_in_batch(&self) -> usize {
        self.encoded_len() - DIGEST_LEN
    }

    /// The sum of the transfer amounts, or `None` if it overflows a `u128`.
    pub fn total_transferred(&self) -> Option<Amount> {
        self.transfers
            .as_slice()
            .iter()
            .try_fold(0u128, |total, transfer| total.checked_add(*transfer.amount))
            .map(Amount)
    }

    /// Appends the body as a batch output encodes it: every field but the aggregator.
    fn encode_in_batch_to(&self, out: &mut Vec<u8>) {
        self.sender.encode_to(out);
        self.nonce.encode_to(out);
        self.encode_after_aggregator_to(out);
    }

    /// Appends the fields after the aggregator.
    fn encode_after_aggregator_to(&self, out: &mut Vec<u8>) {
        self.fee_agg.encode_to(out);
        self.price.encode_to(out);
        self.transfers.encode_to(out);
        encode_definition(self.definition.as_ref(), out);
    }

    /// Reads a body as a batch output encodes it, putting `aggregator` back in its place.
    fn decode_in_batch(reader: &mut Reader<'_>, aggregator: Address) -> Result<Self, DecodeError> {
        let sender = Address::decode_from(reader)?;
        let nonce = Nonce::decode_from(reader)?;
        Self::decode_after_aggregator(reader, sender, nonce, aggregator)
    }

    fn decode_after_aggregator(
        reader: &mut Reader<'_>,
        sender: Address,
        nonce: Nonce,
        aggregator: Address,
    ) -> Result<Self, DecodeError> {
        Ok(Self {
            sender,
            nonce,
            aggregator,
            fee_agg: Amount::decode_from(reader)?,
            price: Amount::decode_from(reader)?,
            transfers: Transfers::decode_named(reader, "TxBody.transfers")?,
            definition: decode_definition(reader)?,
        })
    }
}

impl Encode for TxBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.sender.encode_to(out);
        self.nonce.encode_to(out);
        self.aggregator.encode_to(out);
        self.encode_after_aggregator_to(out);
    }
}

impl Decode for TxBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let sender = Address::decode_from(reader)?;
        let nonce = Nonce::decode_from(reader)?;
        let aggregator = Address::decode_from(reader)?;
        Self::decode_after_aggregator(reader, sender, nonce, aggregator)
    }
}

/// The public output of a batch proof (Definition 3): the aggregator, the anchor, and 1 to
/// [`MAX_BATCH_TXS`] transaction bodies in execution order, every one bound to the aggregator.
///
/// Encoded as the aggregator, the anchor, a `u32` count, then each body without its aggregator,
/// which a decoder puts back from the batch's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BatchOutput {
    aggregator: Address,
    anchor: StateRoot,
    txs: BoundedVec<TxBody, MAX_BATCH_TXS>,
}

/// Why a [`BatchOutput`] cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchOutputError {
    /// A batch has at least one transaction.
    Empty,
    /// More than [`MAX_BATCH_TXS`] transactions.
    OverCap { num_txs: usize },
    /// The body at `index` names aggregator `named`, not the batch's: a batch output encodes the
    /// aggregator once, so it cannot hold that body.
    ForeignAggregator { index: usize, named: Address },
}

impl fmt::Display for BatchOutputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "a batch needs at least one transaction"),
            Self::OverCap { num_txs } => write!(
                formatter,
                "a batch of {num_txs} transactions is above the cap {MAX_BATCH_TXS}"
            ),
            Self::ForeignAggregator { index, named } => write!(
                formatter,
                "transaction {index} is bound to aggregator {named}, not the batch's"
            ),
        }
    }
}

impl std::error::Error for BatchOutputError {}

impl BatchOutput {
    /// Builds a batch output, rejecting zero or more than [`MAX_BATCH_TXS`] transactions, and any
    /// body bound to an aggregator other than `aggregator`.
    pub fn new(
        aggregator: Address,
        anchor: StateRoot,
        txs: Vec<TxBody>,
    ) -> Result<Self, BatchOutputError> {
        if txs.is_empty() {
            return Err(BatchOutputError::Empty);
        }
        let num_txs = txs.len();
        let txs = BoundedVec::new(txs).map_err(|_| BatchOutputError::OverCap { num_txs })?;
        if let Some((index, body)) = txs
            .as_slice()
            .iter()
            .enumerate()
            .find(|(_, body)| body.aggregator != aggregator)
        {
            return Err(BatchOutputError::ForeignAggregator {
                index,
                named: body.aggregator,
            });
        }
        Ok(Self {
            aggregator,
            anchor,
            txs,
        })
    }

    /// The aggregator every transaction in the batch is bound to.
    pub fn aggregator(&self) -> &Address {
        &self.aggregator
    }

    /// The root of the state the batch was proven against.
    pub fn anchor(&self) -> &StateRoot {
        &self.anchor
    }

    /// The transaction bodies, in execution order. Never empty.
    pub fn txs(&self) -> &[TxBody] {
        self.txs.as_slice()
    }

    /// The length of this output's canonical encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        BATCH_OUTPUT_HEADER_BYTES
            + self
                .txs()
                .iter()
                .map(TxBody::encoded_len_in_batch)
                .sum::<usize>()
    }

    /// The hash of every transaction, in order. Each is the hash of the full body, aggregator
    /// included (Definition 2), as nodes compute it from the batch output.
    pub fn tx_hashes(&self) -> Vec<TxHash> {
        self.txs().iter().map(TxBody::tx_hash).collect()
    }

    /// batch_hash = H_batch(aggregator, anchor, [b_1, …, b_n]): one flat hash under
    /// [`BATCH_HASH_TAG`] over the canonical encoding (Definition 4).
    pub fn batch_hash(&self) -> BatchHash {
        BatchHash(LedgerHasher::hash(BATCH_HASH_TAG, &self.encode()))
    }
}

impl Encode for BatchOutput {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.aggregator.encode_to(out);
        self.anchor.encode_to(out);
        encode_len(self.txs.len(), out);
        for body in self.txs() {
            body.encode_in_batch_to(out);
        }
    }
}

impl Decode for BatchOutput {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let aggregator = Address::decode_from(reader)?;
        let anchor = StateRoot::decode_from(reader)?;
        let num_txs = reader.read_len("BatchOutput.txs", MAX_BATCH_TXS)?;
        if num_txs == 0 {
            return Err(DecodeError::Empty {
                type_name: "BatchOutput.txs",
            });
        }
        // Every body takes more than one byte, so the remaining input also bounds the count.
        let mut txs = Vec::with_capacity(num_txs.min(reader.remaining_len()));
        for _ in 0..num_txs {
            txs.push(TxBody::decode_in_batch(reader, aggregator)?);
        }
        Ok(Self {
            aggregator,
            anchor,
            txs: BoundedVec::new(txs).expect("the count was checked against MAX_BATCH_TXS"),
        })
    }
}

#[cfg(test)]
#[path = "output_test.rs"]
mod output_test;
