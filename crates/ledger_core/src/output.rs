//! Transaction and batch outputs and their hashes.

use core::fmt;
use core::ops::{Deref, DerefMut};

use crate::LedgerHasher;
use crate::encoding::{BoundedBytes, BoundedVec, Decode, DecodeError, Encode, Reader};
use crate::hash::{Digest, DomainTag, LedgerHash};

/// The cap on server-side actions in one part (fee or main) of a transaction: an action list
/// holds 0 to 64 actions, and longer lists are rejected when built or decoded.
pub const MAX_ACTIONS_PER_PART: usize = 64;
/// Longest WriteOnce value, in bytes. Room for a multisig account definition holding several
/// ML-DSA public keys (1,312 to 2,592 bytes each). Placeholder until the definition format exists.
pub const MAX_CELL_VALUE_BYTES: usize = 16_384;
/// Longest AppendToVec entry, in bytes: an ML-KEM-768 ciphertext (1,088 bytes) plus the masked
/// payload. Placeholder.
pub const MAX_CHANNEL_ENTRY_BYTES: usize = 2_048;
/// Longest encoded [`TxOutput`], in bytes. Binding on the wire: decoding rejects a [`TxBody`]
/// longer than [`MAX_TX_BODY_BYTES`]. Values built in memory are not checked here, and the
/// per-field caps alone allow far larger outputs, so code that accepts outputs it did not
/// decode must check their encoded size itself.
pub const MAX_TX_OUTPUT_BYTES: usize = 65_536;
/// Longest encoded [`TxBody`], in bytes: the output cap minus the aggregator address.
pub const MAX_TX_BODY_BYTES: usize = MAX_TX_OUTPUT_BYTES - crate::hash::DIGEST_LEN;
/// The cap on transactions in one batch: a batch output holds 1 to 4,096 bodies, and other
/// counts are rejected when built or decoded.
pub const MAX_BATCH_TXS: usize = 4_096;
/// Bytes of a batch output's encoding before its transaction bodies: the aggregator, the fee note
/// and the 4-byte transaction count. The rest of the encoding is the bodies, back to back.
pub const BATCH_OUTPUT_HEADER_BYTES: usize = crate::hash::DIGEST_LEN * 3 + 4;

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
    /// An account address: the hash of its public viewing key.
    Address
);
digest_newtype!(
    /// The root of the ledger state after some block.
    StateRoot
);
digest_newtype!(
    /// The key of one storage cell.
    CellId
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
    /// Identity of the program a proof is for: the circuit hash of the transaction or batch
    /// program.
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

/// The value a WriteOnce writes: 1 to [`MAX_CELL_VALUE_BYTES`] bytes. Never empty, so a written
/// cell can always be told apart from an empty one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CellValue(BoundedBytes<MAX_CELL_VALUE_BYTES>);

/// Why bytes cannot be a [`CellValue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellValueError {
    /// A written value has at least one byte.
    Empty,
    /// `len` bytes, more than [`MAX_CELL_VALUE_BYTES`].
    OverCap { len: usize },
}

impl fmt::Display for CellValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "a cell value cannot be empty"),
            Self::OverCap { len } => write!(
                formatter,
                "a cell value of {len} bytes is above the cap {MAX_CELL_VALUE_BYTES}"
            ),
        }
    }
}

impl std::error::Error for CellValueError {}

impl CellValue {
    /// Wraps `bytes`, rejecting an empty value or more than [`MAX_CELL_VALUE_BYTES`] bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CellValueError> {
        if bytes.is_empty() {
            return Err(CellValueError::Empty);
        }
        let len = bytes.len();
        BoundedBytes::new(bytes)
            .map(Self)
            .map_err(|_| CellValueError::OverCap { len })
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Encode for CellValue {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.0.encode_to(out);
    }
}

impl Decode for CellValue {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let bytes = BoundedBytes::decode_named(reader, "CellValue")?;
        if bytes.is_empty() {
            return Err(DecodeError::Empty {
                type_name: "CellValue",
            });
        }
        Ok(Self(bytes))
    }
}

/// An entry appended to a recipient's channel list: 0 to [`MAX_CHANNEL_ENTRY_BYTES`] bytes. Unlike
/// a [`CellValue`], an entry may be empty.
pub type ChannelEntry = BoundedBytes<MAX_CHANNEL_ENTRY_BYTES>;

/// A server-side action.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ServerAction {
    /// Write `value` to `cell`. Fails if the cell is non-empty.
    WriteOnce { cell: CellId, value: CellValue },
    /// Append `entry` to the channel list of `list`. Never fails.
    AppendToVec { list: Address, entry: ChannelEntry },
}

impl ServerAction {
    const WRITE_ONCE_TAG: u8 = 0;
    const APPEND_TO_VEC_TAG: u8 = 1;
}

impl Encode for ServerAction {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::WriteOnce { cell, value } => {
                out.push(Self::WRITE_ONCE_TAG);
                cell.encode_to(out);
                value.encode_to(out);
            }
            Self::AppendToVec { list, entry } => {
                out.push(Self::APPEND_TO_VEC_TAG);
                list.encode_to(out);
                entry.encode_to(out);
            }
        }
    }
}

impl Decode for ServerAction {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.read_u8()? {
            Self::WRITE_ONCE_TAG => Ok(Self::WriteOnce {
                cell: CellId::decode_from(reader)?,
                value: CellValue::decode_from(reader)?,
            }),
            Self::APPEND_TO_VEC_TAG => Ok(Self::AppendToVec {
                list: Address::decode_from(reader)?,
                entry: ChannelEntry::decode_named(reader, "ChannelEntry")?,
            }),
            tag => Err(DecodeError::UnknownTag {
                type_name: "ServerAction",
                tag,
            }),
        }
    }
}

/// The actions of one transaction part, at most [`MAX_ACTIONS_PER_PART`].
pub type ActionList = BoundedVec<ServerAction, MAX_ACTIONS_PER_PART>;

/// A transaction's output without the aggregator address, as it appears in a batch output (o_j).
/// `Tx` abbreviates "transaction".
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxBody {
    /// Root of the state the proof was generated against.
    pub anchor: StateRoot,
    /// Aggregator fee.
    pub fee_agg: Amount,
    /// Congestion fee.
    pub fee_cong: Amount,
    /// Actions of the fee part, executed first.
    pub actions_fee: ActionList,
    /// Actions of the main part, executed atomically after the fee part.
    pub actions_main: ActionList,
}

impl TxHash {
    /// The tx_hash of the output whose canonical encoding is `encoded_output`: H_tx over exactly
    /// those bytes. For a caller that already holds the encoding; [`TxOutput::tx_hash`] gives the
    /// same hash from the output itself.
    pub fn of_encoded_output(encoded_output: &[u8]) -> Self {
        Self(LedgerHasher::hash(TX_HASH_TAG, encoded_output))
    }
}

impl TxBody {
    /// The hash of the transaction with this body, bound to `aggregator`:
    /// tx_hash = H_tx(aggregator, o_j). Nodes compute this from a batch output.
    pub fn tx_hash_under(&self, aggregator: &Address) -> TxHash {
        let mut encoded_output = Vec::new();
        aggregator.encode_to(&mut encoded_output);
        self.encode_to(&mut encoded_output);
        TxHash::of_encoded_output(&encoded_output)
    }
}

impl Encode for TxBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.anchor.encode_to(out);
        self.fee_agg.encode_to(out);
        self.fee_cong.encode_to(out);
        self.actions_fee.encode_to(out);
        self.actions_main.encode_to(out);
    }
}

impl Decode for TxBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.decode_within("TxBody", MAX_TX_BODY_BYTES, |window| {
            Ok(Self {
                anchor: StateRoot::decode_from(window)?,
                fee_agg: Amount::decode_from(window)?,
                fee_cong: Amount::decode_from(window)?,
                actions_fee: ActionList::decode_named(window, "TxBody.actions_fee")?,
                actions_main: ActionList::decode_named(window, "TxBody.actions_main")?,
            })
        })
    }
}

/// The public output of a transaction proof. Its encoding is
/// `encode(aggregator) || encode(body)`, so a node can rebuild it from a batch output.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxOutput {
    /// The aggregator the transaction is bound to.
    pub aggregator: Address,
    /// Everything else.
    pub body: TxBody,
}

impl TxOutput {
    /// tx_hash = H_tx(output). The proof is not part of it.
    pub fn tx_hash(&self) -> TxHash {
        self.body.tx_hash_under(&self.aggregator)
    }
}

impl Encode for TxOutput {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.aggregator.encode_to(out);
        self.body.encode_to(out);
    }
}

impl Decode for TxOutput {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            aggregator: Address::decode_from(reader)?,
            body: TxBody::decode_from(reader)?,
        })
    }
}

/// An open note's name: its cell and the commitment to its owner. Opaque here; how names are
/// derived is still an open question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpenNoteName {
    pub cell: CellId,
    pub owner_commitment: Digest,
}

impl Encode for OpenNoteName {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.cell.encode_to(out);
        self.owner_commitment.encode_to(out);
    }
}

impl Decode for OpenNoteName {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            cell: CellId::decode_from(reader)?,
            owner_commitment: Digest::decode_from(reader)?,
        })
    }
}

/// The public output of a batch proof: 1 to [`MAX_BATCH_TXS`] transaction bodies, in execution
/// order.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BatchOutput {
    aggregator: Address,
    note_fee: OpenNoteName,
    txs: BoundedVec<TxBody, MAX_BATCH_TXS>,
}

/// Why a [`BatchOutput`] cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchOutputError {
    /// A batch has at least one transaction.
    Empty,
    /// More than [`MAX_BATCH_TXS`] transactions.
    OverCap { num_txs: usize },
    /// The body at `index` encodes to `num_bytes`, more than [`MAX_TX_BODY_BYTES`]: no decoder
    /// accepts it, so no node could recompute a hash over it.
    BodyTooLong { index: usize, num_bytes: usize },
}

impl fmt::Display for BatchOutputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "a batch needs at least one transaction"),
            Self::OverCap { num_txs } => write!(
                formatter,
                "a batch of {num_txs} transactions is above the cap {MAX_BATCH_TXS}"
            ),
            Self::BodyTooLong { index, num_bytes } => write!(
                formatter,
                "transaction {index} encodes to {num_bytes} bytes, above the body cap \
                 {MAX_TX_BODY_BYTES}"
            ),
        }
    }
}

impl std::error::Error for BatchOutputError {}

impl BatchOutput {
    /// Builds a batch output, rejecting zero or more than [`MAX_BATCH_TXS`] transactions, and any
    /// body that encodes to more than [`MAX_TX_BODY_BYTES`]. Every batch it builds therefore
    /// encodes to bytes a decoder accepts, so its batch and transaction hashes can be recomputed
    /// from the wire.
    pub fn new(
        aggregator: Address,
        note_fee: OpenNoteName,
        txs: Vec<TxBody>,
    ) -> Result<Self, BatchOutputError> {
        if txs.is_empty() {
            return Err(BatchOutputError::Empty);
        }
        let num_txs = txs.len();
        let txs = BoundedVec::new(txs).map_err(|_| BatchOutputError::OverCap { num_txs })?;
        // After the count check, so at most MAX_BATCH_TXS bodies are encoded.
        for (index, body) in txs.as_slice().iter().enumerate() {
            let num_bytes = body.encode().len();
            if num_bytes > MAX_TX_BODY_BYTES {
                return Err(BatchOutputError::BodyTooLong { index, num_bytes });
            }
        }
        Ok(Self {
            aggregator,
            note_fee,
            txs,
        })
    }

    /// The aggregator every transaction in the batch is bound to.
    pub fn aggregator(&self) -> &Address {
        &self.aggregator
    }

    /// The open note that receives the batch's aggregator fees.
    pub fn note_fee(&self) -> &OpenNoteName {
        &self.note_fee
    }

    /// The transaction bodies, in execution order. Never empty.
    pub fn txs(&self) -> &[TxBody] {
        self.txs.as_slice()
    }

    /// The length of this output's canonical encoding, if it is at most `max_bytes`; `None` if it
    /// is longer. It encodes one body at a time and stops once the total passes `max_bytes`: at
    /// most one body (up to [`MAX_TX_BODY_BYTES`]) is held at once, and at most `max_bytes` plus
    /// one body is encoded in all, however long the output is.
    pub fn encoded_len_within(&self, max_bytes: usize) -> Option<usize> {
        let mut num_bytes = BATCH_OUTPUT_HEADER_BYTES;
        let mut body_bytes = Vec::new();
        for body in self.txs() {
            if num_bytes > max_bytes {
                return None;
            }
            body_bytes.clear();
            body.encode_to(&mut body_bytes);
            num_bytes += body_bytes.len();
        }
        (num_bytes <= max_bytes).then_some(num_bytes)
    }

    /// tx_hash_j = H_tx(aggregator, o_j) for every transaction, in order.
    pub fn tx_hashes(&self) -> Vec<TxHash> {
        self.txs()
            .iter()
            .map(|body| body.tx_hash_under(&self.aggregator))
            .collect()
    }

    /// batch_hash = H_batch(aggregator, note_fee, [o_1, …, o_n]): one flat hash over the canonical
    /// encoding.
    pub fn batch_hash(&self) -> BatchHash {
        BatchHash(LedgerHasher::hash(BATCH_HASH_TAG, &self.encode()))
    }
}

impl Encode for BatchOutput {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.aggregator.encode_to(out);
        self.note_fee.encode_to(out);
        self.txs.encode_to(out);
    }
}

impl Decode for BatchOutput {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let aggregator = Address::decode_from(reader)?;
        let note_fee = OpenNoteName::decode_from(reader)?;
        let txs = BoundedVec::decode_named(reader, "BatchOutput.txs")?;
        if txs.is_empty() {
            return Err(DecodeError::Empty {
                type_name: "BatchOutput.txs",
            });
        }
        Ok(Self {
            aggregator,
            note_fee,
            txs,
        })
    }
}

#[cfg(test)]
#[path = "output_test.rs"]
mod output_test;
