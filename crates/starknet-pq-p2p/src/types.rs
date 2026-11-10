//! Protocol values: heights, work, targets, batches and block headers.
//!
//! The batch output here is a placeholder for the ledger's own: it carries exactly the fields the
//! peer protocol reads (original design §5.1, the Gas, Price and Anchor rules), and is replaced by the
//! ledger's type once the two crates meet. Its hash uses the ledger's tag and preimage layout so
//! that batch hashes agree once the encodings do.

use core::fmt;
use core::ops::{Add, Sub};

use crate::encoding::{
    Decode, DecodeError, Encode, Reader, decode_bytes, decode_list, encode_bytes, encode_list,
};
use crate::hash::{BatchHash, BlockHash, Digest, DomainTag, ProofDigest, StateRoot, ledger_hash};

/// Domain tag of the batch hash (shared with the ledger).
pub const BATCH_HASH_TAG: DomainTag = DomainTag::new("SNPQ/BATCH/v0");
/// Domain tag of the block hash.
pub const BLOCK_HASH_TAG: DomainTag = DomainTag::new("SNPQ/BLOCK/v0");
/// Domain tag of the proof-bytes digest that keys invalid-proof verdicts.
pub const PROOF_DIGEST_TAG: DomainTag = DomainTag::new("SNPQ/PROOF-BYTES/v0");

/// The cap on transactions in one batch output.
pub const MAX_BATCH_TXS: usize = 4_096;
/// Longest `bodies` of a batch output, in bytes. A placeholder cap until the ledger's body
/// encoding fixes the real one.
pub const MAX_BODIES_BYTES: usize = 1 << 20;
/// Longest proof, in bytes.
pub const MAX_PROOF_BYTES: usize = 1 << 20;
/// Most batch hashes one block may list on the wire. A network's `max_batches_per_block` rule
/// (design §6.6) is at most this.
pub const MAX_BATCHES_PER_BLOCK_WIRE: usize = 1_024;
/// Longest encoded [`Batch`], in bytes: the output cap plus the proof cap.
pub const MAX_BATCH_BYTES: usize = BatchOutput::MAX_ENCODED_BYTES + 4 + MAX_PROOF_BYTES;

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

/// A proof-of-work target: a header's PoW hash meets it when the hash's first 16 bytes, as a
/// big-endian integer, are at most the target. Larger targets are easier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target(pub u128);

impl Target {
    /// Every hash meets it.
    pub const EASIEST: Self = Self(u128::MAX);

    /// Whether `pow_hash` meets this target.
    pub fn is_met_by(self, pow_hash: &Digest) -> bool {
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&pow_hash.as_bytes()[..16]);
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
    /// The first protocol version.
    pub const V1: Self = Self(1);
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

/// Whether a peer is on the batch network (design §2.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Receives batch announcements, and blocks right after their PoW check.
    BatchNode,
    /// Receives no batch announcements, and blocks only after the sender validated them.
    FullNode,
}

impl Role {
    const BATCH_NODE_TAG: u8 = 0;
    const FULL_NODE_TAG: u8 = 1;
}

impl Encode for Role {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(match self {
            Self::BatchNode => Self::BATCH_NODE_TAG,
            Self::FullNode => Self::FULL_NODE_TAG,
        });
    }
}

impl Decode for Role {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.read_u8()? {
            Self::BATCH_NODE_TAG => Ok(Self::BatchNode),
            Self::FULL_NODE_TAG => Ok(Self::FullNode),
            tag => Err(DecodeError::UnknownTag {
                type_name: "Role",
                tag,
            }),
        }
    }
}

/// What the executor reports about a block once it has executed it (design §5.3 E8): what a
/// header `L` blocks later commits to (original design §5.1, the Lag rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExecutionResult {
    /// The root of the state after the block.
    pub state_root: StateRoot,
    /// The gas used by the block's transactions that executed (original design §4.3).
    pub paid_gas: u64,
}

/// What the peer protocol reads of one transaction body in a batch output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionSummary {
    /// Gas the transaction consumes, computed from its body (original design §4.2); at least 1.
    pub gas: u64,
    /// The most the transaction pays per unit of gas; a block may include it only if
    /// `price >= base_price` (original design §2.5, the Price rule of §5.1).
    pub price: u64,
}

impl TransactionSummary {
    const ENCODED_BYTES: usize = 8 + 8;
}

impl Encode for TransactionSummary {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.gas.encode_to(out);
        self.price.encode_to(out);
    }
}

impl Decode for TransactionSummary {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let gas = reader.read_u64()?;
        if gas == 0 {
            return Err(DecodeError::Invalid {
                what: "TransactionSummary.gas",
            });
        }
        Ok(Self {
            gas,
            price: reader.read_u64()?,
        })
    }
}

/// Why a [`BatchOutput`] cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchOutputError {
    /// More than [`MAX_BATCH_TXS`] transactions.
    TooManyTransactions { count: usize },
    /// A transaction with zero gas.
    ZeroGas { index: usize },
    /// `bodies` longer than [`MAX_BODIES_BYTES`].
    BodiesTooLong { len: usize },
}

impl fmt::Display for BatchOutputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyTransactions { count } => {
                write!(
                    formatter,
                    "{count} transactions, at most {MAX_BATCH_TXS} allowed"
                )
            }
            Self::ZeroGas { index } => write!(formatter, "transaction {index} has zero gas"),
            Self::BodiesTooLong { len } => write!(
                formatter,
                "transaction bodies of {len} bytes, at most {MAX_BODIES_BYTES} allowed"
            ),
        }
    }
}

impl std::error::Error for BatchOutputError {}

/// The public output of a batch program (original design Definition 3): the aggregator, the anchor the
/// batch was proven against, and the transaction bodies, here as what the peer protocol reads
/// of each plus the bodies themselves. Hashed by [`BatchOutput::hash`]; the proof is not part of
/// it (original design Definition 4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BatchOutput {
    aggregator: Digest,
    anchor: StateRoot,
    transactions: Vec<TransactionSummary>,
    /// The transaction bodies `b_1..b_n` the executor applies and the batch proof's public
    /// input commits to. Opaque to the peer protocol, which only hashes and relays them. A
    /// placeholder for the ledger's body encoding: at most [`MAX_BODIES_BYTES`].
    bodies: Vec<u8>,
}

impl BatchOutput {
    /// Longest encoding, in bytes.
    pub const MAX_ENCODED_BYTES: usize =
        32 + 32 + 4 + MAX_BATCH_TXS * TransactionSummary::ENCODED_BYTES + 4 + MAX_BODIES_BYTES;

    /// Builds an output of at most [`MAX_BATCH_TXS`] transactions, each with gas at least 1.
    /// Zero transactions is allowed here: the node rejects such a batch as never includable
    /// (design §4.2 step 4) rather than as malformed.
    pub fn new(
        aggregator: Digest,
        anchor: StateRoot,
        transactions: Vec<TransactionSummary>,
    ) -> Result<Self, BatchOutputError> {
        if transactions.len() > MAX_BATCH_TXS {
            return Err(BatchOutputError::TooManyTransactions {
                count: transactions.len(),
            });
        }
        if let Some(index) = transactions
            .iter()
            .position(|transaction| transaction.gas == 0)
        {
            return Err(BatchOutputError::ZeroGas { index });
        }
        Ok(Self {
            aggregator,
            anchor,
            transactions,
            bodies: Vec::new(),
        })
    }

    /// Sets the transaction bodies, at most [`MAX_BODIES_BYTES`] bytes.
    pub fn with_bodies(mut self, bodies: Vec<u8>) -> Result<Self, BatchOutputError> {
        if bodies.len() > MAX_BODIES_BYTES {
            return Err(BatchOutputError::BodiesTooLong { len: bodies.len() });
        }
        self.bodies = bodies;
        Ok(self)
    }

    pub const fn aggregator(&self) -> Digest {
        self.aggregator
    }

    /// The root of the state the batch was proven against (original design §3.2).
    pub const fn anchor(&self) -> StateRoot {
        self.anchor
    }

    pub fn bodies(&self) -> &[u8] {
        &self.bodies
    }

    pub fn transactions(&self) -> &[TransactionSummary] {
        &self.transactions
    }

    pub const fn num_transactions(&self) -> usize {
        self.transactions.len()
    }

    /// The batch hash: `H(BATCH_HASH_TAG, encoding)`.
    pub fn hash(&self) -> BatchHash {
        BatchHash(ledger_hash(BATCH_HASH_TAG, &[&self.encode()]))
    }

    /// Gas of all transactions, paying or not (original design §5.1, the Gas rule). As `u128` so it
    /// cannot overflow.
    pub fn total_gas(&self) -> u128 {
        self.transactions
            .iter()
            .map(|transaction| u128::from(transaction.gas))
            .sum()
    }

    /// The largest gas of one transaction, which the Gas rule bounds by `gas_max`; `None` for a
    /// batch with no transactions.
    pub fn max_transaction_gas(&self) -> Option<u64> {
        self.transactions
            .iter()
            .map(|transaction| transaction.gas)
            .max()
    }

    /// The batch's pool price: the lowest `price` over its transactions (original design §5.2). `None`
    /// for a batch with no transactions.
    pub fn pool_price(&self) -> Option<u64> {
        self.transactions
            .iter()
            .map(|transaction| transaction.price)
            .min()
    }
}

impl Encode for BatchOutput {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.aggregator.encode_to(out);
        self.anchor.encode_to(out);
        encode_list(&self.transactions, out);
        encode_bytes(&self.bodies, out);
    }
}

impl Decode for BatchOutput {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let aggregator = Digest::decode_from(reader)?;
        let anchor = StateRoot::decode_from(reader)?;
        let transactions = decode_list(reader, "BatchOutput.transactions", MAX_BATCH_TXS)?;
        let bodies = decode_bytes(reader, "BatchOutput.bodies", MAX_BODIES_BYTES)?;
        Self::new(aggregator, anchor, transactions)
            .and_then(|output| output.with_bodies(bodies))
            .map_err(|_| DecodeError::Invalid {
                what: "BatchOutput.transactions",
            })
    }
}

/// A batch: its output and a proof of the batch program with that output as public input.
/// Identified by the output's hash; two proofs of one output are the same batch.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Batch {
    output: BatchOutput,
    proof: Vec<u8>,
}

impl Batch {
    /// Builds a batch; `proof` is at most [`MAX_PROOF_BYTES`] bytes.
    pub fn new(output: BatchOutput, proof: Vec<u8>) -> Result<Self, DecodeError> {
        if proof.len() > MAX_PROOF_BYTES {
            return Err(DecodeError::TooMany {
                what: "Batch.proof",
                count: proof.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        Ok(Self { output, proof })
    }

    pub const fn output(&self) -> &BatchOutput {
        &self.output
    }

    pub fn proof(&self) -> &[u8] {
        &self.proof
    }

    pub fn hash(&self) -> BatchHash {
        self.output.hash()
    }

    /// `H(PROOF_DIGEST_TAG, proof bytes)`.
    pub fn proof_digest(&self) -> ProofDigest {
        ProofDigest(ledger_hash(PROOF_DIGEST_TAG, &[&self.proof]))
    }

    /// Encoded size of output and proof, in bytes.
    pub fn size_bytes(&self) -> usize {
        self.encode().len()
    }
}

impl Encode for Batch {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.output.encode_to(out);
        encode_bytes(&self.proof, out);
    }
}

impl Decode for Batch {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let output = BatchOutput::decode_from(reader)?;
        let proof = decode_bytes(reader, "Batch.proof", MAX_PROOF_BYTES)?;
        Self::new(output, proof)
    }
}

/// A block header (original design Definition 5; design §6.1). Proof of work is over its encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockHeader {
    pub parent_hash: BlockHash,
    /// Merkle root of the block's ordered batch hashes ([`crate::merkle::batch_list_root`]).
    pub batch_list_commitment: Digest,
    /// Gas of every transaction in the block's batches, paying or not.
    pub gas: u64,
    /// The base price in force for this block, computed from the parent (original design §4.5).
    pub base_price: u64,
    /// The state root after this block's ancestor `L` blocks back (original design §5.1, the Lag rule).
    pub lagged_state_root: StateRoot,
    /// The paid gas of that same ancestor: the gas used by its transactions that executed
    /// (original design §4.3), which the base price follows (original design §4.5).
    pub lagged_paid_gas: u64,
    /// The account the block reward is minted into (original design §5.5).
    pub reward_address: Digest,
    /// Seconds since the Unix epoch.
    pub timestamp: u64,
    pub difficulty_target: Target,
    pub nonce: u64,
}

impl BlockHeader {
    /// Encoded size, in bytes.
    pub const ENCODED_BYTES: usize = 32 + 32 + 8 + 8 + 32 + 8 + 32 + 8 + 16 + 8;

    /// The block hash: `H(BLOCK_HASH_TAG, encoding)`.
    pub fn hash(&self) -> BlockHash {
        BlockHash(ledger_hash(BLOCK_HASH_TAG, &[&self.encode()]))
    }

    /// What this header says about the state `L` blocks back.
    pub const fn lagged_result(&self) -> ExecutionResult {
        ExecutionResult {
            state_root: self.lagged_state_root,
            paid_gas: self.lagged_paid_gas,
        }
    }
}

impl Encode for BlockHeader {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.parent_hash.encode_to(out);
        self.batch_list_commitment.encode_to(out);
        self.gas.encode_to(out);
        self.base_price.encode_to(out);
        self.lagged_state_root.encode_to(out);
        self.lagged_paid_gas.encode_to(out);
        self.reward_address.encode_to(out);
        self.timestamp.encode_to(out);
        self.difficulty_target.encode_to(out);
        self.nonce.encode_to(out);
    }
}

impl Decode for BlockHeader {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            parent_hash: BlockHash::decode_from(reader)?,
            batch_list_commitment: Digest::decode_from(reader)?,
            gas: reader.read_u64()?,
            base_price: reader.read_u64()?,
            lagged_state_root: StateRoot::decode_from(reader)?,
            lagged_paid_gas: reader.read_u64()?,
            reward_address: Digest::decode_from(reader)?,
            timestamp: reader.read_u64()?,
            difficulty_target: Target::decode_from(reader)?,
            nonce: reader.read_u64()?,
        })
    }
}

/// A block as relayed: its header and the ordered hashes of its batches, whose payloads travel
/// separately (original design §5.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayedBlock {
    pub header: BlockHeader,
    pub batch_ids: Vec<BatchHash>,
}

impl RelayedBlock {
    pub fn hash(&self) -> BlockHash {
        self.header.hash()
    }
}

impl Encode for RelayedBlock {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.header.encode_to(out);
        encode_list(&self.batch_ids, out);
    }
}

impl Decode for RelayedBlock {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            header: BlockHeader::decode_from(reader)?,
            batch_ids: decode_list(reader, "RelayedBlock.batch_ids", MAX_BATCHES_PER_BLOCK_WIRE)?,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Builders for protocol values in tests across the crate.

    use super::*;

    pub fn root(byte: u8) -> StateRoot {
        StateRoot::from([byte; 32])
    }

    pub fn transaction(gas: u64, price: u64) -> TransactionSummary {
        TransactionSummary { gas, price }
    }

    /// A batch of `num_txs` transactions of `gas` at `price`, anchored at `anchor`, with a proof
    /// derived from `seed` so that different seeds give different batches.
    pub fn batch(seed: u8, num_txs: usize, gas: u64, price: u64, anchor: StateRoot) -> Batch {
        let transactions = (0..num_txs).map(|_| transaction(gas, price)).collect();
        let output = BatchOutput::new(Digest([seed; 32]), anchor, transactions).unwrap();
        Batch::new(output, vec![seed; 4]).unwrap()
    }

    pub fn header(parent_hash: BlockHash, nonce: u64) -> BlockHeader {
        BlockHeader {
            parent_hash,
            batch_list_commitment: Digest::default(),
            gas: 0,
            base_price: 1,
            lagged_state_root: root(0),
            lagged_paid_gas: 0,
            reward_address: Digest::default(),
            timestamp: 1_700_000_000,
            difficulty_target: Target::EASIEST,
            nonce,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::test_support::*;
    use super::*;

    #[test]
    fn target_easiest_accepts_every_hash_and_has_unit_work() {
        assert!(Target::EASIEST.is_met_by(&Digest([0xff; 32])));
        assert_eq!(Target::EASIEST.work(), Work(1));
    }

    #[test]
    fn target_compares_first_16_bytes_big_endian() {
        let target = Target(0x0100_0000_0000_0000_0000_0000_0000_0000);
        let mut hash = Digest([0xff; 32]);
        hash.0[..16].copy_from_slice(&target.0.to_be_bytes());
        assert!(target.is_met_by(&hash));
        hash.0[15] = 1;
        assert!(!target.is_met_by(&hash));
        let mut zero_prefix = Digest([0xff; 32]);
        zero_prefix.0[..16].fill(0);
        assert!(target.is_met_by(&zero_prefix));
    }

    #[test]
    fn work_halves_as_target_doubles() {
        assert_eq!(Target(u128::MAX / 2).work(), Work(2));
        assert_eq!(Target(u128::MAX / 4).work(), Work(4));
        assert_eq!(Target(0).work(), Work(u128::MAX));
        assert_eq!(Work(u128::MAX).plus(Work(1)), Work(u128::MAX));
    }

    #[test]
    fn height_arithmetic_saturates() {
        assert_eq!(Height(5) + 3, Height(8));
        assert_eq!(Height(5) - Height(3), 2);
        assert_eq!(Height(3) - Height(5), 0);
        assert_eq!(Height(3).minus(4), None);
        assert_eq!(Height(3).minus(3), Some(Height::GENESIS));
        assert_eq!(Height(u64::MAX).plus(1), Height(u64::MAX));
    }

    #[test]
    fn role_round_trips_and_rejects_unknown_tag() {
        assert_eq!(Role::decode(&Role::BatchNode.encode()), Ok(Role::BatchNode));
        assert_eq!(Role::decode(&Role::FullNode.encode()), Ok(Role::FullNode));
        assert_eq!(
            Role::decode(&[2]),
            Err(DecodeError::UnknownTag {
                type_name: "Role",
                tag: 2
            })
        );
    }

    #[test]
    fn batch_output_rejects_zero_gas_and_too_many_transactions() {
        let zero_gas = BatchOutput::new(Digest::default(), root(1), vec![transaction(0, 1)]);
        assert_eq!(zero_gas, Err(BatchOutputError::ZeroGas { index: 0 }));
        let too_many = BatchOutput::new(
            Digest::default(),
            root(1),
            vec![transaction(1, 1); MAX_BATCH_TXS + 1],
        );
        assert_eq!(
            too_many,
            Err(BatchOutputError::TooManyTransactions {
                count: MAX_BATCH_TXS + 1
            })
        );
        assert!(BatchOutput::new(Digest::default(), root(1), vec![]).is_ok());
    }

    #[test]
    fn batch_output_decoding_rejects_zero_gas() {
        let mut bytes = Digest::default().encode();
        root(1).encode_to(&mut bytes);
        encode_list(&[transaction(1, 5)], &mut bytes);
        // Zero the gas field of the first transaction (after aggregator, anchor and count).
        bytes[68..76].fill(0);
        assert_eq!(
            BatchOutput::decode(&bytes),
            Err(DecodeError::Invalid {
                what: "TransactionSummary.gas"
            })
        );
    }

    #[test]
    fn batch_output_derived_values() {
        let output = BatchOutput::new(
            Digest::default(),
            root(7),
            vec![transaction(10, 10), transaction(20, 7), transaction(5, 12)],
        )
        .unwrap();
        assert_eq!(output.total_gas(), 35);
        assert_eq!(output.max_transaction_gas(), Some(20));
        assert_eq!(output.pool_price(), Some(7));
        assert_eq!(output.anchor(), root(7));
        let empty = BatchOutput::new(Digest::default(), root(7), vec![]).unwrap();
        assert_eq!(empty.pool_price(), None);
        assert_eq!(empty.max_transaction_gas(), None);
        assert_eq!(empty.total_gas(), 0);
    }

    #[test]
    fn batch_hash_covers_output_only() {
        let batch_a = batch(1, 2, 10, 100, root(1));
        let same_output_other_proof = Batch::new(batch_a.output().clone(), vec![9, 9]).unwrap();
        assert_eq!(batch_a.hash(), same_output_other_proof.hash());
        assert_ne!(
            batch_a.proof_digest(),
            same_output_other_proof.proof_digest()
        );
        assert_ne!(batch_a.hash(), batch(2, 2, 10, 100, root(1)).hash());
        assert_ne!(batch_a.hash(), batch(1, 2, 10, 100, root(2)).hash());
        let with_bodies = batch_a.output().clone().with_bodies(vec![1, 2, 3]).unwrap();
        assert_eq!(with_bodies.bodies(), &[1, 2, 3]);
        assert_ne!(with_bodies.hash(), batch_a.hash());
        assert_eq!(BatchOutput::decode(&with_bodies.encode()), Ok(with_bodies));
    }

    #[test]
    fn bodies_cap_is_enforced_on_build_and_decode() {
        let output = BatchOutput::new(Digest::default(), root(1), vec![]).unwrap();
        assert_eq!(
            output.clone().with_bodies(vec![0; MAX_BODIES_BYTES + 1]),
            Err(BatchOutputError::BodiesTooLong {
                len: MAX_BODIES_BYTES + 1
            })
        );
        assert!(
            output
                .clone()
                .with_bodies(vec![0; MAX_BODIES_BYTES])
                .is_ok()
        );
        let mut bytes = Digest::default().encode();
        root(1).encode_to(&mut bytes);
        encode_list::<TransactionSummary>(&[], &mut bytes);
        (MAX_BODIES_BYTES as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            BatchOutput::decode(&bytes),
            Err(DecodeError::TooMany {
                what: "BatchOutput.bodies",
                count: MAX_BODIES_BYTES + 1,
                max: MAX_BODIES_BYTES
            })
        );
        assert_eq!(
            BatchOutputError::BodiesTooLong { len: 5 }.to_string(),
            format!("transaction bodies of 5 bytes, at most {MAX_BODIES_BYTES} allowed")
        );
    }

    #[test]
    fn batch_proof_cap_is_enforced_on_build_and_decode() {
        let output = BatchOutput::new(Digest::default(), root(1), vec![transaction(1, 1)]).unwrap();
        let too_long = Batch::new(output.clone(), vec![0; MAX_PROOF_BYTES + 1]);
        assert_eq!(
            too_long,
            Err(DecodeError::TooMany {
                what: "Batch.proof",
                count: MAX_PROOF_BYTES + 1,
                max: MAX_PROOF_BYTES
            })
        );
        let mut bytes = output.encode();
        (MAX_PROOF_BYTES as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            Batch::decode(&bytes),
            Err(DecodeError::TooMany {
                what: "Batch.proof",
                count: MAX_PROOF_BYTES + 1,
                max: MAX_PROOF_BYTES
            })
        );
    }

    #[test]
    fn header_encoding_has_fixed_size_and_hash_covers_every_field() {
        let base = header(BlockHash::default(), 0);
        assert_eq!(base.encode().len(), BlockHeader::ENCODED_BYTES);
        assert_eq!(BlockHeader::decode(&base.encode()), Ok(base));
        assert_eq!(
            base.lagged_result(),
            ExecutionResult {
                state_root: root(0),
                paid_gas: 0
            }
        );
        let variants = [
            BlockHeader { nonce: 1, ..base },
            BlockHeader { gas: 1, ..base },
            BlockHeader {
                base_price: 2,
                ..base
            },
            BlockHeader {
                timestamp: 1,
                ..base
            },
            BlockHeader {
                difficulty_target: Target(1),
                ..base
            },
            BlockHeader {
                lagged_state_root: root(9),
                ..base
            },
            BlockHeader {
                lagged_paid_gas: 9,
                ..base
            },
            BlockHeader {
                batch_list_commitment: Digest([1; 32]),
                ..base
            },
            BlockHeader {
                parent_hash: BlockHash::from([1; 32]),
                ..base
            },
            BlockHeader {
                reward_address: Digest([1; 32]),
                ..base
            },
        ];
        for variant in variants {
            assert_ne!(variant.hash(), base.hash(), "{variant:?}");
        }
    }

    #[test]
    fn relayed_block_rejects_more_batch_ids_than_the_wire_cap() {
        let mut bytes = header(BlockHash::default(), 0).encode();
        (MAX_BATCHES_PER_BLOCK_WIRE as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            RelayedBlock::decode(&bytes),
            Err(DecodeError::TooMany {
                what: "RelayedBlock.batch_ids",
                count: MAX_BATCHES_PER_BLOCK_WIRE + 1,
                max: MAX_BATCHES_PER_BLOCK_WIRE
            })
        );
    }

    fn arbitrary_transaction() -> impl Strategy<Value = TransactionSummary> {
        (1..=u64::MAX, any::<u64>()).prop_map(|(gas, price)| TransactionSummary { gas, price })
    }

    fn arbitrary_batch() -> impl Strategy<Value = Batch> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            proptest::collection::vec(arbitrary_transaction(), 0..8),
            proptest::collection::vec(any::<u8>(), 0..64),
            proptest::collection::vec(any::<u8>(), 0..64),
        )
            .prop_map(|(aggregator, anchor, transactions, bodies, proof)| {
                Batch::new(
                    BatchOutput::new(Digest(aggregator), StateRoot::from(anchor), transactions)
                        .unwrap()
                        .with_bodies(bodies)
                        .unwrap(),
                    proof,
                )
                .unwrap()
            })
    }

    fn arbitrary_header() -> impl Strategy<Value = BlockHeader> {
        (
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            any::<u64>(),
            any::<u64>(),
            any::<[u8; 32]>(),
            any::<u64>(),
            any::<[u8; 32]>(),
            any::<u64>(),
            any::<u128>(),
            any::<u64>(),
        )
            .prop_map(
                |(
                    parent,
                    commitment,
                    gas,
                    base_price,
                    lagged_root,
                    lagged_paid_gas,
                    reward,
                    timestamp,
                    target,
                    nonce,
                )| {
                    BlockHeader {
                        parent_hash: BlockHash::from(parent),
                        batch_list_commitment: Digest(commitment),
                        gas,
                        base_price,
                        lagged_state_root: StateRoot::from(lagged_root),
                        lagged_paid_gas,
                        reward_address: Digest(reward),
                        timestamp,
                        difficulty_target: Target(target),
                        nonce,
                    }
                },
            )
    }

    proptest! {
        #[test]
        fn batch_round_trips(batch in arbitrary_batch()) {
            prop_assert_eq!(Batch::decode(&batch.encode()), Ok(batch));
        }

        #[test]
        fn header_round_trips(header in arbitrary_header()) {
            prop_assert_eq!(BlockHeader::decode(&header.encode()), Ok(header));
        }

        #[test]
        fn truncated_header_fails(header in arbitrary_header(), cut in 0..BlockHeader::ENCODED_BYTES) {
            let bytes = header.encode();
            prop_assert!(BlockHeader::decode(&bytes[..cut]).is_err());
        }
    }
}
