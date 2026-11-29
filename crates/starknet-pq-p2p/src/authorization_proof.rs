//! Authorization proofs as the peer protocol carries them (design §8): a range of blocks named
//! `(after, last)`, the `(tx_id, sender)` pairs of its blocks, and the proof bytes, which a
//! verifier the caller supplies checks.
//!
//! The protocol crate does not know how a proof is made or checked. The stwo verifier lives in
//! the prover workspace; a node built without one supplies none and neither stores nor serves
//! proofs.

use core::fmt;

use ledger_core::{BoundedBytes, Decode, DecodeError, Encode, Reader, encode_len, encode_list};

use crate::block::MAX_TXS_PER_BLOCK_WIRE;
use crate::hash::{Address, BlockHash, TxHash};

/// Longest proof, in bytes. The standard format's proof is 173,300 bytes (design §8.3).
pub const MAX_AUTHORIZATION_PROOF_BYTES: usize = 256 * 1024;
/// Most blocks one proof's range spans.
pub const MAX_AUTHORIZATION_PROOF_BLOCKS: usize = 1_024;
/// Most transactions in one proof's range, over all its blocks: the most one block can hold on
/// the wire, so a range of one block always fits (design §8.3).
pub const MAX_AUTHORIZATION_PROOF_TXS: usize = MAX_TXS_PER_BLOCK_WIRE;
const _: () = assert!(MAX_AUTHORIZATION_PROOF_TXS >= MAX_TXS_PER_BLOCK_WIRE);
/// Most proofs in one `AuthorizationProofs` reply.
pub const MAX_AUTHORIZATION_PROOFS_PER_REPLY: usize = 4;

/// The format tag of the standard proof (design §8.1): `AuthorizationProofConfig::STANDARD` of
/// the prover workspace.
pub const STANDARD_PROOF_FORMAT: u8 = 0;

/// Proof bytes, at most [`MAX_AUTHORIZATION_PROOF_BYTES`].
pub type ProofBytes = BoundedBytes<MAX_AUTHORIZATION_PROOF_BYTES>;

/// A transaction as a proof names it: its ID, which its signature signs, and its sender, the
/// address the signing key hashes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxSender {
    pub tx_id: TxHash,
    pub sender: Address,
}

impl Encode for TxSender {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.tx_id.encode_to(out);
        self.sender.encode_to(out);
    }
}

impl Decode for TxSender {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            tx_id: TxHash::decode_from(reader)?,
            sender: Address::decode_from(reader)?,
        })
    }
}

/// One proof with its range (design §8.3).
///
/// Encoded as `format || after || last || blocks || proof`: the format's byte, the two hashes,
/// a `u32` count of blocks each with its `u32`-counted pairs, then the length-prefixed proof
/// bytes. Decoding enforces [`MAX_AUTHORIZATION_PROOF_BLOCKS`], [`MAX_AUTHORIZATION_PROOF_TXS`]
/// over all blocks, and [`MAX_AUTHORIZATION_PROOF_BYTES`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationProof {
    /// The proof's format tag (design §8.1).
    pub format: u8,
    /// The block before the range: genesis, or the previous range's `last`.
    pub after: BlockHash,
    /// The range's last block.
    pub last: BlockHash,
    /// One entry per block of the range, in chain order: the block's pairs, in block order.
    pub blocks: Vec<Vec<TxSender>>,
    /// The proof; empty for a range without transactions.
    pub proof: ProofBytes,
}

impl AuthorizationProof {
    /// Every pair of the range, the blocks' lists joined in order: what the proof is checked
    /// against.
    pub fn tx_senders(&self) -> Vec<TxSender> {
        self.blocks.iter().flatten().copied().collect()
    }
}

impl Encode for AuthorizationProof {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.format);
        self.after.encode_to(out);
        self.last.encode_to(out);
        encode_len(self.blocks.len(), out);
        for block in &self.blocks {
            encode_list(block, out);
        }
        self.proof.encode_to(out);
    }
}

impl Decode for AuthorizationProof {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let format = reader.read_u8()?;
        let after = BlockHash::decode_from(reader)?;
        let last = BlockHash::decode_from(reader)?;
        let num_blocks =
            reader.read_len("AuthorizationProof.blocks", MAX_AUTHORIZATION_PROOF_BLOCKS)?;
        let mut blocks = Vec::with_capacity(num_blocks);
        let mut txs_left = MAX_AUTHORIZATION_PROOF_TXS;
        for _ in 0..num_blocks {
            let num_txs = reader.read_len("AuthorizationProof.txs", txs_left)?;
            txs_left -= num_txs;
            let block = (0..num_txs)
                .map(|_| TxSender::decode_from(reader))
                .collect::<Result<Vec<_>, _>>()?;
            blocks.push(block);
        }
        Ok(Self {
            format,
            after,
            last,
            blocks,
            proof: ProofBytes::decode_named(reader, "AuthorizationProof.proof")?,
        })
    }
}

/// The public output of a proof, which a verifier computes from what the proof covers: of one
/// range's list of pairs, or of several ranges' proofs combined into one (design §8.2, "Proofs
/// combine").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProofOutput(pub [u8; 32]);

/// The chain proof up to a range (design §8.2): the proofs of the node's ranges from genesis to
/// the one that ends at `last`, combined in chain order into one proof. A range without
/// transactions has no proof and is not part of it.
///
/// Encoded as `format || last || proof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainProof {
    /// The proof's format tag (design §8.1).
    pub format: u8,
    /// The last block of the last range it covers.
    pub last: BlockHash,
    /// The proof, never empty.
    pub proof: ProofBytes,
}

impl Encode for ChainProof {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.format);
        self.last.encode_to(out);
        self.proof.encode_to(out);
    }
}

impl Decode for ChainProof {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let format = reader.read_u8()?;
        let last = BlockHash::decode_from(reader)?;
        let proof = ProofBytes::decode_named(reader, "ChainProof.proof")?;
        if proof.as_slice().is_empty() {
            return Err(DecodeError::Empty {
                type_name: "ChainProof.proof",
            });
        }
        Ok(Self {
            format,
            last,
            proof,
        })
    }
}

/// Most ranges in one `ProvenRanges` reply.
pub const MAX_PROVEN_RANGES_PER_REPLY: usize = 64;

/// The ranges a chain proof covers, from where the asker's proofs end, in chain order, each as
/// an [`AuthorizationProof`] is but without proof bytes; and the chain proof itself with the
/// reply whose last range it ends at (design §8.4, "one proof for the ranges").
///
/// Encoded as a `u32` count of ranges, each `after || last || blocks` as in an
/// [`AuthorizationProof`], then one byte, 0 or 1, and the chain proof if 1. Decoding enforces
/// [`MAX_PROVEN_RANGES_PER_REPLY`], [`MAX_AUTHORIZATION_PROOF_BLOCKS`] per range, and
/// [`MAX_AUTHORIZATION_PROOF_TXS`] over all the ranges of the reply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvenRangesReply {
    pub ranges: Vec<ProvenRange>,
    pub chain_proof: Option<ChainProof>,
}

/// One range a chain proof covers: what an [`AuthorizationProof`] says of it, without a proof
/// of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenRange {
    pub after: BlockHash,
    pub last: BlockHash,
    /// One entry per block of the range, in chain order: the block's pairs, in block order.
    pub blocks: Vec<Vec<TxSender>>,
}

impl ProvenRange {
    /// The range as a proof with no proof bytes, of `format`: how the node checks it against
    /// its headers and stores it.
    pub fn into_unproven(self, format: u8) -> AuthorizationProof {
        AuthorizationProof {
            format,
            after: self.after,
            last: self.last,
            blocks: self.blocks,
            proof: ProofBytes::default(),
        }
    }
}

impl Encode for ProvenRangesReply {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_len(self.ranges.len(), out);
        for range in &self.ranges {
            range.after.encode_to(out);
            range.last.encode_to(out);
            encode_len(range.blocks.len(), out);
            for block in &range.blocks {
                encode_list(block, out);
            }
        }
        match &self.chain_proof {
            None => out.push(0),
            Some(chain_proof) => {
                out.push(1);
                chain_proof.encode_to(out);
            }
        }
    }
}

impl Decode for ProvenRangesReply {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let num_ranges = reader.read_len("ProvenRanges.ranges", MAX_PROVEN_RANGES_PER_REPLY)?;
        // No allocation is larger than the bytes left can fill: a count is a peer's claim
        // until the items it counts are read. A range is at least 68 bytes, a block 4, a pair
        // 64.
        let mut ranges = Vec::with_capacity(num_ranges.min(reader.remaining_len() / 68));
        let mut txs_left = MAX_AUTHORIZATION_PROOF_TXS;
        for _ in 0..num_ranges {
            let after = BlockHash::decode_from(reader)?;
            let last = BlockHash::decode_from(reader)?;
            let num_blocks =
                reader.read_len("ProvenRanges.blocks", MAX_AUTHORIZATION_PROOF_BLOCKS)?;
            let mut blocks = Vec::with_capacity(num_blocks.min(reader.remaining_len() / 4));
            for _ in 0..num_blocks {
                let num_txs = reader.read_len("ProvenRanges.txs", txs_left)?;
                txs_left -= num_txs;
                let mut block = Vec::with_capacity(num_txs.min(reader.remaining_len() / 64));
                for _ in 0..num_txs {
                    block.push(TxSender::decode_from(reader)?);
                }
                blocks.push(block);
            }
            ranges.push(ProvenRange {
                after,
                last,
                blocks,
            });
        }
        let chain_proof = match reader.read_u8()? {
            0 => None,
            1 => Some(ChainProof::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "ProvenRanges.chain_proof",
                    tag,
                });
            }
        };
        Ok(Self {
            ranges,
            chain_proof,
        })
    }
}

/// Longest encoded proof, in bytes.
pub const MAX_AUTHORIZATION_PROOF_ENCODED_BYTES: usize = 1
    + 32
    + 32
    + 4
    + MAX_AUTHORIZATION_PROOF_BLOCKS * 4
    + MAX_AUTHORIZATION_PROOF_TXS * 64
    + 4
    + MAX_AUTHORIZATION_PROOF_BYTES;

/// What was wrong with a proof a peer served, which an honest node never serves (design §4.8,
/// §8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofDefect {
    /// The proof names a format other than the network's.
    Format { found: u8 },
    /// `blocks` does not hold one entry per block from `after` to `last`, or holds none: a range
    /// holds at least one block.
    BlockCount,
    /// A block's transaction IDs do not have the Merkle root its header commits to.
    Commitment,
    /// A range without transactions carries proof bytes.
    ProofForEmptyRange,
    /// The verifier rejected the proof.
    Rejected,
    /// A body, held already or arriving, names another sender than the proof's pair for its
    /// transaction: the proof is of other pairs.
    SenderMismatch,
}

/// Why a verifier rejected a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofRejected;

impl fmt::Display for ProofRejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the proof does not prove these pairs")
    }
}

impl std::error::Error for ProofRejected {}

/// Checks authorization proofs of one format: that every pair of a list is authorized by its
/// sender under the default definition (design §8.1). The caller supplies it, as it supplies
/// the consensus rules.
pub trait AuthorizationProofVerifier {
    /// The format tag of the proofs this verifier checks.
    fn format(&self) -> u8;

    /// Accepts `proof` only if it proves that every one of `tx_senders`, in this order, is
    /// authorized by its sender. `tx_senders` is never empty.
    ///
    /// # Errors
    ///
    /// [`ProofRejected`] if it does not, including bytes that are not a proof of this format.
    fn verify(&self, tx_senders: &[TxSender], proof: &[u8]) -> Result<(), ProofRejected>;

    /// The public output of the proof of `tx_senders`, in this order: [`Self::verify`] accepts
    /// a proof of them exactly when [`Self::verify_output`] accepts it for this output.
    /// `tx_senders` is never empty.
    fn list_output(&self, tx_senders: &[TxSender]) -> ProofOutput;

    /// The public output of the proof that combines the proof with output `left`, then the one
    /// with output `right` (design §8.2).
    fn combined_output(&self, left: &ProofOutput, right: &ProofOutput) -> ProofOutput;

    /// Accepts `proof` only if it is a proof of this format with public output `output`: of a
    /// list ([`Self::list_output`]) or of proofs combined ([`Self::combined_output`]).
    ///
    /// # Errors
    ///
    /// [`ProofRejected`] if it is not, including bytes that are not a proof of this format.
    fn verify_output(&self, output: &ProofOutput, proof: &[u8]) -> Result<(), ProofRejected>;
}

/// The policy values of a node that verifies proofs (design §8.3, §8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorizationProofSettings {
    /// Proofs per reply this node serves, 1 to [`MAX_AUTHORIZATION_PROOFS_PER_REPLY`].
    pub max_proofs_per_reply: usize,
    /// The node asks for more proofs only while it holds fewer proven senders than this:
    /// transactions of verified proofs whose bodies have not arrived.
    pub max_proven_senders: usize,
    /// Whether the node discards the authorizations of the transactions of every block a proof
    /// it holds covers, once the block is on its current chain, keeping their bodies (design
    /// §8.8, original design §6.2). A prover keeps them, so that it can prove a range again after a reorg
    /// drops its proof.
    pub discard_proven_authorizations: bool,
    /// Most pairs, with a block counting as one, that the node holds of ranges a peer listed
    /// and whose chain proof has not come (design §8.4): 64 bytes each, in memory. A peer whose
    /// chain proof would need more is asked for its ranges' own proofs instead. When the chain
    /// proof comes, every listed pair whose body the node lacks joins `proven_senders` at
    /// once, so this is also the most one chain proof adds there, past `max_proven_senders`,
    /// which only holds back the next request.
    pub max_unproven_pairs: usize,
    /// Whether the node deletes a range's own proof once its chain proof covers the range
    /// (design §8.4 step 8), keeping the range's pairs. The chain proof then stands for those
    /// proofs: the node holds one proof for its proven chain up to there, and serves the
    /// ranges listed, not as proofs.
    pub drop_range_proofs_under_chain_proof: bool,
}

impl AuthorizationProofSettings {
    /// Settings with the most proofs per reply, room for the transactions of two full replies,
    /// so that one full reply leaves room to ask for the next, and the authorizations of proven
    /// blocks discarded.
    pub const DEFAULT: Self = Self {
        max_proofs_per_reply: MAX_AUTHORIZATION_PROOFS_PER_REPLY,
        max_proven_senders: 2 * MAX_AUTHORIZATION_PROOFS_PER_REPLY * MAX_AUTHORIZATION_PROOF_TXS,
        discard_proven_authorizations: true,
        max_unproven_pairs: 1 << 21,
        drop_range_proofs_under_chain_proof: true,
    };
}

#[cfg(test)]
#[path = "authorization_proof_test.rs"]
mod tests;
