//! The messages peers exchange (design §2.0), and their encoding.
//!
//! `NotFound` travels inside the `Txs` and `BlockTxIds` replies. Each message is a tag byte
//! followed by its fields.

use crate::authorization_proof::{
    AuthorizationProof, ChainProof, MAX_AUTHORIZATION_PROOF_BLOCKS, MAX_AUTHORIZATION_PROOF_BYTES,
    MAX_AUTHORIZATION_PROOF_ENCODED_BYTES, MAX_AUTHORIZATION_PROOF_TXS,
    MAX_AUTHORIZATION_PROOFS_PER_REPLY, MAX_PROVEN_RANGES_PER_REPLY, ProvenRangesReply,
};
use crate::block::{BlockHeader, MAX_TXS_PER_BLOCK_WIRE, RelayedBlock, SealedHeader};
use crate::hash::{BlockHash, TxHash};
use crate::seal::Seal;
use crate::transaction::{MAX_TRANSACTION_BYTES, MAX_TX_BODY_BYTES, Transaction, TxBody};
use crate::units::{NetworkId, ProtocolVersion, Work};
use ledger_core::{Decode, DecodeError, Encode, Reader, decode_list, encode_list};

/// Most transaction IDs in one `TxAnnounce`.
pub const MAX_TX_IDS_PER_ANNOUNCE: usize = 1_024;
/// Most transaction IDs in one `GetTxs`, and so most transactions in one `Txs` reply. A block
/// with more transactions is fetched in several requests.
pub const MAX_TX_IDS_PER_REQUEST: usize = 32;
/// Most block hashes in one `GetBlockTxIds`.
pub const MAX_BLOCKS_PER_TX_IDS_REQUEST: usize = 16;
/// Most hashes in a block locator: 10 dense entries plus a doubling walk (design §3.2) stay far
/// below this for any reachable height.
pub const MAX_LOCATOR_HASHES: usize = 128;
/// Most headers in one `Headers` reply on the wire (Bitcoin's 2,000). A network's
/// `max_headers_per_reply` is at most this.
pub const MAX_HEADERS_PER_MESSAGE: usize = 2_000;
/// Longest encoded message, in bytes. Every message's worst case fits (checked below).
pub const MAX_MESSAGE_BYTES: usize = 64 << 20;

/// Which of the two TCP connections to a peer carries a message (design §1.2): transaction
/// transfers and transaction-ID lists go on the bulk connection so a large transaction
/// never delays a block announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Channel {
    Control,
    Bulk,
}

/// The first message on a connection, from each side (design §2.0, §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Handshake {
    /// The highest protocol version the sender supports.
    pub version: ProtocolVersion,
    pub network: NetworkId,
    /// Whether the sender wants transaction announcements: it keeps a transaction pool (a pool
    /// peer). Not a permission: any peer may send transactions.
    pub relay_txs: bool,
    /// Whether the sender is a miner: it wants the block candidates of producers and answers
    /// with seals (a miner peer).
    pub seals_candidates: bool,
    /// The hash of the sender's best block.
    pub tip: BlockHash,
    /// Total work of the sender's chain up to `tip`, unverified until its headers are checked.
    pub work: Work,
}

impl Encode for Handshake {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.version.encode_to(out);
        self.network.encode_to(out);
        out.push(u8::from(self.relay_txs));
        out.push(u8::from(self.seals_candidates));
        self.tip.encode_to(out);
        self.work.encode_to(out);
    }
}

/// Reads a flag named `type_name`: one byte, 0 or 1.
fn decode_flag(reader: &mut Reader<'_>, type_name: &'static str) -> Result<bool, DecodeError> {
    match reader.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        tag => Err(DecodeError::UnknownTag { type_name, tag }),
    }
}

impl Decode for Handshake {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            version: ProtocolVersion::decode_from(reader)?,
            network: NetworkId::decode_from(reader)?,
            relay_txs: decode_flag(reader, "Handshake.relay_txs")?,
            seals_candidates: decode_flag(reader, "Handshake.seals_candidates")?,
            tip: BlockHash::decode_from(reader)?,
            work: Work::decode_from(reader)?,
        })
    }
}

/// A miner's answer to a `Candidate`: the proof of work it found for that block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateSeal {
    /// The hash of the candidate header the seal is for.
    pub block_hash: BlockHash,
    pub seal: Box<Seal>,
}

impl Encode for CandidateSeal {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.block_hash.encode_to(out);
        self.seal.encode_to(out);
    }
}

impl Decode for CandidateSeal {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            block_hash: BlockHash::decode_from(reader)?,
            seal: Box::new(Seal::decode_from(reader)?),
        })
    }
}

/// The reply to `GetTxs`: the requested transactions the sender holds verified, and the IDs it
/// does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TxsReply {
    pub txs: Vec<Transaction>,
    pub not_found: Vec<TxHash>,
}

impl Encode for TxsReply {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.txs, out);
        encode_list(&self.not_found, out);
    }
}

impl Decode for TxsReply {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            txs: decode_list(reader, "TxsReply.txs", MAX_TX_IDS_PER_REQUEST)?,
            not_found: decode_list(reader, "TxsReply.not_found", MAX_TX_IDS_PER_REQUEST)?,
        })
    }
}

/// The reply to `GetBodies`: the bodies of the requested transactions the sender holds, without
/// their authorizations, and the IDs it does not hold (design §8.8). A body is checked by its
/// hash, which is the transaction's ID.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BodiesReply {
    pub bodies: Vec<TxBody>,
    pub not_found: Vec<TxHash>,
}

impl Encode for BodiesReply {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.bodies, out);
        encode_list(&self.not_found, out);
    }
}

impl Decode for BodiesReply {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            bodies: decode_list(reader, "BodiesReply.bodies", MAX_TX_IDS_PER_REQUEST)?,
            not_found: decode_list(reader, "BodiesReply.not_found", MAX_TX_IDS_PER_REQUEST)?,
        })
    }
}

/// The reply to `GetBlockTxIds`: the ordered transaction-ID list of each requested block the
/// sender holds, and the hashes of the blocks it does not hold. The receiver checks each list
/// against the header's commitment.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BlockTxIdsReply {
    pub blocks: Vec<BlockTxIds>,
    pub not_found: Vec<BlockHash>,
}

/// One block's transaction-ID list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTxIds {
    pub block_hash: BlockHash,
    pub tx_ids: Vec<TxHash>,
}

impl Encode for BlockTxIds {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.block_hash.encode_to(out);
        encode_list(&self.tx_ids, out);
    }
}

impl Decode for BlockTxIds {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            block_hash: BlockHash::decode_from(reader)?,
            tx_ids: decode_list(reader, "BlockTxIds.tx_ids", MAX_TXS_PER_BLOCK_WIRE)?,
        })
    }
}

impl Encode for BlockTxIdsReply {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.blocks, out);
        encode_list(&self.not_found, out);
    }
}

impl Decode for BlockTxIdsReply {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            blocks: decode_list(
                reader,
                "BlockTxIdsReply.blocks",
                MAX_BLOCKS_PER_TX_IDS_REQUEST,
            )?,
            not_found: decode_list(
                reader,
                "BlockTxIdsReply.not_found",
                MAX_BLOCKS_PER_TX_IDS_REQUEST,
            )?,
        })
    }
}

/// A request for the headers after the sender's chain (design §3.1–3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetHeaders {
    /// Hashes the sender has, tip first (design §3.2); the receiver's first match is the fork
    /// point.
    pub locator: Vec<BlockHash>,
    /// The last header wanted, inclusive; `None` means up to the reply cap.
    pub stop_hash: Option<BlockHash>,
}

impl Encode for GetHeaders {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.locator, out);
        match self.stop_hash {
            None => out.push(0),
            Some(hash) => {
                out.push(1);
                hash.encode_to(out);
            }
        }
    }
}

impl Decode for GetHeaders {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let locator = decode_list(reader, "GetHeaders.locator", MAX_LOCATOR_HASHES)?;
        let stop_hash = match reader.read_u8()? {
            0 => None,
            1 => Some(BlockHash::decode_from(reader)?),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "GetHeaders.stop_hash",
                    tag,
                });
            }
        };
        Ok(Self { locator, stop_hash })
    }
}

/// A peer-protocol message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Handshake(Handshake),
    /// The sender holds these transactions, verified. At most [`MAX_TX_IDS_PER_ANNOUNCE`].
    TxAnnounce(Vec<TxHash>),
    /// At most [`MAX_TX_IDS_PER_REQUEST`] IDs.
    GetTxs(Vec<TxHash>),
    Txs(TxsReply),
    BlockAnnounce(RelayedBlock),
    GetHeaders(GetHeaders),
    /// At most [`MAX_HEADERS_PER_MESSAGE`] headers, each with its seal, without their
    /// transaction-ID lists.
    Headers(Vec<SealedHeader>),
    /// At most [`MAX_BLOCKS_PER_TX_IDS_REQUEST`] block hashes.
    GetBlockTxIds(Vec<BlockHash>),
    BlockTxIds(BlockTxIdsReply),
    /// The chained proofs of the replier's chain from the one whose `after` is this hash on
    /// (design §8.3).
    GetAuthorizationProofs(BlockHash),
    /// At most [`MAX_AUTHORIZATION_PROOFS_PER_REPLY`] proofs, in chain order; empty from a node
    /// without a proof verifier.
    AuthorizationProofs(Vec<AuthorizationProof>),
    /// The header of the block a producer wants sealed, sent to its miner peers only and
    /// never relayed: it carries no work.
    Candidate(BlockHeader),
    /// Sent by a miner to the peer whose candidate it sealed, and to nobody else.
    CandidateSeal(CandidateSeal),
    /// The bodies of these transactions, without their authorizations (design §8.8). At most
    /// [`MAX_TX_IDS_PER_REQUEST`] IDs.
    GetBodies(Vec<TxHash>),
    Bodies(BodiesReply),
    /// The ranges the replier's chain proof covers from the block after this one on, and the
    /// chain proof once they reach its end (design §8.4).
    GetProvenRanges(BlockHash),
    ProvenRanges(ProvenRangesReply),
    /// The replier's chain proof, if it ends past the range that ends at this block: asked by
    /// a node that holds the ranges already, each with its own proof, to hold one proof in
    /// their place (design §8.4 step 8).
    GetChainProof(BlockHash),
    /// The chain proof, or none.
    ChainProof(Option<ChainProof>),
}

impl Message {
    const HANDSHAKE_TAG: u8 = 0;
    const TX_ANNOUNCE_TAG: u8 = 1;
    const GET_TXS_TAG: u8 = 2;
    const TXS_TAG: u8 = 3;
    const BLOCK_ANNOUNCE_TAG: u8 = 4;
    const GET_HEADERS_TAG: u8 = 5;
    const HEADERS_TAG: u8 = 6;
    const GET_BLOCK_TX_IDS_TAG: u8 = 7;
    const BLOCK_TX_IDS_TAG: u8 = 8;
    const GET_AUTHORIZATION_PROOFS_TAG: u8 = 9;
    const AUTHORIZATION_PROOFS_TAG: u8 = 10;
    const CANDIDATE_TAG: u8 = 11;
    const CANDIDATE_SEAL_TAG: u8 = 12;
    const GET_BODIES_TAG: u8 = 13;
    const BODIES_TAG: u8 = 14;
    const GET_PROVEN_RANGES_TAG: u8 = 15;
    const PROVEN_RANGES_TAG: u8 = 16;
    const GET_CHAIN_PROOF_TAG: u8 = 17;
    const CHAIN_PROOF_TAG: u8 = 18;

    /// The connection this message travels on.
    pub const fn channel(&self) -> Channel {
        match self {
            Self::Txs(_)
            | Self::BlockTxIds(_)
            | Self::AuthorizationProofs(_)
            | Self::Bodies(_)
            | Self::ProvenRanges(_)
            | Self::ChainProof(_) => Channel::Bulk,
            _ => Channel::Control,
        }
    }

    /// The names of the kinds of message, at each kind's [`Self::kind`].
    pub const KIND_NAMES: [&'static str; 19] = [
        "Handshake",
        "TxAnnounce",
        "GetTxs",
        "Txs",
        "BlockAnnounce",
        "GetHeaders",
        "Headers",
        "GetBlockTxIds",
        "BlockTxIds",
        "GetAuthorizationProofs",
        "AuthorizationProofs",
        "Candidate",
        "CandidateSeal",
        "GetBodies",
        "Bodies",
        "GetProvenRanges",
        "ProvenRanges",
        "GetChainProof",
        "ChainProof",
    ];

    /// The message's kind as an index into [`Self::KIND_NAMES`]: its tag on the wire.
    pub const fn kind(&self) -> usize {
        (match self {
            Self::Handshake(_) => Self::HANDSHAKE_TAG,
            Self::TxAnnounce(_) => Self::TX_ANNOUNCE_TAG,
            Self::GetTxs(_) => Self::GET_TXS_TAG,
            Self::Txs(_) => Self::TXS_TAG,
            Self::BlockAnnounce(_) => Self::BLOCK_ANNOUNCE_TAG,
            Self::GetHeaders(_) => Self::GET_HEADERS_TAG,
            Self::Headers(_) => Self::HEADERS_TAG,
            Self::GetBlockTxIds(_) => Self::GET_BLOCK_TX_IDS_TAG,
            Self::BlockTxIds(_) => Self::BLOCK_TX_IDS_TAG,
            Self::GetAuthorizationProofs(_) => Self::GET_AUTHORIZATION_PROOFS_TAG,
            Self::AuthorizationProofs(_) => Self::AUTHORIZATION_PROOFS_TAG,
            Self::Candidate(_) => Self::CANDIDATE_TAG,
            Self::CandidateSeal(_) => Self::CANDIDATE_SEAL_TAG,
            Self::GetBodies(_) => Self::GET_BODIES_TAG,
            Self::Bodies(_) => Self::BODIES_TAG,
            Self::GetProvenRanges(_) => Self::GET_PROVEN_RANGES_TAG,
            Self::ProvenRanges(_) => Self::PROVEN_RANGES_TAG,
            Self::GetChainProof(_) => Self::GET_CHAIN_PROOF_TAG,
            Self::ChainProof(_) => Self::CHAIN_PROOF_TAG,
        }) as usize
    }

    /// The message's name, for logs and metrics.
    pub const fn name(&self) -> &'static str {
        Self::KIND_NAMES[self.kind()]
    }
}

impl Encode for Message {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Handshake(handshake) => {
                out.push(Self::HANDSHAKE_TAG);
                handshake.encode_to(out);
            }
            Self::TxAnnounce(tx_ids) => {
                out.push(Self::TX_ANNOUNCE_TAG);
                encode_list(tx_ids, out);
            }
            Self::GetTxs(tx_ids) => {
                out.push(Self::GET_TXS_TAG);
                encode_list(tx_ids, out);
            }
            Self::Txs(reply) => {
                out.push(Self::TXS_TAG);
                reply.encode_to(out);
            }
            Self::BlockAnnounce(block) => {
                out.push(Self::BLOCK_ANNOUNCE_TAG);
                block.encode_to(out);
            }
            Self::GetHeaders(request) => {
                out.push(Self::GET_HEADERS_TAG);
                request.encode_to(out);
            }
            Self::Headers(headers) => {
                out.push(Self::HEADERS_TAG);
                encode_list(headers, out);
            }
            Self::GetBlockTxIds(block_hashes) => {
                out.push(Self::GET_BLOCK_TX_IDS_TAG);
                encode_list(block_hashes, out);
            }
            Self::BlockTxIds(reply) => {
                out.push(Self::BLOCK_TX_IDS_TAG);
                reply.encode_to(out);
            }
            Self::GetAuthorizationProofs(after) => {
                out.push(Self::GET_AUTHORIZATION_PROOFS_TAG);
                after.encode_to(out);
            }
            Self::AuthorizationProofs(proofs) => {
                out.push(Self::AUTHORIZATION_PROOFS_TAG);
                encode_list(proofs, out);
            }
            Self::Candidate(header) => {
                out.push(Self::CANDIDATE_TAG);
                header.encode_to(out);
            }
            Self::CandidateSeal(candidate_seal) => {
                out.push(Self::CANDIDATE_SEAL_TAG);
                candidate_seal.encode_to(out);
            }
            Self::GetBodies(tx_ids) => {
                out.push(Self::GET_BODIES_TAG);
                encode_list(tx_ids, out);
            }
            Self::Bodies(reply) => {
                out.push(Self::BODIES_TAG);
                reply.encode_to(out);
            }
            Self::GetProvenRanges(after) => {
                out.push(Self::GET_PROVEN_RANGES_TAG);
                after.encode_to(out);
            }
            Self::ProvenRanges(reply) => {
                out.push(Self::PROVEN_RANGES_TAG);
                reply.encode_to(out);
            }
            Self::GetChainProof(after) => {
                out.push(Self::GET_CHAIN_PROOF_TAG);
                after.encode_to(out);
            }
            Self::ChainProof(chain_proof) => {
                out.push(Self::CHAIN_PROOF_TAG);
                match chain_proof {
                    None => out.push(0),
                    Some(chain_proof) => {
                        out.push(1);
                        chain_proof.encode_to(out);
                    }
                }
            }
        }
    }
}

impl Decode for Message {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match reader.read_u8()? {
            Self::HANDSHAKE_TAG => Self::Handshake(Handshake::decode_from(reader)?),
            Self::TX_ANNOUNCE_TAG => {
                Self::TxAnnounce(decode_list(reader, "TxAnnounce", MAX_TX_IDS_PER_ANNOUNCE)?)
            }
            Self::GET_TXS_TAG => {
                Self::GetTxs(decode_list(reader, "GetTxs", MAX_TX_IDS_PER_REQUEST)?)
            }
            Self::TXS_TAG => Self::Txs(TxsReply::decode_from(reader)?),
            Self::BLOCK_ANNOUNCE_TAG => Self::BlockAnnounce(RelayedBlock::decode_from(reader)?),
            Self::GET_HEADERS_TAG => Self::GetHeaders(GetHeaders::decode_from(reader)?),
            Self::HEADERS_TAG => {
                Self::Headers(decode_list(reader, "Headers", MAX_HEADERS_PER_MESSAGE)?)
            }
            Self::GET_BLOCK_TX_IDS_TAG => Self::GetBlockTxIds(decode_list(
                reader,
                "GetBlockTxIds",
                MAX_BLOCKS_PER_TX_IDS_REQUEST,
            )?),
            Self::BLOCK_TX_IDS_TAG => Self::BlockTxIds(BlockTxIdsReply::decode_from(reader)?),
            Self::GET_AUTHORIZATION_PROOFS_TAG => {
                Self::GetAuthorizationProofs(BlockHash::decode_from(reader)?)
            }
            Self::AUTHORIZATION_PROOFS_TAG => Self::AuthorizationProofs(decode_list(
                reader,
                "AuthorizationProofs",
                MAX_AUTHORIZATION_PROOFS_PER_REPLY,
            )?),
            Self::CANDIDATE_TAG => Self::Candidate(BlockHeader::decode_from(reader)?),
            Self::CANDIDATE_SEAL_TAG => Self::CandidateSeal(CandidateSeal::decode_from(reader)?),
            Self::GET_BODIES_TAG => {
                Self::GetBodies(decode_list(reader, "GetBodies", MAX_TX_IDS_PER_REQUEST)?)
            }
            Self::BODIES_TAG => Self::Bodies(BodiesReply::decode_from(reader)?),
            Self::GET_PROVEN_RANGES_TAG => Self::GetProvenRanges(BlockHash::decode_from(reader)?),
            Self::PROVEN_RANGES_TAG => Self::ProvenRanges(ProvenRangesReply::decode_from(reader)?),
            Self::GET_CHAIN_PROOF_TAG => Self::GetChainProof(BlockHash::decode_from(reader)?),
            Self::CHAIN_PROOF_TAG => Self::ChainProof(match reader.read_u8()? {
                0 => None,
                1 => Some(ChainProof::decode_from(reader)?),
                tag => {
                    return Err(DecodeError::UnknownTag {
                        type_name: "ChainProof.present",
                        tag,
                    });
                }
            }),
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "Message",
                    tag,
                });
            }
        })
    }
}

/// Longest encoded `Txs` reply, in bytes.
pub const MAX_TXS_REPLY_BYTES: usize =
    1 + 4 + MAX_TX_IDS_PER_REQUEST * MAX_TRANSACTION_BYTES + 4 + MAX_TX_IDS_PER_REQUEST * 32;
/// Longest encoded `Headers` reply, in bytes: every seal at its largest, about 37 MB. A seal a
/// simulated miner makes is under 250 bytes.
pub const MAX_HEADERS_REPLY_BYTES: usize =
    1 + 4 + MAX_HEADERS_PER_MESSAGE * SealedHeader::MAX_ENCODED_BYTES;
/// Longest encoded `BlockTxIds` reply, in bytes.
pub const MAX_BLOCK_TX_IDS_REPLY_BYTES: usize = 1
    + 4
    + MAX_BLOCKS_PER_TX_IDS_REQUEST * (32 + 4 + MAX_TXS_PER_BLOCK_WIRE * 32)
    + 4
    + MAX_BLOCKS_PER_TX_IDS_REQUEST * 32;
/// Longest encoded `BlockAnnounce`, in bytes.
pub const MAX_BLOCK_ANNOUNCE_BYTES: usize =
    1 + BlockHeader::ENCODED_BYTES + Seal::MAX_ENCODED_BYTES + 4 + MAX_TXS_PER_BLOCK_WIRE * 32;
/// Encoded size of a `Candidate`, in bytes.
pub const CANDIDATE_BYTES: usize = 1 + BlockHeader::ENCODED_BYTES;
/// Longest encoded `CandidateSeal`, in bytes.
pub const MAX_CANDIDATE_SEAL_BYTES: usize = 1 + 32 + Seal::MAX_ENCODED_BYTES;

/// Longest encoded `AuthorizationProofs` reply, in bytes.
pub const MAX_AUTHORIZATION_PROOFS_REPLY_BYTES: usize =
    1 + 4 + MAX_AUTHORIZATION_PROOFS_PER_REPLY * MAX_AUTHORIZATION_PROOF_ENCODED_BYTES;

/// Longest encoded `Bodies` reply, in bytes.
pub const MAX_BODIES_REPLY_BYTES: usize =
    1 + 4 + MAX_TX_IDS_PER_REQUEST * MAX_TX_BODY_BYTES + 4 + MAX_TX_IDS_PER_REQUEST * 32;

/// Longest encoded `ProvenRanges` reply, in bytes: every range at the most blocks, the most
/// pairs over all of them, and a chain proof at the most bytes.
pub const MAX_PROVEN_RANGES_REPLY_BYTES: usize = 1
    + 4
    + MAX_PROVEN_RANGES_PER_REPLY * (32 + 32 + 4 + MAX_AUTHORIZATION_PROOF_BLOCKS * 4)
    + MAX_AUTHORIZATION_PROOF_TXS * 64
    + 1
    + (1 + 32 + 4 + MAX_AUTHORIZATION_PROOF_BYTES);

/// Longest encoded `ChainProof` reply, in bytes.
pub const MAX_CHAIN_PROOF_REPLY_BYTES: usize = 1 + 1 + (1 + 32 + 4 + MAX_AUTHORIZATION_PROOF_BYTES);

// Every message's worst case fits one frame.
const _: () = assert!(CANDIDATE_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_CANDIDATE_SEAL_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_TXS_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_HEADERS_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_BLOCK_TX_IDS_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_BLOCK_ANNOUNCE_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_AUTHORIZATION_PROOFS_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_BODIES_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_PROVEN_RANGES_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_CHAIN_PROOF_REPLY_BYTES <= MAX_MESSAGE_BYTES);

#[cfg(test)]
#[path = "message_test.rs"]
mod tests;
