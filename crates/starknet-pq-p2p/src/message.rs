//! The messages peers exchange (design §2.0), and their encoding.
//!
//! `GetBatch(id)` is `GetBatches([id])`, and `NotFound` travels inside the `Batches` reply, as
//! §2.0 allows. Each message is a tag byte followed by its fields.

use crate::encoding::{Decode, DecodeError, Encode, Reader, decode_list, encode_list};
use crate::hash::{BatchHash, BlockHash};
use crate::types::{
    Batch, MAX_BATCH_BYTES, MAX_BATCHES_PER_BLOCK_WIRE, NetworkId, ProtocolVersion, RelayedBlock,
    Role, Work,
};

/// Most batch hashes in one `GetBatches`, and so most batches in one `Batches` reply. A block
/// with more batches is fetched in several requests.
pub const MAX_BATCH_IDS_PER_REQUEST: usize = 16;
/// Most hashes in a block locator: 10 dense entries plus a doubling walk (design §3.2) stay far
/// below this for any reachable height.
pub const MAX_LOCATOR_HASHES: usize = 128;
/// Most headers in one `Headers` reply on the wire. A network's `max_headers_per_reply` is at
/// most this (design §3.9 leaves the value open; this bounds a reply at tens of megabytes).
pub const MAX_HEADERS_PER_MESSAGE: usize = 500;
/// Longest encoded message, in bytes. Every message's worst case fits (checked in tests).
pub const MAX_MESSAGE_BYTES: usize = 64 << 20;

/// Which of the two TCP connections to a peer carries a message (design §1.2): batch transfers
/// go on the bulk connection so a large proof never delays a block announcement.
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
    pub role: Role,
    /// The hash of the sender's best block.
    pub tip: BlockHash,
    /// Total work of the sender's chain up to `tip`, unverified until its headers are checked.
    pub work: Work,
}

impl Encode for Handshake {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.version.encode_to(out);
        self.network.encode_to(out);
        self.role.encode_to(out);
        self.tip.encode_to(out);
        self.work.encode_to(out);
    }
}

impl Decode for Handshake {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            version: ProtocolVersion::decode_from(reader)?,
            network: NetworkId::decode_from(reader)?,
            role: Role::decode_from(reader)?,
            tip: BlockHash::decode_from(reader)?,
            work: Work::decode_from(reader)?,
        })
    }
}

/// The reply to `GetBatches`: the requested batches the sender holds verified, and the hashes
/// it does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BatchesReply {
    pub batches: Vec<Batch>,
    pub not_found: Vec<BatchHash>,
}

impl Encode for BatchesReply {
    fn encode_to(&self, out: &mut Vec<u8>) {
        encode_list(&self.batches, out);
        encode_list(&self.not_found, out);
    }
}

impl Decode for BatchesReply {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            batches: decode_list(reader, "BatchesReply.batches", MAX_BATCH_IDS_PER_REQUEST)?,
            not_found: decode_list(reader, "BatchesReply.not_found", MAX_BATCH_IDS_PER_REQUEST)?,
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
    /// The sender holds this batch, verified.
    BatchAnnounce(BatchHash),
    /// At most [`MAX_BATCH_IDS_PER_REQUEST`] hashes.
    GetBatches(Vec<BatchHash>),
    Batches(BatchesReply),
    BlockAnnounce(RelayedBlock),
    GetHeaders(GetHeaders),
    /// At most [`MAX_HEADERS_PER_MESSAGE`] blocks, each with its batch hashes.
    Headers(Vec<RelayedBlock>),
}

impl Message {
    const HANDSHAKE_TAG: u8 = 0;
    const BATCH_ANNOUNCE_TAG: u8 = 1;
    const GET_BATCHES_TAG: u8 = 2;
    const BATCHES_TAG: u8 = 3;
    const BLOCK_ANNOUNCE_TAG: u8 = 4;
    const GET_HEADERS_TAG: u8 = 5;
    const HEADERS_TAG: u8 = 6;

    /// The connection this message travels on.
    pub const fn channel(&self) -> Channel {
        match self {
            Self::Batches(_) => Channel::Bulk,
            _ => Channel::Control,
        }
    }

    /// The message's name, for logs.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Handshake(_) => "Handshake",
            Self::BatchAnnounce(_) => "BatchAnnounce",
            Self::GetBatches(_) => "GetBatches",
            Self::Batches(_) => "Batches",
            Self::BlockAnnounce(_) => "BlockAnnounce",
            Self::GetHeaders(_) => "GetHeaders",
            Self::Headers(_) => "Headers",
        }
    }
}

impl Encode for Message {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Handshake(handshake) => {
                out.push(Self::HANDSHAKE_TAG);
                handshake.encode_to(out);
            }
            Self::BatchAnnounce(batch_hash) => {
                out.push(Self::BATCH_ANNOUNCE_TAG);
                batch_hash.encode_to(out);
            }
            Self::GetBatches(batch_ids) => {
                out.push(Self::GET_BATCHES_TAG);
                encode_list(batch_ids, out);
            }
            Self::Batches(reply) => {
                out.push(Self::BATCHES_TAG);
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
            Self::Headers(blocks) => {
                out.push(Self::HEADERS_TAG);
                encode_list(blocks, out);
            }
        }
    }
}

impl Decode for Message {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match reader.read_u8()? {
            Self::HANDSHAKE_TAG => Self::Handshake(Handshake::decode_from(reader)?),
            Self::BATCH_ANNOUNCE_TAG => Self::BatchAnnounce(BatchHash::decode_from(reader)?),
            Self::GET_BATCHES_TAG => Self::GetBatches(decode_list(
                reader,
                "GetBatches",
                MAX_BATCH_IDS_PER_REQUEST,
            )?),
            Self::BATCHES_TAG => Self::Batches(BatchesReply::decode_from(reader)?),
            Self::BLOCK_ANNOUNCE_TAG => Self::BlockAnnounce(RelayedBlock::decode_from(reader)?),
            Self::GET_HEADERS_TAG => Self::GetHeaders(GetHeaders::decode_from(reader)?),
            Self::HEADERS_TAG => {
                Self::Headers(decode_list(reader, "Headers", MAX_HEADERS_PER_MESSAGE)?)
            }
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "Message",
                    tag,
                });
            }
        })
    }
}

/// Longest encoded `Batches` reply, in bytes.
pub const MAX_BATCHES_REPLY_BYTES: usize =
    1 + 4 + MAX_BATCH_IDS_PER_REQUEST * MAX_BATCH_BYTES + 4 + MAX_BATCH_IDS_PER_REQUEST * 32;
/// Longest encoded `Headers` reply, in bytes.
pub const MAX_HEADERS_REPLY_BYTES: usize = 1
    + 4
    + MAX_HEADERS_PER_MESSAGE
        * (crate::types::BlockHeader::ENCODED_BYTES + 4 + MAX_BATCHES_PER_BLOCK_WIRE * 32);

// Every message's worst case fits one frame.
const _: () = assert!(MAX_BATCHES_REPLY_BYTES <= MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_HEADERS_REPLY_BYTES <= MAX_MESSAGE_BYTES);

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::hash::Digest;
    use crate::types::test_support::{batch, header, root};
    use crate::types::{BlockHeader, Target};

    fn sample_handshake() -> Handshake {
        Handshake {
            version: ProtocolVersion::V1,
            network: NetworkId(7),
            role: Role::BatchNode,
            tip: BlockHash::from([3; 32]),
            work: Work(1234),
        }
    }

    #[test]
    fn every_message_round_trips() {
        let block = RelayedBlock {
            header: header(BlockHash::from([1; 32]), 5),
            batch_ids: vec![BatchHash::from([2; 32]), BatchHash::from([3; 32])],
        };
        let messages = vec![
            Message::Handshake(sample_handshake()),
            Message::BatchAnnounce(BatchHash::from([4; 32])),
            Message::GetBatches(vec![BatchHash::from([5; 32])]),
            Message::GetBatches(vec![]),
            Message::Batches(BatchesReply {
                batches: vec![batch(1, 2, 10, 100, root(1))],
                not_found: vec![BatchHash::from([6; 32])],
            }),
            Message::BlockAnnounce(block.clone()),
            Message::GetHeaders(GetHeaders {
                locator: vec![BlockHash::from([7; 32])],
                stop_hash: None,
            }),
            Message::GetHeaders(GetHeaders {
                locator: vec![BlockHash::from([7; 32]), BlockHash::from([8; 32])],
                stop_hash: Some(BlockHash::from([9; 32])),
            }),
            Message::Headers(vec![block.clone(), block]),
            Message::Headers(vec![]),
        ];
        for message in messages {
            assert_eq!(
                Message::decode(&message.encode()),
                Ok(message.clone()),
                "{}",
                message.name()
            );
        }
    }

    #[test]
    fn unknown_tags_are_rejected() {
        assert_eq!(
            Message::decode(&[7]),
            Err(DecodeError::UnknownTag {
                type_name: "Message",
                tag: 7
            })
        );
        let mut bytes = vec![Message::GET_HEADERS_TAG];
        encode_list::<BlockHash>(&[], &mut bytes);
        bytes.push(2);
        assert_eq!(
            Message::decode(&bytes),
            Err(DecodeError::UnknownTag {
                type_name: "GetHeaders.stop_hash",
                tag: 2
            })
        );
    }

    #[test]
    fn empty_input_and_truncated_handshake_fail() {
        assert_eq!(
            Message::decode(&[]),
            Err(DecodeError::UnexpectedEnd {
                needed: 1,
                remaining: 0
            })
        );
        let bytes = Message::Handshake(sample_handshake()).encode();
        assert!(Message::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn list_caps_are_enforced() {
        let mut bytes = vec![Message::GET_BATCHES_TAG];
        (MAX_BATCH_IDS_PER_REQUEST as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            Message::decode(&bytes),
            Err(DecodeError::TooMany {
                what: "GetBatches",
                count: MAX_BATCH_IDS_PER_REQUEST + 1,
                max: MAX_BATCH_IDS_PER_REQUEST
            })
        );
        let mut bytes = vec![Message::HEADERS_TAG];
        (MAX_HEADERS_PER_MESSAGE as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            Message::decode(&bytes),
            Err(DecodeError::TooMany {
                what: "Headers",
                count: MAX_HEADERS_PER_MESSAGE + 1,
                max: MAX_HEADERS_PER_MESSAGE
            })
        );
        let mut bytes = vec![Message::GET_HEADERS_TAG];
        (MAX_LOCATOR_HASHES as u32 + 1).encode_to(&mut bytes);
        assert_eq!(
            Message::decode(&bytes),
            Err(DecodeError::TooMany {
                what: "GetHeaders.locator",
                count: MAX_LOCATOR_HASHES + 1,
                max: MAX_LOCATOR_HASHES
            })
        );
    }

    #[test]
    fn only_batch_payloads_use_the_bulk_channel() {
        assert_eq!(
            Message::Batches(BatchesReply::default()).channel(),
            Channel::Bulk
        );
        assert_eq!(Message::GetBatches(vec![]).channel(), Channel::Control);
        assert_eq!(
            Message::Handshake(sample_handshake()).channel(),
            Channel::Control
        );
        assert_eq!(Message::Headers(vec![]).channel(), Channel::Control);
    }

    proptest! {
        #[test]
        fn handshake_round_trips(
            version in any::<u16>(),
            network in any::<u64>(),
            batch_node in any::<bool>(),
            tip in any::<[u8; 32]>(),
            work in any::<u128>(),
        ) {
            let handshake = Handshake {
                version: ProtocolVersion(version),
                network: NetworkId(network),
                role: if batch_node { Role::BatchNode } else { Role::FullNode },
                tip: BlockHash::from(tip),
                work: Work(work),
            };
            let message = Message::Handshake(handshake);
            prop_assert_eq!(Message::decode(&message.encode()), Ok(message));
        }

        #[test]
        fn block_announce_round_trips(
            nonce in any::<u64>(),
            target in any::<u128>(),
            ids in proptest::collection::vec(any::<[u8; 32]>(), 0..5),
        ) {
            let block = RelayedBlock {
                header: BlockHeader {
                    difficulty_target: Target(target),
                    batch_list_commitment: Digest([1; 32]),
                    ..header(BlockHash::default(), nonce)
                },
                batch_ids: ids.into_iter().map(BatchHash::from).collect(),
            };
            let message = Message::BlockAnnounce(block);
            prop_assert_eq!(Message::decode(&message.encode()), Ok(message));
        }
    }
}
