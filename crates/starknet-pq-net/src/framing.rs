//! What one connection carries (design §1.4): a [`Preamble`] that names the network, then the
//! messages, each in a frame: a `u32` little-endian length, then the message's encoding. A
//! message is written whole, so the messages of a connection arrive in the order they were
//! queued.

use core::fmt;
use std::io;

use ledger_core::{Decode, DecodeError, Encode, Reader, decode_exact};
use starknet_pq_p2p::message::{MAX_MESSAGE_BYTES, Message};
use starknet_pq_p2p::units::NetworkId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The first bytes of every connection: protocol name and framing version.
pub const MAGIC: [u8; 4] = *b"SPQ2";

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// A frame longer than [`MAX_MESSAGE_BYTES`]: the connection is dropped before reading it.
    TooLong {
        len: usize,
        max: usize,
    },
    /// The preamble did not start with [`MAGIC`].
    BadMagic,
    Decode(DecodeError),
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "i/o: {error}"),
            Self::TooLong { len, max } => write!(formatter, "frame of {len} bytes, at most {max}"),
            Self::BadMagic => write!(formatter, "not a Starknet L1 connection"),
            Self::Decode(error) => write!(formatter, "undecodable message: {error}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<DecodeError> for FrameError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

/// The first bytes on a connection, from the side that dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preamble {
    pub network: NetworkId,
}

impl Preamble {
    /// Encoded size, in bytes.
    pub const ENCODED_BYTES: usize = 4 + 8;
}

impl Encode for Preamble {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC);
        self.network.encode_to(out);
    }
}

impl Decode for Preamble {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let magic = reader.take_array::<4>()?;
        if magic != MAGIC {
            return Err(DecodeError::UnknownTag {
                type_name: "Preamble.magic",
                tag: magic[0],
            });
        }
        Ok(Self {
            network: NetworkId::decode_from(reader)?,
        })
    }
}

/// Reads the preamble. The magic is checked as soon as it arrives, so another protocol on the
/// port is refused without waiting for the rest.
pub async fn read_preamble<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Preamble, FrameError> {
    let mut bytes = [0u8; Preamble::ENCODED_BYTES];
    reader.read_exact(&mut bytes[..MAGIC.len()]).await?;
    if bytes[..MAGIC.len()] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    reader.read_exact(&mut bytes[MAGIC.len()..]).await?;
    Ok(decode_exact::<Preamble>(&bytes)?)
}

/// Writes the preamble.
pub async fn write_preamble<W: AsyncWrite + Unpin>(
    writer: &mut W,
    preamble: &Preamble,
) -> io::Result<()> {
    writer.write_all(&preamble.encode()).await?;
    writer.flush().await
}

/// Bytes of the length that opens a frame.
pub const FRAME_LEN_BYTES: usize = 4;

/// The frame of `message`: the length of its encoding, then the encoding.
///
/// # Panics
///
/// If the encoding is longer than a `u32` counts, which no message is: each kind's longest is
/// at most [`MAX_MESSAGE_BYTES`].
pub fn encode_frame(message: &Message) -> Vec<u8> {
    let mut frame = vec![0u8; FRAME_LEN_BYTES];
    message.encode_to(&mut frame);
    let len = u32::try_from(frame.len() - FRAME_LEN_BYTES)
        .expect("a message is at most MAX_MESSAGE_BYTES");
    frame[..FRAME_LEN_BYTES].copy_from_slice(&len.to_le_bytes());
    frame
}

/// Writes one message as a frame. Returns the bytes it took on the wire, the length included.
pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
) -> io::Result<usize> {
    let frame = encode_frame(message);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(frame.len())
}

/// Reads one message. Returns it with the bytes its frame took on the wire, the length
/// included. A frame longer than [`MAX_MESSAGE_BYTES`] is refused before any of it is read,
/// and the buffer of one within it grows as its bytes arrive, so a peer does not make the
/// node hold more than it has sent. Not cancel-safe: a read that is dropped half done loses the frame it was in.
pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Message, usize), FrameError> {
    let len = usize::try_from(reader.read_u32_le().await?).unwrap_or(usize::MAX);
    if len > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLong {
            len,
            max: MAX_MESSAGE_BYTES,
        });
    }
    let mut bytes = Vec::new();
    // `len` is at most `MAX_MESSAGE_BYTES`.
    let num_read = reader.take(len as u64).read_to_end(&mut bytes).await?;
    if num_read < len {
        return Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into()));
    }
    Ok((decode_exact::<Message>(&bytes)?, FRAME_LEN_BYTES + len))
}

#[cfg(test)]
mod tests {
    use starknet_pq_p2p::hash::{BlockHash, TxHash};
    use starknet_pq_p2p::message::{BlockTxIds, BlockTxIdsReply};

    use super::*;

    fn preamble() -> Preamble {
        Preamble {
            network: NetworkId(5),
        }
    }

    fn announce(num_ids: usize) -> Message {
        Message::TxAnnounce((0..num_ids).map(|i| TxHash::from([i as u8; 32])).collect())
    }

    /// A message of a few hundred kilobytes: the ID list of a block of 8,192 transactions.
    fn big_reply() -> Message {
        Message::BlockTxIds(BlockTxIdsReply {
            blocks: vec![BlockTxIds {
                block_hash: BlockHash::from([1; 32]),
                tx_ids: (0..8_192).map(|i| TxHash::from([i as u8; 32])).collect(),
            }],
            not_found: vec![],
        })
    }

    #[test]
    fn preamble_encoding_round_trips_and_checks_magic() {
        let bytes = preamble().encode();
        assert_eq!(bytes.len(), Preamble::ENCODED_BYTES);
        assert_eq!(&bytes[..4], &MAGIC);
        assert_eq!(decode_exact::<Preamble>(&bytes), Ok(preamble()));
        let mut wrong_magic = bytes;
        wrong_magic[0] = b'X';
        assert_eq!(
            decode_exact::<Preamble>(&wrong_magic),
            Err(DecodeError::UnknownTag {
                type_name: "Preamble.magic",
                tag: b'X'
            })
        );
    }

    #[test]
    fn a_frame_is_the_length_of_the_encoding_and_then_the_encoding() {
        for message in [announce(0), announce(3), big_reply()] {
            let encoded = message.encode();
            let frame = encode_frame(&message);
            assert_eq!(frame.len(), FRAME_LEN_BYTES + encoded.len());
            assert_eq!(
                frame[..FRAME_LEN_BYTES],
                (encoded.len() as u32).to_le_bytes()
            );
            assert_eq!(frame[FRAME_LEN_BYTES..], encoded);
        }
    }

    #[tokio::test]
    async fn preamble_and_messages_round_trip_over_a_duplex() {
        let (mut client, mut server) = tokio::io::duplex(1 << 20);
        write_preamble(&mut client, &preamble()).await.unwrap();
        assert_eq!(read_preamble(&mut server).await.unwrap(), preamble());
        for message in [announce(1), big_reply(), announce(2)] {
            let frame_bytes = FRAME_LEN_BYTES + message.encode().len();
            assert_eq!(
                write_message(&mut client, &message).await.unwrap(),
                frame_bytes
            );
            assert_eq!(
                read_message(&mut server).await.unwrap(),
                (message, frame_bytes)
            );
        }
    }

    #[tokio::test]
    async fn bad_frames_are_refused() {
        // One byte longer than a message may be: refused before any of it is read. Nothing
        // follows the length here, so a reader that tried to read the frame would not return.
        let (mut client, mut server) = tokio::io::duplex(64);
        let too_long = MAX_MESSAGE_BYTES + 1;
        client
            .write_all(&(too_long as u32).to_le_bytes())
            .await
            .unwrap();
        match read_message(&mut server).await {
            Err(FrameError::TooLong { len, max }) => {
                assert_eq!(len, too_long);
                assert_eq!(max, MAX_MESSAGE_BYTES);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Cut short.
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&5u32.to_le_bytes()).await.unwrap();
        client.write_all(&[1, 2]).await.unwrap();
        drop(client);
        assert!(matches!(
            read_message(&mut server).await,
            Err(FrameError::Io(_))
        ));

        // Complete frames that are no message: an unknown kind, and nothing at all.
        let mut garbage: &[u8] = &[1, 0, 0, 0, 99];
        assert!(matches!(
            read_message(&mut garbage).await,
            Err(FrameError::Decode(_))
        ));
        let mut empty: &[u8] = &[0, 0, 0, 0];
        assert!(matches!(
            read_message(&mut empty).await,
            Err(FrameError::Decode(_))
        ));
    }

    #[tokio::test]
    async fn bad_magic_is_refused_before_the_rest_of_the_preamble_arrives() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"HTTP").await.unwrap();
        assert!(matches!(
            read_preamble(&mut server).await,
            Err(FrameError::BadMagic)
        ));
    }

    #[test]
    fn errors_display() {
        assert_eq!(
            FrameError::TooLong { len: 5, max: 4 }.to_string(),
            "frame of 5 bytes, at most 4"
        );
        assert_eq!(
            FrameError::BadMagic.to_string(),
            "not a Starknet L1 connection"
        );
    }
}
