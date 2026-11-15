//! Frames on a connection: a `u32` little-endian length, then the bytes. The first frame on
//! every connection is a [`Preamble`] that names the network and which of the two connections
//! (control or bulk) this one is, with a token that pairs the two (design §1.2, transport).

use core::fmt;
use std::io;

use ledger_core::{Decode, DecodeError, Encode, Reader, decode_exact};
use starknet_pq_p2p::message::{Channel, MAX_MESSAGE_BYTES, Message};
use starknet_pq_p2p::units::NetworkId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The first bytes of every connection: protocol name and framing version.
pub const MAGIC: [u8; 4] = *b"SPQ1";

/// Length of a session token, which pairs a peer's two connections.
pub const SESSION_TOKEN_LEN: usize = 16;

/// A session token: random, chosen by the dialer.
pub type SessionToken = [u8; SESSION_TOKEN_LEN];

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// A frame longer than the cap: the connection is dropped before reading it.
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
            Self::BadMagic => write!(formatter, "not a StarknetPQ connection"),
            Self::Decode(error) => write!(formatter, "undecodable frame: {error}"),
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

/// The first frame on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preamble {
    pub network: NetworkId,
    pub channel: Channel,
    pub session_token: SessionToken,
}

impl Preamble {
    const CONTROL_TAG: u8 = 0;
    const BULK_TAG: u8 = 1;
}

impl Encode for Preamble {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC);
        self.network.encode_to(out);
        out.push(match self.channel {
            Channel::Control => Self::CONTROL_TAG,
            Channel::Bulk => Self::BULK_TAG,
        });
        out.extend_from_slice(&self.session_token);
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
        let network = NetworkId::decode_from(reader)?;
        let channel = match reader.read_u8()? {
            Self::CONTROL_TAG => Channel::Control,
            Self::BULK_TAG => Channel::Bulk,
            tag => {
                return Err(DecodeError::UnknownTag {
                    type_name: "Preamble.channel",
                    tag,
                });
            }
        };
        Ok(Self {
            network,
            channel,
            session_token: reader.take_array()?,
        })
    }
}

/// Reads one frame of at most `max_len` bytes.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>, FrameError> {
    let len = usize::try_from(reader.read_u32_le().await?).unwrap_or(usize::MAX);
    if len > max_len {
        return Err(FrameError::TooLong { len, max: max_len });
    }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

/// Writes one frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| io::Error::other("frame too long"))?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await
}

/// Bytes of the length that opens a frame.
pub const FRAME_LEN_BYTES: usize = 4;

/// Reads one protocol message. Returns it with the bytes its frame took on the wire, the
/// length prefix included.
pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(Message, usize), FrameError> {
    let bytes = read_frame(reader, MAX_MESSAGE_BYTES).await?;
    Ok((
        decode_exact::<Message>(&bytes)?,
        FRAME_LEN_BYTES + bytes.len(),
    ))
}

/// Writes one protocol message. Returns the bytes its frame took on the wire, the length
/// prefix included.
pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
) -> io::Result<usize> {
    let bytes = message.encode();
    write_frame(writer, &bytes).await?;
    Ok(FRAME_LEN_BYTES + bytes.len())
}

/// Reads the preamble frame.
pub async fn read_preamble<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Preamble, FrameError> {
    let bytes = read_frame(reader, Preamble::ENCODED_BYTES).await?;
    // Another protocol on the port is told apart from a malformed preamble of ours.
    if bytes.len() >= MAGIC.len() && bytes[..MAGIC.len()] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    Ok(decode_exact::<Preamble>(&bytes)?)
}

/// Writes the preamble frame.
pub async fn write_preamble<W: AsyncWrite + Unpin>(
    writer: &mut W,
    preamble: &Preamble,
) -> io::Result<()> {
    write_frame(writer, &preamble.encode()).await
}

impl Preamble {
    /// Encoded size, in bytes.
    pub const ENCODED_BYTES: usize = 4 + 8 + 1 + SESSION_TOKEN_LEN;
}

#[cfg(test)]
mod tests {
    use starknet_pq_p2p::hash::TxHash;

    use super::*;

    fn preamble() -> Preamble {
        Preamble {
            network: NetworkId(5),
            channel: Channel::Bulk,
            session_token: [7; 16],
        }
    }

    #[test]
    fn preamble_encoding_round_trips_and_checks_magic() {
        let bytes = preamble().encode();
        assert_eq!(bytes.len(), Preamble::ENCODED_BYTES);
        assert_eq!(&bytes[..4], &MAGIC);
        assert_eq!(decode_exact::<Preamble>(&bytes), Ok(preamble()));
        let mut wrong_magic = bytes.clone();
        wrong_magic[0] = b'X';
        assert_eq!(
            decode_exact::<Preamble>(&wrong_magic),
            Err(DecodeError::UnknownTag {
                type_name: "Preamble.magic",
                tag: b'X'
            })
        );
        let mut wrong_channel = bytes;
        wrong_channel[12] = 2;
        assert_eq!(
            decode_exact::<Preamble>(&wrong_channel),
            Err(DecodeError::UnknownTag {
                type_name: "Preamble.channel",
                tag: 2
            })
        );
    }

    #[tokio::test]
    async fn frames_and_messages_round_trip_over_a_duplex() {
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        write_preamble(&mut client, &preamble()).await.unwrap();
        let message = Message::TxAnnounce(vec![TxHash::from([3; 32])]);
        // The frame is the encoding behind its four-byte length.
        let frame_bytes = 4 + message.encode().len();
        assert_eq!(
            write_message(&mut client, &message).await.unwrap(),
            frame_bytes
        );
        assert_eq!(read_preamble(&mut server).await.unwrap(), preamble());
        assert_eq!(
            read_message(&mut server).await.unwrap(),
            (message, frame_bytes)
        );
    }

    #[tokio::test]
    async fn oversized_frame_is_refused_before_reading_it() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&u32::MAX.to_le_bytes()).await.unwrap();
        match read_frame(&mut server, 10).await {
            Err(FrameError::TooLong { len, max: 10 }) => assert_eq!(len, u32::MAX as usize),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[tokio::test]
    async fn bad_magic_and_truncation_are_reported() {
        let (mut client, mut server) = tokio::io::duplex(64);
        write_frame(&mut client, b"XXXX").await.unwrap();
        assert!(matches!(
            read_preamble(&mut server).await,
            Err(FrameError::BadMagic)
        ));

        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&5u32.to_le_bytes()).await.unwrap();
        client.write_all(&[1, 2]).await.unwrap();
        drop(client);
        assert!(matches!(
            read_frame(&mut server, 10).await,
            Err(FrameError::Io(_))
        ));

        let (mut client, mut server) = tokio::io::duplex(64);
        write_frame(&mut client, &[99]).await.unwrap();
        assert!(matches!(
            read_message(&mut server).await,
            Err(FrameError::Decode(_))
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
            "not a StarknetPQ connection"
        );
    }
}
