//! One TCP connection per peer (design §1.4). The dialer opens it and sends a [`Preamble`]
//! that names its network; the acceptor reads the preamble within a timeout. Every message
//! to the peer then goes on it, in the order queued (see [`crate::framing`]).
//!
//! A message waits behind what is queued before it, in the service's send queue and in the
//! kernel's send buffer. The service keeps its queue near a megabyte; the kernel's buffer
//! grows to several on a busy connection, which on a slow link is seconds. [`tune`] therefore
//! limits the data the kernel holds unsent (`TCP_NOTSENT_LOWAT`), on Linux, so that the
//! service's limit is the one that counts.
//!
//! Session authentication runs on the connection through [`SessionAuthenticator`] before the
//! protocol handshake; TLS itself and the signature scheme are still open and not implemented
//! here, so [`NoSessionAuth`] is the only authenticator.

use core::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use starknet_pq_p2p::peer::Direction;
use starknet_pq_p2p::units::NetworkId;
use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

use crate::framing::{FrameError, Preamble, read_preamble, write_preamble};

/// How much data the kernel may hold unsent on a connection, in bytes. It is the delay a
/// message can find in the kernel's queue ahead of it, beyond the service's send queue:
/// 16 KiB take 1.3 ms at 100 Mbit/s. It does not limit the data in flight, so it costs no
/// throughput on a long path.
pub const SEND_QUEUE_LOW_WATER: u32 = 16 << 10;

/// A peer's connection.
#[derive(Debug)]
pub struct PeerLink {
    pub stream: TcpStream,
    /// The remote address: the dialed address for an outbound peer, the ephemeral source port
    /// for an inbound one.
    pub addr: SocketAddr,
    pub direction: Direction,
}

/// Why a peer could not be dialed or accepted.
#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Timeout,
    Frame(FrameError),
    /// The preamble named another network.
    OtherNetwork(NetworkId),
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "i/o: {error}"),
            Self::Timeout => write!(formatter, "timed out"),
            Self::Frame(error) => write!(formatter, "{error}"),
            Self::OtherNetwork(network) => write!(formatter, "network {}", network.0),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<FrameError> for TransportError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

/// Authenticates a peer on its connection, before the protocol handshake.
pub trait SessionAuthenticator: Send + Sync + 'static {
    /// Runs the authentication exchange; an error drops the peer.
    fn authenticate<'a>(
        &'a self,
        stream: &'a mut TcpStream,
        direction: Direction,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

/// No session authentication: peers are whoever holds the connection. For development
/// networks until the post-quantum session authentication (design §1.2) is decided.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSessionAuth;

impl SessionAuthenticator for NoSessionAuth {
    fn authenticate<'a>(
        &'a self,
        _stream: &'a mut TcpStream,
        _direction: Direction,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Sets the socket options of a peer connection: no Nagle delay, and a limit on the unsent data
/// the kernel holds ([`SEND_QUEUE_LOW_WATER`]; Linux only, elsewhere a message can wait behind
/// more data than the service's send queue holds).
fn tune(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    #[cfg(target_os = "linux")]
    socket2::SockRef::from(stream).set_tcp_notsent_lowat(SEND_QUEUE_LOW_WATER)?;
    Ok(())
}

/// Opens the connection to `addr` and sends the preamble, within `timeout` in all.
pub async fn dial(
    addr: SocketAddr,
    network: NetworkId,
    timeout: Duration,
) -> Result<PeerLink, TransportError> {
    let connect = async {
        let mut stream = TcpStream::connect(addr).await?;
        tune(&stream)?;
        write_preamble(&mut stream, &Preamble { network }).await?;
        Ok::<PeerLink, TransportError>(PeerLink {
            stream,
            addr,
            direction: Direction::Outbound,
        })
    };
    tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| TransportError::Timeout)?
}

/// The next connection `listener` accepts. An error from the listener (out of file
/// descriptors, say) is logged and retried after a pause, so it does not spin.
pub async fn accept_stream(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(error) => {
                warn!(target: "net::transport", %error, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Reads the preamble of an accepted connection, within `timeout`: the connection of a peer on
/// `network`, or an error if it names another network, is not ours, or is silent. The caller
/// has already decided that the address may connect.
pub async fn accept_peer(
    mut stream: TcpStream,
    addr: SocketAddr,
    network: NetworkId,
    timeout: Duration,
) -> Result<PeerLink, TransportError> {
    let preamble = tokio::time::timeout(timeout, read_preamble(&mut stream))
        .await
        .map_err(|_| TransportError::Timeout)??;
    if preamble.network != network {
        return Err(TransportError::OtherNetwork(preamble.network));
    }
    tune(&stream)?;
    Ok(PeerLink {
        stream,
        addr,
        direction: Direction::Inbound,
    })
}

#[cfg(test)]
mod tests {
    use starknet_pq_p2p::hash::TxHash;
    use starknet_pq_p2p::message::Message;
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::framing::{read_message, write_message};

    const NETWORK: NetworkId = NetworkId(1);
    const TIMEOUT: Duration = Duration::from_secs(2);

    async fn listener() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").await.unwrap()
    }

    async fn accept(listener: &TcpListener, timeout: Duration) -> Result<PeerLink, TransportError> {
        let (stream, addr) = accept_stream(listener).await;
        accept_peer(stream, addr, NETWORK, timeout).await
    }

    #[tokio::test]
    async fn dial_and_accept_make_one_connection_that_carries_both_ways() {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();
        let (dialed, accepted) =
            tokio::join!(dial(addr, NETWORK, TIMEOUT), accept(&listener, TIMEOUT));
        let mut dialed = dialed.unwrap();
        let mut accepted = accepted.unwrap();
        assert_eq!(dialed.direction, Direction::Outbound);
        assert_eq!(accepted.direction, Direction::Inbound);
        assert_eq!(dialed.addr, addr);
        assert_eq!(accepted.addr.ip(), addr.ip());
        assert_eq!(accepted.addr, dialed.stream.local_addr().unwrap());

        let there = Message::TxAnnounce(vec![TxHash::from([1; 32])]);
        let back = Message::TxAnnounce(vec![TxHash::from([2; 32])]);
        write_message(&mut dialed.stream, &there).await.unwrap();
        write_message(&mut accepted.stream, &back).await.unwrap();
        assert_eq!(read_message(&mut accepted.stream).await.unwrap().0, there);
        assert_eq!(read_message(&mut dialed.stream).await.unwrap().0, back);
    }

    #[tokio::test]
    async fn another_network_garbage_and_silence_are_refused() {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();

        let (other, accepted) = tokio::join!(
            dial(addr, NetworkId(2), TIMEOUT),
            accept(&listener, TIMEOUT)
        );
        other.unwrap();
        assert!(matches!(
            accepted,
            Err(TransportError::OtherNetwork(NetworkId(2)))
        ));

        let mut garbage = TcpStream::connect(addr).await.unwrap();
        garbage.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        assert!(matches!(
            accept(&listener, TIMEOUT).await,
            Err(TransportError::Frame(FrameError::BadMagic))
        ));

        let _silent = TcpStream::connect(addr).await.unwrap();
        assert!(matches!(
            accept(&listener, Duration::from_millis(100)).await,
            Err(TransportError::Timeout)
        ));
    }

    #[tokio::test]
    async fn dial_times_out_on_a_silent_port() {
        // A bound but unaccepted listener with a full backlog cannot be relied on, so dial an
        // address that drops packets: TEST-NET-1.
        let result = dial(
            "192.0.2.1:9".parse().unwrap(),
            NETWORK,
            Duration::from_millis(100),
        )
        .await;
        assert!(matches!(
            result,
            Err(TransportError::Timeout) | Err(TransportError::Io(_))
        ));
    }

    /// The kernel holds little unsent data on either end, which is what lets a control message
    /// overtake bulk data that the writer has not yet handed over.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn both_ends_limit_the_unsent_data_in_the_kernel() {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();
        let (dialed, accepted) =
            tokio::join!(dial(addr, NETWORK, TIMEOUT), accept(&listener, TIMEOUT));
        for link in [dialed.unwrap(), accepted.unwrap()] {
            assert_eq!(
                socket2::SockRef::from(&link.stream)
                    .tcp_notsent_lowat()
                    .unwrap(),
                SEND_QUEUE_LOW_WATER
            );
            assert!(link.stream.nodelay().unwrap());
        }
    }

    #[tokio::test]
    async fn no_session_auth_accepts_everyone() {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();
        let (dialed, _) = tokio::join!(dial(addr, NETWORK, TIMEOUT), accept(&listener, TIMEOUT));
        let mut dialed = dialed.unwrap();
        NoSessionAuth
            .authenticate(&mut dialed.stream, Direction::Outbound)
            .await
            .unwrap();
    }
}
