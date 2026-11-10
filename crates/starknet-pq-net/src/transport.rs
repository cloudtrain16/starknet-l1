//! Two TCP connections per peer (design §1.2, decided 2026-11-03): a control connection for
//! handshakes, announcements, headers and requests, and a bulk connection for batch
//! transfers, so a large proof never delays a block announcement.
//!
//! The dialer opens both, sending a [`Preamble`] with one random session token on each; the
//! acceptor pairs the two by token. Session authentication (design §1.2: a hybrid post-quantum
//! signature over the TLS exporter) runs on the control connection through
//! [`SessionAuthenticator`] once both are paired; TLS itself and the signature scheme are
//! still open and not implemented here, so [`NoSessionAuth`] is the only authenticator.

use core::fmt;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::{Duration, Instant};

use starknet_pq_p2p::message::Channel;
use starknet_pq_p2p::peer::Direction;
use starknet_pq_p2p::types::NetworkId;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::framing::{FrameError, Preamble, SessionToken, read_preamble, write_preamble};

/// Both connections to a peer, paired.
#[derive(Debug)]
pub struct PeerLink {
    pub control: TcpStream,
    pub bulk: TcpStream,
    /// The remote address of the control connection: the dialed address for an outbound
    /// peer, the ephemeral source port for an inbound one.
    pub addr: SocketAddr,
    pub direction: Direction,
}

/// Why a peer could not be dialed or accepted.
#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Timeout,
    Frame(FrameError),
}

impl fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "i/o: {error}"),
            Self::Timeout => write!(formatter, "timed out"),
            Self::Frame(error) => write!(formatter, "{error}"),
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

/// Authenticates a paired peer on its control connection, before the protocol handshake.
pub trait SessionAuthenticator: Send + Sync + 'static {
    /// Runs the authentication exchange; an error drops the peer.
    fn authenticate<'a>(
        &'a self,
        control: &'a mut TcpStream,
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
        _control: &'a mut TcpStream,
        _direction: Direction,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Opens both connections to `addr`, within `timeout` in all.
pub async fn dial(
    addr: SocketAddr,
    network: NetworkId,
    timeout: Duration,
) -> Result<PeerLink, TransportError> {
    let session_token: SessionToken = rand::random();
    let connect = async {
        let mut control = TcpStream::connect(addr).await?;
        control.set_nodelay(true)?;
        write_preamble(
            &mut control,
            &Preamble {
                network,
                channel: Channel::Control,
                session_token,
            },
        )
        .await?;
        let mut bulk = TcpStream::connect(addr).await?;
        write_preamble(
            &mut bulk,
            &Preamble {
                network,
                channel: Channel::Bulk,
                session_token,
            },
        )
        .await?;
        Ok::<PeerLink, TransportError>(PeerLink {
            control,
            bulk,
            addr,
            direction: Direction::Outbound,
        })
    };
    tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| TransportError::Timeout)?
}

struct Arrival {
    preamble: Preamble,
    stream: TcpStream,
    addr: SocketAddr,
}

/// Accepts connections and pairs them into [`PeerLink`]s.
pub struct Acceptor {
    local_addr: SocketAddr,
    arrivals: mpsc::Receiver<Arrival>,
    /// Connections waiting for their other half, by session token.
    pending: HashMap<SessionToken, (Arrival, Instant)>,
    pairing_timeout: Duration,
    accept_task: JoinHandle<()>,
}

impl Acceptor {
    /// Listens on `listen`. A connection has `pairing_timeout` to send its preamble, and its
    /// other half has as long to arrive.
    pub async fn bind(
        listen: SocketAddr,
        network: NetworkId,
        pairing_timeout: Duration,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let local_addr = listener.local_addr()?;
        let (arrivals_tx, arrivals) = mpsc::channel(64);
        let accept_task = tokio::spawn(async move {
            loop {
                let (mut stream, addr) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        warn!(target: "net::transport", %error, "accept failed");
                        continue;
                    }
                };
                let arrivals_tx = arrivals_tx.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(pairing_timeout, read_preamble(&mut stream)).await {
                        Ok(Ok(preamble)) if preamble.network == network => {
                            let _ = arrivals_tx
                                .send(Arrival {
                                    preamble,
                                    stream,
                                    addr,
                                })
                                .await;
                        }
                        Ok(Ok(preamble)) => {
                            debug!(target: "net::transport", %addr, network = preamble.network.0, "other network");
                        }
                        Ok(Err(error)) => {
                            debug!(target: "net::transport", %addr, %error, "bad preamble");
                        }
                        Err(_) => debug!(target: "net::transport", %addr, "no preamble in time"),
                    }
                });
            }
        });
        Ok(Self {
            local_addr,
            arrivals,
            pending: HashMap::new(),
            pairing_timeout,
            accept_task,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The next paired peer. `None` once the listener task is gone.
    pub async fn accept(&mut self) -> Option<PeerLink> {
        loop {
            let arrival = self.arrivals.recv().await?;
            let now = Instant::now();
            let pairing_timeout = self.pairing_timeout;
            self.pending
                .retain(|_, (_, since)| now.duration_since(*since) < pairing_timeout);
            let token = arrival.preamble.session_token;
            match self.pending.remove(&token) {
                Some((other, _))
                    if other.preamble.channel != arrival.preamble.channel
                        && other.addr.ip() == arrival.addr.ip() =>
                {
                    let (control, bulk) = if arrival.preamble.channel == Channel::Control {
                        (arrival, other)
                    } else {
                        (other, arrival)
                    };
                    if let Err(error) = control.stream.set_nodelay(true) {
                        debug!(target: "net::transport", %error, "set_nodelay failed");
                    }
                    return Some(PeerLink {
                        addr: control.addr,
                        control: control.stream,
                        bulk: bulk.stream,
                        direction: Direction::Inbound,
                    });
                }
                Some(_) => {
                    debug!(target: "net::transport", addr = %arrival.addr, "mismatched pair, dropping both");
                }
                None => {
                    self.pending.insert(token, (arrival, now));
                }
            }
        }
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use starknet_pq_p2p::encoding::Encode;
    use tokio::io::AsyncWriteExt;

    use super::*;

    const NETWORK: NetworkId = NetworkId(1);
    const TIMEOUT: Duration = Duration::from_secs(2);

    async fn acceptor() -> Acceptor {
        Acceptor::bind("127.0.0.1:0".parse().unwrap(), NETWORK, TIMEOUT)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn dial_and_accept_pair_the_two_connections() {
        let mut acceptor = acceptor().await;
        let addr = acceptor.local_addr();
        let (dialed, accepted) = tokio::join!(dial(addr, NETWORK, TIMEOUT), acceptor.accept());
        let dialed = dialed.unwrap();
        let accepted = accepted.unwrap();
        assert_eq!(dialed.direction, Direction::Outbound);
        assert_eq!(accepted.direction, Direction::Inbound);
        assert_eq!(dialed.addr, addr);
        assert_eq!(accepted.addr.ip(), addr.ip());
        // Control pairs with control: a frame written on one side's control connection is read
        // on the other side's control connection.
        let mut dialed = dialed;
        let mut accepted = accepted;
        crate::framing::write_frame(&mut dialed.control, b"control")
            .await
            .unwrap();
        crate::framing::write_frame(&mut dialed.bulk, b"bulk")
            .await
            .unwrap();
        assert_eq!(
            crate::framing::read_frame(&mut accepted.control, 16)
                .await
                .unwrap(),
            b"control"
        );
        assert_eq!(
            crate::framing::read_frame(&mut accepted.bulk, 16)
                .await
                .unwrap(),
            b"bulk"
        );
    }

    #[tokio::test]
    async fn other_network_and_garbage_are_dropped() {
        let mut acceptor = acceptor().await;
        let addr = acceptor.local_addr();
        let other_network = tokio::spawn(dial(addr, NetworkId(2), TIMEOUT));
        let mut garbage = TcpStream::connect(addr).await.unwrap();
        garbage.write_all(b"\x04\x00\x00\x00HTTP").await.unwrap();
        other_network.await.unwrap().unwrap();
        let accepted = tokio::time::timeout(Duration::from_millis(300), acceptor.accept()).await;
        assert!(accepted.is_err(), "nothing should pair");
    }

    #[tokio::test]
    async fn two_halves_of_the_same_channel_do_not_pair() {
        let mut acceptor = acceptor().await;
        let addr = acceptor.local_addr();
        let preamble = Preamble {
            network: NETWORK,
            channel: Channel::Control,
            session_token: [9; 16],
        };
        for _ in 0..2 {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            crate::framing::write_frame(&mut stream, &preamble.encode())
                .await
                .unwrap();
            std::mem::forget(stream);
        }
        let accepted = tokio::time::timeout(Duration::from_millis(300), acceptor.accept()).await;
        assert!(accepted.is_err());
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

    #[tokio::test]
    async fn no_session_auth_accepts_everyone() {
        let mut acceptor = acceptor().await;
        let addr = acceptor.local_addr();
        let (dialed, _) = tokio::join!(dial(addr, NETWORK, TIMEOUT), acceptor.accept());
        let mut dialed = dialed.unwrap();
        NoSessionAuth
            .authenticate(&mut dialed.control, Direction::Outbound)
            .await
            .unwrap();
    }
}
