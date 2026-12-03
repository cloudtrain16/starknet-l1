//! The API's server: the methods behind the HTTP layer, on a listener the process bound.

use std::io;
use std::net::SocketAddr;

use jsonrpsee::server::{BatchRequestConfig, Server, ServerConfig, ServerHandle};
use starknet_pq_net::service::NodeHandle;
use tokio::net::TcpListener;
use tracing::info;

use crate::http_layer::ApiHttpLayer;
use crate::network_info::NetworkInfo;
use crate::rpc_methods::rpc_module;

/// What the server allows its clients. The defaults suit a node behind a load balancer; a
/// node open to the internet without one needs limits per client, which are not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiLimits {
    /// Connections served at once; one beyond them is answered 429.
    pub max_connections: u32,
    /// The longest request body, in bytes. A batch counts whole: the default holds a few
    /// transactions of the longest encoding, as hex.
    pub max_request_bytes: u32,
    /// The longest response body, in bytes.
    pub max_response_bytes: u32,
    /// The most calls in one batch.
    pub max_batch_calls: u32,
    /// Submitted signatures verified at once; a submission beyond them waits.
    pub max_signature_checks: usize,
}

impl Default for ApiLimits {
    fn default() -> Self {
        Self {
            max_connections: 256,
            max_request_bytes: 256 * 1024,
            max_response_bytes: 4 * 1024 * 1024,
            max_batch_calls: 50,
            max_signature_checks: 2,
        }
    }
}

/// A running API server. Dropping it stops the server.
pub struct ApiServer {
    local_addr: SocketAddr,
    server: ServerHandle,
}

impl ApiServer {
    /// The address the server listens on.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the server and waits until its connections have closed.
    pub async fn stop(self) {
        // An error means it was stopped already.
        let _ = self.server.stop();
        self.server.stopped().await;
    }
}

/// Serves the API on `listener`: the methods on `node`, `spq_getNetwork` answering `network`,
/// within `limits`. Must be called on a tokio runtime, which the server runs on.
///
/// # Errors
///
/// The listener could not be handed to the server.
pub fn serve(
    listener: TcpListener,
    node: NodeHandle,
    network: NetworkInfo,
    limits: ApiLimits,
) -> io::Result<ApiServer> {
    let local_addr = listener.local_addr()?;
    let methods =
        rpc_module(node.clone(), network, limits.max_signature_checks).map_err(io::Error::other)?;
    let config = ServerConfig::builder()
        .http_only()
        .max_connections(limits.max_connections)
        .max_request_body_size(limits.max_request_bytes)
        .max_response_body_size(limits.max_response_bytes)
        .set_batch_request_config(BatchRequestConfig::Limit(limits.max_batch_calls))
        .build();
    let http_layer = ApiHttpLayer::new(node);
    let server = Server::builder()
        .set_config(config)
        .set_http_middleware(tower::ServiceBuilder::new().layer(http_layer))
        .build_from_tcp(listener.into_std()?)?;
    let server = server.start(methods);
    info!(target: "api", %local_addr, "API listening");
    Ok(ApiServer { local_addr, server })
}
