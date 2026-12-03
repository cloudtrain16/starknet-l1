//! What stands in front of the methods on the HTTP port: the paths, the health check, and the
//! CORS headers that let a web page of any origin call the API.
//!
//! - `POST /v0`: JSON-RPC, passed on to the methods.
//! - `GET /health`: 200 while no sync from a peer is under way and the tip is the best block
//!   the node stores, 503 otherwise, and 503 from a node that is shutting down.
//! - `OPTIONS` on either: the answer to a browser's CORS preflight.
//!
//! Any origin is allowed: the API has no cookies and no credentials, so a page gains nothing
//! by calling it that it could not get by any other client.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, ALLOW, CONTENT_TYPE,
};
use http::{HeaderValue, Method, StatusCode};
use jsonrpsee::core::BoxError;
use jsonrpsee::server::{HttpBody, HttpRequest, HttpResponse};
use serde::Serialize;
use starknet_pq_net::service::{NodeHandle, SyncState};
use tower::{Layer, Service};

/// The path of the JSON-RPC methods. Its number is the API's major version.
pub const RPC_PATH: &str = "/v0";
/// The path of the health check.
pub const HEALTH_PATH: &str = "/health";
/// How long a browser may reuse a preflight's answer, in seconds.
const PREFLIGHT_MAX_AGE_SECS: &str = "86400";
const ANY_ORIGIN: HeaderValue = HeaderValue::from_static("*");
const JSON: HeaderValue = HeaderValue::from_static("application/json; charset=utf-8");

/// Whether a node in `state` is healthy: no header sync or block download from a peer is under
/// way, which is what a producer waits for before it produces, and the tip is the best block
/// the node stores, which it is not for a while after a start that found a stored block it
/// had not connected. A node with no peer at all can be healthy: it knows of nothing to catch
/// up with.
pub const fn is_healthy(state: &SyncState) -> bool {
    state.synced && state.tip_is_best_stored_block
}

/// The health check's status when the node is healthy.
pub const STATUS_OK: &str = "ok";
/// Its status while a header sync or a block download from a peer is under way.
pub const STATUS_SYNCING: &str = "syncing";
/// Its status while no sync runs and the tip is behind a block the node stores.
pub const STATUS_TIP_BEHIND: &str = "tip_behind";

/// The whole body of a 503 from a node whose service has stopped, as it shuts down: there is
/// no tip or peer count left to read.
pub const STOPPED_BODY: &str = "{\"status\":\"stopped\"}";

/// The body of the health check's answer from a running node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HealthBody {
    /// [`STATUS_OK`] with a 200; with a 503, [`STATUS_SYNCING`] or [`STATUS_TIP_BEHIND`]. A
    /// sync is named first: a node in both states is syncing.
    pub status: &'static str,
    pub tip_height: u64,
    pub peers: usize,
}

impl HealthBody {
    /// The body for a node in `state`; its status is [`STATUS_OK`] exactly when
    /// [`is_healthy`].
    pub const fn new(state: &SyncState) -> Self {
        let status = if !state.synced {
            STATUS_SYNCING
        } else if !state.tip_is_best_stored_block {
            STATUS_TIP_BEHIND
        } else {
            STATUS_OK
        };
        Self {
            status,
            tip_height: state.tip_height.0,
            peers: state.num_peers,
        }
    }
}

/// The layer that puts [`ApiHttp`] in front of the JSON-RPC service.
#[derive(Clone)]
pub struct ApiHttpLayer {
    node: NodeHandle,
}

impl ApiHttpLayer {
    /// A layer whose health check asks `node`.
    pub const fn new(node: NodeHandle) -> Self {
        Self { node }
    }
}

impl<S> Layer<S> for ApiHttpLayer {
    type Service = ApiHttp<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ApiHttp {
            inner,
            node: self.node.clone(),
        }
    }
}

/// The HTTP service of the API port: see the module's documentation.
#[derive(Clone)]
pub struct ApiHttp<S> {
    inner: S,
    node: NodeHandle,
}

fn response(status: StatusCode, body: HttpBody) -> HttpResponse {
    let mut response = HttpResponse::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, ANY_ORIGIN);
    response
}

fn json_response(status: StatusCode, body: String) -> HttpResponse {
    let mut response = response(status, HttpBody::from(body));
    response.headers_mut().insert(CONTENT_TYPE, JSON);
    response
}

/// The answer to a CORS preflight.
fn preflight() -> HttpResponse {
    let mut response = response(StatusCode::NO_CONTENT, HttpBody::empty());
    let headers = response.headers_mut();
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, GET, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type"),
    );
    headers.insert(
        ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static(PREFLIGHT_MAX_AGE_SECS),
    );
    response
}

fn method_not_allowed(allowed: &'static str) -> HttpResponse {
    let mut response = response(StatusCode::METHOD_NOT_ALLOWED, HttpBody::empty());
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(allowed));
    response
}

async fn health(node: NodeHandle) -> HttpResponse {
    match node.sync_state().await {
        Ok(state) => {
            let healthy = is_healthy(&state);
            let body = serde_json::to_string(&HealthBody::new(&state))
                .unwrap_or_else(|_| String::from("{}"));
            let status = if healthy {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            json_response(status, body)
        }
        Err(_stopped) => json_response(StatusCode::SERVICE_UNAVAILABLE, STOPPED_BODY.to_string()),
    }
}

impl<S> Service<HttpRequest> for ApiHttp<S>
where
    S: Service<HttpRequest, Response = HttpResponse, Error = BoxError>,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send + 'static>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: HttpRequest) -> Self::Future {
        let is_rpc = request.uri().path() == RPC_PATH;
        let is_health = request.uri().path() == HEALTH_PATH;
        if !is_rpc && !is_health {
            let not_found = response(StatusCode::NOT_FOUND, HttpBody::empty());
            return Box::pin(async move { Ok(not_found) });
        }
        if request.method() == Method::OPTIONS {
            return Box::pin(async move { Ok(preflight()) });
        }
        if is_health {
            if request.method() != Method::GET {
                return Box::pin(async move { Ok(method_not_allowed("GET, OPTIONS")) });
            }
            let node = self.node.clone();
            return Box::pin(async move { Ok(health(node).await) });
        }
        if request.method() != Method::POST {
            return Box::pin(async move { Ok(method_not_allowed("POST, OPTIONS")) });
        }
        let answered = self.inner.call(request);
        Box::pin(async move {
            let mut response = answered.await?;
            response
                .headers_mut()
                .insert(ACCESS_CONTROL_ALLOW_ORIGIN, ANY_ORIGIN);
            Ok(response)
        })
    }
}

#[cfg(test)]
#[path = "http_layer_test.rs"]
mod http_layer_test;
