//! The client of the two calls a producer serves a miner: `createauxblock` for work and
//! `submitauxblock` for the proof of it, as JSON-RPC 2.0 over HTTP with basic authentication.
//!
//! Every call opens a connection of its own, sends one request and reads one answer of at most
//! [`MAX_RESPONSE_BYTES`]. No call has a deadline of its own: the caller bounds the time it
//! waits, and dropping a call abandons it.

use core::fmt;
use std::io;

use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Bytes;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use starknet_pq_p2p::hash::{Address, BlockHash};
use tokio::net::TcpStream;

use crate::aux_block::{AuxBlock, AuxBlockError, block_hash_to_get_hex};
use crate::aux_rpc_credentials::AuxRpcCredentials;
use crate::aux_rpc_endpoint::AuxRpcEndpoint;

/// The most bytes of an answer's body the client reads, and the most of its status line and
/// headers. An answer to `createauxblock` is a
/// few hundred bytes.
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024;

/// The `id` of every request. A connection carries one request, so one value is enough to
/// tell that an answer is this request's.
const REQUEST_ID: u64 = 1;

/// JSON-RPC error codes of the two calls, as Bitcoin's RPC numbers them.
const RPC_INVALID_ADDRESS: i64 = -5;
const RPC_BLOCK_HASH_UNKNOWN: i64 = -8;
const RPC_SYNCING: i64 = -10;
const RPC_AUX_POW_DECODE_FAILED: i64 = -22;

/// How the exchange with the producer failed before an answer was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportFailure {
    /// No connection: the kind of the I/O error.
    Connect(io::ErrorKind),
    /// The connection failed, closed or spoke no HTTP, while the request was sent or the
    /// answer read: the HTTP library's description.
    Exchange(String),
}

/// How an answer that arrived whole is not an answer to the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MalformedAnswer {
    /// Its body is longer than [`MAX_RESPONSE_BYTES`].
    TooLarge,
    /// Its body is not a JSON-RPC response: not JSON, not an object, neither a result nor an
    /// error, or an error without an integer code.
    NotAResponse,
    /// It answers a request with another `id`.
    WrongId,
    /// The result of `createauxblock` is not an [`AuxBlock`].
    AuxBlock(AuxBlockError),
    /// The result of `submitauxblock` is not `true` or `false`.
    NotABool,
}

/// Why a call has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuxRpcError {
    /// No answer was read.
    Transport(TransportFailure),
    /// The producer answered with this HTTP status and no JSON-RPC error; 401 when it refuses
    /// the credentials.
    HttpStatus(u16),
    /// The producer's answer is not one to this call.
    MalformedAnswer(MalformedAnswer),
    /// JSON-RPC error -5: the address is invalid.
    InvalidAddress,
    /// JSON-RPC error -8: the producer knows no candidate of this block hash, or the hash is
    /// malformed.
    BlockHashUnknown,
    /// JSON-RPC error -10: the producer is syncing and hands out no work.
    Syncing,
    /// JSON-RPC error -22: the producer could not decode the proof.
    AuxPowDecodeFailed,
    /// Another JSON-RPC error.
    OtherRpcError { code: i64, message: String },
}

impl fmt::Display for AuxRpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

impl std::error::Error for AuxRpcError {}

/// The client of one producer's mining RPC (see the module documentation).
pub struct AuxRpcClient {
    endpoint: AuxRpcEndpoint,
    /// `None` for a producer whose authentication is turned off.
    credentials: Option<AuxRpcCredentials>,
}

impl AuxRpcClient {
    /// A client of the producer at `endpoint`, which authenticates with `credentials`; `None`
    /// sends no `Authorization` header.
    pub const fn new(endpoint: AuxRpcEndpoint, credentials: Option<AuxRpcCredentials>) -> Self {
        Self {
            endpoint,
            credentials,
        }
    }

    /// Calls `createauxblock(address)`: asks for a block candidate that pays its reward to
    /// `reward_address`.
    ///
    /// # Errors
    ///
    /// See [`AuxRpcError`].
    pub async fn create_aux_block(
        &self,
        reward_address: &Address,
    ) -> Result<AuxBlock, AuxRpcError> {
        let result = self
            .call("createauxblock", json!([format!("0x{reward_address}")]))
            .await?;
        AuxBlock::from_json(&result)
            .map_err(|error| AuxRpcError::MalformedAnswer(MalformedAnswer::AuxBlock(error)))
    }

    /// Calls `submitauxblock(hash, auxpow)`: hands in `aux_pow_bytes`, a proof in Namecoin's
    /// `CAuxPow` serialization, for the candidate `block_hash`. `true` when the producer
    /// accepted the proof, `false` when it rejected it.
    ///
    /// # Errors
    ///
    /// See [`AuxRpcError`].
    pub async fn submit_aux_block(
        &self,
        block_hash: &BlockHash,
        aux_pow_bytes: &[u8],
    ) -> Result<bool, AuxRpcError> {
        let params = json!([block_hash_to_get_hex(block_hash), to_hex(aux_pow_bytes)]);
        self.call("submitauxblock", params)
            .await?
            .as_bool()
            .ok_or(AuxRpcError::MalformedAnswer(MalformedAnswer::NotABool))
    }

    /// Calls `method` with `params` and returns the result of the answer.
    async fn call(&self, method: &str, params: Value) -> Result<Value, AuxRpcError> {
        let request_body =
            json!({"jsonrpc": "2.0", "id": REQUEST_ID, "method": method, "params": params});
        let (status, body) = self
            .exchange(request_body.to_string())
            .await
            .map_err(AuxRpcError::Transport)?;
        // A JSON-RPC error counts whatever the HTTP status: servers in Bitcoin's tradition
        // send it with status 404 or 500.
        match body.map(|body| parse_response(&body)) {
            Some(Ok(Err(rpc_error))) => Err(rpc_error),
            _ if !status.is_success() => Err(AuxRpcError::HttpStatus(status.as_u16())),
            Some(Ok(Ok(result))) => Ok(result),
            Some(Err(malformed)) => Err(AuxRpcError::MalformedAnswer(malformed)),
            None => Err(AuxRpcError::MalformedAnswer(MalformedAnswer::TooLarge)),
        }
    }

    /// Sends `request_body` and reads the answer: its status and its body, or `None` for a
    /// body longer than [`MAX_RESPONSE_BYTES`], which is not read to its end.
    async fn exchange(
        &self,
        request_body: String,
    ) -> Result<(StatusCode, Option<Bytes>), TransportFailure> {
        let exchange_failure = |error: hyper::Error| TransportFailure::Exchange(error.to_string());
        let stream = TcpStream::connect(self.endpoint.host_and_port())
            .await
            .map_err(|error| TransportFailure::Connect(error.kind()))?;
        // The status line and the headers of an answer are read into a buffer of at most
        // `MAX_RESPONSE_BYTES` as well; a longer head fails the exchange.
        let (mut request_sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(MAX_RESPONSE_BYTES)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(exchange_failure)?;
        // The connection is driven beside the request. It ends when the sender is dropped,
        // at the end of this call, and what it fails with reaches the request below.
        let connection_task = tokio::spawn(connection);

        let mut request = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.path())
            .header(HOST, self.endpoint.host_and_port())
            .header(CONTENT_TYPE, "application/json");
        if let Some(credentials) = &self.credentials {
            request = request.header(AUTHORIZATION, credentials.header_value());
        }
        let request = request
            .body(Full::new(Bytes::from(request_body)))
            .expect("the endpoint's path and host were parsed from a URL");
        let response = request_sender
            .send_request(request)
            .await
            .map_err(exchange_failure)?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await;
        connection_task.abort();
        match body {
            Ok(body) => Ok((status, Some(body.to_bytes()))),
            Err(error) if error.is::<LengthLimitError>() => Ok((status, None)),
            Err(error) => Err(TransportFailure::Exchange(error.to_string())),
        }
    }
}

/// The result of the JSON-RPC response `body`, or the error it carries.
fn parse_response(body: &[u8]) -> Result<Result<Value, AuxRpcError>, MalformedAnswer> {
    let response: Value =
        serde_json::from_slice(body).map_err(|_| MalformedAnswer::NotAResponse)?;
    let response = response.as_object().ok_or(MalformedAnswer::NotAResponse)?;
    // A response has an error or a result; a JSON-RPC 1.0 server sends the other as null.
    let rpc_error = response.get("error").filter(|error| !error.is_null());
    let result = match (rpc_error, response.get("result")) {
        (Some(rpc_error), _) => {
            let code = rpc_error
                .get("code")
                .and_then(Value::as_i64)
                .ok_or(MalformedAnswer::NotAResponse)?;
            // Read for a person; an error without a message has none to show.
            let message = rpc_error.get("message").and_then(Value::as_str);
            Err(match code {
                RPC_INVALID_ADDRESS => AuxRpcError::InvalidAddress,
                RPC_BLOCK_HASH_UNKNOWN => AuxRpcError::BlockHashUnknown,
                RPC_SYNCING => AuxRpcError::Syncing,
                RPC_AUX_POW_DECODE_FAILED => AuxRpcError::AuxPowDecodeFailed,
                _ => AuxRpcError::OtherRpcError {
                    code,
                    message: message.unwrap_or_default().to_owned(),
                },
            })
        }
        (None, Some(result)) => Ok(result.clone()),
        (None, None) => return Err(MalformedAnswer::NotAResponse),
    };
    // An error to a request the server could not read has a null id; any other answer
    // names the request.
    let is_answer_to_request = match response.get("id") {
        Some(Value::Null) => result.is_err(),
        id => id.and_then(Value::as_u64) == Some(REQUEST_ID),
    };
    if !is_answer_to_request {
        return Err(MalformedAnswer::WrongId);
    }
    Ok(result)
}

/// `bytes` as lowercase hex, without a prefix.
fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

#[cfg(test)]
#[path = "aux_rpc_client_test.rs"]
mod aux_rpc_client_test;
