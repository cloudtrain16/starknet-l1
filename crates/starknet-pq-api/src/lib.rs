//! The node's JSON-RPC API (the "RPC API" part of the implementation design): what a wallet or
//! an explorer asks a node, and how it submits a transaction.
//!
//! JSON-RPC 2.0 over HTTP at `POST /v0`, with parameters by name, and `GET /health` for a load
//! balancer. Every node can serve it; whoever starts the process chooses the address, and a
//! public one belongs behind a load balancer that ends TLS and limits clients. Nothing here is
//! authenticated: the reads show what the requirements make public, and the one method that
//! changes anything submits a transaction, which any peer may send.
//!
//! Conventions: hashes and addresses are `0x` and 64 lowercase hex digits, byte strings are
//! `0x` and lowercase hex, amounts and prices are decimal strings (a `u128` does not fit a
//! JSON number), and heights, times, nonces and gas are JSON numbers. The reads of an account
//! and of a transaction's status name the tip they were made at, and take an optional `at`, a
//! block hash: the read fails with [`api_error::ApiError::TipMoved`] if the tip is another
//! block. A block is read by its own hash or height, and takes no `at`.
//!
//! - [`rpc_methods`]: the methods, on a node's [`starknet_pq_net::service::NodeHandle`].
//! - [`method_params`] and [`method_results`]: what they take and return, as JSON.
//! - [`api_error`]: the errors, one code per reason the node refuses a transaction.
//! - [`network_info`]: what `spq_getNetwork` answers, which the process supplies.
//! - [`http_layer`]: the paths, the health check and the CORS headers in front of the methods.
//! - [`api_server`]: the server and its limits.
//!
//! Every read takes one turn of the node's service loop, so its answer belongs to one tip.
//! Reads from a database snapshot, and the block stream over WebSocket, come later.

pub mod api_error;
pub mod api_server;
pub mod hex_param;
pub mod http_layer;
pub mod method_params;
pub mod method_results;
pub mod network_info;
pub mod rpc_methods;
