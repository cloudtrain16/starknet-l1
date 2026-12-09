//! Where a producer serves its mining RPC: the two calls a miner makes are served on a port of
//! their own, over HTTP.

use core::fmt;

use http::Uri;

/// Why a string is not the URL of a producer's mining RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointError {
    /// It is not a URL.
    NotAUrl,
    /// Its scheme is not `http`. The client has no TLS.
    NotHttp,
    /// It names no host.
    NoHost,
    /// It holds a user or a password before the host. Credentials are given apart from the
    /// URL, and none is taken from it.
    UserInUrl,
    /// What follows the host's colon is not a port: not decimal digits alone, zero, or a
    /// number past 65,535.
    InvalidPort,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

impl std::error::Error for EndpointError {}

/// Where a producer serves the two calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuxRpcEndpoint {
    /// The host, bracketed if it is an IPv6 address, and the port: what a socket connects to
    /// and what the `Host` header says.
    host_and_port: String,
    /// The path and query of the URL; `/` when the URL has none.
    path: String,
}

impl AuxRpcEndpoint {
    /// The endpoint at `url`, an `http` URL. Without a port it is port 80.
    ///
    /// # Errors
    ///
    /// See [`EndpointError`].
    pub fn from_url(url: &str) -> Result<Self, EndpointError> {
        let uri: Uri = url.parse().map_err(|_| EndpointError::NotAUrl)?;
        if uri.scheme_str() != Some("http") {
            return Err(EndpointError::NotHttp);
        }
        let authority = uri.authority().ok_or(EndpointError::NoHost)?;
        if authority.as_str().contains('@') {
            return Err(EndpointError::UserInUrl);
        }
        let host = authority.host();
        if host.is_empty() || host == "[]" {
            return Err(EndpointError::NoHost);
        }
        // What follows the host is nothing or a colon and the port. The URL parser lets any
        // text through as a port, so one that is no port is refused here.
        let port = match authority.as_str().strip_prefix(host) {
            Some("") => 80,
            Some(colon_and_port) => colon_and_port
                .strip_prefix(':')
                .filter(|port| port.bytes().all(|digit| digit.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .filter(|&port| port != 0)
                .ok_or(EndpointError::InvalidPort)?,
            None => return Err(EndpointError::NotAUrl),
        };
        let path = match (uri.path(), uri.query()) {
            ("", None) => "/".to_owned(),
            ("", Some(query)) => format!("/?{query}"),
            (path, None) => path.to_owned(),
            (path, Some(query)) => format!("{path}?{query}"),
        };
        Ok(Self {
            host_and_port: format!("{host}:{port}"),
            path,
        })
    }

    /// The host, bracketed if it is an IPv6 address, a colon and the port.
    pub fn host_and_port(&self) -> &str {
        &self.host_and_port
    }

    /// The path and query requests go to.
    pub fn path(&self) -> &str {
        &self.path
    }
}

#[cfg(test)]
#[path = "aux_rpc_endpoint_test.rs"]
mod aux_rpc_endpoint_test;
