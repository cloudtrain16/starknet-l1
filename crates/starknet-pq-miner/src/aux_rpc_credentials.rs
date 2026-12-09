//! What a miner authenticates with at a producer's mining RPC: HTTP basic authentication
//! (RFC 7617) with a user and a password.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::HeaderValue;
use zeroize::Zeroizing;

/// Why a user and a password are not basic-authentication credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialsError {
    /// The user holds a colon, which separates it from the password (RFC 7617).
    ColonInUser,
    /// The user or the password holds a control character (RFC 7617).
    ControlCharacter,
}

impl fmt::Display for CredentialsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

impl std::error::Error for CredentialsError {}

/// What a client authenticates with. It is a secret: it has no `Debug`, no `Display` and no
/// `Clone`, and is wiped when dropped.
pub struct AuxRpcCredentials {
    /// The value of the `Authorization` header.
    authorization: Zeroizing<String>,
}

impl AuxRpcCredentials {
    /// The credentials of the user `user` with the password `password`.
    ///
    /// # Errors
    ///
    /// See [`CredentialsError`].
    pub fn from_user_and_password(user: &str, password: &str) -> Result<Self, CredentialsError> {
        if user.contains(':') {
            return Err(CredentialsError::ColonInUser);
        }
        if user.chars().chain(password.chars()).any(char::is_control) {
            return Err(CredentialsError::ControlCharacter);
        }
        let user_and_password = Zeroizing::new(format!("{user}:{password}"));
        let encoded = Zeroizing::new(BASE64.encode(user_and_password.as_bytes()));
        Ok(Self {
            authorization: Zeroizing::new(format!("Basic {}", encoded.as_str())),
        })
    }

    /// The `Authorization` header, marked so that no log of headers shows it.
    pub fn header_value(&self) -> HeaderValue {
        let mut header_value = HeaderValue::from_str(&self.authorization)
            .expect("base64 after `Basic ` is visible ASCII");
        header_value.set_sensitive(true);
        header_value
    }
}

#[cfg(test)]
#[path = "aux_rpc_credentials_test.rs"]
mod aux_rpc_credentials_test;
