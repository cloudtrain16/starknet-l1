//! Authorization under the default account definition (Sections 2.1 and 7.3).
//!
//! An address is the hash of a public key, addr = H(pk), and the default definition accepts a
//! transaction signed by that key. The key is a witness of the batch proof and never reaches the
//! chain, so an address is one hash whatever the size of the key. Aggregators are accounts too,
//! and sign their batches the same way (Section 3.3).
//!
//! The signature scheme is ML-DSA-44 (FIPS 204) from the `ml-dsa` crate, whose own known-answer
//! tests cover it. Which scheme and parameter set the ledger uses is open (Section 8); this module
//! is the only one that names it, so swapping it means rewriting this module and its sizes.
//! Signing uses the deterministic variant of ML-DSA.Sign (FIPS 204 Algorithm 2 with a zero `rnd`),
//! so a key signs a message the same way every time and needs no randomness.
//!
//! A signed message is a transaction or batch hash, each under its own ledger-hash tag, and the
//! ML-DSA context string names the role ([`TX_AUTHORIZATION_CONTEXT`] or
//! [`BATCH_AUTHORIZATION_CONTEXT`]), so a signature for one role never verifies for the other.

use core::fmt;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Seed};
use zeroize::Zeroize;

use crate::LedgerHasher;
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::hash::{DomainTag, LedgerHash};
use crate::output::{Address, BatchHash, TxHash};

/// The parameter set: ML-DSA-44, the lowest security level of FIPS 204 (NIST category 2).
type Scheme = MlDsa44;

/// Bytes of an encoded public key: ML-DSA-44's `pkEncode` (FIPS 204 Algorithm 22).
pub const PUBLIC_KEY_BYTES: usize = 1_312;
/// Bytes of an encoded signature: ML-DSA-44's `sigEncode` (FIPS 204 Algorithm 26).
pub const SIGNATURE_BYTES: usize = 2_420;
/// Bytes of a signing-key seed: ML-DSA's `ξ` (FIPS 204 Algorithm 6).
pub const SEED_BYTES: usize = 32;

/// Domain tag of an address: addr = H(`ADDRESS_TAG`, public key bytes).
pub const ADDRESS_TAG: DomainTag = DomainTag::new("SNPQ/ADDRESS/v0");
/// ML-DSA context string of a transaction authorization, whose message is the transaction hash.
pub const TX_AUTHORIZATION_CONTEXT: &[u8] = b"SNPQ/TX-AUTHORIZATION/v0";
/// ML-DSA context string of a batch authorization, whose message is the batch hash.
pub const BATCH_AUTHORIZATION_CONTEXT: &[u8] = b"SNPQ/BATCH-AUTHORIZATION/v0";

/// A public key of the signature scheme, as ML-DSA-44 encodes it. Any [`PUBLIC_KEY_BYTES`] bytes
/// decode to a key, so every value is well-formed.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_BYTES]>);

impl PublicKey {
    /// Wraps an encoded key.
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// The address of the account this key controls under the default definition:
    /// H(`ADDRESS_TAG`, the encoded key).
    pub fn address(&self) -> Address {
        Address(LedgerHasher::hash(ADDRESS_TAG, self.0.as_slice()))
    }
}

/// `PublicKey(address=<hex>)`: the key is long, and its address identifies it.
impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "PublicKey(address={})", self.address())
    }
}

impl Encode for PublicKey {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_slice());
    }
}

impl Decode for PublicKey {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(Box::new(reader.take_array()?)))
    }
}

/// A signature, as ML-DSA-44 encodes it. Not every [`SIGNATURE_BYTES`] bytes decode to a
/// signature; verification rejects those that do not as [`AuthorizationError::MalformedSignature`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature(Box<[u8; SIGNATURE_BYTES]>);

impl Signature {
    /// Wraps an encoded signature.
    pub fn from_bytes(bytes: [u8; SIGNATURE_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_BYTES] {
        &self.0
    }
}

/// `Signature(<first 8 bytes in hex>…)`.
impl fmt::Debug for Signature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Signature(")?;
        for byte in &self.0[..8] {
            write!(formatter, "{byte:02x}")?;
        }
        write!(formatter, "…)")
    }
}

impl Encode for Signature {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_slice());
    }
}

impl Decode for Signature {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(Box::new(reader.take_array()?)))
    }
}

/// What the default definition requires to accept a transaction or a batch: the account's public
/// key, whose hash is its address, and a signature by it. It never reaches the chain.
///
/// Encoded as the public key then the signature, both fixed-size and unprefixed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Authorization {
    pub public_key: PublicKey,
    pub signature: Signature,
}

/// Why an authorization does not authorize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationError {
    /// The public key is the key of `key_address`, not of the account that must authorize.
    KeyMismatch { key_address: Address },
    /// The signature bytes are not an ML-DSA-44 signature encoding (FIPS 204 Algorithm 27 rejects
    /// them).
    MalformedSignature,
    /// The signature does not verify for this key, message and context.
    InvalidSignature,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMismatch { key_address } => {
                write!(formatter, "the public key belongs to {key_address}")
            }
            Self::MalformedSignature => write!(formatter, "malformed signature"),
            Self::InvalidSignature => write!(formatter, "invalid signature"),
        }
    }
}

impl std::error::Error for AuthorizationError {}

impl Authorization {
    /// Whether this authorizes the transaction with hash `tx_hash` for `sender` under the default
    /// definition: the key's address is `sender`, and the signature verifies on `tx_hash` under
    /// [`TX_AUTHORIZATION_CONTEXT`].
    pub fn verify_tx(&self, sender: &Address, tx_hash: &TxHash) -> Result<(), AuthorizationError> {
        self.verify(sender, tx_hash.as_bytes(), TX_AUTHORIZATION_CONTEXT)
    }

    /// Whether this authorizes the batch with hash `batch_hash` for `aggregator` under the default
    /// definition: the key's address is `aggregator`, and the signature verifies on `batch_hash`
    /// under [`BATCH_AUTHORIZATION_CONTEXT`].
    pub fn verify_batch(
        &self,
        aggregator: &Address,
        batch_hash: &BatchHash,
    ) -> Result<(), AuthorizationError> {
        self.verify(
            aggregator,
            batch_hash.as_bytes(),
            BATCH_AUTHORIZATION_CONTEXT,
        )
    }

    fn verify(
        &self,
        account: &Address,
        message: &[u8],
        context: &[u8],
    ) -> Result<(), AuthorizationError> {
        let key_address = self.public_key.address();
        if key_address != *account {
            return Err(AuthorizationError::KeyMismatch { key_address });
        }
        let encoded_key = EncodedVerifyingKey::<Scheme>::try_from(self.public_key.0.as_slice())
            .expect("PUBLIC_KEY_BYTES is ML-DSA-44's public key size");
        let verifying_key = ml_dsa::VerifyingKey::<Scheme>::decode(&encoded_key);
        let encoded_signature = EncodedSignature::<Scheme>::try_from(self.signature.0.as_slice())
            .expect("SIGNATURE_BYTES is ML-DSA-44's signature size");
        let signature = ml_dsa::Signature::<Scheme>::decode(&encoded_signature)
            .ok_or(AuthorizationError::MalformedSignature)?;
        if !verifying_key.verify_with_context(message, context, &signature) {
            return Err(AuthorizationError::InvalidSignature);
        }
        Ok(())
    }
}

/// ML-DSA signing failed: the rejection-sampling loop of FIPS 204 Algorithm 7 ran out of attempts.
/// The `ml-dsa` crate bounds the loop so this happens with negligible probability, but it is not
/// impossible, so signing reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningError;

impl fmt::Display for SigningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ML-DSA signing found no signature")
    }
}

impl std::error::Error for SigningError {}

/// A signing key of the signature scheme. Secret: it implements neither `Clone` nor `Display`,
/// its `Debug` shows only its address, and the `ml-dsa` crate zeroizes it on drop.
pub struct SigningKey {
    expanded_key: ExpandedSigningKey<Scheme>,
    public_key: PublicKey,
}

impl SigningKey {
    /// The key ML-DSA-44 derives from `seed` (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal). The
    /// seed is the whole secret: it must come from a cryptographic RNG and stay secret. This
    /// function zeroizes its own copy; the caller zeroizes `seed`.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        // Copied once, from the borrowed seed, into a value this function zeroizes.
        let mut ml_dsa_seed =
            Seed::try_from(seed.as_slice()).expect("SEED_BYTES is ML-DSA's seed size");
        let expanded_key = ExpandedSigningKey::<Scheme>::from_seed(&ml_dsa_seed);
        ml_dsa_seed.zeroize();
        let encoded_key: [u8; PUBLIC_KEY_BYTES] = expanded_key
            .verifying_key()
            .encode()
            .as_slice()
            .try_into()
            .expect("PUBLIC_KEY_BYTES is ML-DSA-44's public key size");
        Self {
            expanded_key,
            public_key: PublicKey::from_bytes(encoded_key),
        }
    }

    /// The public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The address of the account this key controls under the default definition.
    pub fn address(&self) -> Address {
        self.public_key.address()
    }

    /// An authorization of the transaction with hash `tx_hash`: a signature on it under
    /// [`TX_AUTHORIZATION_CONTEXT`].
    pub fn authorize_tx(&self, tx_hash: &TxHash) -> Result<Authorization, SigningError> {
        self.authorize(tx_hash.as_bytes(), TX_AUTHORIZATION_CONTEXT)
    }

    /// An authorization of the batch with hash `batch_hash`: a signature on it under
    /// [`BATCH_AUTHORIZATION_CONTEXT`].
    pub fn authorize_batch(&self, batch_hash: &BatchHash) -> Result<Authorization, SigningError> {
        self.authorize(batch_hash.as_bytes(), BATCH_AUTHORIZATION_CONTEXT)
    }

    fn authorize(&self, message: &[u8], context: &[u8]) -> Result<Authorization, SigningError> {
        // Both contexts are constants under the 255-byte limit, so the only error left is the
        // rejection loop running out.
        let signature = self
            .expanded_key
            .sign_deterministic(message, context)
            .map_err(|_| SigningError)?;
        let encoded_signature: [u8; SIGNATURE_BYTES] = signature
            .encode()
            .as_slice()
            .try_into()
            .expect("SIGNATURE_BYTES is ML-DSA-44's signature size");
        Ok(Authorization {
            public_key: self.public_key.clone(),
            signature: Signature::from_bytes(encoded_signature),
        })
    }
}

/// `SigningKey(address=<hex>)`: the address only, never key material.
impl fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SigningKey(address={})", self.address())
    }
}

impl Encode for Authorization {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.public_key.encode_to(out);
        self.signature.encode_to(out);
    }
}

impl Decode for Authorization {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            public_key: PublicKey::decode_from(reader)?,
            signature: Signature::decode_from(reader)?,
        })
    }
}

#[cfg(test)]
#[path = "authorization_test.rs"]
mod authorization_test;
