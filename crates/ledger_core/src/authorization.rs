//! Authorization under the default account definition (Sections 2.1 and 7.3).
//!
//! An address is the hash of a public key with its scheme's tag,
//! addr = H(`ADDRESS_TAG`, scheme tag || pk), and the default definition accepts a transaction
//! signed by that key. The key travels with the transaction's signature and is not part of the
//! account's record, so an address is one hash whatever the size of the key.
//!
//! The signature scheme is configurable. [`SignatureScheme`] lists the schemes an account can
//! use; a public key names its scheme, and the address hashes the scheme's tag with the key, so an
//! address commits to one scheme. The first two are NIST standards from RustCrypto crates, whose own
//! known-answer tests cover them; the third is this repository's:
//!
//! - ML-DSA-44 (FIPS 204, the `ml-dsa` crate): lattice-based, 1,312-byte keys and 2,420-byte
//!   signatures.
//! - SLH-DSA-SHA2-128s (FIPS 205, the `slh-dsa` crate): hash-based, its security resting on SHA-256
//!   alone; 32-byte keys and 7,856-byte signatures, slower to sign.
//! - SLH-BLAKE2s-128s (the `slh_dsa` and `slh_blake2s` modules): the same algorithms and sizes with
//!   BLAKE2s, the ledger's hash, in place of SHA-256, so a circuit can verify it cheaply. Not a
//!   NIST parameter set: the algorithms pass the FIPS 205 vectors under SHAKE, and only the
//!   BLAKE2s instantiation is this repository's own.
//!
//! Which scheme the ledger settles on is open (Section 8); another one is another variant here.
//! Signing is deterministic in all three, so a key signs a message the same way every time and
//! needs no randomness: ML-DSA's deterministic variant (FIPS 204 Algorithm 2 with a zero `rnd`),
//! and SLH-DSA's (FIPS 205 Algorithm 22 with `opt_rand` set to `PK.seed`) for both SLH schemes.
//!
//! A signed message is a transaction hash, under its own ledger-hash tag, and the context string
//! of every scheme names the role ([`TX_AUTHORIZATION_CONTEXT`]), so a signature made for another
//! purpose never verifies as a transaction's.

use core::fmt;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Seed};
use slh_dsa::Sha2_128s;
use zeroize::Zeroize;

use crate::LedgerHasher;
use crate::encoding::{Decode, DecodeError, Encode, Reader};
use crate::hash::{DomainTag, LedgerHash};
use crate::slh_blake2s::Blake2sSlh;
use crate::slh_dsa as slh;
use crate::transaction::{Address, KeyHash, TxHash};

/// Domain tag of an address: addr = H(`ADDRESS_TAG`, scheme tag || public key bytes).
pub const ADDRESS_TAG: DomainTag = DomainTag::new("SNPQ/ADDRESS/v0");
/// Context string of a transaction authorization, whose message is the transaction hash.
pub const TX_AUTHORIZATION_CONTEXT: &[u8] = b"SNPQ/TX-AUTHORIZATION/v0";

/// A signature scheme the default definition verifies. Encoded as a one-byte tag: 0 for
/// ML-DSA-44, 1 for SLH-DSA-SHA2-128s, 2 for SLH-BLAKE2s-128s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureScheme {
    /// ML-DSA-44 (FIPS 204), the lowest security level of ML-DSA (NIST category 2).
    MlDsa44,
    /// SLH-DSA-SHA2-128s (FIPS 205): the SHA-256 instantiation at NIST category 1, with small
    /// signatures and slow signing.
    SlhDsaSha2_128s,
    /// SLH-BLAKE2s-128s: SLH-DSA's algorithms at the 128s parameters with BLAKE2s (see the
    /// `slh_blake2s` module). The scheme the signature circuit verifies.
    SlhBlake2s128s,
}

impl SignatureScheme {
    /// Every scheme, in tag order.
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::SlhDsaSha2_128s, Self::SlhBlake2s128s];

    const ML_DSA_44_TAG: u8 = 0;
    const SLH_DSA_SHA2_128S_TAG: u8 = 1;
    const SLH_BLAKE2S_128S_TAG: u8 = 2;

    /// Bytes of an encoded public key: ML-DSA's `pkEncode` (FIPS 204 Algorithm 22), or SLH-DSA's
    /// `PK.seed || PK.root` (FIPS 205 Section 9.1).
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::MlDsa44 => 1_312,
            Self::SlhDsaSha2_128s | Self::SlhBlake2s128s => 32,
        }
    }

    /// Bytes of an encoded signature: ML-DSA's `sigEncode` (FIPS 204 Algorithm 26), or SLH-DSA's
    /// `R || SIG_FORS || SIG_HT` (FIPS 205 Section 9.2).
    pub const fn signature_bytes(self) -> usize {
        match self {
            Self::MlDsa44 => 2_420,
            Self::SlhDsaSha2_128s | Self::SlhBlake2s128s => 7_856,
        }
    }

    /// Bytes of a signing-key seed: ML-DSA's `ξ` (FIPS 204 Algorithm 6), or SLH-DSA's
    /// `SK.seed || SK.prf || PK.seed` (FIPS 205 Algorithm 18).
    pub const fn seed_bytes(self) -> usize {
        match self {
            Self::MlDsa44 => 32,
            Self::SlhDsaSha2_128s | Self::SlhBlake2s128s => 48,
        }
    }

    /// The scheme's name as its standard writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhBlake2s128s => "SLH-BLAKE2s-128s",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MlDsa44 => Self::ML_DSA_44_TAG,
            Self::SlhDsaSha2_128s => Self::SLH_DSA_SHA2_128S_TAG,
            Self::SlhBlake2s128s => Self::SLH_BLAKE2S_128S_TAG,
        }
    }

    const fn authorization_bytes(self) -> usize {
        1 + self.public_key_bytes() + self.signature_bytes()
    }
}

/// The scheme's name, as [`SignatureScheme::name`].
impl fmt::Display for SignatureScheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl Encode for SignatureScheme {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.push(self.tag());
    }
}

impl Decode for SignatureScheme {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.read_u8()? {
            Self::ML_DSA_44_TAG => Ok(Self::MlDsa44),
            Self::SLH_DSA_SHA2_128S_TAG => Ok(Self::SlhDsaSha2_128s),
            Self::SLH_BLAKE2S_128S_TAG => Ok(Self::SlhBlake2s128s),
            tag => Err(DecodeError::UnknownTag {
                type_name: "SignatureScheme",
                tag,
            }),
        }
    }
}

/// Longest encoded [`Authorization`], in bytes: the longest of any scheme's whole authorization,
/// its tag, key and signature together. Not the largest key plus the largest signature, which no
/// single scheme has.
pub const MAX_AUTHORIZATION_BYTES: usize = {
    let mut longest = 0;
    let mut index = 0;
    while index < SignatureScheme::ALL.len() {
        let len = SignatureScheme::ALL[index].authorization_bytes();
        if len > longest {
            longest = len;
        }
        index += 1;
    }
    longest
};

/// Bytes of the wrong length for a key, signature or seed of `scheme`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeLengthError {
    pub scheme: SignatureScheme,
    /// The length `scheme` needs.
    pub expected: usize,
    /// The length given.
    pub len: usize,
}

impl fmt::Display for SchemeLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} needs {} bytes, got {}",
            self.scheme, self.expected, self.len
        )
    }
}

impl std::error::Error for SchemeLengthError {}

/// Checks that `bytes` is `expected` long for `scheme`, and boxes it.
fn boxed_bytes(
    scheme: SignatureScheme,
    expected: usize,
    bytes: &[u8],
) -> Result<Box<[u8]>, SchemeLengthError> {
    if bytes.len() != expected {
        return Err(SchemeLengthError {
            scheme,
            expected,
            len: bytes.len(),
        });
    }
    Ok(bytes.into())
}

/// A public key of one of the schemes, as that scheme encodes it. Every byte string of the
/// scheme's length is a key, so every value is well-formed.
///
/// Encoded as the scheme's tag, then the key's bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    scheme: SignatureScheme,
    bytes: Box<[u8]>,
}

impl PublicKey {
    /// A `scheme` key from its encoding, which must be `scheme.public_key_bytes()` long.
    pub fn new(scheme: SignatureScheme, bytes: &[u8]) -> Result<Self, SchemeLengthError> {
        Ok(Self {
            scheme,
            bytes: boxed_bytes(scheme, scheme.public_key_bytes(), bytes)?,
        })
    }

    /// The key's scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The encoded key, without the scheme's tag.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key's hash: H(`ADDRESS_TAG`, scheme tag || the encoded key). What the state keeps
    /// of a key in an account's stored definition.
    pub fn key_hash(&self) -> KeyHash {
        KeyHash(LedgerHasher::hash(ADDRESS_TAG, &self.encode()))
    }

    /// The address of the account this key controls under the default definition: the key's
    /// hash ([`Self::key_hash`]).
    pub fn address(&self) -> Address {
        Address(self.key_hash().0)
    }
}

/// `PublicKey(<scheme>, address=<hex>)`: a key can be long, and its address identifies it.
impl fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "PublicKey({}, address={})",
            self.scheme,
            self.address()
        )
    }
}

impl Encode for PublicKey {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.scheme.encode_to(out);
        out.extend_from_slice(&self.bytes);
    }
}

impl Decode for PublicKey {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let scheme = SignatureScheme::decode_from(reader)?;
        Ok(Self {
            scheme,
            bytes: reader.take(scheme.public_key_bytes())?.into(),
        })
    }
}

/// A signature of one of the schemes, as that scheme encodes it. Not every ML-DSA-44 byte string
/// decodes to a signature; verification rejects those that do not as
/// [`AuthorizationError::MalformedSignature`]. Every SLH-DSA or SLH-BLAKE2s byte string of the
/// right length does.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    scheme: SignatureScheme,
    bytes: Box<[u8]>,
}

impl Signature {
    /// A `scheme` signature from its encoding, which must be `scheme.signature_bytes()` long.
    pub fn new(scheme: SignatureScheme, bytes: &[u8]) -> Result<Self, SchemeLengthError> {
        Ok(Self {
            scheme,
            bytes: boxed_bytes(scheme, scheme.signature_bytes(), bytes)?,
        })
    }

    /// The signature's scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// `Signature(<scheme>, <first 8 bytes in hex>…)`.
impl fmt::Debug for Signature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Signature({}, ", self.scheme)?;
        for byte in &self.bytes[..8] {
            write!(formatter, "{byte:02x}")?;
        }
        write!(formatter, "…)")
    }
}

/// What the default definition requires to accept a transaction: the account's public
/// key, whose address is H(`ADDRESS_TAG`, scheme tag || key), and a signature by it under the
/// key's scheme. It never reaches the chain.
///
/// Encoded as the public key (the scheme's tag, then the key) and then the signature, whose length
/// the tag fixes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Authorization {
    public_key: PublicKey,
    signature: Signature,
}

/// A key and a signature of different schemes cannot make an authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeMismatch {
    pub key: SignatureScheme,
    pub signature: SignatureScheme,
}

impl fmt::Display for SchemeMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a {} key with a {} signature",
            self.key, self.signature
        )
    }
}

impl std::error::Error for SchemeMismatch {}

/// Why an authorization does not authorize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationError {
    /// The public key is the key of `key_address`, not of the account that must authorize.
    KeyMismatch { key_address: Address },
    /// The signature bytes are not a signature encoding of the scheme (for ML-DSA-44, FIPS 204
    /// Algorithm 27 rejects them).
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
    /// An authorization of `public_key` and `signature`, which must be of the same scheme.
    pub fn new(public_key: PublicKey, signature: Signature) -> Result<Self, SchemeMismatch> {
        if public_key.scheme != signature.scheme {
            return Err(SchemeMismatch {
                key: public_key.scheme,
                signature: signature.scheme,
            });
        }
        Ok(Self {
            public_key,
            signature,
        })
    }

    /// The scheme of the key and the signature.
    pub fn scheme(&self) -> SignatureScheme {
        self.public_key.scheme
    }

    /// The public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// The length of the encoding, in bytes, computed without encoding it: the scheme's tag,
    /// key and signature, whose lengths the scheme fixes. At most [`MAX_AUTHORIZATION_BYTES`].
    pub const fn encoded_len(&self) -> usize {
        self.public_key.scheme.authorization_bytes()
    }

    /// Whether this authorizes the transaction with hash `tx_hash` for `sender` under the default
    /// definition: the key's address is `sender`, and the signature verifies on `tx_hash` under
    /// [`TX_AUTHORIZATION_CONTEXT`].
    pub fn verify_tx(&self, sender: &Address, tx_hash: &TxHash) -> Result<(), AuthorizationError> {
        self.verify(sender, tx_hash.as_bytes(), TX_AUTHORIZATION_CONTEXT)
    }

    /// Whether the signature verifies on `tx_hash` under [`TX_AUTHORIZATION_CONTEXT`] for the
    /// authorization's own key. It says nothing about whose key that is: the caller checks the
    /// key against the account's definition ([`Self::public_key`]).
    pub fn verify_tx_signature(&self, tx_hash: &TxHash) -> Result<(), AuthorizationError> {
        self.verify_signature(tx_hash.as_bytes(), TX_AUTHORIZATION_CONTEXT)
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
        self.verify_signature(message, context)
    }

    fn verify_signature(&self, message: &[u8], context: &[u8]) -> Result<(), AuthorizationError> {
        let key_bytes = self.public_key.as_bytes();
        let signature_bytes = self.signature.as_bytes();
        match self.scheme() {
            SignatureScheme::MlDsa44 => {
                let encoded_key = EncodedVerifyingKey::<MlDsa44>::try_from(key_bytes)
                    .expect("PublicKey::new checked ML-DSA-44's key size");
                let verifying_key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&encoded_key);
                let encoded_signature = EncodedSignature::<MlDsa44>::try_from(signature_bytes)
                    .expect("Signature::new checked ML-DSA-44's signature size");
                let signature = ml_dsa::Signature::<MlDsa44>::decode(&encoded_signature)
                    .ok_or(AuthorizationError::MalformedSignature)?;
                if !verifying_key.verify_with_context(message, context, &signature) {
                    return Err(AuthorizationError::InvalidSignature);
                }
            }
            SignatureScheme::SlhDsaSha2_128s => {
                let verifying_key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(key_bytes)
                    .expect("PublicKey::new checked SLH-DSA-SHA2-128s's key size");
                let signature = slh_dsa::Signature::<Sha2_128s>::try_from(signature_bytes)
                    .map_err(|_| AuthorizationError::MalformedSignature)?;
                verifying_key
                    .try_verify_with_context(message, context, &signature)
                    .map_err(|_| AuthorizationError::InvalidSignature)?;
            }
            SignatureScheme::SlhBlake2s128s => {
                let (pk_seed, pk_root) = key_bytes.split_at(slh::N);
                let message =
                    slh::pure_message(context, message).expect("both contexts are under 256 bytes");
                if !slh::verify_internal::<Blake2sSlh>(
                    &message,
                    signature_bytes,
                    pk_seed.try_into().expect("half of a 32-byte key"),
                    pk_root.try_into().expect("half of a 32-byte key"),
                ) {
                    return Err(AuthorizationError::InvalidSignature);
                }
            }
        }
        Ok(())
    }
}

impl Encode for Authorization {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.public_key.encode_to(out);
        out.extend_from_slice(&self.signature.bytes);
    }
}

impl Decode for Authorization {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let public_key = PublicKey::decode_from(reader)?;
        let scheme = public_key.scheme;
        let signature = Signature {
            scheme,
            bytes: reader.take(scheme.signature_bytes())?.into(),
        };
        Ok(Self {
            public_key,
            signature,
        })
    }
}

/// Signing failed. For ML-DSA, the rejection-sampling loop of FIPS 204 Algorithm 7 ran out of
/// attempts; the `ml-dsa` crate bounds the loop so this happens with negligible probability, but
/// it is not impossible, so signing reports it. SLH-DSA and SLH-BLAKE2s signing do not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningError;

impl fmt::Display for SigningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "signing found no signature")
    }
}

impl std::error::Error for SigningError {}

/// The secret key of one scheme.
enum SchemeSigningKey {
    /// Boxed: an expanded ML-DSA key is tens of kilobytes.
    MlDsa44(Box<ExpandedSigningKey<MlDsa44>>),
    SlhDsaSha2_128s(slh_dsa::SigningKey<Sha2_128s>),
    /// The four n-byte parts, its seeds zeroized on drop.
    SlhBlake2s128s(slh::SecretKey),
}

/// A signing key of one of the schemes. Secret: it implements neither `Clone` nor `Display`, its
/// `Debug` shows only its scheme and address, and the scheme's crate zeroizes it on drop.
pub struct SigningKey {
    secret_key: SchemeSigningKey,
    public_key: PublicKey,
}

impl SigningKey {
    /// The `scheme` key derived from `seed`, which must be `scheme.seed_bytes()` long: see
    /// [`Self::ml_dsa_44`] and [`Self::slh_dsa_sha2_128s`].
    pub fn from_seed(scheme: SignatureScheme, seed: &[u8]) -> Result<Self, SchemeLengthError> {
        let wrong_length = SchemeLengthError {
            scheme,
            expected: scheme.seed_bytes(),
            len: seed.len(),
        };
        match scheme {
            SignatureScheme::MlDsa44 => seed
                .try_into()
                .map(Self::ml_dsa_44)
                .map_err(|_| wrong_length),
            SignatureScheme::SlhDsaSha2_128s => seed
                .try_into()
                .map(Self::slh_dsa_sha2_128s)
                .map_err(|_| wrong_length),
            SignatureScheme::SlhBlake2s128s => seed
                .try_into()
                .map(Self::slh_blake2s_128s)
                .map_err(|_| wrong_length),
        }
    }

    /// The ML-DSA-44 key derived from `seed`, ML-DSA's `ξ` (FIPS 204 Algorithm 6,
    /// ML-DSA.KeyGen_internal). The seed is the whole secret: it must come from a cryptographic
    /// RNG and stay secret. This function zeroizes its own copy; the caller zeroizes `seed`.
    pub fn ml_dsa_44(seed: &[u8; 32]) -> Self {
        // Copied once, from the borrowed seed, into a value this function zeroizes.
        let mut ml_dsa_seed =
            Seed::try_from(seed.as_slice()).expect("32 bytes is ML-DSA's seed size");
        let expanded_key = ExpandedSigningKey::<MlDsa44>::from_seed(&ml_dsa_seed);
        ml_dsa_seed.zeroize();
        let public_key = PublicKey::new(
            SignatureScheme::MlDsa44,
            expanded_key.verifying_key().encode().as_slice(),
        )
        .expect("ML-DSA-44 encodes keys at its key size");
        Self {
            secret_key: SchemeSigningKey::MlDsa44(Box::new(expanded_key)),
            public_key,
        }
    }

    /// The SLH-DSA-SHA2-128s key derived from `seed`, which is `SK.seed || SK.prf || PK.seed`,
    /// 16 bytes each (FIPS 205 Algorithm 18, slh_keygen_internal). The seed is the whole secret:
    /// it must come from a cryptographic RNG and stay secret; the caller zeroizes it.
    pub fn slh_dsa_sha2_128s(seed: &[u8; 48]) -> Self {
        let (sk_seed, rest) = seed.split_at(16);
        let (sk_prf, pk_seed) = rest.split_at(16);
        let secret_key =
            slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
        let verifying_key: &slh_dsa::VerifyingKey<Sha2_128s> = secret_key.as_ref();
        let public_key = PublicKey::new(
            SignatureScheme::SlhDsaSha2_128s,
            verifying_key.to_bytes().as_slice(),
        )
        .expect("SLH-DSA-SHA2-128s encodes keys at its key size");
        Self {
            secret_key: SchemeSigningKey::SlhDsaSha2_128s(secret_key),
            public_key,
        }
    }

    /// The SLH-BLAKE2s-128s key derived from `seed`, which is `SK.seed || SK.prf || PK.seed`, 16
    /// bytes each, as for SLH-DSA (FIPS 205 Algorithm 18, slh_keygen_internal, over BLAKE2s). The
    /// seed is the whole secret: it must come from a cryptographic RNG and stay secret; the caller
    /// zeroizes it.
    pub fn slh_blake2s_128s(seed: &[u8; 48]) -> Self {
        // Copied from the borrowed seed straight into the key, which zeroizes them on drop.
        let mut secret_key = slh::SecretKey {
            sk_seed: [0; slh::N],
            sk_prf: [0; slh::N],
            pk_seed: [0; slh::N],
            pk_root: [0; slh::N],
        };
        secret_key.sk_seed.copy_from_slice(&seed[..slh::N]);
        secret_key.sk_prf.copy_from_slice(&seed[slh::N..2 * slh::N]);
        secret_key.pk_seed.copy_from_slice(&seed[2 * slh::N..]);
        secret_key.pk_root =
            slh::keygen_internal::<Blake2sSlh>(&secret_key.sk_seed, &secret_key.pk_seed);
        let public_key = PublicKey::new(
            SignatureScheme::SlhBlake2s128s,
            &[secret_key.pk_seed, secret_key.pk_root].concat(),
        )
        .expect("PK.seed || PK.root is 32 bytes");
        Self {
            secret_key: SchemeSigningKey::SlhBlake2s128s(secret_key),
            public_key,
        }
    }

    /// The key's scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.public_key.scheme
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

    fn authorize(&self, message: &[u8], context: &[u8]) -> Result<Authorization, SigningError> {
        // Both contexts are constants under the 255-byte limit, so the only error left is
        // ML-DSA's rejection loop running out.
        let signature_bytes = match &self.secret_key {
            SchemeSigningKey::MlDsa44(secret_key) => secret_key
                .sign_deterministic(message, context)
                .map_err(|_| SigningError)?
                .encode()
                .to_vec(),
            SchemeSigningKey::SlhDsaSha2_128s(secret_key) => secret_key
                .try_sign_with_context(message, context, None)
                .map_err(|_| SigningError)?
                .to_bytes()
                .to_vec(),
            // Deterministic: opt_rand is PK.seed (FIPS 205 Algorithm 22).
            SchemeSigningKey::SlhBlake2s128s(secret_key) => slh::sign_internal::<Blake2sSlh>(
                &slh::pure_message(context, message).expect("both contexts are under 256 bytes"),
                secret_key,
                &secret_key.pk_seed,
            ),
        };
        let signature = Signature::new(self.scheme(), &signature_bytes)
            .expect("each scheme encodes signatures at its signature size");
        Ok(Authorization::new(self.public_key.clone(), signature)
            .expect("the key and the signature are of this key's scheme"))
    }
}

/// `SigningKey(<scheme>, address=<hex>)`: never key material.
impl fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SigningKey({}, address={})",
            self.scheme(),
            self.address()
        )
    }
}

#[cfg(test)]
#[path = "authorization_test.rs"]
mod authorization_test;
