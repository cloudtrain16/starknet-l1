//! Transactions: the body a sender signs, its hash, and the body with its authorization, which is
//! what a wallet sends to the network and a block holds. Also the values a body is made of:
//! addresses, amounts, nonces, transfers and account definitions.
//!
//! A body names what it pays for block space as two values per unit of gas (original design §2.4): `price`,
//! the most it pays in all, and `priority`, the most of that which goes to the block's producer.
//! The block's base price is burned; the producer gets what `price` leaves above it, up to
//! `priority`.

use core::fmt;
use core::ops::{Deref, DerefMut};

use crate::LedgerHasher;
use crate::authorization::{Authorization, AuthorizationError, MAX_AUTHORIZATION_BYTES};
use crate::encoding::{BoundedBytes, BoundedVec, Decode, DecodeError, Encode, Reader, encode_len};
use crate::fee::priority_fee_per_gas;
use crate::hash::{DIGEST_LEN, Digest, DomainTag, LedgerHash};
use crate::transaction_kinds::{SignerKeyHashes, VerifyError};

/// Most transfers in one transaction: a body holds 0 to 16, and longer lists are rejected when
/// built or decoded. The original design gives the list no bound (Definition 1) and leaves the bound on a
/// transaction's size open (Section 8, Transaction size), so the cap is this implementation's and
/// its value a placeholder. `docs/P2P_DESIGN.md` records it among the differences from the original design.
pub const MAX_RECIPIENTS: usize = 16;
/// Longest account definition, in bytes. Room for a multisig definition holding several ML-DSA
/// public keys (1,312 to 2,592 bytes each). Placeholder: the definition language and its bound
/// are open (Section 8).
pub const MAX_DEFINITION_BYTES: usize = 16_384;
/// Bytes of an encoded [`Amount`].
pub const AMOUNT_BYTES: usize = 16;
/// Bytes of an encoded [`Nonce`].
pub const NONCE_BYTES: usize = 8;
/// Bytes of an encoded [`Transfer`]: the recipient, then the amount.
pub const TRANSFER_BYTES: usize = DIGEST_LEN + AMOUNT_BYTES;
/// Bytes of an encoded [`TxBody`] with no transfers and no definition: the sender, the nonce, the
/// two prices, and the two 4-byte length prefixes.
pub const MIN_TX_BODY_BYTES: usize = DIGEST_LEN + NONCE_BYTES + 2 * AMOUNT_BYTES + 4 + 4;
/// Longest encoded [`TxBody`]: [`MAX_RECIPIENTS`] transfers and a definition of
/// [`MAX_DEFINITION_BYTES`]. Every field is capped, so no body encodes longer, whether built or
/// decoded.
pub const MAX_TX_BODY_BYTES: usize =
    MIN_TX_BODY_BYTES + MAX_RECIPIENTS * TRANSFER_BYTES + MAX_DEFINITION_BYTES;
/// Longest encoded [`Transaction`], in bytes: the longest body and the longest authorization of
/// any scheme. Every field is capped or fixed by its scheme, so no transaction encodes longer, and
/// code that receives raw requests can reject anything longer before decoding it.
pub const MAX_TRANSACTION_BYTES: usize = MAX_TX_BODY_BYTES + MAX_AUTHORIZATION_BYTES;

/// Domain tag of the transaction hash.
pub const TX_HASH_TAG: DomainTag = DomainTag::new("SNPQ/TX/v0");

macro_rules! digest_newtype {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
        pub struct $name(pub Digest);

        impl From<[u8; DIGEST_LEN]> for $name {
            fn from(bytes: [u8; DIGEST_LEN]) -> Self {
                Self(Digest(bytes))
            }
        }

        impl Deref for $name {
            type Target = Digest;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl Encode for $name {
            fn encode_to(&self, out: &mut Vec<u8>) {
                self.0.encode_to(out);
            }
        }

        impl Decode for $name {
            fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
                Digest::decode_from(reader).map(Self)
            }
        }
    };
}

digest_newtype!(
    /// An account address. Under the default definition it is the hash of the account's public
    /// key (see the `authorization` module).
    Address
);
digest_newtype!(
    /// A transaction hash. In type names here, `Tx` abbreviates "transaction".
    TxHash
);
digest_newtype!(
    /// The hash of a public key with its scheme: what the state keeps of a key that signs for
    /// an account, in place of the key (see `PublicKey::key_hash`).
    KeyHash
);

/// An amount of STRK in base units.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Amount(pub u128);

impl Deref for Amount {
    type Target = u128;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Amount {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Display for Amount {
    /// The amount in base units, as a plain integer.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Encode for Amount {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl Decode for Amount {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u128().map(Self)
    }
}

/// An account's sequence number (Section 2.2). It starts at zero and advances by one with every
/// transaction of the account that executes; a transaction carries the nonce it expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Nonce(pub u64);

impl Deref for Nonce {
    type Target = u64;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for Nonce {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl Encode for Nonce {
    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl Decode for Nonce {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        reader.read_u64().map(Self)
    }
}

/// One transfer of a transaction: `amount` to `recipient`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Transfer {
    pub recipient: Address,
    pub amount: Amount,
}

impl Encode for Transfer {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.recipient.encode_to(out);
        self.amount.encode_to(out);
    }
}

impl Decode for Transfer {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            recipient: Address::decode_from(reader)?,
            amount: Amount::decode_from(reader)?,
        })
    }
}

/// The transfers of one transaction, at most [`MAX_RECIPIENTS`].
pub type Transfers = BoundedVec<Transfer, MAX_RECIPIENTS>;

/// Whether every one of `transfers` moves a positive amount (the Amount rule); true of no
/// transfers. A zero amount would move nothing and create an empty record, which the state
/// cannot tell from no record.
pub fn have_positive_amounts(transfers: &[Transfer]) -> bool {
    transfers.iter().all(|transfer| *transfer.amount > 0)
}

/// The sum of the amounts of `transfers`, or `None` if it overflows a `u128`: what they take
/// from the sender's balance, in the original design's transaction and in the transaction kinds alike.
pub fn total_amount(transfers: &[Transfer]) -> Option<Amount> {
    transfers
        .iter()
        .try_fold(0u128, |total, transfer| total.checked_add(*transfer.amount))
        .map(Amount)
}

/// An account definition: an authorization program with its parameters (Section 2.1), 1 to
/// [`MAX_DEFINITION_BYTES`] bytes. Opaque here, since the definition language is open (Section 8).
/// Never empty, so a body's empty definition field always means "no change".
///
/// Reserved: block producers do not support definitions yet and refuse every transaction that
/// carries one, so every account has the default definition.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Definition(BoundedBytes<MAX_DEFINITION_BYTES>);

/// Why bytes cannot be a [`Definition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefinitionError {
    /// A definition has at least one byte.
    Empty,
    /// `len` bytes, more than [`MAX_DEFINITION_BYTES`].
    OverCap { len: usize },
}

impl fmt::Display for DefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(formatter, "a definition cannot be empty"),
            Self::OverCap { len } => write!(
                formatter,
                "a definition of {len} bytes is above the cap {MAX_DEFINITION_BYTES}"
            ),
        }
    }
}

impl std::error::Error for DefinitionError {}

impl Definition {
    /// Wraps `bytes`, rejecting an empty definition or more than [`MAX_DEFINITION_BYTES`] bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DefinitionError> {
        if bytes.is_empty() {
            return Err(DefinitionError::Empty);
        }
        let len = bytes.len();
        BoundedBytes::new(bytes)
            .map(Self)
            .map_err(|_| DefinitionError::OverCap { len })
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Number of bytes; at least 1.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false: a definition has at least one byte.
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Encodes an optional definition as one length-prefixed byte string, empty for `None`. A
/// [`Definition`] is never empty, so every value has exactly one encoding.
fn encode_definition(definition: Option<&Definition>, out: &mut Vec<u8>) {
    match definition {
        Some(definition) => definition.0.encode_to(out),
        None => encode_len(0, out),
    }
}

/// Reads an optional definition: an empty byte string is `None`.
fn decode_definition(reader: &mut Reader<'_>) -> Result<Option<Definition>, DecodeError> {
    let bytes = BoundedBytes::decode_named(reader, "TxBody.definition")?;
    Ok((!bytes.is_empty()).then_some(Definition(bytes)))
}

/// A transaction body: what the sender signs.
///
/// Encoded as its fields in declaration order: the sender, the nonce, the two prices, the
/// transfers (a `u32` count, then each recipient and amount), and the definition (a `u32`
/// length, then its bytes; length 0 for no definition).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxBody {
    /// The account that pays, and whose nonce the transaction uses.
    pub sender: Address,
    /// The sender's nonce this transaction expects.
    pub nonce: Nonce,
    /// The most the transaction pays per unit of gas; a block includes it only if its base
    /// price is at most this. The block's base price times the gas is burned.
    pub price: Amount,
    /// The most of `price`, per unit of gas, that goes to the block's producer.
    pub priority: Amount,
    /// The transfers, in order.
    pub transfers: Transfers,
    /// A new definition for the sender's account, or `None` to keep the current one.
    pub definition: Option<Definition>,
}

impl TxBody {
    /// The transaction hash: the ledger hash under [`TX_HASH_TAG`] of the body's canonical
    /// encoding. The authorization is not part of it.
    pub fn tx_hash(&self) -> TxHash {
        TxHash(LedgerHasher::hash(TX_HASH_TAG, &self.encode()))
    }

    /// The length of the body's canonical encoding, in bytes, computed without encoding it.
    pub fn encoded_len(&self) -> usize {
        MIN_TX_BODY_BYTES
            + self.transfers.len() * TRANSFER_BYTES
            + self.definition.as_ref().map_or(0, Definition::len)
    }

    /// The sum of the transfer amounts ([`total_amount`]), or `None` if it overflows a `u128`.
    pub fn total_transferred(&self) -> Option<Amount> {
        total_amount(self.transfers.as_slice())
    }

    /// Whether every transfer moves a positive amount ([`have_positive_amounts`]).
    pub fn has_positive_amounts(&self) -> bool {
        have_positive_amounts(self.transfers.as_slice())
    }

    /// The priority fee per unit of gas in a block at `base_price` (original design §2.4): what `price`
    /// leaves above the base price, up to `priority`. `None` if `price` is below `base_price`:
    /// such a block cannot include the transaction.
    pub fn priority_fee(&self, base_price: u128) -> Option<Amount> {
        priority_fee_per_gas(self.price, self.priority, base_price)
    }
}

impl Encode for TxBody {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.sender.encode_to(out);
        self.nonce.encode_to(out);
        self.price.encode_to(out);
        self.priority.encode_to(out);
        self.transfers.encode_to(out);
        encode_definition(self.definition.as_ref(), out);
    }
}

impl Decode for TxBody {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            sender: Address::decode_from(reader)?,
            nonce: Nonce::decode_from(reader)?,
            price: Amount::decode_from(reader)?,
            priority: Amount::decode_from(reader)?,
            transfers: Transfers::decode_named(reader, "TxBody.transfers")?,
            definition: decode_definition(reader)?,
        })
    }
}

/// A transaction: a body and the authorization the sender's definition requires to accept it,
/// which under the default definition is one signature on the transaction hash.
///
/// Identified by `body.tx_hash()`, never by the authorization. The derived equality and `Hash`
/// compare the whole value, authorization included, so two authorizations of one body are unequal
/// values of the same transaction: key maps and deduplication on the tx_hash, not on
/// `Transaction`.
///
/// Encoded as `body || authorization`, with no framing between them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Transaction {
    pub body: TxBody,
    pub authorization: Authorization,
}

impl Transaction {
    /// The longest encoding, in bytes: [`MAX_TRANSACTION_BYTES`]. A stand-in under the name the
    /// account design's [`Transaction`](crate::transaction_kinds::Transaction) gives its bound,
    /// so code can move to that name before the node moves to that transaction; it is removed
    /// then, with every other stand-in here.
    pub const MAX_ENCODED_BYTES: usize = MAX_TRANSACTION_BYTES;

    /// The transaction hash, `body.tx_hash()`.
    pub fn tx_hash(&self) -> TxHash {
        self.body.tx_hash()
    }

    /// Whether the authorization authorizes this body for its sender under the default
    /// definition: the key's address is the sender, and the signature verifies on the
    /// transaction hash.
    pub fn verify(&self) -> Result<(), AuthorizationError> {
        self.authorization
            .verify_tx(&self.body.sender, &self.tx_hash())
    }

    // Stand-ins under the names of the account design's transaction
    // (`transaction_kinds::Transaction`), so code can read either through the same methods
    // before the node moves to that transaction. They are removed then, with this type.

    /// The body's sender, always present. A stand-in for the account design's method, which
    /// gives `None` for a cancel and an execute.
    pub fn sender(&self) -> Option<Address> {
        Some(self.body.sender)
    }

    /// The body's nonce, always present. A stand-in for the account design's method, which
    /// gives `None` for a cancel and an execute.
    pub fn nonce(&self) -> Option<Nonce> {
        Some(self.body.nonce)
    }

    /// The length of the encoding, in bytes, computed without encoding it: the body, then the
    /// authorization. At most [`Self::MAX_ENCODED_BYTES`]. A stand-in for the account design's
    /// method.
    pub fn encoded_len(&self) -> usize {
        self.body.encoded_len() + self.authorization.encoded_len()
    }

    /// How many signatures the transaction carries: always 1, its sender's. A stand-in for the
    /// account design's method, which gives 0 to 2.
    pub fn num_signatures(&self) -> usize {
        1
    }

    /// The transaction's one signature, its sender's, always present. A stand-in for the
    /// account design's method, which gives `None` for a transaction that carries none or two.
    pub fn sole_signature(&self) -> Option<&Authorization> {
        Some(&self.authorization)
    }

    /// The hash of the key that signs, not verified, as the owner's; never a custodian's. A
    /// stand-in for the account design's method. Under the default definition the key's hash
    /// is the sender's address once [`Self::verify`] passes.
    pub fn signer_key_hashes(&self) -> SignerKeyHashes {
        SignerKeyHashes {
            owner: Some(self.authorization.public_key().key_hash()),
            custodian: None,
        }
    }

    /// Always `Ok`: the sender's key is checked with its signature, by
    /// [`Self::verify_signatures`]. A stand-in for the account design's method.
    pub fn check_signer_keys(&self) -> Result<(), VerifyError> {
        Ok(())
    }

    /// [`Self::verify`], and the key that signed when it passes. A stand-in for the account
    /// design's method. Unlike that one, it checks the key against the sender, as `verify`
    /// does: this transaction's sender is its key's address, so that check needs no state.
    ///
    /// # Errors
    ///
    /// [`VerifyError::Authorization`] with what [`Self::verify`] returns.
    pub fn verify_signatures(&self) -> Result<SignerKeyHashes, VerifyError> {
        self.verify().map_err(VerifyError::Authorization)?;
        Ok(self.signer_key_hashes())
    }

    /// A copy of the body. A stand-in for the account design's method, which builds its body
    /// from its kind; here it is the `body` field.
    pub fn body(&self) -> TxBody {
        self.body.clone()
    }

    /// The body, with the authorization dropped. A stand-in for the account design's method.
    pub fn into_body(self) -> TxBody {
        self.body
    }
}

impl Encode for Transaction {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.body.encode_to(out);
        self.authorization.encode_to(out);
    }
}

impl Decode for Transaction {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            body: TxBody::decode_from(reader)?,
            authorization: Authorization::decode_from(reader)?,
        })
    }
}

#[cfg(test)]
#[path = "transaction_test.rs"]
mod transaction_test;
