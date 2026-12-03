//! What JavaScript calls: a key type, and free functions that take and return JSON strings.
//! Each is a thin wrapper over the crate's Rust functions, which the native tests cover.

use ledger_core::{MAX_TRANSACTION_BYTES, SignatureScheme, SigningKey};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::decimal_amount::parse_amount;
use crate::funded_seed::funded_seed;
use crate::hex_bytes::{from_hex_capped, parse_address, to_hex};
use crate::seed_key::key_from_seed_hex;
use crate::transaction_view::view_transaction;
use crate::transfer::{TransferRequest, preview_transfer, sign_transfer, transfer_body};

/// A devnet account's signing key, held in the browser's memory. JavaScript sees its address
/// and public key, never the key. The signer worker keeps every key it loads until the worker
/// ends, so it never calls `free()`; a caller that drops a key early frees it with `free()`.
#[wasm_bindgen]
pub struct WalletKey {
    signing_key: SigningKey,
}

#[wasm_bindgen]
impl WalletKey {
    /// The key of funded account `index` of the devnet with network id `network`, under the
    /// signature scheme its standard names `scheme_name` (for example `SLH-BLAKE2s-128s`).
    pub fn funded(network: u64, index: u32, scheme_name: &str) -> Result<WalletKey, JsError> {
        let scheme = scheme_named(scheme_name)?;
        // A funded seed is public, but `from_seed` leaves wiping it to its caller all the same.
        let seed = Zeroizing::new(funded_seed(network, u64::from(index), scheme));
        let signing_key = SigningKey::from_seed(scheme, &seed).map_err(to_js_error)?;
        Ok(Self { signing_key })
    }

    /// The key that `seed_hex` (`0x` and the scheme's seed length in hex, drawn at random by the
    /// browser) gives under the scheme named `scheme_name`: an account made in the wallet.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(scheme_name: &str, seed_hex: &str) -> Result<WalletKey, JsError> {
        let scheme = scheme_named(scheme_name)?;
        let signing_key = key_from_seed_hex(scheme, seed_hex).map_err(to_js_error)?;
        Ok(Self { signing_key })
    }

    /// The account's address, `0x` and 64 hex digits.
    #[wasm_bindgen(getter)]
    pub fn address(&self) -> String {
        to_hex(self.signing_key.address().as_bytes())
    }

    /// The public key, `0x` hex.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> String {
        to_hex(self.signing_key.public_key().as_bytes())
    }

    /// The signature scheme, as its standard names it.
    #[wasm_bindgen(getter)]
    pub fn scheme(&self) -> String {
        self.signing_key.scheme().name().to_owned()
    }

    /// The transfer `request_json` (a `TransferRequest`) asks for, from this key's account,
    /// signed: a `SignedTransfer` as JSON.
    #[wasm_bindgen(js_name = signTransfer)]
    pub fn sign_transfer(&self, request_json: &str) -> Result<String, JsError> {
        let request = parse_request(request_json)?;
        let body = transfer_body(self.signing_key.address(), &request).map_err(to_js_error)?;
        let signed = sign_transfer(&self.signing_key, body).map_err(to_js_error)?;
        to_json(&signed)
    }
}

/// The cost of the transfer `request_json` asks for from `sender`, an account holding
/// `balance`, where `num_created_records` recipients have no record, in a block at
/// `base_price`: a `TransferPreview` as JSON. Amounts are decimal strings.
#[wasm_bindgen(js_name = previewTransfer)]
pub fn preview_transfer_json(
    sender: &str,
    request_json: &str,
    num_created_records: u32,
    base_price: &str,
    balance: &str,
) -> Result<String, JsError> {
    let sender = parse_address(sender).map_err(to_js_error)?;
    let request = parse_request(request_json)?;
    let base_price = parse_amount(base_price).map_err(to_js_error)?;
    let balance = parse_amount(balance).map_err(to_js_error)?;
    let body = transfer_body(sender, &request).map_err(to_js_error)?;
    let num_created_records =
        usize::try_from(num_created_records).map_err(|error| JsError::new(&error.to_string()))?;
    let preview =
        preview_transfer(&body, num_created_records, base_price, balance).map_err(to_js_error)?;
    to_json(&preview)
}

/// The transaction `raw_hex` encodes, as a `TransactionView` in JSON.
#[wasm_bindgen(js_name = decodeTransaction)]
pub fn decode_transaction_json(raw_hex: &str) -> Result<String, JsError> {
    let raw = from_hex_capped(raw_hex, MAX_TRANSACTION_BYTES).map_err(to_js_error)?;
    let view = view_transaction(&raw).map_err(to_js_error)?;
    to_json(&view)
}

/// How many bytes a seed of the scheme named `scheme_name` has: what the browser draws for a
/// new account.
#[wasm_bindgen(js_name = seedLength)]
pub fn seed_length(scheme_name: &str) -> Result<usize, JsError> {
    Ok(scheme_named(scheme_name)?.seed_bytes())
}

/// The most gas one block may use (`ledger_core::BLOCK_GAS_LIMIT`): what the chain panel
/// measures a block's fill against, since the API does not report it.
#[wasm_bindgen(js_name = blockGasLimit)]
pub fn block_gas_limit() -> u64 {
    ledger_core::BLOCK_GAS_LIMIT
}

/// The names of the signature schemes this build signs with, in tag order.
#[wasm_bindgen(js_name = schemeNames)]
pub fn scheme_names() -> Vec<String> {
    SignatureScheme::ALL
        .iter()
        .map(|scheme| scheme.name().to_owned())
        .collect()
}

fn scheme_named(name: &str) -> Result<SignatureScheme, JsError> {
    SignatureScheme::ALL
        .into_iter()
        .find(|scheme| scheme.name() == name)
        .ok_or_else(|| JsError::new(&format!("no signature scheme is named {name}")))
}

fn parse_request(request_json: &str) -> Result<TransferRequest, JsError> {
    serde_json::from_str(request_json).map_err(|error| JsError::new(&error.to_string()))
}

fn to_json(value: &impl serde::Serialize) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(|error| JsError::new(&error.to_string()))
}

fn to_js_error(error: impl std::error::Error) -> JsError {
    JsError::new(&error.to_string())
}
