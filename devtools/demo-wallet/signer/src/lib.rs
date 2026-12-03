//! The demo wallet's signer: `ledger_core` compiled to WebAssembly, so the browser derives a
//! devnet's funded keys and builds, prices, signs and decodes transfers with the code the node
//! runs. For development and testing on devnets only: keys live in the browser's memory, and
//! anyone can derive a devnet's funded keys.
//!
//! Values cross to JavaScript as JSON strings, in the node API's conventions: amounts as
//! decimal strings (a `u128` does not fit a JavaScript number), hashes, addresses and byte
//! strings as `0x` and lowercase hex.
//!
//! It builds the transaction format the node runs today, `ledger_core::transaction`. When the
//! node moves to `ledger_core::transaction_kinds` (milestone M2 of the transactions work plan),
//! this crate moves with it.

mod decimal_amount;
mod funded_seed;
mod hex_bytes;
mod js_api;
mod seed_key;
mod transaction_view;
mod transfer;

pub use decimal_amount::{AmountError, parse_amount};
pub use funded_seed::{FUNDED_KEY_TAG, funded_seed};
pub use hex_bytes::{HexError, from_hex, from_hex_capped, parse_address, to_hex};
pub use js_api::WalletKey;
pub use seed_key::{SeedKeyError, key_from_seed_hex};
pub use transaction_view::{TransactionView, TransferView, view_transaction};
pub use transfer::{
    SignedTransfer, TransferError, TransferLine, TransferPreview, TransferRequest,
    preview_transfer, sign_transfer, transfer_body,
};
