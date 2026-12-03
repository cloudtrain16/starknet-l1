//! A wallet on a non-producing node. The node validates blocks and supplies account balances
//! and nonces. The wallet keeps one transaction pending per account until its nonce is used
//! (design §4.4).
//!
//! [`wallet`] holds the keys and pending transactions. [`wallet_loop`] reads account state,
//! submits payments, and reannounces pending transactions to peers.

pub mod wallet;
pub mod wallet_loop;
