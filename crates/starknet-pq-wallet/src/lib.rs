//! A StarknetPQ wallet, as a library on top of a node.
//!
//! The wallet's process runs a node that follows the chain like any other, without producing blocks and
//! without asking peers for their transactions. The node validates and applies every block, so
//! its state holds the balance and the nonce of every account; the wallet reads its own
//! accounts from it and needs no bookkeeping of its own beyond the transactions it sent.
//!
//! - [`wallet`]: the accounts, their keys, the transactions sent, and the decisions: which
//!   account can pay, what is confirmed, what is announced again. No I/O.
//! - [`wallet_loop`]: the task that drives a [`wallet::Wallet`] against a running node.
//!
//! An account has a single live transaction (design §4.4): the wallet sends an account's next
//! transaction only once the previous one is included. Nodes announce a transaction once, so a
//! transaction that is not included after a while is announced again by the wallet, its
//! originator.

pub mod wallet;
pub mod wallet_loop;
