//! Deterministic fake data for tests, simulations and demos: fake accounts, signed fake
//! transactions with the account records that fund them, and the seeded byte stream behind them.
//!
//! Everything here is deterministic from a seed, so a failing test reproduces exactly. Signatures
//! are real ML-DSA or SLH-DSA signatures by fake keys.
//! The randomness is not secret, so nothing here is fit for production keys.

mod fake_account;
mod rng;
mod tx_generator;

pub use fake_account::FakeAccount;
pub use rng::FakeRng;
pub use tx_generator::{
    FakeTx, FakeTxGenerator, MAX_FAKE_MAX_BASE_PRICE, MAX_FAKE_TIP, MIN_FAKE_MAX_BASE_PRICE,
    funded_record,
};
