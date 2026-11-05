//! Deterministic fake data for tests, simulations and demos: fake transaction outputs and the
//! seeded byte stream behind them.
//!
//! Everything here is deterministic from a seed, so a failing test reproduces exactly. Nothing
//! here makes proofs, so it is safe to link anywhere, the demo included; the `mocks` crate adds
//! mock proofs on top. The randomness is not secret, so nothing here is fit for production keys
//! or salts.

mod rng;
mod tx_generator;

pub use rng::FakeRng;
pub use tx_generator::{FakeTxGenerator, MIN_FAKE_FEE_AGG};
