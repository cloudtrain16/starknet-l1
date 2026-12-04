//! The key seed of a devnet's funded account, derived as `starknet-pq-devnet` derives it
//! (`ChainParams::funded_seed`, private there): ledger-hash blocks of `(network id, index,
//! counter)` under [`FUNDED_KEY_TAG`], concatenated and cut to the scheme's seed length.
//!
//! A copy, because the devnet crate pulls in tokio, which does not build for WebAssembly. The
//! tests check it against addresses the devnet's own tests pin too, so a change to either
//! derivation fails one of them. Once the derivation is in a crate without tokio, this copy
//! goes.

use ledger_core::{DomainTag, LedgerHash, LedgerHasher, SignatureScheme};

/// Domain tag of a funded account's key seed: the devnet's `FUNDED_KEY_TAG`.
pub const FUNDED_KEY_TAG: DomainTag = DomainTag::new("SNPQ/DEVNET-ACCOUNT/v0");

/// The key seed of funded account `index` of the devnet with network id `network`, of
/// `scheme`'s seed length. Account `index` is the same account whatever the number of funded
/// accounts.
pub fn funded_seed(network: u64, index: u64, scheme: SignatureScheme) -> Vec<u8> {
    let num_seed_bytes = scheme.seed_bytes();
    let mut seed = Vec::with_capacity(num_seed_bytes);
    let mut counter = 0u64;
    while seed.len() < num_seed_bytes {
        let preimage = [
            network.to_be_bytes(),
            index.to_be_bytes(),
            counter.to_be_bytes(),
        ]
        .concat();
        let block = LedgerHasher::hash(FUNDED_KEY_TAG, &preimage);
        seed.extend_from_slice(block.as_bytes());
        counter += 1;
    }
    seed.truncate(num_seed_bytes);
    seed
}

#[cfg(test)]
#[path = "funded_seed_test.rs"]
mod funded_seed_test;
