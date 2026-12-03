use ledger_core::{Address, NetworkId, SignatureScheme, SigningKey};
use starknet_pq_devnet::chain_params::{ChainParams, FundedAccounts};

use super::funded_seed;

/// The addresses of the first `num_accounts` funded accounts of a devnet, as the devnet derives
/// them.
fn devnet_addresses(network: u64, scheme: SignatureScheme, num_accounts: u64) -> Vec<Address> {
    let params = ChainParams {
        network: NetworkId(network),
        difficulty: 1,
        scheme,
        num_funded_accounts: num_accounts,
        block_interval_secs: 10,
        difficulty_period_blocks: None,
    };
    let accounts = FundedAccounts::new(&params);
    (0..accounts.len())
        .map(|index| accounts.address(index))
        .collect()
}

fn wallet_address(network: u64, index: u64, scheme: SignatureScheme) -> Address {
    SigningKey::from_seed(scheme, &funded_seed(network, index, scheme))
        .expect("funded_seed has the scheme's seed length")
        .address()
}

#[test]
fn gives_the_devnet_s_addresses_under_every_scheme() {
    for scheme in SignatureScheme::ALL {
        for (index, devnet_address) in devnet_addresses(1, scheme, 3).iter().enumerate() {
            assert_eq!(
                wallet_address(1, index as u64, scheme),
                *devnet_address,
                "{} account {index}",
                scheme.name()
            );
        }
    }
}

#[test]
fn gives_the_devnet_s_addresses_across_the_people_s_range() {
    // ML-DSA-44 keys derive in well under a millisecond, so all 512 accounts are cheap.
    let scheme = SignatureScheme::MlDsa44;
    let devnet = devnet_addresses(1, scheme, 512);
    for (index, devnet_address) in devnet.iter().enumerate().skip(448) {
        assert_eq!(
            wallet_address(1, index as u64, scheme),
            *devnet_address,
            "account {index}"
        );
    }
}

#[test]
fn gives_another_network_s_addresses_on_another_network() {
    let scheme = SignatureScheme::MlDsa44;
    let network_7 = devnet_addresses(7, scheme, 2);
    assert_eq!(wallet_address(7, 0, scheme), network_7[0]);
    assert_eq!(wallet_address(7, 1, scheme), network_7[1]);
    assert_ne!(wallet_address(1, 0, scheme), network_7[0]);
}

#[test]
fn has_the_scheme_s_seed_length() {
    for scheme in SignatureScheme::ALL {
        assert_eq!(funded_seed(1, 448, scheme).len(), scheme.seed_bytes());
    }
}
