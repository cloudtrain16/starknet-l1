use ledger_core::{SignatureScheme, SigningKey};

use super::funded_seed;

const SLH_SHA2: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;
const SLH_BLAKE2S: SignatureScheme = SignatureScheme::SlhBlake2s128s;

/// Funded accounts' addresses as `(network, scheme, index, address hex)`, as the devnet derives
/// them. `starknet-pq-devnet`'s `chain_params_test.rs` pins the same table against the devnet's
/// own derivation, so a change there that this copy does not follow fails one of the two. The
/// SLH-BLAKE2s-128s accounts 500 and 511 are also what a running devnet showed for them.
#[rustfmt::skip]
const PINNED_FUNDED_ADDRESSES: &[(u64, SignatureScheme, u64, &str)] = &[
    (1, SLH_SHA2, 0, "226b2db38968ce2e5b653e8595c052f822900ef2e2a043cdf74cbda6b5798006"),
    (1, SLH_SHA2, 1, "eb325ddd226f84374c3b4e4b8387c456e1fd5dbe125f25bf23ea4dc06596dcfc"),
    (1, SLH_SHA2, 2, "c1da43a15d861cf6befea055fda3096ae3490367ebba19ab46f36812b41fc115"),
    (1, SLH_BLAKE2S, 0, "117616b21a68d949f5813f8b7589c46a010a69fcf8786ae3b0fc184ad4563aef"),
    (1, SLH_BLAKE2S, 1, "744da027e2d9fa49c926c03359a3d76fb7e436e98b929c8a9a6ab9d70d7c30cb"),
    (1, SLH_BLAKE2S, 2, "cd6ca6f6d1f65c53d3907e638f13d46730a5d1c3557774e2bcbabc46ef605187"),
    (1, SLH_BLAKE2S, 500, "0f9450c47841801ab60e943a4e83c59e47a5cb464eea3dd132104df8ef1492d3"),
    (1, SLH_BLAKE2S, 511, "1a4eafcf6e443b78b953e13bab5146287aab9320f9cb070975f867b705a7315c"),
    (7, SLH_BLAKE2S, 0, "905a3f0e9e3225e200d506acb4192011dd57020410f1fcfe2614c755bc295042"),
    (7, SLH_BLAKE2S, 1, "0e8d933c88893aae1f551f16580c49ca3fbf4a680df3ad95f3ff0027cbf814ba"),
];

#[test]
fn gives_the_devnet_s_pinned_addresses() {
    for &(network, scheme, index, address_hex) in PINNED_FUNDED_ADDRESSES {
        let address = SigningKey::from_seed(scheme, &funded_seed(network, index, scheme))
            .expect("funded_seed has the scheme's seed length")
            .address();
        // `Display`: 64 lowercase hex digits, no `0x`.
        let hex = address.to_string();
        assert_eq!(
            hex,
            address_hex,
            "network {network}, {}, account {index}",
            scheme.name()
        );
    }
}

#[test]
fn pins_every_scheme() {
    for scheme in SignatureScheme::ALL {
        assert!(
            PINNED_FUNDED_ADDRESSES
                .iter()
                .any(|&(_, pinned, _, _)| pinned == scheme),
            "no pinned address for {}",
            scheme.name()
        );
    }
}

#[test]
fn has_the_scheme_s_seed_length() {
    for scheme in SignatureScheme::ALL {
        assert_eq!(funded_seed(1, 448, scheme).len(), scheme.seed_bytes());
    }
}
