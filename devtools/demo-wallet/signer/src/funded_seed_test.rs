use ledger_core::{SignatureScheme, SigningKey};

use super::funded_seed;

const ML_DSA: SignatureScheme = SignatureScheme::MlDsa44;
const SLH_SHA2: SignatureScheme = SignatureScheme::SlhDsaSha2_128s;
const SLH_BLAKE2S: SignatureScheme = SignatureScheme::SlhBlake2s128s;

/// Funded accounts' addresses as `(network, scheme, index, address hex)`, as the devnet derives
/// them. `starknet-pq-devnet`'s `chain_params_test.rs` pins the same table against the devnet's
/// own derivation, so a change there that this copy does not follow fails one of the two. The
/// SLH-BLAKE2s-128s accounts 500 and 511 are also what a running devnet showed for them.
#[rustfmt::skip]
const PINNED_FUNDED_ADDRESSES: &[(u64, SignatureScheme, u64, &str)] = &[
    (1, ML_DSA, 0, "f8162cb9c72ba3bd309d27d31282cea47ef0de441f996728e5759984e13063b0"),
    (1, ML_DSA, 1, "a01081c0134b0edc0c4745299b66cef1d67877c7b1db4afed485c44bd9d8675a"),
    (1, ML_DSA, 2, "6057b3400cd3b962c59ce617e9effa8cd9e037da63eeb9cc5f2cca311a4045d0"),
    (1, ML_DSA, 448, "e1a5b7588868d4542a8b251161ded96da17b3ae974b190bb7d24a25386a2fde8"),
    (1, ML_DSA, 500, "b5db405362ecdf6f80bae60f1477b901cff6c70b5e6117cde70479d56be162aa"),
    (1, ML_DSA, 511, "350ad300eed114d5ec875788276c2b8169c737af30dfce46a50f2c80c92782dd"),
    (7, ML_DSA, 0, "35050e1918e965e8259ff6de54f04d38542c8c7af54052c7c612b90dee81bdab"),
    (7, ML_DSA, 1, "971be55043c458b4bac6b6c0300aaa9371668f5165e90c6966bfceda577e1132"),
    (1, SLH_SHA2, 0, "226b2db38968ce2e5b653e8595c052f822900ef2e2a043cdf74cbda6b5798006"),
    (1, SLH_SHA2, 1, "eb325ddd226f84374c3b4e4b8387c456e1fd5dbe125f25bf23ea4dc06596dcfc"),
    (1, SLH_SHA2, 2, "c1da43a15d861cf6befea055fda3096ae3490367ebba19ab46f36812b41fc115"),
    (1, SLH_BLAKE2S, 0, "117616b21a68d949f5813f8b7589c46a010a69fcf8786ae3b0fc184ad4563aef"),
    (1, SLH_BLAKE2S, 1, "744da027e2d9fa49c926c03359a3d76fb7e436e98b929c8a9a6ab9d70d7c30cb"),
    (1, SLH_BLAKE2S, 2, "cd6ca6f6d1f65c53d3907e638f13d46730a5d1c3557774e2bcbabc46ef605187"),
    (1, SLH_BLAKE2S, 500, "0f9450c47841801ab60e943a4e83c59e47a5cb464eea3dd132104df8ef1492d3"),
    (1, SLH_BLAKE2S, 511, "1a4eafcf6e443b78b953e13bab5146287aab9320f9cb070975f867b705a7315c"),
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
