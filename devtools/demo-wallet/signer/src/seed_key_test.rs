use ledger_core::{SignatureScheme, SigningKey};

use super::{SeedKeyError, key_from_seed_hex};
use crate::funded_seed::funded_seed;
use crate::hex_bytes::{HexError, to_hex};

#[test]
fn gives_the_key_ledger_core_gives_for_the_same_seed() {
    for scheme in SignatureScheme::ALL {
        let seed = vec![9u8; scheme.seed_bytes()];
        let key = key_from_seed_hex(scheme, &to_hex(&seed)).unwrap();
        let expected = SigningKey::from_seed(scheme, &seed).unwrap();
        assert_eq!(key.address(), expected.address(), "{}", scheme.name());
    }
}

#[test]
fn gives_a_funded_account_s_address_from_its_seed() {
    // dev-01's funded account 450, whose address the devnet's derivation gives (funded_seed_test
    // checks the derivation; the wallet's TypeScript tests pin the same address).
    let scheme = SignatureScheme::SlhBlake2s128s;
    let key = key_from_seed_hex(scheme, &to_hex(&funded_seed(1, 450, scheme))).unwrap();
    assert_eq!(
        to_hex(key.address().as_bytes()),
        "0x9e9e145e840ca3d8bbade52673dad2a9d3c94d7fa82aa5f914acdc8fe35f29dc"
    );
}

#[test]
fn gives_the_address_the_browser_build_gives() {
    // The wallet's TypeScript test pins the same seed and address for the WebAssembly build.
    let key = key_from_seed_hex(SignatureScheme::SlhBlake2s128s, &to_hex(&[9; 48])).unwrap();
    assert_eq!(
        to_hex(key.address().as_bytes()),
        "0x507c0a92ac9351f68aaa481d154fd15e62c8a7df7e32ef066e66d850f2ed9eda"
    );
}

#[test]
fn refuses_a_seed_of_another_length() {
    let scheme = SignatureScheme::SlhBlake2s128s;
    assert_eq!(
        key_from_seed_hex(scheme, &to_hex(&[1; 47])).err(),
        Some(SeedKeyError::Length {
            scheme: "SLH-BLAKE2s-128s",
            expected: 48,
            found: 47
        })
    );
    assert_eq!(
        key_from_seed_hex(scheme, &to_hex(&[1; 49])).err(),
        Some(SeedKeyError::Hex(HexError::TooLong { max_bytes: 48 }))
    );
    assert_eq!(
        key_from_seed_hex(SignatureScheme::SlhDsaSha2_128s, &to_hex(&[1; 49])).err(),
        Some(SeedKeyError::Hex(HexError::TooLong { max_bytes: 48 }))
    );
}

#[test]
fn refuses_what_is_not_hex() {
    let scheme = SignatureScheme::SlhDsaSha2_128s;
    assert_eq!(
        key_from_seed_hex(scheme, "zz").err(),
        Some(SeedKeyError::Hex(HexError::MissingPrefix))
    );
    assert_eq!(
        key_from_seed_hex(scheme, &format!("0x{}", "g".repeat(64))).err(),
        Some(SeedKeyError::Hex(HexError::NotHex { position: 0 }))
    );
}

#[test]
fn never_shows_the_seed_in_its_error() {
    let scheme = SignatureScheme::SlhBlake2s128s;
    let seed_hex = to_hex(&[0xab; 47]);
    let error = key_from_seed_hex(scheme, &seed_hex).err().unwrap();
    assert!(!error.to_string().contains("abab"));
    assert!(!format!("{error:?}").contains("abab"));
}
