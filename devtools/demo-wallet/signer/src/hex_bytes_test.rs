use ledger_core::{Address, Digest};
use proptest::prelude::*;

use super::{HexError, from_hex, from_hex_capped, parse_address, to_hex};

#[test]
fn writes_lowercase_with_the_prefix() {
    assert_eq!(to_hex(&[]), "0x");
    assert_eq!(to_hex(&[0x00, 0x0f, 0xab, 0xff]), "0x000fabff");
}

#[test]
fn reads_either_case() {
    assert_eq!(from_hex("0x"), Ok(vec![]));
    assert_eq!(from_hex("0x00fFaB"), Ok(vec![0x00, 0xff, 0xab]));
}

#[test]
fn refuses_malformed_hex() {
    assert_eq!(from_hex("00ff"), Err(HexError::MissingPrefix));
    assert_eq!(from_hex("0X00ff"), Err(HexError::MissingPrefix));
    assert_eq!(
        from_hex("0x0ff"),
        Err(HexError::OddLength { num_digits: 3 })
    );
    assert_eq!(from_hex("0x0g"), Err(HexError::NotHex { position: 1 }));
    assert_eq!(from_hex("0x 0"), Err(HexError::NotHex { position: 0 }));
}

#[test]
fn reads_an_address_of_exactly_32_bytes() {
    let text = format!("0x{}", "ab".repeat(32));
    assert_eq!(parse_address(&text), Ok(Address(Digest([0xab; 32]))));
    assert_eq!(
        parse_address(&format!("0x{}", "ab".repeat(31))),
        Err(HexError::WrongLength {
            expected: 32,
            found: 31
        })
    );
    assert_eq!(
        parse_address(&format!("0x{}", "ab".repeat(33))),
        Err(HexError::TooLong { max_bytes: 32 })
    );
}

#[test]
fn refuses_hex_over_the_cap_before_reading_it() {
    assert_eq!(from_hex_capped("0x00000000", 4), Ok(vec![0, 0, 0, 0]));
    assert_eq!(
        from_hex_capped("0x0000000000", 4),
        Err(HexError::TooLong { max_bytes: 4 })
    );
    // Over the cap is refused first, whatever the characters are.
    assert_eq!(
        from_hex_capped("0xzzzzzzzzzz", 4),
        Err(HexError::TooLong { max_bytes: 4 })
    );
    assert_eq!(from_hex_capped("0x", 0), Ok(vec![]));
}

proptest! {
    #[test]
    fn reads_back_what_it_writes(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        prop_assert_eq!(from_hex(&to_hex(&bytes)), Ok(bytes));
    }
}
