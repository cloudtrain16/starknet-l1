use proptest::prelude::*;

use super::*;

#[test]
fn bytes_are_written_as_0x_and_lowercase_hex() {
    assert_eq!(to_hex(&[]), "0x");
    assert_eq!(to_hex(&[0x00, 0x0f, 0xa0, 0xff]), "0x000fa0ff");
}

#[test]
fn hex_is_read_only_in_the_form_it_is_written_in() {
    assert_eq!(from_hex("0x", 4), Ok(vec![]));
    assert_eq!(from_hex("0x000fa0ff", 4), Ok(vec![0x00, 0x0f, 0xa0, 0xff]));
    assert_eq!(from_hex("000fa0ff", 4), Err(HexError::MissingPrefix));
    assert_eq!(from_hex("", 4), Err(HexError::MissingPrefix));
    assert_eq!(from_hex("0X00", 4), Err(HexError::MissingPrefix));
    assert_eq!(from_hex("0x0", 4), Err(HexError::OddLength));
    assert_eq!(from_hex("0x00f", 4), Err(HexError::OddLength));
    // Uppercase digits, a second prefix, a space, a character of several bytes.
    assert_eq!(
        from_hex("0x00FF", 4),
        Err(HexError::NotLowercaseHex { index: 2 })
    );
    assert_eq!(
        from_hex("0x0x00", 4),
        Err(HexError::NotLowercaseHex { index: 1 })
    );
    assert_eq!(
        from_hex("0x00 1", 4),
        Err(HexError::NotLowercaseHex { index: 2 })
    );
    assert_eq!(
        from_hex("0x0é0", 4),
        Err(HexError::NotLowercaseHex { index: 1 })
    );
}

#[test]
fn hex_longer_than_the_cap_is_refused_before_it_is_decoded() {
    assert_eq!(from_hex("0x0102", 2), Ok(vec![1, 2]));
    assert_eq!(
        from_hex("0x010203", 2),
        Err(HexError::TooLong { max_bytes: 2 })
    );
    // The digits past the cap are not looked at: they are not hex here.
    assert_eq!(
        from_hex("0x0102zz", 2),
        Err(HexError::TooLong { max_bytes: 2 })
    );
}

#[test]
fn a_digest_is_exactly_32_bytes_of_hex() {
    let hex = format!("0x{}", "ab".repeat(32));
    assert_eq!(digest_from_hex(&hex), Ok(Digest([0xab; 32])));
    assert_eq!(
        digest_from_hex(&format!("0x{}", "ab".repeat(31))),
        Err(HexError::WrongLength {
            expected: 32,
            found: 31
        })
    );
    assert_eq!(
        digest_from_hex(&format!("0x{}", "ab".repeat(33))),
        Err(HexError::WrongLength {
            expected: 32,
            found: 33
        })
    );
    assert_eq!(
        digest_from_hex("0x"),
        Err(HexError::WrongLength {
            expected: 32,
            found: 0
        })
    );
    assert_eq!(
        digest_from_hex(&"ab".repeat(32)),
        Err(HexError::MissingPrefix)
    );
    assert_eq!(
        digest_from_hex(&format!("0x{}", "AB".repeat(32))),
        Err(HexError::NotLowercaseHex { index: 0 })
    );
}

#[test]
fn a_digest_parameter_is_read_from_a_json_string_alone() {
    let hex = format!("0x{}", "01".repeat(32));
    let param: DigestParam = serde_json::from_value(serde_json::json!(hex)).unwrap();
    assert_eq!(param, DigestParam(Digest([1; 32])));
    assert_eq!(param.address(), Address(Digest([1; 32])));
    assert_eq!(param.tx_hash(), TxHash(Digest([1; 32])));
    assert_eq!(param.block_hash(), BlockHash(Digest([1; 32])));
    for not_a_digest in [
        serde_json::json!(1),
        serde_json::json!(null),
        serde_json::json!([hex]),
        serde_json::json!("0x01"),
    ] {
        assert!(serde_json::from_value::<DigestParam>(not_a_digest.clone()).is_err());
    }
}

#[test]
fn errors_say_what_is_wrong() {
    assert_eq!(
        HexError::MissingPrefix.to_string(),
        "hex must start with 0x"
    );
    assert_eq!(
        HexError::OddLength.to_string(),
        "hex must have two digits per byte"
    );
    assert_eq!(
        HexError::NotLowercaseHex { index: 5 }.to_string(),
        "character 5 after 0x is not a lowercase hex digit"
    );
    assert_eq!(
        HexError::WrongLength {
            expected: 32,
            found: 3
        }
        .to_string(),
        "expected 32 bytes of hex, got 3"
    );
    assert_eq!(
        HexError::TooLong { max_bytes: 9 }.to_string(),
        "more than 9 bytes of hex"
    );
}

proptest! {
    /// Writing bytes and reading them back gives the bytes.
    #[test]
    fn hex_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        prop_assert_eq!(from_hex(&to_hex(&bytes), bytes.len()), Ok(bytes));
    }

    /// Any string that is read encodes back to itself: no two strings name the same bytes.
    #[test]
    fn a_string_that_is_read_is_the_one_that_is_written(text in "(0x)?[0-9a-fA-Fx ]{0,40}") {
        if let Ok(bytes) = from_hex(&text, 64) {
            prop_assert_eq!(to_hex(&bytes), text);
        }
    }
}
