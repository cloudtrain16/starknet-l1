use proptest::prelude::*;

use super::{AmountError, parse_amount};

#[test]
fn reads_canonical_amounts() {
    assert_eq!(parse_amount("0"), Ok(0));
    assert_eq!(parse_amount("1"), Ok(1));
    assert_eq!(parse_amount("250000"), Ok(250_000));
    assert_eq!(
        parse_amount("340282366920938463463374607431768211455"),
        Ok(u128::MAX)
    );
}

#[test]
fn refuses_what_is_not_a_canonical_amount() {
    assert_eq!(parse_amount(""), Err(AmountError::Empty));
    assert_eq!(
        parse_amount("-1"),
        Err(AmountError::NotADigit { position: 0 })
    );
    assert_eq!(
        parse_amount("+1"),
        Err(AmountError::NotADigit { position: 0 })
    );
    assert_eq!(
        parse_amount("1.5"),
        Err(AmountError::NotADigit { position: 1 })
    );
    assert_eq!(
        parse_amount(" 1"),
        Err(AmountError::NotADigit { position: 0 })
    );
    assert_eq!(
        parse_amount("1_000"),
        Err(AmountError::NotADigit { position: 1 })
    );
    assert_eq!(parse_amount("01"), Err(AmountError::LeadingZero));
    assert_eq!(parse_amount("00"), Err(AmountError::LeadingZero));
    assert_eq!(
        parse_amount("340282366920938463463374607431768211456"),
        Err(AmountError::TooLarge)
    );
}

proptest! {
    #[test]
    fn reads_back_every_u128_it_prints(amount: u128) {
        prop_assert_eq!(parse_amount(&amount.to_string()), Ok(amount));
    }

    #[test]
    fn accepts_a_string_only_when_it_is_the_canonical_form(text in "[0-9+ .-]{0,6}") {
        match parse_amount(&text) {
            Ok(amount) => prop_assert_eq!(amount.to_string(), text),
            Err(_) => prop_assert!(text.parse::<u128>().map_or(true, |amount| amount.to_string() != text)),
        }
    }
}
