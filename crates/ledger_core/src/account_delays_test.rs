use proptest::prelude::*;

use crate::account_delays::{
    AccountDelays, AccountDelaysError, MAX_ACCOUNT_DELAYS_BYTES, MAX_RECOVERY_DELAY_BYTES,
    RecoveryDelay,
};
use crate::delay_bounds::MAX_DELAY_BOUND_SECONDS;
use crate::encoding::{DecodeError, Encode, decode_exact};

const CEILING: u64 = MAX_DELAY_BOUND_SECONDS;

#[test]
fn test_the_delays_read_back_and_encode_as_two_u64_and_the_recovery_delay() {
    let delays = AccountDelays::new(60, 3_600, RecoveryDelay::After(86_400)).unwrap();
    assert_eq!(delays.transfer_delay_seconds(), 60);
    assert_eq!(delays.owner_delay_seconds(), 3_600);
    assert_eq!(delays.recovery_delay(), RecoveryDelay::After(86_400));
    let mut expected = Vec::new();
    expected.extend(60u64.to_le_bytes());
    expected.extend(3_600u64.to_le_bytes());
    expected.push(1);
    expected.extend(86_400u64.to_le_bytes());
    assert_eq!(delays.encode(), expected);
    assert_eq!(delays.encoded_len(), 25);
    assert_eq!(MAX_ACCOUNT_DELAYS_BYTES, 25);
    assert_eq!(decode_exact::<AccountDelays>(&expected), Ok(delays));

    let without_recovery = AccountDelays::new(60, 3_600, RecoveryDelay::Never).unwrap();
    let mut expected = Vec::new();
    expected.extend(60u64.to_le_bytes());
    expected.extend(3_600u64.to_le_bytes());
    expected.push(0);
    assert_eq!(without_recovery.encode(), expected);
    assert_eq!(without_recovery.encoded_len(), 17);
    assert_eq!(
        decode_exact::<AccountDelays>(&expected),
        Ok(without_recovery)
    );
}

#[test]
fn test_no_delays_are_zero_zero_and_never() {
    assert_eq!(
        AccountDelays::NONE,
        AccountDelays::new(0, 0, RecoveryDelay::Never).unwrap()
    );
    assert_eq!(AccountDelays::NONE.transfer_delay_seconds(), 0);
    assert_eq!(AccountDelays::NONE.owner_delay_seconds(), 0);
    assert_eq!(AccountDelays::NONE.recovery_delay(), RecoveryDelay::Never);
}

#[test]
fn test_one_delay_without_recovery_is_the_transfer_and_the_owner_delay() {
    let delays = AccountDelays::without_recovery(60).unwrap();
    assert_eq!(
        delays,
        AccountDelays::new(60, 60, RecoveryDelay::Never).unwrap()
    );
    assert_eq!(
        AccountDelays::without_recovery(CEILING)
            .unwrap()
            .owner_delay_seconds(),
        CEILING
    );
    assert_eq!(
        AccountDelays::without_recovery(CEILING + 1),
        Err(AccountDelaysError::OwnerDelayTooLong {
            owner_delay_seconds: CEILING + 1,
        })
    );
}

#[test]
fn test_the_transfer_delay_is_at_most_the_owner_delay() {
    AccountDelays::new(60, 60, RecoveryDelay::Never).unwrap();
    assert_eq!(
        AccountDelays::new(61, 60, RecoveryDelay::Never),
        Err(AccountDelaysError::TransferDelayAboveOwnerDelay {
            transfer_delay_seconds: 61,
            owner_delay_seconds: 60,
        })
    );
}

#[test]
fn test_the_owner_delay_is_at_most_the_ceiling() {
    AccountDelays::new(0, CEILING, RecoveryDelay::Never).unwrap();
    assert_eq!(
        AccountDelays::new(0, CEILING + 1, RecoveryDelay::Never),
        Err(AccountDelaysError::OwnerDelayTooLong {
            owner_delay_seconds: CEILING + 1,
        })
    );
}

#[test]
fn test_a_recovery_delay_is_the_owner_delay_to_the_ceiling() {
    AccountDelays::new(0, 60, RecoveryDelay::After(60)).unwrap();
    assert_eq!(
        AccountDelays::new(0, 60, RecoveryDelay::After(59)),
        Err(AccountDelaysError::RecoveryDelayBelowOwnerDelay {
            owner_delay_seconds: 60,
            recovery_delay_seconds: 59,
        })
    );
    AccountDelays::new(0, 60, RecoveryDelay::After(CEILING)).unwrap();
    assert_eq!(
        AccountDelays::new(0, 60, RecoveryDelay::After(CEILING + 1)),
        Err(AccountDelaysError::RecoveryDelayTooLong {
            recovery_delay_seconds: CEILING + 1,
        })
    );
}

#[test]
fn test_values_that_break_several_rules_get_the_error_of_the_first() {
    // Each case breaks one rule and every rule after it that it can.
    assert_eq!(
        AccountDelays::new(CEILING + 3, CEILING + 2, RecoveryDelay::After(CEILING + 1)),
        Err(AccountDelaysError::TransferDelayAboveOwnerDelay {
            transfer_delay_seconds: CEILING + 3,
            owner_delay_seconds: CEILING + 2,
        })
    );
    assert_eq!(
        AccountDelays::new(0, CEILING + 2, RecoveryDelay::After(CEILING + 1)),
        Err(AccountDelaysError::OwnerDelayTooLong {
            owner_delay_seconds: CEILING + 2,
        })
    );
}

#[test]
fn test_each_error_says_what_is_wrong() {
    assert_eq!(
        AccountDelaysError::TransferDelayAboveOwnerDelay {
            transfer_delay_seconds: 61,
            owner_delay_seconds: 60,
        }
        .to_string(),
        "transfer delay 61 s is above the owner delay 60 s"
    );
    assert_eq!(
        AccountDelaysError::OwnerDelayTooLong {
            owner_delay_seconds: 31_536_001,
        }
        .to_string(),
        "owner delay 31536001 s is above 31536000"
    );
    assert_eq!(
        AccountDelaysError::RecoveryDelayBelowOwnerDelay {
            owner_delay_seconds: 60,
            recovery_delay_seconds: 59,
        }
        .to_string(),
        "recovery delay 59 s is below the owner delay 60 s"
    );
    assert_eq!(
        AccountDelaysError::RecoveryDelayTooLong {
            recovery_delay_seconds: 31_536_001,
        }
        .to_string(),
        "recovery delay 31536001 s is above 31536000"
    );
    assert_eq!(RecoveryDelay::Never.to_string(), "never");
    assert_eq!(RecoveryDelay::After(90).to_string(), "90 s");
}

#[test]
fn test_a_recovery_delay_encodes_as_a_tag_and_its_seconds() {
    assert_eq!(RecoveryDelay::Never.encode(), vec![0]);
    assert_eq!(RecoveryDelay::Never.encoded_len(), 1);
    let mut after = vec![1];
    after.extend(90u64.to_le_bytes());
    assert_eq!(RecoveryDelay::After(90).encode(), after);
    assert_eq!(RecoveryDelay::After(90).encoded_len(), 9);
    assert_eq!(MAX_RECOVERY_DELAY_BYTES, 9);
    assert_eq!(
        decode_exact::<RecoveryDelay>(&after),
        Ok(RecoveryDelay::After(90))
    );
    assert_eq!(
        decode_exact::<RecoveryDelay>(&[0]),
        Ok(RecoveryDelay::Never)
    );
}

#[test]
fn test_malformed_recovery_delays_are_refused() {
    assert_eq!(
        decode_exact::<RecoveryDelay>(&[]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0,
        })
    );
    assert_eq!(
        decode_exact::<RecoveryDelay>(&[2]),
        Err(DecodeError::UnknownTag {
            type_name: "RecoveryDelay",
            tag: 2,
        })
    );
    // The seconds are cut short by one byte.
    assert_eq!(
        decode_exact::<RecoveryDelay>(&[1, 0, 0, 0, 0, 0, 0, 0]),
        Err(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 7,
        })
    );
    // Never, then a byte too many.
    assert_eq!(
        decode_exact::<RecoveryDelay>(&[0, 0]),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

#[test]
fn test_malformed_delays_are_refused() {
    let encoded = AccountDelays::new(60, 3_600, RecoveryDelay::After(86_400))
        .unwrap()
        .encode();
    for num_bytes in 0..encoded.len() {
        assert!(
            matches!(
                decode_exact::<AccountDelays>(&encoded[..num_bytes]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "{num_bytes} bytes"
        );
    }
    let mut padded = encoded.clone();
    padded.push(0);
    assert_eq!(
        decode_exact::<AccountDelays>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    let mut unknown_tag = encoded;
    unknown_tag[16] = 2;
    assert_eq!(
        decode_exact::<AccountDelays>(&unknown_tag),
        Err(DecodeError::UnknownTag {
            type_name: "RecoveryDelay",
            tag: 2,
        })
    );
}

/// The encoding of three values that need not be in order, as [`AccountDelays`] encodes them.
fn encoded_values(
    transfer_delay_seconds: u64,
    owner_delay_seconds: u64,
    recovery_delay: RecoveryDelay,
) -> Vec<u8> {
    let mut encoded = Vec::new();
    encoded.extend(transfer_delay_seconds.to_le_bytes());
    encoded.extend(owner_delay_seconds.to_le_bytes());
    encoded.extend(recovery_delay.encode());
    encoded
}

#[test]
fn test_delays_out_of_order_do_not_decode() {
    for (values, reason) in [
        (
            encoded_values(61, 60, RecoveryDelay::Never),
            "the transfer delay is above the owner delay",
        ),
        (
            encoded_values(0, CEILING + 1, RecoveryDelay::Never),
            "the owner delay is too long",
        ),
        (
            encoded_values(0, 60, RecoveryDelay::After(59)),
            "the recovery delay is below the owner delay",
        ),
        (
            encoded_values(0, 60, RecoveryDelay::After(CEILING + 1)),
            "the recovery delay is too long",
        ),
    ] {
        assert_eq!(
            decode_exact::<AccountDelays>(&values),
            Err(DecodeError::Invalid {
                type_name: "AccountDelays",
                reason,
            })
        );
    }
}

fn arb_recovery_delay() -> impl Strategy<Value = RecoveryDelay> {
    prop_oneof![
        Just(RecoveryDelay::Never),
        prop_oneof![
            0..=4_u64,
            0..=2 * CEILING,
            Just(CEILING),
            Just(CEILING + 1),
            any::<u64>()
        ]
        .prop_map(RecoveryDelay::After),
    ]
}

fn arb_delay_seconds() -> impl Strategy<Value = u64> {
    prop_oneof![
        0..=4_u64,
        0..=2 * CEILING,
        Just(CEILING),
        Just(CEILING + 1),
        any::<u64>()
    ]
}

proptest! {
    /// Values are delays exactly when they are in the order the type promises, the delays
    /// read back as given, and their encoding decodes exactly when the values are delays.
    #[test]
    fn test_values_are_delays_exactly_when_they_are_in_order(
        transfer_delay_seconds in arb_delay_seconds(),
        owner_delay_seconds in arb_delay_seconds(),
        recovery_delay in arb_recovery_delay(),
    ) {
        let in_order = transfer_delay_seconds <= owner_delay_seconds
            && owner_delay_seconds <= CEILING
            && match recovery_delay {
                RecoveryDelay::Never => true,
                RecoveryDelay::After(recovery_delay_seconds) => {
                    owner_delay_seconds <= recovery_delay_seconds
                        && recovery_delay_seconds <= CEILING
                }
            };
        let encoded = encoded_values(transfer_delay_seconds, owner_delay_seconds, recovery_delay);
        match AccountDelays::new(transfer_delay_seconds, owner_delay_seconds, recovery_delay) {
            Ok(delays) => {
                prop_assert!(in_order);
                prop_assert_eq!(delays.transfer_delay_seconds(), transfer_delay_seconds);
                prop_assert_eq!(delays.owner_delay_seconds(), owner_delay_seconds);
                prop_assert_eq!(delays.recovery_delay(), recovery_delay);
                prop_assert_eq!(delays.encode(), encoded.clone());
                prop_assert_eq!(delays.encoded_len(), encoded.len());
                prop_assert_eq!(decode_exact::<AccountDelays>(&encoded), Ok(delays));
            }
            Err(error) => {
                prop_assert!(!in_order);
                prop_assert_eq!(
                    decode_exact::<AccountDelays>(&encoded),
                    Err(DecodeError::Invalid {
                        type_name: "AccountDelays",
                        reason: error.reason(),
                    })
                );
            }
        }
    }

    /// Every three values in order under the ceiling are delays. The property above draws
    /// such values rarely; this one draws nothing else.
    #[test]
    fn test_values_in_order_under_the_ceiling_are_delays(
        mut in_order_values in proptest::array::uniform3(prop_oneof![
            0..=4_u64,
            0..=CEILING,
            Just(CEILING),
        ]),
        with_recovery in any::<bool>(),
    ) {
        in_order_values.sort_unstable();
        let [transfer_delay_seconds, owner_delay_seconds, recovery_delay_seconds] =
            in_order_values;
        let recovery_delay = if with_recovery {
            RecoveryDelay::After(recovery_delay_seconds)
        } else {
            RecoveryDelay::Never
        };
        let delays =
            AccountDelays::new(transfer_delay_seconds, owner_delay_seconds, recovery_delay);
        prop_assert_eq!(
            delays.map(|delays| (
                delays.transfer_delay_seconds(),
                delays.owner_delay_seconds(),
                delays.recovery_delay(),
            )),
            Ok((transfer_delay_seconds, owner_delay_seconds, recovery_delay))
        );
    }

    /// A recovery delay decodes to itself, and any bytes that decode encode to themselves.
    #[test]
    fn test_a_recovery_delay_round_trips(
        recovery_delay in arb_recovery_delay(),
        bytes in proptest::collection::vec(any::<u8>(), 0..12),
    ) {
        prop_assert_eq!(
            decode_exact::<RecoveryDelay>(&recovery_delay.encode()),
            Ok(recovery_delay)
        );
        if let Ok(decoded) = decode_exact::<RecoveryDelay>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }
}
