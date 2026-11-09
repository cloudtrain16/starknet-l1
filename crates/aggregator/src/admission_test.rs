//! The admission checks one by one, at their boundaries, with exact errors, codes and messages.

use ledger_core::{
    AccountRecord, Address, Amount, AuthorizationError, DecodeError, Definition, Digest,
    MAX_TRANSACTION_BYTES, Nonce, SignatureScheme, SigningKey, Transfer, Transfers, TxBody, TxHash,
    required_balance,
};

use crate::admission::{
    AdmissionError, MalformedReason, check_balance, check_binding, check_definition, check_fee_agg,
    check_nonce, check_price, check_scheme, check_size,
};
use crate::aggregator::BatchSeq;

#[test]
fn test_request_at_the_byte_cap_passes_the_size_gate_and_one_more_does_not() {
    assert_eq!(check_size(&vec![0; MAX_TRANSACTION_BYTES]), Ok(()));
    let error = check_size(&vec![0; MAX_TRANSACTION_BYTES + 1]).expect_err("one over");
    assert_eq!(
        error,
        AdmissionError::Malformed(MalformedReason::TooLarge {
            len: MAX_TRANSACTION_BYTES + 1
        })
    );
    assert_eq!(error.code(), 1001);
    assert_eq!(
        error.to_string(),
        format!(
            "transaction is {} bytes, above the cap {MAX_TRANSACTION_BYTES}",
            MAX_TRANSACTION_BYTES + 1
        )
    );
}

#[test]
fn test_body_for_another_aggregator_is_rejected() {
    assert_eq!(check_binding(&body(), &aggregator()), Ok(()));
    let other = Address(Digest([0x5e; 32]));
    let error = check_binding(&body(), &other).expect_err("bound elsewhere");
    assert_eq!(
        error,
        AdmissionError::WrongAggregator {
            named: aggregator()
        }
    );
    assert_eq!(error.code(), 1002);
    assert_eq!(
        error.to_string(),
        format!("transaction is bound to aggregator {}", aggregator())
    );
}

#[test]
fn test_only_accepted_schemes_pass() {
    let authorization = SigningKey::slh_dsa_sha2_128s(&[1; 48])
        .authorize_tx(&TxHash(Digest([2; 32])))
        .expect("signs");
    assert_eq!(check_scheme(&authorization, &SignatureScheme::ALL), Ok(()));
    assert_eq!(
        check_scheme(&authorization, &[SignatureScheme::SlhDsaSha2_128s]),
        Ok(())
    );
    let error =
        check_scheme(&authorization, &[SignatureScheme::MlDsa44]).expect_err("not accepted");
    assert_eq!(
        error,
        AdmissionError::UnsupportedScheme {
            scheme: SignatureScheme::SlhDsaSha2_128s
        }
    );
    assert_eq!(error.code(), 1015);
    assert_eq!(
        error.to_string(),
        "SLH-DSA-SHA2-128s signatures are not accepted here"
    );
    assert_eq!(
        check_scheme(&authorization, &[]),
        Err(AdmissionError::UnsupportedScheme {
            scheme: SignatureScheme::SlhDsaSha2_128s
        })
    );
}

#[test]
fn test_aggregator_fee_at_or_above_the_price_is_accepted() {
    assert_eq!(check_fee_agg(&paying(500), Amount(500)), Ok(()));
    assert_eq!(check_fee_agg(&paying(501), Amount(500)), Ok(()));
    assert_eq!(check_fee_agg(&paying(0), Amount(0)), Ok(()));
}

#[test]
fn test_aggregator_fee_one_below_the_price_is_rejected() {
    let error = check_fee_agg(&paying(499), Amount(500)).expect_err("one below");
    assert_eq!(
        error,
        AdmissionError::FeeAggTooLow {
            offered: Amount(499),
            price: Amount(500)
        }
    );
    assert_eq!(error.code(), 1006);
    assert_eq!(
        error.to_string(),
        "aggregator fee 499 is below the price 500"
    );
}

#[test]
fn test_price_at_the_expected_base_price_is_accepted_and_one_below_is_not() {
    let mut body = body();
    body.price = Amount(7);
    assert_eq!(check_price(&body, Amount(7)), Ok(()));
    assert_eq!(check_price(&body, Amount(6)), Ok(()));
    let error = check_price(&body, Amount(8)).expect_err("one below");
    assert_eq!(
        error,
        AdmissionError::PriceBelowBasePrice {
            offered: Amount(7),
            expected: Amount(8)
        }
    );
    assert_eq!(error.code(), 1007);
    assert_eq!(
        error.to_string(),
        "price 7 per unit of gas is below the expected base price 8"
    );
}

#[test]
fn test_only_the_default_definition_is_accepted() {
    assert_eq!(check_definition(&AccountRecord::default()), Ok(()));
    let rotated = AccountRecord {
        definition: Some(Definition::new(vec![1]).expect("one byte")),
        ..AccountRecord::default()
    };
    let error = check_definition(&rotated).expect_err("written definition");
    assert_eq!(error, AdmissionError::UnsupportedDefinition);
    assert_eq!(error.code(), 1008);
    assert_eq!(
        error.to_string(),
        "the sender's account has a written definition, which this aggregator does not verify"
    );
}

#[test]
fn test_nonce_must_equal_the_senders_nonce() {
    let mut body = body();
    body.nonce = Nonce(4);
    assert_eq!(check_nonce(&body, &record_with_nonce(4)), Ok(()));

    let used = check_nonce(&body, &record_with_nonce(5)).expect_err("used");
    assert_eq!(
        used,
        AdmissionError::NonceUsed {
            nonce: Nonce(4),
            expected: Nonce(5)
        }
    );
    assert_eq!(used.code(), 1010);
    assert_eq!(
        used.to_string(),
        "nonce 4 is used: the sender's next nonce is 5"
    );

    let ahead = check_nonce(&body, &record_with_nonce(3)).expect_err("ahead");
    assert_eq!(
        ahead,
        AdmissionError::NonceAhead {
            nonce: Nonce(4),
            expected: Nonce(3)
        }
    );
    assert_eq!(ahead.code(), 1011);
    assert_eq!(
        ahead.to_string(),
        "nonce 4 is ahead: the sender's next nonce is 3"
    );
}

#[test]
fn test_balance_must_cover_the_required_balance() {
    let body = body();
    let required = required_balance(&body).expect("small amounts");
    assert_eq!(
        check_balance(&body, &record_with_balance(*required)),
        Ok(())
    );
    assert_eq!(
        check_balance(&body, &record_with_balance(*required + 1)),
        Ok(())
    );
    let error = check_balance(&body, &record_with_balance(*required - 1)).expect_err("short");
    assert_eq!(
        error,
        AdmissionError::InsufficientBalance {
            balance: Amount(*required - 1),
            required: Some(required)
        }
    );
    assert_eq!(error.code(), 1012);
    assert_eq!(
        error.to_string(),
        format!(
            "balance {} is below the required balance {required}",
            *required - 1
        )
    );
}

#[test]
fn test_an_overflowing_required_balance_is_never_covered() {
    let mut body = body();
    body.fee_agg = Amount(u128::MAX);
    let error = check_balance(&body, &record_with_balance(u128::MAX)).expect_err("overflowing");
    assert_eq!(
        error,
        AdmissionError::InsufficientBalance {
            balance: Amount(u128::MAX),
            required: None
        }
    );
    assert_eq!(
        error.to_string(),
        format!(
            "balance {} is below the required balance, which overflows",
            u128::MAX
        )
    );
}

#[test]
fn test_remaining_error_codes_and_messages() {
    let in_flight = AdmissionError::AccountInFlight {
        batch_seq: BatchSeq(3),
    };
    assert_eq!(in_flight.code(), 1009);
    assert_eq!(
        in_flight.to_string(),
        "the sender has a transaction in batch 3, not yet executed"
    );
    let unauthorized = AdmissionError::InvalidAuthorization(AuthorizationError::InvalidSignature);
    assert_eq!(unauthorized.code(), 1013);
    assert_eq!(
        unauthorized.to_string(),
        "not authorized: invalid signature"
    );
    let full = AdmissionError::PoolFull { capacity: 2 };
    assert_eq!(full.code(), 1014);
    assert_eq!(full.to_string(), "pool is full (2 transactions)");
    let malformed =
        AdmissionError::Malformed(MalformedReason::Decode(DecodeError::TrailingBytes {
            num_bytes: 1,
        }));
    assert_eq!(malformed.code(), 1001);
    assert_eq!(
        malformed.to_string(),
        "malformed transaction: 1 trailing bytes after the value"
    );
}

#[test]
fn test_admission_errors_expose_only_their_wrapped_cause_as_source() {
    use std::error::Error;

    let decode_error = DecodeError::TrailingBytes { num_bytes: 3 };
    let malformed = AdmissionError::Malformed(MalformedReason::Decode(decode_error.clone()));
    assert_eq!(
        malformed
            .source()
            .and_then(|source| source.downcast_ref::<DecodeError>()),
        Some(&decode_error)
    );
    let unauthorized = AdmissionError::InvalidAuthorization(AuthorizationError::MalformedSignature);
    assert_eq!(
        unauthorized
            .source()
            .and_then(|source| source.downcast_ref::<AuthorizationError>()),
        Some(&AuthorizationError::MalformedSignature)
    );
    let without_cause = [
        AdmissionError::Malformed(MalformedReason::TooLarge { len: 1 }),
        AdmissionError::WrongAggregator {
            named: aggregator(),
        },
        AdmissionError::FeeAggTooLow {
            offered: Amount(1),
            price: Amount(2),
        },
        AdmissionError::PriceBelowBasePrice {
            offered: Amount(1),
            expected: Amount(2),
        },
        AdmissionError::UnsupportedDefinition,
        AdmissionError::AccountInFlight {
            batch_seq: BatchSeq(0),
        },
        AdmissionError::NonceUsed {
            nonce: Nonce(0),
            expected: Nonce(1),
        },
        AdmissionError::NonceAhead {
            nonce: Nonce(1),
            expected: Nonce(0),
        },
        AdmissionError::InsufficientBalance {
            balance: Amount(0),
            required: None,
        },
        AdmissionError::PoolFull { capacity: 1 },
        AdmissionError::UnsupportedScheme {
            scheme: SignatureScheme::MlDsa44,
        },
    ];
    for error in without_cause {
        assert!(error.source().is_none(), "{error:?}");
    }
}

fn aggregator() -> Address {
    Address(Digest([0xa9; 32]))
}

fn body() -> TxBody {
    TxBody {
        sender: Address(Digest([0x11; 32])),
        nonce: Nonce(0),
        aggregator: aggregator(),
        fee_agg: Amount(100),
        price: Amount(2),
        transfers: Transfers::new(vec![Transfer {
            recipient: Address(Digest([0x33; 32])),
            amount: Amount(40),
        }])
        .expect("one transfer"),
        definition: None,
    }
}

fn paying(fee_agg: u128) -> TxBody {
    TxBody {
        fee_agg: Amount(fee_agg),
        ..body()
    }
}

fn record_with_nonce(nonce: u64) -> AccountRecord {
    AccountRecord {
        nonce: Nonce(nonce),
        ..AccountRecord::default()
    }
}

fn record_with_balance(balance: u128) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        ..AccountRecord::default()
    }
}
