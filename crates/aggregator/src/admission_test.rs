use fakes::FakeTxGenerator;
use ledger_core::{Address, Amount, Digest, TxOutput};

use crate::admission::{AdmissionError, check_fee_agg};

#[test]
fn test_aggregator_fee_equal_to_the_price_is_accepted() {
    assert_eq!(check_fee_agg(&output_paying(500), Amount(500)), Ok(()));
}

#[test]
fn test_aggregator_fee_above_the_price_is_accepted() {
    assert_eq!(check_fee_agg(&output_paying(501), Amount(500)), Ok(()));
}

#[test]
fn test_aggregator_fee_one_below_the_price_is_rejected() {
    let error = check_fee_agg(&output_paying(499), Amount(500)).expect_err("one below");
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
fn test_zero_price_accepts_a_zero_fee() {
    assert_eq!(check_fee_agg(&output_paying(0), Amount(0)), Ok(()));
}

#[test]
fn test_largest_price_accepts_only_the_largest_fee() {
    assert_eq!(
        check_fee_agg(&output_paying(u128::MAX), Amount(u128::MAX)),
        Ok(())
    );
    assert_eq!(
        check_fee_agg(&output_paying(u128::MAX - 1), Amount(u128::MAX)),
        Err(AdmissionError::FeeAggTooLow {
            offered: Amount(u128::MAX - 1),
            price: Amount(u128::MAX)
        })
    );
}

/// A fake output whose aggregator fee is `fee_agg` base units.
fn output_paying(fee_agg: u128) -> TxOutput {
    let mut output = FakeTxGenerator::new(1, Address(Digest([0xa9; 32]))).output();
    output.body.fee_agg = Amount(fee_agg);
    output
}
