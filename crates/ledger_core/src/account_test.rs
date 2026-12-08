use crate::account::AccountRecord;
use crate::transaction::{Amount, Nonce};
use crate::transaction_kinds::AlertLevel;

#[test]
fn test_an_address_without_a_record_has_nothing_nonce_zero_and_no_alert() {
    let record = AccountRecord::default();
    assert_eq!(record.balance, Amount(0));
    assert_eq!(record.nonce, Nonce(0));
    assert_eq!(record.alert_level, AlertLevel::None);
    assert_eq!(record.alert_raised_at, 0);
}
