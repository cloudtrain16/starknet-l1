use crate::account::AccountRecord;
use crate::transaction::{Amount, Nonce};

#[test]
fn test_an_address_without_a_record_has_nothing_nonce_zero_and_the_default_definition() {
    let record = AccountRecord::default();
    assert_eq!(record.balance, Amount(0));
    assert_eq!(record.nonce, Nonce(0));
    assert_eq!(record.definition, None);
}
