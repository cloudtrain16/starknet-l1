use ledger_core::{AccountRecord, Address, Amount, Digest, Nonce, StateRoot};

use crate::chain_view::{ChainView, StateSnapshot};

#[test]
fn test_an_address_without_a_record_reads_as_the_default_record() {
    let snapshot = StateSnapshot::new(StateRoot(Digest([1; 32])), Amount(3));
    assert_eq!(
        snapshot.account(&Address(Digest([2; 32]))),
        AccountRecord::default()
    );
    assert_eq!(snapshot.anchor(), StateRoot(Digest([1; 32])));
    assert_eq!(snapshot.expected_base_price(), Amount(3));
}

#[test]
fn test_set_values_are_read_back() {
    let mut snapshot = StateSnapshot::new(StateRoot(Digest([1; 32])), Amount(3));
    let record = AccountRecord {
        balance: Amount(50),
        nonce: Nonce(2),
        definition: None,
    };
    snapshot.set_account(Address(Digest([2; 32])), record.clone());
    snapshot.set_anchor(StateRoot(Digest([4; 32])));
    snapshot.set_expected_base_price(Amount(7));
    assert_eq!(snapshot.account(&Address(Digest([2; 32]))), record);
    assert_eq!(snapshot.anchor(), StateRoot(Digest([4; 32])));
    assert_eq!(snapshot.expected_base_price(), Amount(7));
}
