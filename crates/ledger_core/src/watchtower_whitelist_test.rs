use proptest::prelude::*;

use super::*;
use crate::hash::Digest;

fn address(byte: u8) -> Address {
    Address(Digest([byte; 32]))
}

/// `num_addresses` addresses in increasing order.
fn sorted_addresses(num_addresses: usize) -> Vec<Address> {
    (0..num_addresses)
        .map(|index| address(u8::try_from(index).expect("the tests use at most 255 addresses")))
        .collect()
}

#[test]
fn test_the_empty_whitelist_holds_no_address() {
    assert_eq!(WatchtowerWhitelist::EMPTY.addresses(), &[] as &[Address]);
    assert!(!WatchtowerWhitelist::EMPTY.contains(&UNUSED_SLOT));
    assert_eq!(
        WatchtowerWhitelist::new(&[]),
        Ok(WatchtowerWhitelist::EMPTY)
    );
}

#[test]
fn test_a_whitelist_holds_exactly_its_addresses() {
    let whitelist = WatchtowerWhitelist::new(&[address(1), address(3)]).unwrap();
    assert_eq!(whitelist.addresses(), &[address(1), address(3)]);
    assert!(whitelist.contains(&address(1)));
    assert!(whitelist.contains(&address(3)));
    assert!(!whitelist.contains(&address(2)));
    // The address of zero bytes fills the unused slots, and is not on the list for that.
    assert!(!whitelist.contains(&UNUSED_SLOT));
}

#[test]
fn test_the_longest_whitelist_is_accepted_and_one_more_address_refused() {
    let longest = sorted_addresses(MAX_WHITELISTED_WATCHTOWERS);
    assert_eq!(
        WatchtowerWhitelist::new(&longest).unwrap().addresses(),
        longest.as_slice()
    );
    assert_eq!(MAX_WHITELISTED_WATCHTOWERS, 64);
    assert_eq!(
        WatchtowerWhitelist::new(&sorted_addresses(MAX_WHITELISTED_WATCHTOWERS + 1)),
        Err(WatchtowerWhitelistError::TooManyAddresses { num_addresses: 65 })
    );
}

#[test]
fn test_a_repeated_or_misplaced_address_is_refused() {
    assert_eq!(
        WatchtowerWhitelist::new(&[address(2), address(2)]),
        Err(WatchtowerWhitelistError::NotSorted)
    );
    assert_eq!(
        WatchtowerWhitelist::new(&[address(2), address(1)]),
        Err(WatchtowerWhitelistError::NotSorted)
    );
}

#[test]
fn test_the_errors_say_which_rule_broke() {
    assert_eq!(
        WatchtowerWhitelistError::TooManyAddresses { num_addresses: 65 }.to_string(),
        "65 watchtowers on the whitelist: a network allows at most 64"
    );
    assert_eq!(
        WatchtowerWhitelistError::NotSorted.to_string(),
        "the whitelist of watchtowers is not in increasing order"
    );
}

proptest! {
    #[test]
    fn test_contains_agrees_with_the_list(
        bytes in proptest::collection::btree_set(any::<u8>(), 0..=MAX_WHITELISTED_WATCHTOWERS),
        probe in any::<u8>(),
    ) {
        let addresses: Vec<Address> = bytes.iter().copied().map(address).collect();
        let whitelist = WatchtowerWhitelist::new(&addresses).unwrap();
        prop_assert_eq!(whitelist.addresses(), addresses.as_slice());
        prop_assert_eq!(whitelist.contains(&address(probe)), bytes.contains(&probe));
    }
}
