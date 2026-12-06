//! The authorization list digest: its exact preimage.

use blake2::{Blake2s256, Digest as _};
use ledger_core::hash::domain_prefix;
use ledger_core::{Digest, KeyHash, TxHash};

use crate::authorization_proof::{
    AUTHORIZATION_ENTRY_BYTES, AUTHORIZATION_LIST_TAG, AuthorizationEntry, authorization_list_hash,
};

#[test]
fn test_list_tag_framing_is_the_tag_length_then_the_tag() {
    let mut expected = 26u32.to_le_bytes().to_vec();
    expected.extend_from_slice(b"SNPQ/AUTHORIZATION-LIST/v0");
    assert_eq!(domain_prefix(AUTHORIZATION_LIST_TAG), expected);
}

#[test]
fn test_entry_bytes_are_the_transaction_id_then_the_key_hash() {
    let first = entry(1, 2);
    let mut expected = [1u8; AUTHORIZATION_ENTRY_BYTES];
    expected[32..].fill(2);
    assert_eq!(first.to_bytes(), expected);
}

#[test]
fn test_list_hash_is_blake2s_of_the_framing_then_every_entry_in_order() {
    let list = [entry(1, 2), entry(3, 4)];
    let preimage = [
        domain_prefix(AUTHORIZATION_LIST_TAG),
        vec![1; 32],
        vec![2; 32],
        vec![3; 32],
        vec![4; 32],
    ]
    .concat();
    assert_eq!(
        authorization_list_hash(&list),
        Digest(Blake2s256::digest(&preimage).into())
    );
    let reversed_preimage = [
        domain_prefix(AUTHORIZATION_LIST_TAG),
        vec![3; 32],
        vec![4; 32],
        vec![1; 32],
        vec![2; 32],
    ]
    .concat();
    assert_eq!(
        authorization_list_hash(&[list[1], list[0]]),
        Digest(Blake2s256::digest(&reversed_preimage).into())
    );
}

#[test]
fn test_empty_list_hash_is_the_hash_of_the_framing_alone() {
    assert_eq!(
        authorization_list_hash(&[]),
        Digest(Blake2s256::digest(domain_prefix(AUTHORIZATION_LIST_TAG)).into())
    );
}

fn entry(tx_id_byte: u8, key_hash_byte: u8) -> AuthorizationEntry {
    AuthorizationEntry {
        tx_id: TxHash(Digest([tx_id_byte; 32])),
        key_hash: KeyHash(Digest([key_hash_byte; 32])),
    }
}
