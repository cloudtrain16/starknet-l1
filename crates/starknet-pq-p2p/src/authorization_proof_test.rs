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

#[test]
fn test_proof_bytes_are_at_least_one_byte_and_at_most_the_cap() {
    use ledger_core::{DecodeError, Encode, Reader};

    use crate::authorization_proof::{MAX_AUTHORIZATION_PROOF_BYTES, ProofBytes, ProofBytesError};

    assert_eq!(ProofBytes::new(vec![]), Err(ProofBytesError::Empty));
    assert_eq!(
        ProofBytes::new(vec![0; MAX_AUTHORIZATION_PROOF_BYTES + 1]),
        Err(ProofBytesError::TooLong {
            num_bytes: MAX_AUTHORIZATION_PROOF_BYTES + 1
        })
    );
    let one = ProofBytes::new(vec![7]).expect("one byte");
    assert_eq!(one.as_slice(), [7]);
    assert_eq!(one.encode(), vec![1, 0, 0, 0, 7]);
    let at_the_cap = ProofBytes::new(vec![1; MAX_AUTHORIZATION_PROOF_BYTES]).expect("at the cap");
    assert_eq!(at_the_cap.as_slice().len(), MAX_AUTHORIZATION_PROOF_BYTES);

    // What is refused at construction is refused at decode, so every value that can be written
    // reads back.
    let decode = |bytes: &[u8]| ProofBytes::decode_named(&mut Reader::new(bytes), "a proof");
    assert_eq!(decode(&one.encode()), Ok(one));
    assert_eq!(
        decode(&[0, 0, 0, 0]),
        Err(DecodeError::Empty {
            type_name: "a proof"
        })
    );
    let over = u32::try_from(MAX_AUTHORIZATION_PROOF_BYTES + 1).expect("fits a u32");
    assert_eq!(
        decode(&over.encode()),
        Err(DecodeError::LengthOverCap {
            type_name: "a proof",
            len: u64::from(over),
            cap: MAX_AUTHORIZATION_PROOF_BYTES,
        })
    );
    assert!(matches!(
        decode(&[2, 0, 0, 0, 7]),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
}
