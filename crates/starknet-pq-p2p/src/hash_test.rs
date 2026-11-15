use super::*;

#[test]
fn ledger_hash_is_the_ledger_crates_hash_of_the_concatenated_parts() {
    let tag = DomainTag::new("SNPQ/TEST/v0");
    assert_eq!(
        ledger_hash(tag, &[b"hello", b" world"]),
        LedgerHasher::hash(tag, b"hello world")
    );
}

#[test]
fn different_tags_give_different_hashes() {
    let data: &[&[u8]] = &[b"same"];
    assert_ne!(
        ledger_hash(DomainTag::new("SNPQ/A/v0"), data),
        ledger_hash(DomainTag::new("SNPQ/B/v0"), data)
    );
    let empty = ledger_hash(DomainTag::new("SNPQ/A/v0"), &[]);
    assert_eq!(empty.to_string().len(), 64);
}

#[test]
fn newtypes_display_as_hex_and_debug_with_name() {
    let hash = BlockHash::from([0xab; DIGEST_LEN]);
    assert_eq!(hash.to_string(), "ab".repeat(32));
    assert_eq!(
        format!("{hash:?}"),
        format!("BlockHash({})", "ab".repeat(32))
    );
    assert_eq!(hash.as_bytes(), &[0xab; DIGEST_LEN]);
    let tx_hash = TxHash::from([0xcd; DIGEST_LEN]);
    assert_eq!(tx_hash.to_string(), "cd".repeat(32));
}
