use ledger_core::{DecodeError, Digest, Encode, decode_exact};
use proptest::prelude::*;

use crate::authorization_proof::{MAX_AUTHORIZATION_PROOF_BYTES, ProofBytes};
use crate::authorization_record::{AuthorizationRecord, KeyBits};
use crate::hash::BlockHash;
use crate::proven_ranges_reply::{
    ListedRange, ListingError, MAX_PROVEN_RANGES_PER_REPLY, MAX_RECORDS_PER_REPLY,
    ProvenRangesReply, RangeListing,
};

fn block_hash(byte: u8) -> BlockHash {
    BlockHash(Digest([byte; 32]))
}

fn proof(bytes: &[u8]) -> ProofBytes {
    ProofBytes::new(bytes.to_vec()).expect("under the cap")
}

fn owner(byte: u8) -> AuthorizationRecord {
    AuthorizationRecord::Covered {
        owner_keys: KeyBits::from_byte(byte),
        custody_keys: KeyBits::NONE,
    }
}

fn empty_range(byte: u8) -> ListedRange {
    ListedRange {
        last: block_hash(byte),
        records: vec![],
    }
}

#[test]
fn a_reply_is_its_ranges_each_with_its_records_then_the_proof() {
    assert_eq!(ProvenRangesReply::Nothing.encode(), vec![0, 0, 0, 0]);
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&[0, 0, 0, 0]),
        Ok(ProvenRangesReply::Nothing)
    );

    let listing = RangeListing::new(
        vec![
            ListedRange {
                last: block_hash(1),
                records: vec![owner(0b1), AuthorizationRecord::NotCovered],
            },
            empty_range(2),
        ],
        255,
        proof(&[7, 8, 9]),
    )
    .expect("a listing");
    assert_eq!(listing.ranges().len(), 2);
    assert_eq!(
        (listing.format(), listing.proof()),
        (255, &proof(&[7, 8, 9]))
    );
    let expected = [
        2u32.encode(),
        vec![1; 32],
        2u32.encode(),
        vec![1, 0b1, 0],
        vec![2; 32],
        0u32.encode(),
        vec![255],
        3u32.encode(),
        vec![7, 8, 9],
    ]
    .concat();
    let reply = ProvenRangesReply::Ranges(listing);
    assert_eq!(reply.encode(), expected);
    assert_eq!(decode_exact::<ProvenRangesReply>(&expected), Ok(reply));
}

#[test]
fn a_listing_holds_a_range_and_no_more_than_a_reply() {
    assert_eq!(
        RangeListing::new(vec![], 0, proof(&[1])),
        Err(ListingError::NoRanges)
    );
    let at_the_cap = vec![empty_range(1); MAX_PROVEN_RANGES_PER_REPLY];
    let mut over = at_the_cap.clone();
    over.push(empty_range(1));
    assert!(RangeListing::new(at_the_cap, 0, proof(&[1])).is_ok());
    assert_eq!(
        RangeListing::new(over, 0, proof(&[1])),
        Err(ListingError::TooManyRanges {
            num_ranges: MAX_PROVEN_RANGES_PER_REPLY + 1
        })
    );
    // The records are counted over all the ranges.
    let half = ListedRange {
        last: block_hash(1),
        records: vec![AuthorizationRecord::NotCovered; MAX_RECORDS_PER_REPLY / 2],
    };
    let one = ListedRange {
        last: block_hash(2),
        records: vec![AuthorizationRecord::NotCovered],
    };
    assert!(RangeListing::new(vec![half.clone(), half.clone()], 0, proof(&[1])).is_ok());
    assert_eq!(
        RangeListing::new(vec![half.clone(), half, one], 0, proof(&[1])),
        Err(ListingError::TooManyRecords {
            num_records: MAX_RECORDS_PER_REPLY + 1
        })
    );
}

#[test]
fn counts_over_the_caps_and_an_empty_proof_are_refused_before_their_items_are_read() {
    let over_ranges = u32::try_from(MAX_PROVEN_RANGES_PER_REPLY + 1).unwrap();
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&over_ranges.encode()),
        Err(DecodeError::LengthOverCap {
            type_name: "ProvenRanges.ranges",
            len: u64::from(over_ranges),
            cap: MAX_PROVEN_RANGES_PER_REPLY,
        })
    );
    // The second range claims one record more than the first left of the reply's.
    let first_records = 3usize;
    let over_records = u32::try_from(MAX_RECORDS_PER_REPLY - first_records + 1).unwrap();
    let bytes = [
        2u32.encode(),
        vec![1; 32],
        3u32.encode(),
        vec![0, 0, 0],
        vec![2; 32],
        over_records.encode(),
    ]
    .concat();
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "ProvenRanges.records",
            len: u64::from(over_records),
            cap: MAX_RECORDS_PER_REPLY - first_records,
        })
    );
    let range = [1u32.encode(), vec![1; 32], 0u32.encode(), vec![255]].concat();
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&[range.clone(), 0u32.encode()].concat()),
        Err(DecodeError::Empty {
            type_name: "ProvenRanges.proof"
        })
    );
    let over_proof = u32::try_from(MAX_AUTHORIZATION_PROOF_BYTES + 1).unwrap();
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&[range, over_proof.encode()].concat()),
        Err(DecodeError::LengthOverCap {
            type_name: "ProvenRanges.proof",
            len: u64::from(over_proof),
            cap: MAX_AUTHORIZATION_PROOF_BYTES,
        })
    );
}

#[test]
fn a_truncated_or_extended_reply_or_a_record_that_is_none_is_refused() {
    let reply = ProvenRangesReply::Ranges(
        RangeListing::new(
            vec![ListedRange {
                last: block_hash(1),
                records: vec![owner(0b1)],
            }],
            0,
            proof(&[7]),
        )
        .expect("a listing"),
    );
    let encoded = reply.encode();
    for len in 0..encoded.len() {
        assert!(
            matches!(
                decode_exact::<ProvenRangesReply>(&encoded[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes"
        );
    }
    let mut extended = encoded.clone();
    extended.push(0);
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&extended),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // "Nothing" is the count alone: bytes after it are not a reply.
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&[0, 0, 0, 0, 0]),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    // The record's first byte, after the count, the hash and the records' count.
    let mut bad_record = encoded;
    bad_record[4 + 32 + 4] = 9;
    assert_eq!(
        decode_exact::<ProvenRangesReply>(&bad_record),
        Err(DecodeError::UnknownTag {
            type_name: "AuthorizationRecord",
            tag: 9
        })
    );
}

fn any_record() -> impl Strategy<Value = AuthorizationRecord> {
    prop_oneof![
        Just(AuthorizationRecord::NotCovered),
        (any::<u8>(), any::<u8>()).prop_map(|(owner_byte, custody_byte)| {
            AuthorizationRecord::Covered {
                owner_keys: KeyBits::from_byte(owner_byte),
                custody_keys: KeyBits::from_byte(custody_byte),
            }
        }),
    ]
}

proptest! {
    #[test]
    fn any_reply_round_trips(
        ranges in proptest::collection::vec(
            (any::<[u8; 32]>(), proptest::collection::vec(any_record(), 0..6)),
            0..5,
        ),
        format in any::<u8>(),
        proof_bytes in proptest::collection::vec(any::<u8>(), 1..40),
    ) {
        let ranges: Vec<ListedRange> = ranges
            .into_iter()
            .map(|(last, records)| ListedRange { last: BlockHash(Digest(last)), records })
            .collect();
        let reply = match RangeListing::new(ranges, format, proof(&proof_bytes)) {
            Ok(listing) => ProvenRangesReply::Ranges(listing),
            Err(error) => {
                prop_assert_eq!(error, ListingError::NoRanges);
                ProvenRangesReply::Nothing
            }
        };
        prop_assert_eq!(decode_exact::<ProvenRangesReply>(&reply.encode()), Ok(reply));
    }

    /// Every byte string is refused or is the one encoding of the reply it decodes to.
    #[test]
    fn any_bytes_are_refused_or_are_a_reply_s_one_encoding(
        mut bytes in proptest::collection::vec(any::<u8>(), 0..120),
        num_ranges in 0u8..3,
    ) {
        // A small count of ranges, so that some strings do decode.
        if bytes.len() >= 4 {
            bytes[..4].copy_from_slice(&u32::from(num_ranges).to_le_bytes());
        }
        if let Ok(reply) = decode_exact::<ProvenRangesReply>(&bytes) {
            prop_assert_eq!(reply.encode(), bytes);
        }
    }
}
