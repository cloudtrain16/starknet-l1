use ledger_core::{DecodeError, Digest, Encode, decode_exact};
use proptest::prelude::*;

use crate::authorization_proof::ProofOutput;
use crate::hash::BlockHash;
use crate::proven_range::ProvenRange;
use crate::units::Height;

fn sample(digest: Option<ProofOutput>) -> ProvenRange {
    ProvenRange {
        after: BlockHash(Digest([1; 32])),
        last: BlockHash(Digest([2; 32])),
        last_height: Height(0x0102),
        num_entries: 0x0304,
        digest,
    }
}

/// The encoding up to the digest's mark.
fn fields_before_the_digest() -> Vec<u8> {
    [
        vec![1; 32],
        vec![2; 32],
        0x0102u64.encode(),
        0x0304u64.encode(),
    ]
    .concat()
}

#[test]
fn a_range_is_its_fields_in_order_with_its_digest_if_it_is_kept() {
    let with_digest = [fields_before_the_digest(), vec![1], vec![5; 32]].concat();
    assert_eq!(with_digest.len(), 113);
    assert_eq!(sample(Some(ProofOutput([5; 32]))).encode(), with_digest);
    assert_eq!(
        decode_exact::<ProvenRange>(&with_digest),
        Ok(sample(Some(ProofOutput([5; 32]))))
    );

    let without_digest = [fields_before_the_digest(), vec![0]].concat();
    assert_eq!(without_digest.len(), 81);
    assert_eq!(sample(None).encode(), without_digest);
    assert_eq!(
        decode_exact::<ProvenRange>(&without_digest),
        Ok(sample(None))
    );
}

#[test]
fn a_range_with_another_mark_truncated_or_extended_is_refused() {
    let other_mark = [fields_before_the_digest(), vec![2], vec![5; 32]].concat();
    assert_eq!(
        decode_exact::<ProvenRange>(&other_mark),
        Err(DecodeError::UnknownTag {
            type_name: "ProvenRange.digest",
            tag: 2
        })
    );
    let encoded = sample(Some(ProofOutput([5; 32]))).encode();
    for len in [0, 31, 64, 72, 80, 81, 112] {
        assert!(
            matches!(
                decode_exact::<ProvenRange>(&encoded[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes"
        );
    }
    // Bytes after a range, with or without its digest; the second is a digest's bytes after
    // the mark that says there is none.
    for (digest, num_bytes) in [(Some(ProofOutput([5; 32])), 1), (None, 32)] {
        let mut extended = sample(digest).encode();
        extended.extend(vec![5; num_bytes]);
        assert_eq!(
            decode_exact::<ProvenRange>(&extended),
            Err(DecodeError::TrailingBytes { num_bytes })
        );
    }
}

proptest! {
    #[test]
    fn any_range_round_trips(
        after in any::<[u8; 32]>(),
        last in any::<[u8; 32]>(),
        last_height in any::<u64>(),
        num_entries in any::<u64>(),
        digest in proptest::option::of(any::<[u8; 32]>()),
    ) {
        let range = ProvenRange {
            after: BlockHash(Digest(after)),
            last: BlockHash(Digest(last)),
            last_height: Height(last_height),
            num_entries,
            digest: digest.map(ProofOutput),
        };
        prop_assert_eq!(decode_exact::<ProvenRange>(&range.encode()), Ok(range));
    }

    /// Every byte string is refused or is the one encoding of the range it decodes to.
    #[test]
    fn any_bytes_are_refused_or_are_a_range_s_one_encoding(
        mut bytes in proptest::collection::vec(any::<u8>(), 81..=113),
        mark in 0u8..3,
    ) {
        bytes[80] = mark;
        if let Ok(range) = decode_exact::<ProvenRange>(&bytes) {
            prop_assert_eq!(range.encode(), bytes);
        }
    }
}
