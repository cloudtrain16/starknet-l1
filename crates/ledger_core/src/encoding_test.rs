use crate::encoding::{
    BoundedBytes, BoundedVec, DecodeError, Encode, OverCapError, Reader, decode_exact,
};
use crate::hash::{DIGEST_LEN, Digest};

#[test]
fn test_reader_reports_short_input() {
    let mut reader = Reader::new(&[1, 2, 3]);
    assert_eq!(
        reader.read_u32(),
        Err(DecodeError::UnexpectedEnd {
            needed: 4,
            remaining: 3
        })
    );
}

#[test]
fn test_reader_reads_little_endian_u64() {
    let mut reader = Reader::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(reader.read_u64(), Ok(0x0807_0605_0403_0201));
    assert_eq!(
        reader.read_u64(),
        Err(DecodeError::UnexpectedEnd {
            needed: 8,
            remaining: 1
        })
    );
}

#[test]
fn test_length_over_cap_is_rejected_before_reading_the_items() {
    // Only the length prefix is present; the cap check must fire before any item is read.
    let bytes = 5u32.to_le_bytes();
    assert_eq!(
        decode_exact::<BoundedBytes<4>>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "BoundedBytes",
            len: 5,
            cap: 4
        })
    );
}

#[test]
fn test_bounded_bytes_round_trip_and_layout() {
    let value = BoundedBytes::<4>::new(vec![0xaa, 0xbb]).expect("within cap");
    assert_eq!(value.encode(), vec![2, 0, 0, 0, 0xaa, 0xbb]);
    assert_eq!(decode_exact::<BoundedBytes<4>>(&value.encode()), Ok(value));
}

#[test]
fn test_bounded_constructors_enforce_caps() {
    assert_eq!(
        BoundedBytes::<2>::new(vec![0; 3]),
        Err(OverCapError { len: 3, cap: 2 })
    );
    assert_eq!(
        BoundedVec::<u8, 1>::new(vec![1, 2]),
        Err(OverCapError { len: 2, cap: 1 })
    );
}

#[test]
fn test_trailing_bytes_are_rejected() {
    let mut bytes = Digest([7; DIGEST_LEN]).encode();
    bytes.push(0);
    assert_eq!(
        decode_exact::<Digest>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}
