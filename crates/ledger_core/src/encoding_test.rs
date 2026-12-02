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
fn test_reader_reads_a_flag_as_zero_or_one_and_nothing_else() {
    let mut reader = Reader::new(&[0, 1, 2, u8::MAX]);
    assert_eq!(reader.read_bool("a flag"), Ok(false));
    assert_eq!(reader.read_bool("a flag"), Ok(true));
    for tag in [2, u8::MAX] {
        assert_eq!(
            reader.read_bool("a flag"),
            Err(DecodeError::UnknownTag {
                type_name: "a flag",
                tag
            })
        );
    }
    assert_eq!(
        reader.read_bool("a flag"),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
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

#[test]
fn test_integers_are_little_endian_fixed_width() {
    assert_eq!(0x0102u16.encode(), vec![0x02, 0x01]);
    assert_eq!(0x0102_0304u32.encode(), vec![0x04, 0x03, 0x02, 0x01]);
    assert_eq!(7u64.encode(), 7u64.to_le_bytes().to_vec());
    assert_eq!(decode_exact::<u16>(&[0x02, 0x01]), Ok(0x0102));
    assert_eq!(decode_exact::<u128>(&9u128.encode()), Ok(9));
    assert_eq!(decode_exact::<u8>(&[5]), Ok(5));
}

#[test]
fn test_list_round_trips_and_its_cap_is_checked_before_reading_items() {
    let items = vec![1u64, 2, 3];
    let mut bytes = Vec::new();
    crate::encode_list(&items, &mut bytes);
    assert_eq!(&bytes[..4], &3u32.to_le_bytes());
    let mut reader = Reader::new(&bytes);
    assert_eq!(
        crate::decode_list::<u64>(&mut reader, "items", 3),
        Ok(items)
    );
    assert_eq!(reader.remaining_len(), 0);
    // Over the cap: reported before any item is read, even though no item follows.
    let mut reader = Reader::new(&bytes[..4]);
    assert_eq!(
        crate::decode_list::<u64>(&mut reader, "items", 2),
        Err(DecodeError::LengthOverCap {
            type_name: "items",
            len: 3,
            cap: 2
        })
    );
    // A huge count with no items: an unexpected end, not an allocation.
    let huge = u32::MAX.to_le_bytes();
    let mut reader = Reader::new(&huge);
    assert!(matches!(
        crate::decode_list::<u64>(&mut reader, "items", usize::MAX),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
}
