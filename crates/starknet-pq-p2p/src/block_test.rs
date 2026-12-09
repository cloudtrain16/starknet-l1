use ledger_core::decode_exact;
use proptest::prelude::*;

use super::test_support::{header, seal, seal_with_extra_nonce, sealed};
use super::*;

#[test]
fn header_encoding_has_fixed_size_and_hash_covers_every_field() {
    let base = header(BlockHash::default(), 0);
    assert_eq!(BlockHeader::ENCODED_BYTES, 168);
    assert_eq!(base.encode().len(), BlockHeader::ENCODED_BYTES);
    assert_eq!(decode_exact::<BlockHeader>(&base.encode()), Ok(base));
    let variants = [
        BlockHeader { gas: 1, ..base },
        BlockHeader {
            base_price: 2,
            ..base
        },
        BlockHeader {
            timestamp: 1,
            ..base
        },
        BlockHeader {
            difficulty_target: Target(1),
            ..base
        },
        BlockHeader {
            tx_list_commitment: Digest([1; 32]),
            ..base
        },
        BlockHeader {
            release_commitment: Digest([1; 32]),
            ..base
        },
        BlockHeader {
            parent_hash: BlockHash::from([1; 32]),
            ..base
        },
        BlockHeader {
            reward_address: Address::from([1; 32]),
            ..base
        },
    ];
    for variant in variants {
        assert_ne!(variant.hash(), base.hash(), "{variant:?}");
    }
}

#[test]
fn test_header_encoding_and_hash_are_pinned_to_exact_bytes() {
    let block_header = BlockHeader {
        parent_hash: BlockHash::from([0x11; 32]),
        tx_list_commitment: Digest([0x22; 32]),
        release_commitment: Digest([0x33; 32]),
        gas: 0x0102_0304_0506_0708,
        base_price: 0x1112_1314_1516_1718,
        reward_address: Address::from([0x44; 32]),
        timestamp: 0x2122_2324_2526_2728,
        difficulty_target: Target(0x3132_3334_3536_3738_393a_3b3c_3d3e_3f40),
    };
    // Fields in order, integers little-endian.
    let mut expected = Vec::new();
    expected.extend([0x11; 32]);
    expected.extend([0x22; 32]);
    expected.extend([0x33; 32]);
    expected.extend([0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    expected.extend([0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
    expected.extend([0x44; 32]);
    expected.extend([0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]);
    expected.extend([
        0x40, 0x3f, 0x3e, 0x3d, 0x3c, 0x3b, 0x3a, 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32,
        0x31,
    ]);
    assert_eq!(block_header.encode(), expected);
    assert_eq!(
        block_header.hash(),
        BlockHash::from([
            0x75, 0xcc, 0x7c, 0x07, 0xd3, 0xe9, 0x1d, 0x47, 0x6a, 0x2f, 0x3f, 0x5a, 0xb9, 0xf4,
            0xcb, 0xaf, 0x61, 0xbc, 0xfd, 0xe6, 0xf2, 0x80, 0xe3, 0xf5, 0xcc, 0x8f, 0x3b, 0x24,
            0xa2, 0x83, 0xc4, 0x6c
        ])
    );
}

#[test]
fn relayed_block_rejects_more_tx_ids_than_the_wire_cap() {
    let block_header = header(BlockHash::default(), 0);
    let mut bytes = block_header.encode();
    seal(&block_header).encode_to(&mut bytes);
    (MAX_TXS_PER_BLOCK_WIRE as u32 + 1).encode_to(&mut bytes);
    assert_eq!(
        decode_exact::<RelayedBlock>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "RelayedBlock.tx_ids",
            len: (MAX_TXS_PER_BLOCK_WIRE + 1) as u64,
            cap: MAX_TXS_PER_BLOCK_WIRE,
        })
    );
}

#[test]
fn the_block_hash_does_not_cover_the_seal() {
    let block_header = header(BlockHash::default(), 0);
    let first = sealed(block_header);
    let second = SealedHeader {
        header: block_header,
        seal: seal_with_extra_nonce(&block_header, 1),
    };
    assert_ne!(first.seal, second.seal);
    assert_eq!(first.hash(), block_header.hash());
    assert_eq!(second.hash(), block_header.hash());
}

#[test]
fn a_sealed_header_is_the_header_then_the_seal() {
    let block_header = header(BlockHash::from([1; 32]), 4);
    let sealed_header = sealed(block_header);
    let mut expected = block_header.encode();
    sealed_header.seal.encode_to(&mut expected);
    assert_eq!(sealed_header.encode(), expected);
    assert_eq!(
        decode_exact::<SealedHeader>(&expected),
        Ok(sealed_header.clone())
    );
    assert_eq!(
        SealedHeader::MAX_ENCODED_BYTES,
        BlockHeader::ENCODED_BYTES + Seal::MAX_ENCODED_BYTES
    );
    // Cut inside the header and inside the seal.
    for len in [0, 167, 168, expected.len() - 1] {
        assert!(
            matches!(
                decode_exact::<SealedHeader>(&expected[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "cut to {len} bytes"
        );
    }
}

proptest! {
    #[test]
    fn test_header_round_trips_with_every_field(
        parent_hash in any::<[u8; 32]>(),
        tx_list_commitment in any::<[u8; 32]>(),
        release_commitment in any::<[u8; 32]>(),
        gas in any::<u64>(),
        base_price in any::<u64>(),
        reward_address in any::<[u8; 32]>(),
        timestamp in any::<u64>(),
        difficulty_target in any::<u128>(),
    ) {
        let block_header = BlockHeader {
            parent_hash: BlockHash::from(parent_hash),
            tx_list_commitment: Digest(tx_list_commitment),
            release_commitment: Digest(release_commitment),
            gas,
            base_price,
            reward_address: Address::from(reward_address),
            timestamp,
            difficulty_target: Target(difficulty_target),
        };
        let encoding = block_header.encode();
        prop_assert_eq!(encoding.len(), BlockHeader::ENCODED_BYTES);
        prop_assert_eq!(decode_exact::<BlockHeader>(&encoding), Ok(block_header));
    }

    #[test]
    fn relayed_block_round_trips(
        salt in any::<u64>(),
        gas in any::<u64>(),
        extra_nonce in 0u64..1_000,
        ids in proptest::collection::vec(any::<[u8; 32]>(), 0..8),
    ) {
        let block_header = BlockHeader { gas, ..header(BlockHash::default(), salt) };
        let block = RelayedBlock {
            header: block_header,
            seal: Box::new(seal_with_extra_nonce(&block_header, extra_nonce)),
            tx_ids: ids.into_iter().map(TxHash::from).collect(),
        };
        prop_assert_eq!(decode_exact::<RelayedBlock>(&block.encode()), Ok(block));
    }
}
