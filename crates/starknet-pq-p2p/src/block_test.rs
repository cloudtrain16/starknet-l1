use ledger_core::decode_exact;
use proptest::prelude::*;

use super::test_support::{header, seal, seal_with_extra_nonce, sealed};
use super::*;

#[test]
fn header_encoding_has_fixed_size_and_hash_covers_every_field() {
    let base = header(BlockHash::default(), 0);
    assert_eq!(BlockHeader::ENCODED_BYTES, 136);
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
    for len in [0, 135, 136, expected.len() - 1] {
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
