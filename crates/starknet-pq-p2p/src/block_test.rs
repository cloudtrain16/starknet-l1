use ledger_core::decode_exact;
use proptest::prelude::*;

use super::test_support::header;
use super::*;

#[test]
fn header_encoding_has_fixed_size_and_hash_covers_every_field() {
    let base = header(BlockHash::default(), 0);
    assert_eq!(base.encode().len(), BlockHeader::ENCODED_BYTES);
    assert_eq!(decode_exact::<BlockHeader>(&base.encode()), Ok(base));
    let variants = [
        BlockHeader { nonce: 1, ..base },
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
    let mut bytes = header(BlockHash::default(), 0).encode();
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

proptest! {
    #[test]
    fn relayed_block_round_trips(
        nonce in any::<u64>(),
        gas in any::<u64>(),
        ids in proptest::collection::vec(any::<[u8; 32]>(), 0..8),
    ) {
        let block = RelayedBlock {
            header: BlockHeader { gas, ..header(BlockHash::default(), nonce) },
            tx_ids: ids.into_iter().map(TxHash::from).collect(),
        };
        prop_assert_eq!(decode_exact::<RelayedBlock>(&block.encode()), Ok(block));
    }
}
