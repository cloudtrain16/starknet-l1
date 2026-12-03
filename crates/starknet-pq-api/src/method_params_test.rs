use serde_json::json;
use starknet_pq_p2p::hash::{BlockHash, Digest};

use super::*;

fn hex_of(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(32))
}

#[test]
fn a_block_id_is_a_hash_a_height_or_the_word_latest() {
    let parse = |value| serde_json::from_value::<BlockId>(value).map(|block_id| block_id.0);
    assert_eq!(
        parse(json!(0)).unwrap(),
        BlockSelector::Height(Height::GENESIS)
    );
    assert_eq!(
        parse(json!(u64::MAX)).unwrap(),
        BlockSelector::Height(Height(u64::MAX))
    );
    assert_eq!(parse(json!("latest")).unwrap(), BlockSelector::Tip);
    assert_eq!(
        parse(json!(hex_of(9))).unwrap(),
        BlockSelector::Hash(BlockHash(Digest([9; 32])))
    );
    for not_a_block_id in [
        json!(-1),
        json!(1.5),
        json!("Latest"),
        json!("12"),
        json!("0x12"),
        json!(null),
        json!([1]),
        json!({"height": 1}),
    ] {
        assert!(parse(not_a_block_id.clone()).is_err(), "{not_a_block_id}");
    }
}

#[test]
fn parameters_are_read_by_name_and_unknown_names_are_refused() {
    let account: AccountParams =
        serde_json::from_value(json!({"address": hex_of(1), "at": hex_of(2)})).unwrap();
    assert_eq!(account.address.0, Digest([1; 32]));
    assert_eq!(account.at.map(|at| at.0), Some(Digest([2; 32])));
    let unpinned: AccountParams = serde_json::from_value(json!({"address": hex_of(1)})).unwrap();
    assert_eq!(unpinned.at, None);
    // A misspelled `at` must not read the tip unpinned.
    assert!(
        serde_json::from_value::<AccountParams>(json!({"address": hex_of(1), "At": hex_of(2)}))
            .is_err()
    );
    assert!(serde_json::from_value::<AccountParams>(json!({})).is_err());

    let block: BlockParams = serde_json::from_value(json!({"block_id": 3})).unwrap();
    assert_eq!(block.block_id.0, BlockSelector::Height(Height(3)));
    assert!(!block.bodies);
    let with_bodies: BlockParams =
        serde_json::from_value(json!({"block_id": "latest", "bodies": true})).unwrap();
    assert!(with_bodies.bodies);
    assert!(serde_json::from_value::<BlockParams>(json!({"bodies": true})).is_err());

    let status: StatusParams = serde_json::from_value(json!({"hash": hex_of(4)})).unwrap();
    assert_eq!(status.hash.0, Digest([4; 32]));
    assert!(serde_json::from_value::<StatusParams>(json!({"tx": hex_of(4)})).is_err());

    let submit: SubmitParams = serde_json::from_value(json!({"transaction": "0x00"})).unwrap();
    assert_eq!(submit.transaction, "0x00");
    assert!(serde_json::from_value::<SubmitParams>(json!({"transaction": 0})).is_err());
}

#[test]
fn parameters_by_position_are_read_in_the_order_of_the_names() {
    let account: AccountParams = serde_json::from_value(json!([hex_of(1), hex_of(2)])).unwrap();
    assert_eq!(account.address.0, Digest([1; 32]));
    assert_eq!(account.at.map(|at| at.0), Some(Digest([2; 32])));
}
