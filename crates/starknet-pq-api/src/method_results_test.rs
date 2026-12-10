use serde_json::json;
use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::{BlockHash, Digest};
use starknet_pq_p2p::storage::{BlockStatus, StoredHeader};
use starknet_pq_p2p::transaction::{Amount, Nonce, Transfer, Transfers};
use starknet_pq_p2p::units::{Height, Target, Work};

use super::*;

fn hex_of(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(32))
}

fn tip(height: u64) -> ChainTip {
    ChainTip {
        hash: BlockHash(Digest([0xaa; 32])),
        height: Height(height),
        total_work: Work(1),
    }
}

fn header() -> BlockHeader {
    BlockHeader {
        parent_hash: BlockHash(Digest([1; 32])),
        tx_list_commitment: Digest([2; 32]),
        release_commitment: starknet_pq_p2p::release_outcome::release_commitment(&[]),
        gas: 52_048,
        base_price: u64::MAX,
        reward_address: Address(Digest([3; 32])),
        timestamp: 1_764_750_000,
        difficulty_target: Target::EASIEST,
    }
}

#[test]
fn amounts_and_prices_are_decimal_strings_up_to_the_largest() {
    let account = AccountAtTip {
        tip: tip(7),
        record: AccountRecord {
            balance: Amount(u128::MAX),
            nonce: Nonce(u64::MAX),
            ..AccountRecord::default()
        },
        pool_tx: Some(TxHash(Digest([5; 32]))),
    };
    assert_eq!(
        serde_json::to_value(AccountResult::new(Address(Digest([4; 32])), &account)).unwrap(),
        json!({
            "tip": {"hash": hex_of(0xaa), "height": 7},
            "address": hex_of(4),
            "exists": true,
            "balance": "340282366920938463463374607431768211455",
            "nonce": u64::MAX,
            "pool_tx": hex_of(5),
        })
    );
    let tip_result = TipResult::from(TipWithHeader {
        tip: tip(7),
        header: header(),
        next_base_price: u128::MAX,
    });
    assert_eq!(
        serde_json::to_value(tip_result).unwrap(),
        json!({
            "hash": hex_of(0xaa),
            "height": 7,
            "timestamp": 1_764_750_000u64,
            "next_base_price": "340282366920938463463374607431768211455",
        })
    );
}

#[test]
fn an_address_without_a_record_does_not_exist() {
    let account = AccountAtTip {
        tip: tip(0),
        record: AccountRecord::default(),
        pool_tx: None,
    };
    let result = serde_json::to_value(AccountResult::new(Address::default(), &account)).unwrap();
    assert_eq!(result["exists"], json!(false));
    assert_eq!(result["balance"], json!("0"));
    assert_eq!(result["nonce"], json!(0));
    assert_eq!(result["pool_tx"], json!(null));
    // A record with a nonce and no balance exists: the account spent all it had.
    let spent = AccountAtTip {
        record: AccountRecord {
            nonce: Nonce(1),
            ..AccountRecord::default()
        },
        ..account
    };
    assert!(AccountResult::new(Address::default(), &spent).exists);
}

#[test]
fn a_status_carries_only_the_fields_of_its_placement() {
    let status = |placement| {
        serde_json::to_value(TxStatusResult::from(TxStatus {
            tip: tip(10),
            placement,
            receipt: None,
        }))
        .unwrap()
    };
    let tip_ref = json!({"hash": hex_of(0xaa), "height": 10});
    assert_eq!(
        status(TxPlacement::Unknown),
        json!({"tip": tip_ref, "status": "unknown"})
    );
    assert_eq!(
        status(TxPlacement::Waiting),
        json!({"tip": tip_ref, "status": "waiting"})
    );
    assert_eq!(
        status(TxPlacement::Pool {
            price_below_base: true
        }),
        json!({"tip": tip_ref, "status": "pool", "price_below_base": true})
    );
    // In the tip itself the depth is 1; three blocks below it, 4.
    for (height, depth) in [(10, 1), (7, 4), (0, 11)] {
        assert_eq!(
            status(TxPlacement::Included {
                block_hash: BlockHash(Digest([6; 32])),
                height: Height(height),
                position: 2,
            }),
            json!({
                "tip": tip_ref,
                "status": "included",
                "block_hash": hex_of(6),
                "height": height,
                "position": 2,
                "depth": depth,
            })
        );
    }
}

#[test]
fn a_submission_names_the_hash_and_the_place() {
    assert_eq!(
        serde_json::to_value(SubmitResult::new(
            TxHash(Digest([8; 32])),
            StatusName::Waiting
        ))
        .unwrap(),
        json!({"hash": hex_of(8), "status": "waiting"})
    );
}

fn body() -> TxBody {
    TxBody {
        sender: Address(Digest([7; 32])),
        nonce: Nonce(3),
        price: Amount(30),
        priority: Amount(2),
        transfers: Transfers::new(vec![
            Transfer {
                recipient: Address(Digest([8; 32])),
                amount: Amount(u128::MAX),
            },
            Transfer {
                recipient: Address(Digest([9; 32])),
                amount: Amount(1),
            },
        ])
        .unwrap(),
        definition: None,
    }
}

#[test]
fn a_block_lists_its_hashes_and_its_bodies_only_when_asked() {
    let body = body();
    let contents = |bodies| BlockContents {
        hash: BlockHash(Digest([0xbb; 32])),
        stored: StoredHeader {
            header: header(),
            height: Height(12),
            total_work: Work(13),
            status: BlockStatus::Stored,
        },
        tx_ids: vec![body.tx_hash()],
        receipts: None,
        bodies,
    };
    let tx_hash = to_hex(body.tx_hash().as_bytes());
    let without = json!({
        "hash": hex_of(0xbb),
        "height": 12,
        "parent_hash": hex_of(1),
        "timestamp": 1_764_750_000u64,
        "gas": 52_048,
        "base_price": u64::MAX.to_string(),
        "reward_address": hex_of(3),
        "tx_list_commitment": hex_of(2),
        "tx_hashes": [tx_hash],
    });
    assert_eq!(
        serde_json::to_value(BlockResult::new(&contents(None), false)).unwrap(),
        without
    );
    // Asked for, and held.
    let mut with = without.clone();
    with["transactions"] = json!([{
        "hash": tx_hash,
        "sender": hex_of(7),
        "nonce": 3,
        "price": "30",
        "priority": "2",
        "transfers": [
            {"recipient": hex_of(8), "amount": "340282366920938463463374607431768211455"},
            {"recipient": hex_of(9), "amount": "1"},
        ],
        "definition": null,
    }]);
    assert_eq!(
        serde_json::to_value(BlockResult::new(&contents(Some(vec![body.clone()])), true)).unwrap(),
        with
    );
    let priced = BlockContents {
        receipts: Some(vec![FeeReceipt {
            gas: 52_048,
            burned: u128::MAX,
            priority_fee: 0,
        }]),
        ..contents(Some(vec![body.clone()]))
    };
    assert_eq!(
        serde_json::to_value(BlockResult::new(&priced, false)).unwrap(),
        without
    );
    with["receipts"] =
        json!([{"gas": 52_048, "burned": u128::MAX.to_string(), "priority_fee": "0"}]);
    assert_eq!(
        serde_json::to_value(BlockResult::new(&priced, true)).unwrap(),
        with
    );
    // Asked for, and not all held: the field is there, and null.
    let mut not_held = without;
    not_held["transactions"] = json!(null);
    assert_eq!(
        serde_json::to_value(BlockResult::new(&contents(None), true)).unwrap(),
        not_held
    );
}
