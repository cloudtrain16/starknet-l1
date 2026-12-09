use super::*;
use crate::hash::BlockHash;
use crate::merkle::tx_list_root;
use crate::units::Work;

fn candidate(byte: u8, gas: u64, priority_fee: u128, first_seen: u64) -> TemplateCandidate {
    TemplateCandidate {
        tx_id: TxHash::from([byte; 32]),
        gas,
        priority_fee,
        first_seen,
    }
}

const REWARD_ADDRESS: [u8; 32] = [5; 32];
const TIMESTAMP: u64 = 1_700_000_123;

fn parent_tip() -> ChainTip {
    ChainTip {
        hash: BlockHash::from([1; 32]),
        height: Height(41),
        total_work: Work(100),
    }
}

/// The shared part of the templates on [`parent_tip`] holding `tx_ids`, whose gas is `gas`.
fn shared(tx_ids: Vec<TxHash>, gas: u64) -> SharedTemplate {
    let content = BlockContent {
        gas,
        tx_list_commitment: tx_list_root(&tx_ids),
        priority_fees: Some(110),
    };
    SharedTemplate::new(parent_tip(), 7, Target(99), tx_ids, content)
}

/// The template of [`shared`] that pays [`REWARD_ADDRESS`], stamped `timestamp`.
fn template_at(tx_ids: Vec<TxHash>, gas: u64, timestamp: u64) -> Template {
    shared(tx_ids, gas).into_template(Address::from(REWARD_ADDRESS), timestamp)
}

fn ids(bytes: &[u8]) -> Vec<TxHash> {
    bytes.iter().map(|byte| TxHash::from([*byte; 32])).collect()
}

#[test]
fn selection_follows_priority_fee_then_age_and_respects_gas_and_count() {
    let candidates = vec![
        candidate(1, 40, 5, 10),
        candidate(2, 40, 9, 10),
        candidate(3, 40, 9, 5),
        candidate(4, 10, 1, 0),
    ];
    // Fee 9 first, the older of the two before the newer; the third 40 does not fit in 100,
    // the 10 does.
    let (selected, gas) = select_transactions(candidates.clone(), 100, 8);
    assert_eq!(selected, ids(&[3, 2, 4]));
    assert_eq!(gas, 90);
    // The count cap stops the selection.
    let (selected, gas) = select_transactions(candidates, 1_000, 2);
    assert_eq!(selected, ids(&[3, 2]));
    assert_eq!(gas, 80);
}

#[test]
fn selection_dedups_ties_by_id_and_handles_overflow() {
    let candidates = vec![
        candidate(2, 1, 5, 0),
        candidate(1, 1, 5, 0),
        candidate(1, 1, 5, 0),
        candidate(3, u64::MAX, 5, 0),
    ];
    let (selected, gas) = select_transactions(candidates, u64::MAX, 8);
    assert_eq!(selected, ids(&[1, 2]));
    assert_eq!(gas, 2);
    assert_eq!(select_transactions(vec![], 100, 8), (vec![], 0));
}

#[test]
fn template_header_fields_come_from_the_shared_part_the_address_and_the_timestamp() {
    // The gas is the caller's: the selection executed in order, not the candidates' sum.
    let template = template_at(ids(&[2, 1]), 55, TIMESTAMP);
    assert_eq!(template.height, Height(42));
    assert_eq!(template.tx_ids, ids(&[2, 1]));
    let header = template.header;
    assert_eq!(header.parent_hash, BlockHash::from([1; 32]));
    assert_eq!(header.tx_list_commitment, tx_list_root(&template.tx_ids));
    assert_eq!(header.gas, 55);
    assert_eq!(header.base_price, 7);
    assert_eq!(header.reward_address, Address::from([5; 32]));
    assert_eq!(header.timestamp, TIMESTAMP);
    assert_eq!(header.difficulty_target, Target(99));
    let empty = template_at(vec![], 0, TIMESTAMP);
    assert_eq!(empty.header.gas, 0);
    assert_eq!(empty.header.tx_list_commitment, tx_list_root(&[]));
}

#[test]
fn a_shared_template_gives_its_content_only_for_its_own_parent_and_ordered_transactions() {
    let shared_template = shared(ids(&[2, 1]), 55);
    let parent = BlockHash::from([1; 32]);
    let content = shared_template.content_for(parent, &ids(&[2, 1]));
    assert_eq!(
        content,
        Some(BlockContent {
            gas: 55,
            tx_list_commitment: tx_list_root(&ids(&[2, 1])),
            priority_fees: Some(110),
        })
    );
    // Another order, another list or another parent is another block.
    assert_eq!(shared_template.content_for(parent, &ids(&[1, 2])), None);
    assert_eq!(shared_template.content_for(parent, &ids(&[2])), None);
    assert_eq!(
        shared_template.content_for(BlockHash::from([9; 32]), &ids(&[2, 1])),
        None
    );
}

#[test]
fn the_priority_fees_are_the_sum_of_gas_times_fee_or_none_past_the_largest_amount() {
    assert_eq!(priority_fees(&[]), Some(0));
    assert_eq!(priority_fees(&[(10, 3), (7, 0), (2, 5)]), Some(40));
    // The largest sum is given; one unit more is none, whether a product or the sum passes it.
    assert_eq!(priority_fees(&[(1, u128::MAX)]), Some(u128::MAX));
    assert_eq!(
        priority_fees(&[(1, u128::MAX - 1), (1, 1)]),
        Some(u128::MAX)
    );
    assert_eq!(priority_fees(&[(1, u128::MAX), (1, 1)]), None);
    assert_eq!(priority_fees(&[(2, u128::MAX / 2 + 1)]), None);
    // A product that passes it is none even if nothing is added after it.
    assert_eq!(priority_fees(&[(u64::MAX, u128::MAX), (0, 0)]), None);
}

#[test]
fn same_block_ignores_the_timestamp() {
    let template = template_at(ids(&[1]), 30, TIMESTAMP);
    let later = template_at(ids(&[1]), 30, 1_700_000_999);
    assert!(template.same_block(&later));
    let other = template_at(ids(&[2]), 30, TIMESTAMP);
    assert!(!template.same_block(&other));
}

#[test]
fn headers_of_one_shared_part_differ_only_in_what_the_caller_names() {
    let shared_template = shared(ids(&[2, 1]), 55);
    let first_address = Address::from([5; 32]);
    let second_address = Address::from([6; 32]);
    let first = shared_template.header(first_address, TIMESTAMP);
    assert_eq!(
        first,
        BlockHeader {
            parent_hash: BlockHash::from([1; 32]),
            tx_list_commitment: tx_list_root(&ids(&[2, 1])),
            release_commitment: release_commitment(&[]),
            gas: 55,
            base_price: 7,
            reward_address: first_address,
            timestamp: TIMESTAMP,
            difficulty_target: Target(99),
        }
    );
    // Another address: the reward address differs, and with it the hash; nothing else does.
    let second = shared_template.header(second_address, TIMESTAMP);
    assert_eq!(
        second,
        BlockHeader {
            reward_address: second_address,
            ..first
        }
    );
    assert_ne!(second.hash(), first.hash());
    // Another time: the timestamp alone.
    assert_eq!(
        shared_template.header(first_address, 1_700_000_999),
        BlockHeader {
            timestamp: 1_700_000_999,
            ..first
        }
    );
    // The same address and time give the same header, so the same hash.
    assert_eq!(
        shared_template.header(first_address, TIMESTAMP).hash(),
        first.hash()
    );
    // The template of a candidate is its header with the shared height and transactions.
    assert_eq!(
        shared_template.into_template(second_address, TIMESTAMP),
        Template {
            height: Height(42),
            header: second,
            tx_ids: ids(&[2, 1]),
        }
    );
}
