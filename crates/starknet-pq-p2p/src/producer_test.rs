use super::*;
use crate::hash::BlockHash;
use crate::units::Work;

fn candidate(byte: u8, gas: u64, priority_fee: u128, first_seen: u64) -> TemplateCandidate {
    TemplateCandidate {
        tx_id: TxHash::from([byte; 32]),
        gas,
        priority_fee,
        first_seen,
    }
}

fn inputs() -> TemplateInputs {
    TemplateInputs {
        parent: ChainTip {
            hash: BlockHash::from([1; 32]),
            height: Height(41),
            total_work: Work(100),
        },
        base_price: 7,
        target: Target(99),
        timestamp: 1_700_000_123,
        block_gas_limit: 100,
        max_txs: 3,
        reward_address: Address::from([5; 32]),
    }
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
fn template_header_fields_come_from_inputs() {
    // The gas is the caller's: the selection executed in order, not the candidates' sum.
    let template = build_template(inputs(), ids(&[2, 1]), 55);
    assert_eq!(template.height, Height(42));
    assert_eq!(template.tx_ids, ids(&[2, 1]));
    let header = template.header;
    assert_eq!(header.parent_hash, BlockHash::from([1; 32]));
    assert_eq!(header.tx_list_commitment, tx_list_root(&template.tx_ids));
    assert_eq!(header.gas, 55);
    assert_eq!(header.base_price, 7);
    assert_eq!(header.reward_address, Address::from([5; 32]));
    assert_eq!(header.timestamp, 1_700_000_123);
    assert_eq!(header.difficulty_target, Target(99));
    assert_eq!(header.nonce, 0);
    let empty = build_template(inputs(), vec![], 0);
    assert_eq!(empty.header.gas, 0);
    assert_eq!(empty.header.tx_list_commitment, tx_list_root(&[]));
}

#[test]
fn a_template_gives_its_content_only_for_its_own_parent_and_ordered_transactions() {
    let template = build_template(inputs(), ids(&[2, 1]), 55);
    let parent = BlockHash::from([1; 32]);
    let content = template.content_for(parent, &ids(&[2, 1]));
    assert_eq!(
        content,
        Some(BlockContent {
            gas: 55,
            tx_list_commitment: tx_list_root(&ids(&[2, 1])),
        })
    );
    // Another order, another list or another parent is another block.
    assert_eq!(template.content_for(parent, &ids(&[1, 2])), None);
    assert_eq!(template.content_for(parent, &ids(&[2])), None);
    assert_eq!(
        template.content_for(BlockHash::from([9; 32]), &ids(&[2, 1])),
        None
    );
    // Built with that content at a later time, the template is the one built from scratch.
    let later = TemplateInputs {
        timestamp: 1_700_000_999,
        ..inputs()
    };
    assert_eq!(
        build_template_with(later, ids(&[2, 1]), content.unwrap()),
        build_template(later, ids(&[2, 1]), 55)
    );
}

#[test]
fn same_block_and_produced_ignore_timestamp_and_nonce() {
    let template = build_template(inputs(), ids(&[1]), 30);
    let later = build_template(
        TemplateInputs {
            timestamp: 1_700_000_999,
            ..inputs()
        },
        ids(&[1]),
        30,
    );
    assert!(template.same_block(&later));
    let other = build_template(inputs(), ids(&[2]), 30);
    assert!(!template.same_block(&other));
    let mined = BlockHeader {
        nonce: 77,
        timestamp: 5,
        ..template.header
    };
    assert!(template.produced(&mined));
    assert!(!template.produced(&BlockHeader { gas: 1, ..mined }));
}
