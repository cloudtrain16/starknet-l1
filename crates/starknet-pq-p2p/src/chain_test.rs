use super::test_support::extend;
use super::*;
use crate::block::test_support::header;
use crate::storage::{MemoryStorage, WriteOp};
use crate::units::Work;

fn genesis() -> BlockHeader {
    header(BlockHash::default(), 0)
}

fn chain_of(length: u64) -> ChainIndex {
    let mut index = ChainIndex::new(genesis());
    let genesis_hash = index.genesis_hash();
    extend(&mut index, genesis_hash, length, 1, 1, true);
    index
}

#[test]
fn new_index_holds_genesis_as_tip() {
    let index = ChainIndex::new(genesis());
    let hash = genesis().hash();
    assert_eq!(index.genesis_hash(), hash);
    assert_eq!(
        index.tip(),
        ChainTip {
            hash,
            height: Height::GENESIS,
            total_work: Work(1)
        }
    );
    assert!(index.is_on_main_chain(hash));
    assert_eq!(index.locator(), vec![hash]);
    assert_eq!(index.main_chain_at(Height(1)), None);
}

#[test]
fn locator_matches_the_design_example_at_height_100() {
    let index = chain_of(100);
    let expected_heights = [
        100, 99, 98, 97, 96, 95, 94, 93, 92, 91, 89, 85, 77, 61, 29, 0,
    ];
    let expected: Vec<BlockHash> = expected_heights
        .iter()
        .map(|height| index.main_chain_at(Height(*height)).unwrap())
        .collect();
    assert_eq!(index.locator(), expected);
}

#[test]
fn locator_of_short_chain_lists_every_block_then_genesis_once() {
    let index = chain_of(3);
    let expected: Vec<BlockHash> = [3, 2, 1, 0]
        .iter()
        .map(|height| index.main_chain_at(Height(*height)).unwrap())
        .collect();
    assert_eq!(index.locator(), expected);
}

#[test]
fn locator_from_puts_the_last_received_hash_first_without_duplicates() {
    let index = chain_of(3);
    let foreign = BlockHash::from([9; 32]);
    let mut expected = vec![foreign];
    expected.extend(index.locator());
    assert_eq!(index.locator_from(foreign), expected);
    assert_eq!(index.locator_from(index.tip().hash), index.locator());
}

#[test]
fn fork_point_and_headers_after() {
    let index = chain_of(10);
    let at = |height: u64| index.main_chain_at(Height(height)).unwrap();
    let unknown = BlockHash::from([9; 32]);
    assert_eq!(index.fork_point(&[unknown, at(7), at(3)]), Some(Height(7)));
    assert_eq!(index.fork_point(&[unknown]), None);
    assert_eq!(index.fork_point(&[]), None);
    assert_eq!(
        index.main_chain_after(Height(7), None, 100),
        vec![at(8), at(9), at(10)]
    );
    assert_eq!(
        index.main_chain_after(Height(7), None, 2),
        vec![at(8), at(9)]
    );
    assert_eq!(
        index.main_chain_after(Height(7), Some(at(9)), 100),
        vec![at(8), at(9)]
    );
    assert_eq!(index.main_chain_after(Height(10), None, 100), vec![]);
}

#[test]
fn side_chain_blocks_are_known_but_not_on_main_chain() {
    let mut index = chain_of(5);
    let fork_parent = index.main_chain_at(Height(3)).unwrap();
    let side = extend(&mut index, fork_parent, 1, 100, 1, false);
    assert!(index.contains(side[0]));
    assert!(!index.is_on_main_chain(side[0]));
    assert_eq!(index.fork_point(&[side[0], fork_parent]), Some(Height(3)));
    assert_eq!(index.ancestor_at(side[0], Height(3)), Some(fork_parent));
    assert_eq!(
        index.ancestor_at(side[0], Height(1)),
        index.main_chain_at(Height(1))
    );
    assert_eq!(index.ancestor_at(side[0], Height(4)), Some(side[0]));
    assert_eq!(index.ancestor_at(side[0], Height(5)), None);
    assert_eq!(index.ancestor_at(BlockHash::from([9; 32]), Height(0)), None);
}

#[test]
fn best_block_requires_strictly_more_work_to_leave_the_tip() {
    let mut index = chain_of(5);
    let tip = index.tip().hash;
    let fork_parent = index.main_chain_at(Height(3)).unwrap();
    // Side chain of 2 blocks with the same total work as the main chain: a tie stays.
    let side = extend(&mut index, fork_parent, 2, 100, 1, false);
    assert!(!index.beats_tip(side[1]));
    assert!(!index.beats_tip(tip));
    assert!(!index.beats_tip(BlockHash::from([9; 32])));
    // Fork choice that begins on the tip names the tip as the block it prefers.
    assert_eq!(index.best_block(None), tip);
    assert_eq!(index.best_block(Some(tip)), tip);
    // One more side block: more work, so it is the best.
    let more = extend(&mut index, side[1], 1, 200, 1, false);
    assert_eq!(index.best_block(None), more[0]);
    assert!(index.beats_tip(more[0]));
    let reorg = index.path_to(more[0]).unwrap();
    assert_eq!(
        reorg.disconnect,
        vec![
            index.main_chain_at(Height(5)).unwrap(),
            index.main_chain_at(Height(4)).unwrap()
        ]
    );
    assert_eq!(reorg.connect, vec![side[0], side[1], more[0]]);
    assert_eq!(index.path_to(BlockHash::from([9; 32])), None);
    assert_eq!(index.path_to(index.tip().hash), None);
}

#[test]
fn a_heavier_short_chain_beats_a_longer_light_one() {
    let mut index = chain_of(5);
    let genesis_hash = index.genesis_hash();
    let heavy = extend(&mut index, genesis_hash, 1, 100, 10, false);
    assert_eq!(index.best_block(None), heavy[0]);
    let reorg = index.path_to(heavy[0]).unwrap();
    assert_eq!(reorg.disconnect.len(), 5);
    assert_eq!(reorg.connect, heavy);
}

#[test]
fn path_to_an_ancestor_only_disconnects() {
    let index = chain_of(3);
    let ancestor = index.main_chain_at(Height(1)).unwrap();
    let reorg = index.path_to(ancestor).unwrap();
    assert_eq!(
        reorg.disconnect,
        vec![
            index.main_chain_at(Height(3)).unwrap(),
            index.main_chain_at(Height(2)).unwrap()
        ]
    );
    assert!(reorg.connect.is_empty());
}

#[test]
fn invalid_blocks_and_their_descendants_leave_fork_choice() {
    let mut index = chain_of(2);
    let tip = index.tip().hash;
    let genesis_hash = index.genesis_hash();
    // A heavier branch a–b–c and a lighter one d, both from genesis.
    let heavy = extend(&mut index, genesis_hash, 3, 100, 2, false);
    let light = extend(&mut index, genesis_hash, 1, 200, 4, false);
    assert_eq!(index.best_block(None), heavy[2]);
    // b fails: b and c are marked, a stays valid.
    assert!(index.beats_tip(heavy[2]));
    assert_eq!(index.mark_invalid(heavy[1]), vec![heavy[1], heavy[2]]);
    assert!(!index.beats_tip(heavy[2]), "marked invalid");
    assert!(index.is_invalid(heavy[2]));
    assert!(!index.is_invalid(heavy[0]));
    assert_eq!(index.mark_invalid(heavy[1]), vec![]);
    // Now the best is the lighter branch (work 5) over the tip (3) and a (3).
    assert_eq!(index.best_block(None), light[0]);
    index.mark_invalid(light[0]);
    // The tip and a tie at work 3: the tip wins over a block that is not preferred, and the
    // preferred one wins over the tip, wherever the node stands.
    assert_eq!(index.best_block(None), tip);
    assert_eq!(index.best_block(Some(heavy[0])), heavy[0]);
    // A switch that failed part of the way leaves the node on the other block: the block it
    // stood on before is the preferred one and wins the tie; with no preference the tip does.
    index.disconnect_tip();
    index.disconnect_tip();
    index.connect(heavy[0]);
    assert_eq!(index.best_block(Some(tip)), tip);
    assert_eq!(index.best_block(None), heavy[0]);
    index.disconnect_tip();
    assert_eq!(index.best_block(Some(tip)), tip);
    assert!(!index.is_invalid(BlockHash::from([9; 32])));
}

#[test]
#[should_panic(expected = "on the current chain")]
fn a_block_of_the_current_chain_cannot_be_marked_invalid() {
    let mut index = chain_of(2);
    let tip = index.tip().hash;
    index.mark_invalid(tip);
}

#[test]
fn connect_and_disconnect_move_the_tip() {
    let mut index = chain_of(2);
    let tip_before = index.tip();
    let child = extend(&mut index, tip_before.hash, 1, 50, 1, false);
    index.connect(child[0]);
    assert_eq!(index.tip().hash, child[0]);
    assert_eq!(index.tip().height, Height(3));
    assert_eq!(index.tip().total_work, Work(4));
    assert_eq!(index.disconnect_tip(), child[0]);
    assert_eq!(index.tip(), tip_before);
    assert!(index.contains(child[0]));
    assert!(!index.is_on_main_chain(child[0]));
}

#[test]
fn extending_the_tip_plans_a_pure_connect() {
    let mut index = chain_of(2);
    let tip_hash = index.tip().hash;
    let child = extend(&mut index, tip_hash, 1, 50, 1, false);
    assert_eq!(
        index.path_to(child[0]),
        Some(Reorg {
            disconnect: vec![],
            connect: child
        })
    );
}

#[test]
fn from_storage_rebuilds_blocks_and_main_chain() {
    let mut index = chain_of(3);
    let fork_parent = index.main_chain_at(Height(1)).unwrap();
    let side = extend(&mut index, fork_parent, 1, 100, 1, false);
    let mut store = MemoryStorage::new();
    assert!(ChainIndex::from_storage(&store).is_none());
    let mut ops = Vec::new();
    for (hash, stored) in &index.blocks {
        ops.push(WriteOp::PutBlock {
            block_hash: *hash,
            stored: *stored,
            seal: None,
            tx_ids: vec![],
        });
    }
    for (height, hash) in index.main_chain.iter().enumerate() {
        ops.push(WriteOp::ConnectTip {
            tip: ChainTip {
                hash: *hash,
                height: Height(height as u64),
                total_work: index.blocks[hash].total_work,
            },
        });
    }
    store.write(ops);
    let rebuilt = ChainIndex::from_storage(&store).unwrap();
    assert_eq!(rebuilt.tip(), index.tip());
    assert_eq!(rebuilt.main_chain, index.main_chain);
    assert_eq!(rebuilt.blocks, index.blocks);
    assert!(rebuilt.contains(side[0]));
    assert!(!rebuilt.is_on_main_chain(side[0]));
}
