use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::units::Height;

use super::Status;

#[test]
fn the_status_line_shows_every_figure_and_where_the_proven_chain_ends() {
    let status = Status {
        height: Height(30),
        tip: BlockHash::from([0xab; 32]),
        num_peers: 3,
        pool_size: 4,
        own_in_chain: 10,
        num_reorgs: 2,
        max_reorg_depth: 5,
        blocks_with_txs: 21,
        txs_pooled: 59,
        proven_height: Height(24),
    };
    assert_eq!(
        status.to_string(),
        "h=30 tip=abababababab peers=3 pool=4 in-chain=10 reorgs=2 (max depth 5) \
         blocks-with-txs=21 txs-pooled=59 proven=24"
    );
}
