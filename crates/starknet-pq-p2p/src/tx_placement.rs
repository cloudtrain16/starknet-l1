//! Where a node holds a transaction, as a status query reports it: in a block of the current
//! chain, in the pool, in the waiting cache, or in none of them.

use crate::hash::BlockHash;
use crate::units::Height;

/// Where a node holds a transaction ([`crate::node::Node::tx_placement`]). A block of the
/// current chain comes first: a transaction there has left the pool and the waiting cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPlacement {
    /// In none of the node's tables that a status query reads: never seen, refused, dropped,
    /// or listed only by blocks off the current chain.
    Unknown,
    /// In the pool. `price_below_base`: its `price` is below the next block's base price, so
    /// no block includes it until the base price falls (design §4.1, Price rule).
    Pool { price_below_base: bool },
    /// Verified and valid on the tip's state, but not the pool's: another transaction of its
    /// account holds the pool's place (design §5.2, `waiting`).
    Waiting,
    /// Listed by `block_hash`, the current chain's block at `height`, at `position` in its
    /// transaction list, counted from 0.
    Included {
        block_hash: BlockHash,
        height: Height,
        position: usize,
    },
}
