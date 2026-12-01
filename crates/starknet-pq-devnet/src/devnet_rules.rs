//! The consensus rules of a development network: the devnet's chain ID, a target that is
//! fixed or adjusted, a constant base price and a constant block reward.

use starknet_pq_p2p::block::BlockHeader;
use starknet_pq_p2p::hash::BlockHash;
use starknet_pq_p2p::rules::{BasePriceRule, ConsensusRules};
use starknet_pq_p2p::seal::ChainId;
use starknet_pq_p2p::storage::StoredHeader;
use starknet_pq_p2p::units::Target;

use crate::difficulty_adjustment::DifficultyAdjustment;

/// What the peer protocol defers to on a devnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevnetRules {
    pub chain_id: ChainId,
    /// The genesis block's target.
    pub start_target: Target,
    /// How the target follows the block times; `None` keeps every block at `start_target`.
    pub difficulty_adjustment: Option<DifficultyAdjustment>,
    pub base_price: BasePriceRule,
    /// The reward minted per block: constant.
    pub reward: u128,
}

impl ConsensusRules for DevnetRules {
    fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    fn next_target(
        &self,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Option<Target> {
        match &self.difficulty_adjustment {
            Some(difficulty_adjustment) => difficulty_adjustment.next_target(parent, ancestor),
            None => Some(self.start_target),
        }
    }

    fn next_base_price(&self, parent: &BlockHeader) -> u64 {
        self.base_price.next(parent.gas, parent.base_price)
    }

    fn block_reward(&self, _header: &BlockHeader) -> u128 {
        self.reward
    }
}

#[cfg(test)]
#[path = "devnet_rules_test.rs"]
mod devnet_rules_test;
