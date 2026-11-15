//! What the design leaves out of scope, as a trait the node is given: the PoW function and the
//! difficulty adjustment (design §6 "a `pow_hash(header)` interface, compared against the
//! target"), the base-price rule (original design §3.3) and the block reward (design §6.4). A
//! transaction's signature and gas are the ledger crate's.

use crate::block::BlockHeader;
use crate::hash::{BlockHash, Digest, DomainTag, ledger_hash};
use crate::storage::StoredHeader;
use crate::units::Target;
use ledger_core::Encode;

/// Domain tag of the default PoW hash: `H(tag, header encoding)`.
pub const POW_TAG: DomainTag = DomainTag::new("SNPQ/POW/v0");

/// Denominator of the base-price steps: a step of 1000 is a factor of 2 per block.
pub const PRICE_STEP_PER_MILLE: u64 = 1_000;

/// The consensus rules the peer protocol defers to.
pub trait ConsensusRules {
    /// The hash compared against the target. The default is `H(POW_TAG, header)`; the real
    /// PoW function replaces it.
    fn pow_hash(&self, header: &BlockHeader) -> Digest {
        ledger_hash(POW_TAG, &[&header.encode()])
    }

    /// The target a child of `parent` must carry (the Work rule). `ancestor` resolves the
    /// parent's ancestors, for adjustments that look at several blocks.
    fn next_target(
        &self,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Target;

    /// The base price a child of `parent` must carry (the Price rule), from the parent's base
    /// price and gas.
    fn next_base_price(&self, parent: &BlockHeader) -> u64;

    /// The reward minted into the header's reward address when the block is applied, on top of
    /// the priority fees of its transactions (design §6.4).
    fn block_reward(&self, header: &BlockHeader) -> u128;
}

/// The base-price update of original design §3.3: the price follows the gas of the parent block, up by at most `step_up` when it exceeded `gas_target` and down by at most
/// `step_down` when it fell short, both in [`PRICE_STEP_PER_MILLE`]-ths and scaled by how
/// far the gas went into the room on each side of the target; never below `min_base_price`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasePriceRule {
    pub block_gas_limit: u64,
    /// The gas a block is expected to use; a fraction of the limit around 80% in the original design.
    pub gas_target: u64,
    /// `c↑`, at least `c↓`, so that a surge is priced out faster than a lull is discounted.
    pub step_up_per_mille: u64,
    /// `c↓`.
    pub step_down_per_mille: u64,
    pub min_base_price: u64,
}

impl BasePriceRule {
    /// Holds the price constant at `price`.
    pub const fn constant(price: u64) -> Self {
        Self {
            block_gas_limit: 0,
            gas_target: 0,
            step_up_per_mille: 0,
            step_down_per_mille: 0,
            min_base_price: price,
        }
    }

    /// The base price of a block whose parent used `parent_gas` at `parent_base_price`.
    pub fn next(&self, parent_gas: u64, parent_base_price: u64) -> u64 {
        let price = u128::from(parent_base_price);
        let gas = u128::from(parent_gas);
        let target = u128::from(self.gas_target);
        let per_mille = u128::from(PRICE_STEP_PER_MILLE);
        let next = if gas >= target {
            let room = u128::from(self.block_gas_limit).saturating_sub(target);
            let delta = (price * u128::from(self.step_up_per_mille) * (gas - target).min(room))
                .checked_div(room)
                .unwrap_or(0)
                / per_mille;
            price.saturating_add(delta)
        } else {
            let delta =
                price * u128::from(self.step_down_per_mille) * (target - gas) / target / per_mille;
            price - delta
        };
        u64::try_from(next.max(u128::from(self.min_base_price))).unwrap_or(u64::MAX)
    }
}

/// A fixed difficulty target with the original design's base-price rule and a constant block reward:
/// enough for a testnet whose difficulty adjustment is not decided yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedTargetRules {
    pub target: Target,
    pub base_price: BasePriceRule,
    /// The reward minted per block (design §6.4): constant.
    pub reward: u128,
}

impl ConsensusRules for FixedTargetRules {
    fn next_target(
        &self,
        _parent: &StoredHeader,
        _ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Target {
        self.target
    }

    fn next_base_price(&self, parent: &BlockHeader) -> u64 {
        self.base_price.next(parent.gas, parent.base_price)
    }

    fn block_reward(&self, _header: &BlockHeader) -> u128 {
        self.reward
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Rules for tests: the easiest target, a constant base price of 1, a reward of a million.
    pub fn rules() -> FixedTargetRules {
        FixedTargetRules {
            target: Target::EASIEST,
            base_price: BasePriceRule::constant(1),
            reward: 1_000_000,
        }
    }
}

#[cfg(test)]
#[path = "rules_test.rs"]
mod tests;
