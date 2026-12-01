//! What the design leaves out of scope, as a trait the node is given: the difficulty adjustment
//! and the chain ID of the merge-mined proof of work (design §6.1), the base-price rule (original design
//! §3.3) and the block reward (design §6.4). A transaction's signature and gas are the ledger
//! crate's.

use std::fmt;
use std::num::NonZeroU64;

use crate::block::BlockHeader;
use crate::hash::BlockHash;
use crate::seal::ChainId;
use crate::storage::StoredHeader;
use crate::units::Target;

/// Denominator of the base-price steps: a step of 1000 is a factor of 2 per block.
pub const PRICE_STEP_PER_MILLE: u64 = 1_000;

/// The consensus rules the peer protocol defers to.
pub trait ConsensusRules {
    /// The ID that fixes this chain's slot in a miner's aux Merkle tree: a seal is checked
    /// against it ([`crate::seal::Seal::check`]).
    fn chain_id(&self) -> ChainId;

    /// The target a child of `parent` must carry (the Work rule). `ancestor` resolves the
    /// parent's ancestors, for adjustments that look at several blocks. `None` when `ancestor`
    /// does not know a header the rule reads: the target is then unknown, and a header cannot
    /// be judged by it.
    fn next_target(
        &self,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Option<Target>;

    /// The base price a child of `parent` must carry (the Price rule), from the parent's base
    /// price and gas.
    fn next_base_price(&self, parent: &BlockHeader) -> u64;

    /// The reward minted into the header's reward address when the block is applied, on top of
    /// the priority fees of its transactions (design §6.4).
    fn block_reward(&self, header: &BlockHeader) -> u128;
}

/// The base-price update of original design §3.3: the price follows the gas of the parent block, up by at
/// most `step_up` when it exceeded `gas_target` and down by at most `step_down` when it fell
/// short, both in [`PRICE_STEP_PER_MILLE`]-ths and scaled by how far the gas went into the room
/// on each side of the target; never below `min_base_price`.
///
/// The original design's formula is over the reals and a price is an integer, so the change is rounded
/// down, and is at least one unit whenever the gas is off the target and the step on that side
/// is not zero (design item 19). Without that unit a price below `1000 / step` would never move.
///
/// Built by [`BasePriceRule::new`], which refuses parameters the original design excludes, so
/// [`BasePriceRule::next`] is exact for every gas and every price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasePriceRule {
    block_gas_limit: u64,
    /// The gas a block is expected to use; a fraction of the limit around 80% in the original design.
    gas_target: u64,
    /// `c↑`, at least `c↓`, so that a surge is priced out faster than a lull is discounted.
    step_up_per_mille: u64,
    /// `c↓`, at most [`PRICE_STEP_PER_MILLE`].
    step_down_per_mille: u64,
    /// `base_price_min`, positive: a producer that fills its own block must lose by it (§3.3).
    min_base_price: NonZeroU64,
}

/// Why a set of base-price parameters is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BasePriceRuleError {
    /// `gas_target` is above `block_gas_limit`.
    TargetAboveLimit {
        gas_target: u64,
        block_gas_limit: u64,
    },
    /// `step_down_per_mille` is above [`PRICE_STEP_PER_MILLE`]: an empty block would take the
    /// price below zero.
    StepDownAboveWhole { step_down_per_mille: u64 },
    /// `step_up_per_mille` is below `step_down_per_mille`; the original design requires `c↑ ≥ c↓`.
    StepUpBelowStepDown {
        step_up_per_mille: u64,
        step_down_per_mille: u64,
    },
    /// The largest price times a step times the gas on that side of the target does not fit
    /// the arithmetic, so the update could not be computed exactly.
    StepTooLargeForTheGas,
}

impl fmt::Display for BasePriceRuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetAboveLimit {
                gas_target,
                block_gas_limit,
            } => write!(
                formatter,
                "the gas target {gas_target} is above the block gas limit {block_gas_limit}"
            ),
            Self::StepDownAboveWhole {
                step_down_per_mille,
            } => write!(
                formatter,
                "the down-step {step_down_per_mille} is above {PRICE_STEP_PER_MILLE} per mille"
            ),
            Self::StepUpBelowStepDown {
                step_up_per_mille,
                step_down_per_mille,
            } => write!(
                formatter,
                "the up-step {step_up_per_mille} is below the down-step {step_down_per_mille}"
            ),
            Self::StepTooLargeForTheGas => write!(
                formatter,
                "the steps are too large for the gas limit: the update would overflow"
            ),
        }
    }
}

impl std::error::Error for BasePriceRuleError {}

impl BasePriceRule {
    /// The rule with the original design's parameters (§3.3): the block gas limit, the gas target within
    /// it, the steps `c↑` and `c↓` in [`PRICE_STEP_PER_MILLE`]-ths, and the minimum base price.
    ///
    /// # Errors
    ///
    /// Refuses a target above the limit, a down-step above the whole price, an up-step below
    /// the down-step, and steps so large that the update could overflow at the largest price.
    pub fn new(
        block_gas_limit: u64,
        gas_target: u64,
        step_up_per_mille: u64,
        step_down_per_mille: u64,
        min_base_price: NonZeroU64,
    ) -> Result<Self, BasePriceRuleError> {
        if gas_target > block_gas_limit {
            return Err(BasePriceRuleError::TargetAboveLimit {
                gas_target,
                block_gas_limit,
            });
        }
        if step_down_per_mille > PRICE_STEP_PER_MILLE {
            return Err(BasePriceRuleError::StepDownAboveWhole {
                step_down_per_mille,
            });
        }
        if step_up_per_mille < step_down_per_mille {
            return Err(BasePriceRuleError::StepUpBelowStepDown {
                step_up_per_mille,
                step_down_per_mille,
            });
        }
        // `next` multiplies a price by a step and by the gas on one side of the target: at most
        // the room above the target going up, and the target itself going down.
        let largest_price = u128::from(u64::MAX);
        let room_above_target = u128::from(block_gas_limit - gas_target);
        if largest_price
            .checked_mul(u128::from(step_up_per_mille))
            .and_then(|product| product.checked_mul(room_above_target))
            .is_none()
            || largest_price
                .checked_mul(u128::from(step_down_per_mille))
                .and_then(|product| product.checked_mul(u128::from(gas_target)))
                .is_none()
        {
            return Err(BasePriceRuleError::StepTooLargeForTheGas);
        }
        Ok(Self {
            block_gas_limit,
            gas_target,
            step_up_per_mille,
            step_down_per_mille,
            min_base_price,
        })
    }

    /// A rule that never moves the price: a block carries its parent's base price, or `price`
    /// where the parent's is lower.
    pub const fn constant(price: NonZeroU64) -> Self {
        Self {
            block_gas_limit: 0,
            gas_target: 0,
            step_up_per_mille: 0,
            step_down_per_mille: 0,
            min_base_price: price,
        }
    }

    /// The base price of a block whose parent used `parent_gas` at `parent_base_price`. Gas
    /// above the limit counts as the limit. A result above `u64::MAX` is `u64::MAX`.
    pub fn next(&self, parent_gas: u64, parent_base_price: u64) -> u64 {
        let price = u128::from(parent_base_price);
        let gas = u128::from(parent_gas);
        let target = u128::from(self.gas_target);
        let per_mille = u128::from(PRICE_STEP_PER_MILLE);
        let next = if gas >= target {
            let room = u128::from(self.block_gas_limit) - target;
            let gas_above_target = (gas - target).min(room);
            let step = u128::from(self.step_up_per_mille);
            if gas_above_target == 0 || step == 0 {
                price
            } else {
                let delta = price * step * gas_above_target / room / per_mille;
                price.saturating_add(delta.max(1))
            }
        } else {
            let step = u128::from(self.step_down_per_mille);
            if step == 0 {
                price
            } else {
                let delta = price * step * (target - gas) / target / per_mille;
                price.saturating_sub(delta.max(1))
            }
        };
        u64::try_from(next.max(u128::from(self.min_base_price.get()))).unwrap_or(u64::MAX)
    }
}

/// A fixed difficulty target with the original design's base-price rule and a constant block reward:
/// enough for a testnet whose difficulty adjustment is not decided yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedTargetRules {
    pub chain_id: ChainId,
    pub target: Target,
    pub base_price: BasePriceRule,
    /// The reward minted per block (design §6.4): constant.
    pub reward: u128,
}

impl ConsensusRules for FixedTargetRules {
    fn chain_id(&self) -> ChainId {
        self.chain_id
    }

    fn next_target(
        &self,
        _parent: &StoredHeader,
        _ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Option<Target> {
        Some(self.target)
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

    pub const TEST_CHAIN_ID: ChainId = ChainId(0x5350);

    /// Rules for tests: the easiest target, a constant base price of 1, a reward of a million.
    pub fn rules() -> FixedTargetRules {
        FixedTargetRules {
            chain_id: TEST_CHAIN_ID,
            target: Target::EASIEST,
            base_price: BasePriceRule::constant(NonZeroU64::MIN),
            reward: 1_000_000,
        }
    }
}

#[cfg(test)]
#[path = "rules_test.rs"]
mod tests;
