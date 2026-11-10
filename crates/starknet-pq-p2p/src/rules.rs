//! What the design leaves out of scope, as traits the node is given: proof verification
//! (original design §3.3), the PoW function and the difficulty adjustment (original design §5.1, the Work rule;
//! design §6 "a `pow_hash(header)` interface, compared against the target"), and the base-price
//! rule (original design §4.5).

use crate::encoding::Encode;
use crate::hash::{BlockHash, Digest, DomainTag, ledger_hash};
use crate::store::StoredHeader;
use crate::types::{Batch, BatchOutput, BlockHeader, Target};

/// Domain tag of the default PoW hash: `H(tag, header encoding)`.
pub const POW_TAG: DomainTag = DomainTag::new("SNPQ/POW/v0");

/// Denominator of the base-price steps: a step of 1000 is a factor of 2 per block.
pub const PRICE_STEP_PER_MILLE: u64 = 1_000;

/// Verifies a batch program's proof with the batch output as its public input.
pub trait ProofVerifier {
    fn verify(&self, batch: &Batch) -> bool;
}

/// The consensus rules the peer protocol defers to.
pub trait ConsensusRules {
    /// The hash compared against the target. The default is `H(POW_TAG, header)`; the real
    /// PoW function replaces it.
    fn pow_hash(&self, header: &BlockHeader) -> Digest {
        ledger_hash(POW_TAG, &[&header.encode()])
    }

    /// The target a child of `parent` must carry (original design §5.1, the Work rule). `ancestor`
    /// resolves the parent's ancestors, for adjustments that look at several blocks.
    fn next_target(
        &self,
        parent: &StoredHeader,
        ancestor: &dyn Fn(BlockHash) -> Option<StoredHeader>,
    ) -> Target;

    /// The base price a child of `parent` must carry (original design §4.5, the Price rule of §5.1).
    fn next_base_price(&self, parent: &BlockHeader) -> u64;
}

/// The base-price update of original design §4.5: the price follows the lagged paid gas carried in the
/// parent header, up by at most `step_up` when it exceeded `gas_target` and down by at most
/// `step_down` when it fell short, both in [`PRICE_STEP_PER_MILLE`]-ths and scaled by how
/// far the gas went into the room on each side of the target; never below `min_base_price`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasePriceRule {
    pub block_gas_limit: u64,
    /// The paid gas a block is expected to use; a fraction of the limit around 80% in the original design.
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

    /// The base price of a block whose parent carries `lagged_paid_gas` and `parent_base_price`.
    pub fn next(&self, lagged_paid_gas: u64, parent_base_price: u64) -> u64 {
        let price = u128::from(parent_base_price);
        let gas = u128::from(lagged_paid_gas);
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

/// A fixed difficulty target with the original design's base-price rule: enough for a testnet whose
/// difficulty adjustment is not decided yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedTargetRules {
    pub target: Target,
    pub base_price: BasePriceRule,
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
        self.base_price
            .next(parent.lagged_paid_gas, parent.base_price)
    }
}

/// Domain tag of the mock proof.
pub const MOCK_PROOF_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-PROOF/v0");

/// A binding mock with no soundness: the proof of an output is `H(MOCK_PROOF_TAG, output)`.
/// For tests and development networks only.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockProofVerifier;

impl MockProofVerifier {
    /// The proof the mock accepts for `output`.
    pub fn prove(output: &BatchOutput) -> Vec<u8> {
        ledger_hash(MOCK_PROOF_TAG, &[&output.encode()])
            .as_bytes()
            .to_vec()
    }
}

impl ProofVerifier for MockProofVerifier {
    fn verify(&self, batch: &Batch) -> bool {
        batch.proof() == Self::prove(batch.output())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::test_support::{batch, header, root};
    use crate::types::{Height, Work};

    fn rule() -> BasePriceRule {
        BasePriceRule {
            block_gas_limit: 1_000,
            gas_target: 800,
            step_up_per_mille: 250,
            step_down_per_mille: 125,
            min_base_price: 1,
        }
    }

    #[test]
    fn base_price_follows_the_lagged_paid_gas_with_asymmetric_steps() {
        // At the target: unchanged. Full block: the full up-step. Empty block: the full down-step.
        assert_eq!(rule().next(800, 1_000), 1_000);
        assert_eq!(rule().next(1_000, 1_000), 1_250);
        assert_eq!(rule().next(0, 1_000), 875);
        // Half the room on each side moves half a step.
        assert_eq!(rule().next(900, 1_000), 1_125);
        assert_eq!(rule().next(400, 1_000), 938);
        // Gas above the limit is clamped to the full step; the floor holds.
        assert_eq!(rule().next(5_000, 1_000), 1_250);
        assert_eq!(rule().next(0, 1), 1);
        assert_eq!(rule().next(0, 0), 1);
    }

    #[test]
    fn constant_rule_and_degenerate_targets() {
        assert_eq!(BasePriceRule::constant(7).next(0, 7), 7);
        assert_eq!(BasePriceRule::constant(7).next(1_000, 7), 7);
        assert_eq!(BasePriceRule::constant(7).next(0, 3), 7);
        let target_is_limit = BasePriceRule {
            gas_target: 1_000,
            ..rule()
        };
        assert_eq!(target_is_limit.next(1_000, 1_000), 1_000);
        assert_eq!(target_is_limit.next(500, 1_000), 938);
        let huge = BasePriceRule {
            min_base_price: 1,
            ..rule()
        };
        assert_eq!(huge.next(1_000, u64::MAX), u64::MAX);
    }

    #[test]
    fn fixed_target_rules_read_the_parent_header() {
        let rules = FixedTargetRules {
            target: Target(7),
            base_price: rule(),
        };
        let parent = StoredHeader {
            header: header(BlockHash::default(), 0),
            height: Height(0),
            total_work: Work(1),
        };
        assert_eq!(rules.next_target(&parent, &|_| None), Target(7));
        assert_eq!(
            rules.next_base_price(&BlockHeader {
                lagged_paid_gas: 1_000,
                base_price: 1_000,
                ..parent.header
            }),
            1_250
        );
    }

    #[test]
    fn default_pow_hash_is_the_domain_separated_header_hash() {
        let rules = FixedTargetRules {
            target: Target::EASIEST,
            base_price: BasePriceRule::constant(1),
        };
        let block = header(BlockHash::default(), 3);
        assert_eq!(
            rules.pow_hash(&block),
            ledger_hash(POW_TAG, &[&block.encode()])
        );
        assert_ne!(rules.pow_hash(&block), block.hash().0);
    }

    #[test]
    fn mock_verifier_accepts_only_its_own_proof() {
        let wrong = batch(1, 1, 10, 100, root(1));
        assert!(!MockProofVerifier.verify(&wrong));
        let right = Batch::new(
            wrong.output().clone(),
            MockProofVerifier::prove(wrong.output()),
        )
        .unwrap();
        assert!(MockProofVerifier.verify(&right));
        let mut tampered = right.proof().to_vec();
        tampered[0] ^= 1;
        assert!(!MockProofVerifier.verify(&Batch::new(right.output().clone(), tampered).unwrap()));
        assert!(!MockProofVerifier.verify(&Batch::new(right.output().clone(), vec![]).unwrap()));
    }
}
