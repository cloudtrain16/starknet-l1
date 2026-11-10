//! Block templates (design §6): the header a producer puts proof of work on, and how its
//! batches are chosen.

use core::cmp::Reverse;

use crate::hash::{BatchHash, Digest, StateRoot};
use crate::merkle::batch_list_root;
use crate::store::ChainTip;
use crate::types::{BlockHeader, Height, Target};

/// The next block a producer mines: the header with `nonce` 0, and the batch list the
/// header's commitment covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub height: Height,
    pub header: BlockHeader,
    pub batch_ids: Vec<BatchHash>,
}

impl Template {
    /// Whether `other` mines the same block up to the fields the search varies: everything
    /// but `timestamp` and `nonce`.
    pub fn same_block(&self, other: &Self) -> bool {
        self.batch_ids == other.batch_ids
            && Self::fixed_fields(&self.header) == Self::fixed_fields(&other.header)
    }

    /// Whether `header` is this template with some nonce and timestamp.
    pub fn produced(&self, header: &BlockHeader) -> bool {
        Self::fixed_fields(&self.header) == Self::fixed_fields(header)
    }

    fn fixed_fields(header: &BlockHeader) -> BlockHeader {
        BlockHeader {
            timestamp: 0,
            nonce: 0,
            ..*header
        }
    }
}

/// An eligible, mature batch offered to the template (design §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateCandidate {
    pub batch_hash: BatchHash,
    pub gas: u64,
    /// The lowest `price` over the batch's transactions: the pool order (original design §5.2).
    pub pool_price: u64,
    /// The height from which the batch is no longer includable.
    pub expires_at: Height,
}

/// The header fields a template is built from (design §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateInputs {
    /// The fully validated tip the block extends.
    pub parent: ChainTip,
    pub base_price: u64,
    pub target: Target,
    pub lagged_state_root: StateRoot,
    pub lagged_paid_gas: u64,
    /// Seconds since the Unix epoch.
    pub timestamp: u64,
    pub block_gas_limit: u64,
    pub max_batches: usize,
    pub reward_address: Digest,
}

/// Picks batches for a block in pool order: highest pool price first (original design §5.3, "selection
/// follows the order of the pool"), then soonest `expires_at` (design §6.2, *policy*), each at
/// most once, skipping any that would exceed `block_gas_limit` or `max_batches`. Returns the
/// batches in selection order and their total gas.
pub fn select_batches(
    mut candidates: Vec<TemplateCandidate>,
    block_gas_limit: u64,
    max_batches: usize,
) -> (Vec<BatchHash>, u64) {
    candidates.sort_by_key(|candidate| {
        (
            Reverse(candidate.pool_price),
            candidate.expires_at,
            candidate.batch_hash,
        )
    });
    candidates.dedup_by_key(|candidate| candidate.batch_hash);
    let mut selected = Vec::new();
    let mut gas = 0u64;
    for candidate in candidates {
        if selected.len() >= max_batches {
            break;
        }
        let Some(gas_with) = gas.checked_add(candidate.gas) else {
            continue;
        };
        if gas_with > block_gas_limit {
            continue;
        }
        gas = gas_with;
        selected.push(candidate.batch_hash);
    }
    (selected, gas)
}

/// Builds the template for `inputs` from `candidates`.
pub fn build_template(inputs: TemplateInputs, candidates: Vec<TemplateCandidate>) -> Template {
    let (batch_ids, gas) = select_batches(candidates, inputs.block_gas_limit, inputs.max_batches);
    let header = BlockHeader {
        parent_hash: inputs.parent.hash,
        batch_list_commitment: batch_list_root(&batch_ids),
        gas,
        base_price: inputs.base_price,
        lagged_state_root: inputs.lagged_state_root,
        lagged_paid_gas: inputs.lagged_paid_gas,
        reward_address: inputs.reward_address,
        timestamp: inputs.timestamp,
        difficulty_target: inputs.target,
        nonce: 0,
    };
    Template {
        height: inputs.parent.height + 1,
        header,
        batch_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::BlockHash;
    use crate::types::Work;

    fn candidate(byte: u8, gas: u64, pool_price: u64, expires_at: u64) -> TemplateCandidate {
        TemplateCandidate {
            batch_hash: BatchHash::from([byte; 32]),
            gas,
            pool_price,
            expires_at: Height(expires_at),
        }
    }

    fn inputs() -> TemplateInputs {
        TemplateInputs {
            parent: ChainTip {
                hash: BlockHash::from([1; 32]),
                height: Height(9),
                total_work: Work(10),
            },
            base_price: 3,
            target: Target(77),
            lagged_state_root: StateRoot::from([5; 32]),
            lagged_paid_gas: 42,
            timestamp: 1_000,
            block_gas_limit: 100,
            max_batches: 3,
            reward_address: Digest([8; 32]),
        }
    }

    #[test]
    fn selection_follows_pool_price_then_expiry_and_respects_gas_and_count() {
        let candidates = vec![
            candidate(1, 60, 9, 50),
            candidate(2, 50, 9, 40),
            candidate(3, 30, 5, 60),
            candidate(4, 10, 7, 70),
            candidate(5, 5, 1, 80),
        ];
        // Price 9: 2 (sooner expiry, 50 gas), then 1 (60: over 100, skipped); price 7: 4 (→ 60);
        // price 5: 3 (→ 90); the count cap of 3 stops before 5.
        let (selected, gas) = select_batches(candidates, 100, 3);
        assert_eq!(
            selected,
            vec![
                BatchHash::from([2; 32]),
                BatchHash::from([4; 32]),
                BatchHash::from([3; 32])
            ]
        );
        assert_eq!(gas, 90);
    }

    #[test]
    fn selection_dedups_ties_by_hash_and_handles_overflow() {
        let candidates = vec![
            candidate(2, 10, 1, 5),
            candidate(1, 10, 1, 5),
            candidate(1, 10, 1, 5),
            candidate(3, u64::MAX, 1, 6),
        ];
        let (selected, gas) = select_batches(candidates, u64::MAX, 10);
        assert_eq!(
            selected,
            vec![BatchHash::from([1; 32]), BatchHash::from([2; 32])]
        );
        assert_eq!(gas, 20);
        assert_eq!(select_batches(vec![], 100, 3), (vec![], 0));
    }

    #[test]
    fn template_header_fields_come_from_inputs() {
        let template = build_template(inputs(), vec![candidate(1, 40, 3, 50)]);
        assert_eq!(template.height, Height(10));
        assert_eq!(template.batch_ids, vec![BatchHash::from([1; 32])]);
        let header = template.header;
        assert_eq!(header.parent_hash, BlockHash::from([1; 32]));
        assert_eq!(
            header.batch_list_commitment,
            batch_list_root(&template.batch_ids)
        );
        assert_eq!(header.gas, 40);
        assert_eq!(header.base_price, 3);
        assert_eq!(header.lagged_state_root, StateRoot::from([5; 32]));
        assert_eq!(header.lagged_paid_gas, 42);
        assert_eq!(header.reward_address, Digest([8; 32]));
        assert_eq!(header.timestamp, 1_000);
        assert_eq!(header.difficulty_target, Target(77));
        assert_eq!(header.nonce, 0);
    }

    #[test]
    fn same_block_and_produced_ignore_timestamp_and_nonce() {
        let template = build_template(inputs(), vec![candidate(1, 40, 3, 50)]);
        let retimed = build_template(
            TemplateInputs {
                timestamp: 2_000,
                ..inputs()
            },
            vec![candidate(1, 40, 3, 50)],
        );
        assert!(template.same_block(&retimed));
        let mined = BlockHeader {
            nonce: 77,
            timestamp: 3_000,
            ..template.header
        };
        assert!(template.produced(&mined));
        let other_batches = build_template(inputs(), vec![]);
        assert!(!template.same_block(&other_batches));
        assert!(!template.produced(&BlockHeader { gas: 1, ..mined }));
    }
}
