//! Block templates (design §6): the header a producer puts proof of work on, and how its
//! transactions are chosen.

use core::cmp::Reverse;

use crate::block::BlockHeader;
use crate::hash::{Address, BlockHash, Digest, TxHash};
use crate::merkle::tx_list_root;
use crate::storage::ChainTip;
use crate::units::{Height, Target};

/// The next block a producer mines: the header with `nonce` 0, and the transaction list the
/// header's commitment covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub height: Height,
    pub header: BlockHeader,
    pub tx_ids: Vec<TxHash>,
}

/// The part of a template that takes work to find and depends on the parent and the ordered
/// transactions alone: the block's gas, found by executing them in order from the parent's
/// state, and the root of the ID list. A template for the same parent and the same
/// transactions has the same content, whatever the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockContent {
    pub gas: u64,
    pub tx_list_commitment: Digest,
}

impl Template {
    /// This template's content if it is for a block on `parent` holding `tx_ids` in this
    /// order; `None` for any other block.
    pub fn content_for(&self, parent: BlockHash, tx_ids: &[TxHash]) -> Option<BlockContent> {
        (self.header.parent_hash == parent && self.tx_ids == tx_ids).then_some(BlockContent {
            gas: self.header.gas,
            tx_list_commitment: self.header.tx_list_commitment,
        })
    }

    /// Whether `other` mines the same block up to the fields the search varies: everything
    /// but `timestamp` and `nonce`.
    pub fn same_block(&self, other: &Self) -> bool {
        self.tx_ids == other.tx_ids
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

/// A mature pool transaction that is eligible for the block (its `price` is at least the
/// block's base price), offered to the template (design §6.2). The pool holds one transaction
/// per sender, each valid on the tip's state, so any selection of candidates passes the Nonce
/// and Balance rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateCandidate {
    pub tx_id: TxHash,
    /// Its gas at the tip's state: at least its gas inside the block.
    pub gas: u64,
    /// What it pays the producer per unit of gas in this block.
    pub priority_fee: u128,
    /// Seconds since the Unix epoch.
    pub first_seen: u64,
}

/// The header fields a template is built from (design §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateInputs {
    /// The tip the block extends.
    pub parent: ChainTip,
    pub base_price: u64,
    pub target: Target,
    /// Seconds since the Unix epoch.
    pub timestamp: u64,
    pub block_gas_limit: u64,
    /// Most transactions in the block.
    pub max_txs: usize,
    pub reward_address: Address,
}

/// Picks transactions for a block: highest priority fee first (the priority fees are the
/// producer's income beyond the constant reward), then earliest `first_seen` (design §6.2,
/// *policy*), each at most once, skipping any that would exceed `block_gas_limit` or `max_txs`.
/// Returns the transactions in selection order and the sum of their gas at the tip's state,
/// which bounds the block's gas: the block's own is found by executing them in this order.
pub fn select_transactions(
    mut candidates: Vec<TemplateCandidate>,
    block_gas_limit: u64,
    max_txs: usize,
) -> (Vec<TxHash>, u64) {
    candidates.sort_by_key(|candidate| {
        (
            Reverse(candidate.priority_fee),
            candidate.first_seen,
            candidate.tx_id,
        )
    });
    candidates.dedup_by_key(|candidate| candidate.tx_id);
    let mut selected = Vec::new();
    let mut gas = 0u64;
    for candidate in candidates {
        if selected.len() >= max_txs {
            break;
        }
        let Some(gas_with) = gas.checked_add(candidate.gas) else {
            continue;
        };
        if gas_with > block_gas_limit {
            continue;
        }
        gas = gas_with;
        selected.push(candidate.tx_id);
    }
    (selected, gas)
}

/// Builds the template for `inputs` holding `tx_ids`, in this order, whose gas executed in
/// this order from the parent's state is `gas`.
pub fn build_template(inputs: TemplateInputs, tx_ids: Vec<TxHash>, gas: u64) -> Template {
    let content = BlockContent {
        gas,
        tx_list_commitment: tx_list_root(&tx_ids),
    };
    build_template_with(inputs, tx_ids, content)
}

/// [`build_template`] for a block whose `content` is known already, from an earlier template
/// for the same parent and the same `tx_ids` ([`Template::content_for`]).
pub fn build_template_with(
    inputs: TemplateInputs,
    tx_ids: Vec<TxHash>,
    content: BlockContent,
) -> Template {
    let header = BlockHeader {
        parent_hash: inputs.parent.hash,
        tx_list_commitment: content.tx_list_commitment,
        gas: content.gas,
        base_price: inputs.base_price,
        reward_address: inputs.reward_address,
        timestamp: inputs.timestamp,
        difficulty_target: inputs.target,
        nonce: 0,
    };
    Template {
        height: inputs.parent.height + 1,
        header,
        tx_ids,
    }
}

#[cfg(test)]
#[path = "producer_test.rs"]
mod tests;
