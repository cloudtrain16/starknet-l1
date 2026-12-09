//! Block templates (design §6): the header a miner seals with proof of work, and how its
//! transactions are chosen.

use core::cmp::Reverse;

use crate::block::BlockHeader;
use crate::hash::{Address, BlockHash, Digest, TxHash};
use crate::release_outcome::release_commitment;
use crate::storage::ChainTip;
use crate::units::{Height, Target};

/// The next block a producer wants sealed: the header, and the transaction list the header's
/// commitment covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub height: Height,
    pub header: BlockHeader,
    pub tx_ids: Vec<TxHash>,
}

/// The part of a template that takes work to find and depends on the parent and the ordered
/// transactions alone: the block's gas and its priority fees, found by executing the
/// transactions in order from the parent's state, and the root of the ID list. A template for
/// the same parent and the same transactions has the same content, whatever the time and
/// whoever it pays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockContent {
    pub gas: u64,
    pub tx_list_commitment: Digest,
    /// What the block's transactions pay its reward address above the block reward (design
    /// §6.4): the sum over them of gas times priority fee. `None` if the sum passes
    /// `u128::MAX`: applying such a block fails (design §4.2), so it credits nobody.
    pub priority_fees: Option<u128>,
}

/// The priority fees of a block (design §6.4) whose transactions have, in order, these
/// `(gas, priority_fee)`: the gas each uses in the block, and what each pays the producer per
/// unit of it. `None` if the sum passes `u128::MAX`.
pub fn priority_fees(gas_and_priority_fee: &[(u64, u128)]) -> Option<u128> {
    gas_and_priority_fee
        .iter()
        .try_fold(0u128, |total, (gas, priority_fee)| {
            total.checked_add(u128::from(*gas).checked_mul(*priority_fee)?)
        })
}

impl Template {
    /// Whether `other` is the same block up to its `timestamp`.
    pub fn same_block(&self, other: &Self) -> bool {
        self.tx_ids == other.tx_ids
            && Self::fixed_fields(&self.header) == Self::fixed_fields(&other.header)
    }

    fn fixed_fields(header: &BlockHeader) -> BlockHeader {
        BlockHeader {
            timestamp: 0,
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

/// What every block candidate of one template shares (design §6.1): the block up to whom it
/// pays and when it was stamped. A candidate is this with a reward address and a timestamp
/// ([`SharedTemplate::header`]), so a candidate for another address costs one header hash: the
/// transactions are neither chosen nor executed again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedTemplate {
    /// The height of the block: one above its parent's.
    pub height: Height,
    /// The tip the block extends.
    pub parent_hash: BlockHash,
    /// The block's transactions, in the order `content` was found for.
    pub tx_ids: Vec<TxHash>,
    /// The gas and the priority fees of `tx_ids` executed in order on the parent's state, and
    /// the root of the list.
    pub content: BlockContent,
    /// The base price of the parent's child, per unit of gas.
    pub base_price: u64,
    /// The target of the parent's child.
    pub difficulty_target: Target,
}

impl SharedTemplate {
    /// The shared part of the templates on `parent` that hold `tx_ids`, in this order, whose
    /// `content` is that of `parent` and `tx_ids`: computed, or taken from an earlier template
    /// for the same two ([`SharedTemplate::content_for`]).
    pub fn new(
        parent: ChainTip,
        base_price: u64,
        difficulty_target: Target,
        tx_ids: Vec<TxHash>,
        content: BlockContent,
    ) -> Self {
        Self {
            height: parent.height + 1,
            parent_hash: parent.hash,
            tx_ids,
            content,
            base_price,
            difficulty_target,
        }
    }

    /// This template's content if it is for a block on `parent` holding `tx_ids` in this
    /// order; `None` for any other block.
    pub fn content_for(&self, parent: BlockHash, tx_ids: &[TxHash]) -> Option<BlockContent> {
        (self.parent_hash == parent && self.tx_ids == tx_ids).then_some(self.content)
    }

    /// The header of the candidate that pays `reward_address` and is stamped `timestamp`, in
    /// seconds since the Unix epoch.
    pub fn header(&self, reward_address: Address, timestamp: u64) -> BlockHeader {
        BlockHeader {
            parent_hash: self.parent_hash,
            tx_list_commitment: self.content.tx_list_commitment,
            // The node applies its blocks with `Executor::apply`, whose release phase examines no
            // row.
            release_commitment: release_commitment(&[]),
            gas: self.content.gas,
            base_price: self.base_price,
            reward_address,
            timestamp,
            difficulty_target: self.difficulty_target,
        }
    }

    /// The template of the candidate that pays `reward_address` and is stamped `timestamp`, in
    /// seconds since the Unix epoch.
    pub fn into_template(self, reward_address: Address, timestamp: u64) -> Template {
        Template {
            height: self.height,
            header: self.header(reward_address, timestamp),
            tx_ids: self.tx_ids,
        }
    }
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

#[cfg(test)]
#[path = "producer_test.rs"]
mod tests;
