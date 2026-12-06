//! Fast sync (design §8): what a node serves of its proven chain. Part of [`Node`]. Asking for
//! ranges, executing an interval and verifying its checkpoint are not built yet.

use crate::hash::BlockHash;
use crate::message::Message;
use crate::node::Node;
use crate::proven_ranges_reply::{
    ListedRange, MAX_PROVEN_RANGES_PER_REPLY, MAX_RECORDS_PER_REPLY, ProvenRangesReply,
    RangeListing,
};
use crate::rules::ConsensusRules;
use crate::storage::Storage;
use crate::units::{Height, PeerId};

impl<S: Storage, R: ConsensusRules> Node<S, R> {
    /// Design §8.5, serving `GetProvenRanges(after)`: the ranges of the node's proven chain
    /// from the one that starts after `after` to its next checkpoint, or to its latest chain
    /// proof if no checkpoint lies ahead, with their records and that proof; nothing if it
    /// cannot list exactly that.
    pub(crate) fn on_get_proven_ranges(&mut self, peer: PeerId, after: BlockHash) {
        let reply = self
            .proven_ranges_after(after)
            .map_or(ProvenRangesReply::Nothing, ProvenRangesReply::Ranges);
        self.send(peer, Message::ProvenRanges(reply));
    }

    /// The listing [`Self::on_get_proven_ranges`] sends; `None` where the node has none to
    /// send. It reads at most the ranges and the records of one reply.
    fn proven_ranges_after(&self, after: BlockHash) -> Option<RangeListing> {
        let after_height = self.chain.get(after)?.height;
        if !self.is_on_current_chain(after, after_height) {
            return None;
        }
        // Where the listing ends: the first checkpoint past `after`, or the latest chain proof.
        let next_checkpoint = self
            .storage
            .checkpoint_heights()
            .into_iter()
            .find(|last_height| *last_height > after_height)
            .and_then(|last_height| self.storage.checkpoint(last_height));
        let end = next_checkpoint.or_else(|| {
            self.storage
                .chain_proof()
                .filter(|chain_proof| chain_proof.last_height > after_height)
        })?;
        // A proof that ends off the current chain covers blocks a reorg reverted: the rows a
        // reorg drops (design §8.6) are not dropped yet, or never will be by this build.
        if !self.is_on_current_chain(end.last, end.last_height) {
            return None;
        }
        let mut ranges = Vec::new();
        let mut num_records = 0;
        let (mut range_start, mut range_start_height) = (after, after_height);
        while range_start != end.last {
            if ranges.len() == MAX_PROVEN_RANGES_PER_REPLY {
                return None;
            }
            let range = self.storage.proven_range(range_start)?;
            // Each range goes forward, on the current chain, and none passes the proof's end.
            if range.last_height <= range_start_height
                || range.last_height > end.last_height
                || !self.is_on_current_chain(range.last, range.last_height)
            {
                return None;
            }
            let mut records = Vec::new();
            for height in range_start_height.0 + 1..=range.last_height.0 {
                let block_hash = self.storage.main_chain_at(Height(height))?;
                records.extend(self.storage.block_records(block_hash)?);
            }
            num_records += records.len();
            if num_records > MAX_RECORDS_PER_REPLY {
                return None;
            }
            ranges.push(ListedRange {
                last: range.last,
                records,
            });
            (range_start, range_start_height) = (range.last, range.last_height);
        }
        RangeListing::new(ranges, end.format, end.proof).ok()
    }

    /// Whether the current chain's block at `height` is `block_hash`.
    fn is_on_current_chain(&self, block_hash: BlockHash, height: Height) -> bool {
        self.storage.main_chain_at(height) == Some(block_hash)
    }
}

#[cfg(test)]
#[path = "fast_sync_test.rs"]
mod fast_sync_test;
