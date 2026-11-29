//! Sync with authorization proofs (design §8.3 to §8.6): asking peers for proofs, checking and
//! storing them, accepting the bodies they cover for the pending blocks that list them without
//! verifying their signatures (any other body of a covered pair is verified as usual), serving
//! them, and dropping them on a reorg. Part of [`Node`]; only a node whose caller supplied a
//! verifier does any of it.

use std::collections::{HashMap, HashSet};

use core::fmt;

use crate::authorization_proof::{
    AuthorizationProof, AuthorizationProofSettings, AuthorizationProofVerifier, ChainProof,
    MAX_AUTHORIZATION_PROOFS_PER_REPLY, ProofBytes, ProofDefect, ProofOutput, ProofRejected,
};
use crate::block::BlockHeader;
use crate::hash::{Address, BlockHash, TxHash};
use crate::merkle::tx_list_root;
use crate::message::{BodiesReply, Message};
use crate::node::{DisconnectReason, Node};
use crate::rules::ConsensusRules;
use crate::storage::{Storage, StoredHeader, WriteOp};
use crate::transaction::{Transaction, TxBody};
use crate::units::{Height, PeerId};

/// One proof of the node's chain of proofs: its range, the height of its last block, and the
/// peer that served it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProofLink {
    after: BlockHash,
    last: BlockHash,
    last_height: Height,
    /// `proof_sources` (design §5.2): disconnected if a body shows the proof is of other pairs.
    /// `None` for the node's own proof, or one held since a restart. Memory only.
    source: Option<PeerId>,
    /// The output of the range's proof, computed from its pairs when the proof was kept or
    /// restored; `None` for a range without transactions, which has no proof.
    output: Option<ProofOutput>,
}

/// What a node that verifies proofs keeps besides its tables.
pub(crate) struct ProofSync {
    verifier: Box<dyn AuthorizationProofVerifier + Send>,
    settings: AuthorizationProofSettings,
    /// The proofs the node holds, chained from genesis, in chain order.
    links: Vec<ProofLink>,
    /// `proven_senders` (design §5.2): the pairs of held proofs whose bodies have not arrived.
    proven_senders: HashMap<TxHash, (Address, BlockHash)>,
    /// Peers asked for proofs whose reply has not arrived.
    requested: HashMap<PeerId, OpenProofRequest>,
    /// Peers whose last reply held no proof the node keeps. A request open with one of them
    /// does not hold back the sync: a peer could otherwise delay every sync by answering each
    /// request late, with nothing.
    answered_without_proofs: HashSet<PeerId>,
    /// Peers excused once for a reply that stopped at a proof of a range the node does not
    /// know, while their headers were still coming. The next such reply counts as one
    /// without proofs: a peer could otherwise hold the syncs back at every page of headers.
    excused_for_an_unknown_range: HashSet<PeerId>,
    /// Peers not asked because `proven_senders` was full: asked once bodies free room.
    deferred: HashSet<PeerId>,
    /// When a tick first found `deferred` not empty, in seconds since the Unix epoch; `None`
    /// while it is empty, or until that tick. Peers not asked for `request_timeout_secs` since
    /// then no longer hold back the sync ([`Node::proofs_first_height`]).
    deferred_first_seen: Option<u64>,
    /// Proofs were dropped since the node last asked every peer: the end of its chain of
    /// proofs moved back, and every peer is asked again from there once the event is handled.
    dropped_since_asked: bool,
    /// The `last` of the range the node's chain proof ends at (design §8.2): a `last` of
    /// `links`. `None` while it holds no chain proof.
    chain_proof_last: Option<BlockHash>,
}

/// The most rows one write rewrites when a proof arrives for blocks already on the chain
/// (design §8.8).
const MAX_DISCARDS_PER_WRITE: usize = 1_024;

/// A proof request whose reply has not arrived.
struct OpenProofRequest {
    /// The end of the node's chain of proofs when it asked: the `after` it sent.
    after: BlockHash,
    /// When a tick first found the request open, in seconds since the Unix epoch; `None`
    /// until that tick. A request open for `request_timeout_secs` since then no longer holds
    /// back the sync ([`Node::proofs_first_height`]); its answer is still taken if it comes.
    first_seen: Option<u64>,
}

/// What a prover combines to extend its node's chain proof by some ranges (design §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainProofStep {
    /// The node's chain proof and its output; `None` while it holds none, and then the chain
    /// proof up to the first of `ranges` is that range's own proof.
    pub chain: Option<(ProofBytes, ProofOutput)>,
    /// The next ranges with transactions past the end of the chain proof, in chain order: at
    /// least one. Combined onto the chain proof one after the other, they give the chain
    /// proof up to the last of them.
    pub ranges: Vec<ChainProofRange>,
}

/// One range of a [`ChainProofStep`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainProofRange {
    /// The range's own proof, and its output.
    pub proof: ProofBytes,
    pub output: ProofOutput,
    /// The range's last block: where a chain proof extended up to it ends.
    pub last: BlockHash,
    /// The height of `last`.
    pub last_height: Height,
}

/// Why the node did not keep a chain proof its own prover made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainProofRefused {
    /// The node has no proof verifier.
    NoVerifier,
    /// The proof names a format other than the verifier's.
    Format { found: u8 },
    /// No range the node holds a proof of ends at the proof's `last`.
    NotARangeEnd,
    /// No range up to `last` has a transaction: there is nothing to prove.
    NoTransactions,
    /// The verifier rejected the proof for the node's ranges up to `last`.
    Rejected,
}

impl fmt::Display for ChainProofRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoVerifier => write!(formatter, "the node has no proof verifier"),
            Self::Format { found } => write!(formatter, "a proof of format {found}"),
            Self::NotARangeEnd => write!(formatter, "no range of the node ends there"),
            Self::NoTransactions => write!(formatter, "no range up to there has a transaction"),
            Self::Rejected => write!(formatter, "the verifier rejected the chain proof"),
        }
    }
}

impl std::error::Error for ChainProofRefused {}

/// Why the node did not keep a proof its own prover made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnProofRefused {
    /// The node has no verifier, so it keeps no proofs.
    NoVerifier,
    /// The proof's `after` is not the end of the node's chain of proofs.
    NotExtending,
    /// A block of the range is not on the current chain: a reorg since the prover read it.
    NotOnChain,
    /// The proof fails a check of design §8.4 step 2.
    Defect(ProofDefect),
}

/// The headers the connected peers' syncs hold, keyed by hash. A header's hash is computed, not
/// stored, so one of these is built per proof check or walk; looking each step up in the queues
/// would hash every queued header again at every step.
struct SyncedHeaders {
    /// Every connected peer's `header_queue`, `tx_ids_in_flight` and `last_header`.
    views: HashMap<BlockHash, StoredHeader>,
    /// Each connected peer's `header_queue` and `tx_ids_in_flight`.
    queued: HashMap<PeerId, HashSet<BlockHash>>,
}

impl ProofSync {
    /// The end of the chain of proofs: the last proof's `last`, or `genesis` while it holds
    /// none. The `after` the node asks from, and the one a proof must extend.
    fn end(&self, genesis: BlockHash) -> BlockHash {
        self.links.last().map_or(genesis, |link| link.last)
    }

    /// `peer` no longer waits to be asked: it is asked now, or it left.
    fn stop_deferring(&mut self, peer: PeerId) {
        self.deferred.remove(&peer);
        if self.deferred.is_empty() {
            self.deferred_first_seen = None;
        }
    }
}

/// What checking a proof found.
enum ProofCheck {
    /// Its range is not on the node's chain, or not known yet: ignored (design §8.4 step 2).
    NotOnChain,
    Defect(ProofDefect),
    /// It passed; the sender of the body the node holds of each pair, in pair order, `None`
    /// for a pair whose body has not arrived.
    Valid {
        held_senders: Vec<Option<Address>>,
    },
}

impl<S: Storage, R: ConsensusRules> Node<S, R> {
    /// Makes this node verify, store and serve authorization proofs with `verifier` (design
    /// §8), rebuilding the proofs it held from storage (design §5.3 E9).
    ///
    /// # Panics
    ///
    /// If `settings.max_proofs_per_reply` is not 1 to [`MAX_AUTHORIZATION_PROOFS_PER_REPLY`], or
    /// `settings.max_proven_senders` is 0, which would hold back every request for good.
    pub fn with_authorization_proofs(
        mut self,
        verifier: Box<dyn AuthorizationProofVerifier + Send>,
        settings: AuthorizationProofSettings,
    ) -> Self {
        assert!(
            (1..=MAX_AUTHORIZATION_PROOFS_PER_REPLY).contains(&settings.max_proofs_per_reply),
            "max_proofs_per_reply must be 1..={MAX_AUTHORIZATION_PROOFS_PER_REPLY}"
        );
        assert!(
            settings.max_proven_senders >= 1,
            "max_proven_senders must be at least 1"
        );
        let mut proofs = ProofSync {
            verifier,
            settings,
            links: Vec::new(),
            proven_senders: HashMap::new(),
            requested: HashMap::new(),
            answered_without_proofs: HashSet::new(),
            excused_for_an_unknown_range: HashSet::new(),
            deferred: HashSet::new(),
            deferred_first_seen: None,
            dropped_since_asked: false,
            chain_proof_last: None,
        };
        let mut after = self.chain.genesis_hash();
        let mut after_height = Height::GENESIS;
        let mut visited = HashSet::from([after]);
        while let Some(proof) = self.storage.authorization_proof(after) {
            // A stored proof was checked to hold a block and to extend the chain of proofs, so
            // its `last` is new; the guard keeps a damaged table, whose proofs could name each
            // other in a cycle, from looping. One of another format was checked by another
            // verifier, a run with other settings on the same files: it is not this node's to
            // trust or serve, and the chain of proofs ends before it.
            if proof.blocks.is_empty()
                || proof.format != proofs.verifier.format()
                || !visited.insert(proof.last)
            {
                break;
            }
            let last_height = after_height + range_len(&proof);
            let held_senders = self.held_senders(&proof);
            for (pair, held_sender) in proof.blocks.iter().flatten().zip(held_senders) {
                if held_sender.is_none() {
                    proofs
                        .proven_senders
                        .insert(pair.tx_id, (pair.sender, proof.after));
                }
            }
            let output = list_output(proofs.verifier.as_ref(), &proof);
            proofs.links.push(ProofLink {
                after,
                last: proof.last,
                last_height,
                source: None,
                output,
            });
            after = proof.last;
            after_height = last_height;
        }
        // A stored chain proof is kept only if it ends at a range the node still holds, in
        // this format: its ranges were each verified, and it was checked against them when
        // it was stored.
        proofs.chain_proof_last = self
            .storage
            .chain_proof()
            .filter(|chain_proof| chain_proof.format == proofs.verifier.format())
            .map(|chain_proof| chain_proof.last)
            .filter(|last| proofs.links.iter().any(|link| link.last == *last));
        self.proofs = Some(proofs);
        self
    }

    /// The sender of the body the node holds of each of `proof`'s pairs, in pair order: from
    /// `txs`, with or without its authorization (design §8.8), read in one go since a range has
    /// up to thousands of pairs, from the transactions held for pending blocks, or from
    /// `waiting`. `None` for a pair whose body the node does not hold.
    fn held_senders(&self, proof: &AuthorizationProof) -> Vec<Option<Address>> {
        let tx_ids: Vec<TxHash> = proof
            .blocks
            .iter()
            .flatten()
            .map(|pair| pair.tx_id)
            .collect();
        self.storage
            .tx_bodies(&tx_ids)
            .into_iter()
            .zip(&tx_ids)
            .map(|(stored, tx_id)| {
                stored
                    .map(|body| body.sender)
                    .or_else(|| self.pending.held_body(*tx_id).map(|held| held.sender))
                    .or_else(|| {
                        self.waiting
                            .get(*tx_id)
                            .map(|transaction| transaction.body.sender)
                    })
            })
            .collect()
    }

    /// Design §8.4 step 1: drops the proofs of abandoned headers, then asks `peer` for the
    /// proofs past the end of the node's own, unless a request to it is open or enough proven
    /// bodies are still to come.
    pub(crate) fn request_proofs(&mut self, peer: PeerId) {
        if self.proofs.is_none() {
            return;
        }
        self.drop_abandoned_proofs();
        self.send_proof_request(peer);
    }

    /// [`Self::request_proofs`] once the proofs of abandoned headers are dropped.
    fn send_proof_request(&mut self, peer: PeerId) {
        let genesis = self.chain.genesis_hash();
        let Some(proofs) = self.proofs.as_mut() else {
            return;
        };
        if proofs.requested.contains_key(&peer) {
            return;
        }
        if proofs.proven_senders.len() >= proofs.settings.max_proven_senders {
            proofs.deferred.insert(peer);
            return;
        }
        proofs.stop_deferring(peer);
        let after = proofs.end(genesis);
        proofs.requested.insert(
            peer,
            OpenProofRequest {
                after,
                first_seen: None,
            },
        );
        self.send(peer, Message::GetAuthorizationProofs(after));
    }

    /// Design §8.4, "proofs first": the height up to which a sync fetches block data for now,
    /// or `None` when it fetches all of it. While a peer may still serve proofs, the blocks
    /// past the end of the node's chain of proofs wait: their transactions would otherwise
    /// arrive before the proofs that cover them, and have their signatures verified for
    /// nothing.
    ///
    /// A peer may still serve proofs while a request to it is open, unless its last reply held
    /// no proof the node keeps, or while it is not asked only because `proven_senders` is
    /// full. Either holds the syncs back for `request_timeout_secs` from the first tick that
    /// finds it so, and no longer. A node without a verifier never waits.
    pub(crate) fn proofs_first_height(&self, now: u64) -> Option<Height> {
        let proofs = self.proofs.as_ref()?;
        let timeout = self.config.request_timeout_secs;
        let is_within_wait = |first_seen: Option<u64>| {
            first_seen.is_none_or(|first_seen| now < first_seen.saturating_add(timeout))
        };
        let is_a_request_awaited = proofs.requested.iter().any(|(peer, request)| {
            !proofs.answered_without_proofs.contains(peer) && is_within_wait(request.first_seen)
        });
        let is_a_deferred_peer_awaited =
            !proofs.deferred.is_empty() && is_within_wait(proofs.deferred_first_seen);
        if !is_a_request_awaited && !is_a_deferred_peer_awaited {
            return None;
        }
        Some(
            proofs
                .links
                .last()
                .map_or(Height::GENESIS, |link| link.last_height),
        )
    }

    /// Design §8.4 step 5, "proofs first": notes, at a tick, the proof requests that are open
    /// and whether peers wait to be asked, so that each holds the syncs back for
    /// `request_timeout_secs` at most ([`Self::proofs_first_height`]). The tick looks at every
    /// sync after it, which lets go on the ones whose wait ended.
    pub(crate) fn note_proof_waits(&mut self, now: u64) {
        let Some(proofs) = self.proofs.as_mut() else {
            return;
        };
        for request in proofs.requested.values_mut() {
            request.first_seen.get_or_insert(now);
        }
        if !proofs.deferred.is_empty() {
            proofs.deferred_first_seen.get_or_insert(now);
        }
    }

    /// Design §8.4 step 1, after proofs were dropped (a reorg, a body of another sender,
    /// abandoned headers): asks every handshaken peer again from the end the node's chain of
    /// proofs moved back to, since a peer whose reply extended nothing is otherwise not asked
    /// until its next headers. Called once an event is handled, never in the middle of a
    /// switch, whose target branch is not yet the current chain.
    pub(crate) fn ask_again_after_dropped_proofs(&mut self) {
        if !self
            .proofs
            .as_ref()
            .is_some_and(|proofs| proofs.dropped_since_asked)
        {
            return;
        }
        let mut peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, state)| state.is_handshaken())
            .map(|(peer, _)| *peer)
            .collect();
        peers.sort();
        // The proofs of abandoned headers go once, before every request names the end.
        self.drop_abandoned_proofs();
        for peer in peers {
            self.send_proof_request(peer);
        }
        if let Some(proofs) = self.proofs.as_mut() {
            proofs.dropped_since_asked = false;
        }
    }

    /// Design §8.3: the chained proofs from the one whose `after` is `after` on, while their
    /// ranges are stored on the current chain. Empty from a node without a verifier.
    pub(crate) fn on_get_authorization_proofs(&mut self, peer: PeerId, after: BlockHash) {
        let mut reply = Vec::new();
        if let Some(proofs) = &self.proofs
            && let Some(start) = proofs.links.iter().position(|link| link.after == after)
        {
            for link in &proofs.links[start..] {
                if reply.len() == proofs.settings.max_proofs_per_reply
                    || !self.chain.is_on_main_chain(link.last)
                {
                    break;
                }
                match self.storage.authorization_proof(link.after) {
                    Some(proof) => reply.push(proof),
                    None => break,
                }
            }
        }
        self.send(peer, Message::AuthorizationProofs(reply));
    }

    /// Design §8.4 steps 2 and 3: checks each proof in order and keeps those that extend the
    /// node's chain of proofs. A reply not asked for, or to a node without a verifier, is
    /// ignored.
    pub(crate) fn on_authorization_proofs(
        &mut self,
        peer: PeerId,
        reply: Vec<AuthorizationProof>,
        now: u64,
    ) {
        let Some(proofs) = self.proofs.as_mut() else {
            return;
        };
        let Some(OpenProofRequest {
            after: asked_from, ..
        }) = proofs.requested.remove(&peer)
        else {
            return;
        };
        let mut num_accepted = 0;
        // The reply stopped at a proof of a range the node does not know.
        let mut stopped_at_an_unknown_range = false;
        // Proofs of the reply that the node holds, from this reply or an earlier one.
        let mut num_held = 0;
        // The peers' syncs do not change while the reply is handled.
        let synced = self.synced_headers();
        for proof in reply {
            let genesis = self.chain.genesis_hash();
            let proofs = self.proofs.as_ref().expect("checked above");
            // A range the node holds a proof of already: peers asked at once answer from the
            // same start, so a later reply often opens with proofs an earlier one gave.
            if proofs
                .links
                .iter()
                .any(|link| link.after == proof.after && link.last == proof.last)
            {
                num_held += 1;
                continue;
            }
            if proof.after != proofs.end(genesis) {
                break;
            }
            match self.check_proof(&synced, peer, &proof) {
                ProofCheck::NotOnChain => {
                    stopped_at_an_unknown_range = true;
                    break;
                }
                ProofCheck::Defect(defect) => {
                    self.disconnect(
                        peer,
                        DisconnectReason::InvalidAuthorizationProof { defect },
                        now,
                    );
                    return;
                }
                ProofCheck::Valid { held_senders } => {
                    self.keep_proof(Some(peer), proof, &held_senders);
                    num_accepted += 1;
                    num_held += 1;
                }
            }
        }
        // A proof of a range the node does not know, from a peer whose headers are still
        // coming, may be of headers the peer has not sent yet: such a reply says nothing of
        // whether the peer has proofs, and its next headers have the node ask it again. A
        // peer is excused so once, until a reply of its is kept.
        let may_be_ahead_of_its_headers = stopped_at_an_unknown_range
            && self
                .peers
                .get(&peer)
                .is_some_and(|state| !state.headers_synced);
        if let Some(proofs) = self.proofs.as_mut() {
            if num_held > 0 {
                proofs.answered_without_proofs.remove(&peer);
                proofs.excused_for_an_unknown_range.remove(&peer);
            } else if !may_be_ahead_of_its_headers
                || !proofs.excused_for_an_unknown_range.insert(peer)
            {
                proofs.answered_without_proofs.insert(peer);
            }
        }
        // The peer is asked again from the end of the node's chain of proofs if that end is not
        // where it was asked from: this reply extended it, or another peer's did meanwhile (so
        // this one opened with proofs the node took from it), or a drop moved it back.
        let genesis = self.chain.genesis_hash();
        let end = self.proofs.as_ref().map(|proofs| proofs.end(genesis));
        if num_accepted > 0 || end != Some(asked_from) {
            self.request_proofs(peer);
        }
        // The reply moved the end of the proofs, or was the last one awaited: the syncs take
        // the block data they held back for it (proofs first).
        self.schedule_all_syncs(now);
    }

    /// Design §8.4 step 2: whether `proof`'s range lies on the node's chain, and the checks that
    /// follow, in order: the format, one entry per block, each block's commitment, each pair
    /// against the body the node holds of it (step 4's sender check, before any verifying),
    /// and the proof.
    fn check_proof(
        &self,
        synced: &SyncedHeaders,
        peer: PeerId,
        proof: &AuthorizationProof,
    ) -> ProofCheck {
        let Some(headers) = self.range_headers(synced, peer, proof) else {
            return ProofCheck::NotOnChain;
        };
        self.check_against(proof, headers)
    }

    /// The checks of design §8.4 step 2 once the range is found on the chain, in order, with
    /// `headers` its blocks' headers (`None` if the range does not have one block per entry).
    fn check_against(
        &self,
        proof: &AuthorizationProof,
        headers: Option<Vec<BlockHeader>>,
    ) -> ProofCheck {
        let proofs = self
            .proofs
            .as_ref()
            .expect("only a node with a verifier checks proofs");
        let format = proofs.verifier.format();
        if proof.format != format {
            return ProofCheck::Defect(ProofDefect::Format {
                found: proof.format,
            });
        }
        let Some(headers) = headers.filter(|headers| !headers.is_empty()) else {
            return ProofCheck::Defect(ProofDefect::BlockCount);
        };
        for (pairs, header) in proof.blocks.iter().zip(&headers) {
            let tx_ids: Vec<TxHash> = pairs.iter().map(|pair| pair.tx_id).collect();
            if tx_list_root(&tx_ids) != header.tx_list_commitment {
                return ProofCheck::Defect(ProofDefect::Commitment);
            }
        }
        // A body the node holds already shows whether the pair names its sender.
        let held_senders = self.held_senders(proof);
        if proof
            .blocks
            .iter()
            .flatten()
            .zip(&held_senders)
            .any(|(pair, held_sender)| held_sender.is_some_and(|sender| sender != pair.sender))
        {
            return ProofCheck::Defect(ProofDefect::SenderMismatch);
        }
        let tx_senders = proof.tx_senders();
        if tx_senders.is_empty() {
            return if proof.proof.is_empty() {
                ProofCheck::Valid { held_senders }
            } else {
                ProofCheck::Defect(ProofDefect::ProofForEmptyRange)
            };
        }
        match proofs.verifier.verify(&tx_senders, proof.proof.as_slice()) {
            Ok(()) => ProofCheck::Valid { held_senders },
            Err(_) => ProofCheck::Defect(ProofDefect::Rejected),
        }
    }

    /// The headers of `proof`'s range, oldest first, walked back from `last` to `after`.
    /// `None` if the range is not on the node's chain for `peer` ([`Self::on_chain_for`]) or a
    /// header of it is not known yet. `Some(None)` if the range does not have one block per
    /// entry of `blocks`.
    fn range_headers(
        &self,
        synced: &SyncedHeaders,
        peer: PeerId,
        proof: &AuthorizationProof,
    ) -> Option<Option<Vec<BlockHeader>>> {
        if !self.on_chain_for(synced, peer, proof.last) {
            return None;
        }
        let mut headers = Vec::new();
        let mut block_hash = proof.last;
        while block_hash != proof.after {
            if headers.len() == proof.blocks.len() {
                return Some(None);
            }
            let header = self.known_header(synced, block_hash)?.header;
            block_hash = header.parent_hash;
            headers.push(header);
        }
        if headers.len() != proof.blocks.len() {
            return Some(None);
        }
        headers.reverse();
        Some(Some(headers))
    }

    /// Whether `block_hash` lies on the node's chain for a proof `peer` served (design §8.4
    /// step 2): on the current chain, pending, a header of `peer`'s sync, or, while that sync
    /// is under way, an ancestor of the last header it sent, which covers a stored side chain
    /// the peer serves as the heavier one. Every ancestor of such a block is on the same chain.
    /// A finished sync's last header says nothing of where the node is going: a reorg may have
    /// left it on a losing branch.
    fn on_chain_for(&self, synced: &SyncedHeaders, peer: PeerId, block_hash: BlockHash) -> bool {
        if self.chain.is_on_main_chain(block_hash) || self.pending.contains(block_hash) {
            return true;
        }
        let Some(state) = self.peers.get(&peer) else {
            return false;
        };
        if synced
            .queued
            .get(&peer)
            .is_some_and(|queued| queued.contains(&block_hash))
        {
            return true;
        }
        let sync_under_way = state.headers_in_flight
            || state.headers_paused
            || !state.header_queue.is_empty()
            || !state.tx_ids_in_flight.is_empty();
        if !sync_under_way {
            return false;
        }
        let (Some(target), Some(mut current)) =
            (self.known_header(synced, block_hash), state.last_header)
        else {
            return false;
        };
        loop {
            if current.header.hash() == block_hash {
                return true;
            }
            if current.height <= target.height {
                return false;
            }
            match self.known_header(synced, current.header.parent_hash) {
                Some(parent) => current = parent,
                None => return false,
            }
        }
    }

    /// E11: stores a checked proof and the pairs whose bodies the node still needs, those whose
    /// `held_senders` entry is `None` (from [`ProofCheck::Valid`]), with the peer that served
    /// it; `None` for the node's own proof (design §8.7).
    fn keep_proof(
        &mut self,
        server: Option<PeerId>,
        proof: AuthorizationProof,
        held_senders: &[Option<Address>],
    ) {
        let proofs = self
            .proofs
            .as_mut()
            .expect("only a node with a verifier keeps proofs");
        let after_height = match proofs.links.last() {
            Some(link) => link.last_height,
            None => Height::GENESIS,
        };
        for (pair, held_sender) in proof.blocks.iter().flatten().zip(held_senders) {
            if held_sender.is_none() {
                proofs
                    .proven_senders
                    .insert(pair.tx_id, (pair.sender, proof.after));
            }
        }
        let output = list_output(proofs.verifier.as_ref(), &proof);
        proofs.links.push(ProofLink {
            after: proof.after,
            last: proof.last,
            last_height: after_height + range_len(&proof),
            source: server,
            output,
        });
        self.metrics.authorization_proofs_verified += 1;
        // A node that discards authorizations (design §8.8): the range's blocks already on the
        // current chain keep their bodies only, the others when they join it (E4). A prover's
        // node keeps them.
        let discards = self.discard_range_authorizations(proof.after, proof.last);
        self.storage
            .write(vec![WriteOp::PutAuthorizationProof { proof }]);
        // In writes of bounded size: a range holds up to thousands of transactions. A write
        // that does not happen leaves authorizations the node could have discarded, no more.
        for chunk in discards.chunks(MAX_DISCARDS_PER_WRITE) {
            self.storage.write(chunk.to_vec());
        }
    }

    /// Design §8.8 for the blocks of the range `(after, last)` on the current chain: the writes
    /// that replace each of their transactions held with its authorization by its body.
    fn discard_range_authorizations(&mut self, after: BlockHash, last: BlockHash) -> Vec<WriteOp> {
        let mut ops = Vec::new();
        if !self.discards_proven_authorizations() {
            return ops;
        }
        let synced = self.synced_headers();
        let mut tx_ids = Vec::new();
        let mut block_hash = last;
        while block_hash != after {
            let Some(view) = self.known_header(&synced, block_hash) else {
                break;
            };
            if self.chain.is_on_main_chain(block_hash) {
                tx_ids.extend(self.storage.block_txs(block_hash).unwrap_or_default());
            }
            block_hash = view.header.parent_hash;
        }
        ops.extend(self.discards(&tx_ids, after));
        ops
    }

    /// Design §8.8, E4: the writes that replace the transactions of `block_hash`, at `height`
    /// on the current chain, held with their authorization by their bodies, if a held proof's
    /// range holds the block.
    pub(crate) fn discard_proven_authorizations(
        &mut self,
        block_hash: BlockHash,
        height: Height,
        bodies: &[TxBody],
    ) -> Vec<WriteOp> {
        if !self.discards_proven_authorizations() {
            return Vec::new();
        }
        // The cheap tests first, since this runs for every block that joins the chain: no
        // proof reaches the block's height, or none of its transactions is held with an
        // authorization (the usual case, where they came as bodies). Only then is the proof's
        // range walked.
        let reaches_height = self
            .proofs
            .as_ref()
            .is_some_and(|proofs| proofs.links.iter().any(|link| link.last_height >= height));
        if !reaches_height {
            return Vec::new();
        }
        let tx_ids: Vec<TxHash> = bodies.iter().map(TxBody::tx_hash).collect();
        if self.storage.txs(&tx_ids).iter().all(Option::is_none) {
            return Vec::new();
        }
        let Some(index) = self.link_holding(block_hash, height) else {
            return Vec::new();
        };
        let after = self.proofs.as_ref().expect("a link is held").links[index].after;
        self.discards(&tx_ids, after)
    }

    pub(crate) fn discards_proven_authorizations(&self) -> bool {
        self.proofs
            .as_ref()
            .is_some_and(|proofs| proofs.settings.discard_proven_authorizations)
    }

    /// `PutProvenBody` for each of `tx_ids` held with its authorization, counted. The rows are
    /// read in one go: a range spans up to a thousand blocks.
    fn discards(&mut self, tx_ids: &[TxHash], after: BlockHash) -> Vec<WriteOp> {
        let ops: Vec<WriteOp> = self
            .storage
            .txs(tx_ids)
            .into_iter()
            .flatten()
            .map(|transaction| WriteOp::PutProvenBody {
                body: transaction.body,
                after,
            })
            .collect();
        self.metrics.authorizations_discarded += ops.len() as u64;
        ops
    }

    /// Where the node's chain of proofs ends: the `last` of its last proof and that block's
    /// height, or genesis. `None` for a node without a verifier.
    pub fn authorization_proofs_end(&self) -> Option<(BlockHash, Height)> {
        let proofs = self.proofs.as_ref()?;
        Some(
            proofs
                .links
                .last()
                .map_or((self.chain.genesis_hash(), Height::GENESIS), |link| {
                    (link.last, link.last_height)
                }),
        )
    }

    /// Keeps a proof the node's own prover made (design §8.7, E11), to serve it like one a peer
    /// served. It must extend the node's chain of proofs and cover blocks of the current chain,
    /// and it passes the checks of design §8.4 step 2, the verifier's included, so that a faulty
    /// prover never gets this node disconnected by the peers it serves.
    ///
    /// # Errors
    ///
    /// The [`OwnProofRefused`] reason; the proof is not kept.
    pub fn add_own_authorization_proof(
        &mut self,
        proof: AuthorizationProof,
    ) -> Result<(), OwnProofRefused> {
        let genesis = self.chain.genesis_hash();
        let proofs = self.proofs.as_ref().ok_or(OwnProofRefused::NoVerifier)?;
        if proof.after != proofs.end(genesis) {
            return Err(OwnProofRefused::NotExtending);
        }
        if !self.chain.is_on_main_chain(proof.last) {
            return Err(OwnProofRefused::NotOnChain);
        }
        let mut headers = Vec::new();
        let mut block_hash = proof.last;
        while block_hash != proof.after && headers.len() <= proof.blocks.len() {
            let Some(stored) = self.chain.get(block_hash) else {
                return Err(OwnProofRefused::NotOnChain);
            };
            headers.push(stored.header);
            block_hash = stored.header.parent_hash;
        }
        headers.reverse();
        let headers =
            (block_hash == proof.after && headers.len() == proof.blocks.len()).then_some(headers);
        match self.check_against(&proof, headers) {
            ProofCheck::Valid { held_senders } => {
                self.keep_proof(None, proof, &held_senders);
                Ok(())
            }
            ProofCheck::Defect(defect) => Err(OwnProofRefused::Defect(defect)),
            ProofCheck::NotOnChain => Err(OwnProofRefused::NotOnChain),
        }
    }

    /// The node's chain proof (design §8.2), if it holds one.
    pub fn chain_proof(&self) -> Option<ChainProof> {
        self.proofs.as_ref()?.chain_proof_last?;
        self.storage.chain_proof()
    }

    /// The height the node's chain proof reaches: that of the last block of the range it ends
    /// at. `None` while the node holds no chain proof.
    pub fn chain_proof_height(&self) -> Option<Height> {
        let proofs = self.proofs.as_ref()?;
        let last = proofs.chain_proof_last?;
        proofs
            .links
            .iter()
            .find(|link| link.last == last)
            .map(|link| link.last_height)
    }

    /// What the node's prover combines next to extend the chain proof (design §8.2, §8.7): the
    /// first ranges with transactions past the end of the chain proof, or from genesis while
    /// the node holds none, at most `max_ranges` of them. `None` when the chain proof reaches
    /// the last such range, when `max_ranges` is 0, and from a node without a verifier.
    pub fn next_chain_proof_step(&self, max_ranges: usize) -> Option<ChainProofStep> {
        let proofs = self.proofs.as_ref()?;
        let first_new = match proofs.chain_proof_last {
            Some(last) => proofs.links.iter().position(|link| link.last == last)? + 1,
            None => 0,
        };
        let mut ranges = Vec::new();
        for link in &proofs.links[first_new..] {
            if ranges.len() == max_ranges {
                break;
            }
            // A range without transactions has no proof and adds nothing.
            let Some(output) = link.output else {
                continue;
            };
            let Some(range) = self.storage.authorization_proof(link.after) else {
                break;
            };
            ranges.push(ChainProofRange {
                proof: range.proof,
                output,
                last: link.last,
                last_height: link.last_height,
            });
        }
        if ranges.is_empty() {
            return None;
        }
        let chain = match proofs.chain_proof_last {
            Some(_) => {
                let output = self.chain_output(&proofs.links[..first_new])?;
                Some((self.storage.chain_proof()?.proof, output))
            }
            None => None,
        };
        Some(ChainProofStep { chain, ranges })
    }

    /// The output of the chain proof over `links`: their ranges' outputs combined from the
    /// left, in order, skipping the ranges without transactions. `None` if none has any.
    fn chain_output(&self, links: &[ProofLink]) -> Option<ProofOutput> {
        let verifier = &self.proofs.as_ref()?.verifier;
        let mut outputs = links.iter().filter_map(|link| link.output);
        let first = outputs.next()?;
        Some(outputs.fold(first, |chain, next| verifier.combined_output(&chain, &next)))
    }

    /// Keeps a chain proof the node's own prover made (design §8.2, §8.7), in place of the one
    /// before. It must end at a range the node holds a proof of, and the verifier must accept
    /// it for the outputs of the node's ranges up to that one, which the node verified one by
    /// one.
    ///
    /// # Errors
    ///
    /// The [`ChainProofRefused`] reason; the proof is not kept.
    pub fn add_own_chain_proof(
        &mut self,
        chain_proof: ChainProof,
    ) -> Result<(), ChainProofRefused> {
        let proofs = self.proofs.as_ref().ok_or(ChainProofRefused::NoVerifier)?;
        let found = chain_proof.format;
        if found != proofs.verifier.format() {
            return Err(ChainProofRefused::Format { found });
        }
        let end = proofs
            .links
            .iter()
            .position(|link| link.last == chain_proof.last)
            .ok_or(ChainProofRefused::NotARangeEnd)?;
        let output = self
            .chain_output(&proofs.links[..=end])
            .ok_or(ChainProofRefused::NoTransactions)?;
        proofs
            .verifier
            .verify_output(&output, chain_proof.proof.as_slice())
            .map_err(|ProofRejected| ChainProofRefused::Rejected)?;
        let last = chain_proof.last;
        self.storage
            .write(vec![WriteOp::PutChainProof { chain_proof }]);
        if let Some(proofs) = self.proofs.as_mut() {
            proofs.chain_proof_last = Some(last);
        }
        Ok(())
    }

    /// The proven sender of `tx_id` and the `after` of its proof, if a held proof covers it and
    /// its body has not arrived.
    pub(crate) fn proven_sender(&self, tx_id: TxHash) -> Option<(Address, BlockHash)> {
        self.proofs.as_ref()?.proven_senders.get(&tx_id).copied()
    }

    /// Design §4.4 step 3, a body whose sender is the proven one: held without an
    /// authorization for the pending blocks that list it, authorized by the proof keyed by
    /// `after`, and never pooled (design §8.8).
    pub(crate) fn accept_proven(&mut self, body: TxBody, after: BlockHash, now: u64) {
        let tx_id = body.tx_hash();
        if let Some(proofs) = self.proofs.as_mut() {
            proofs.proven_senders.remove(&tx_id);
        }
        self.metrics.txs_authorized_by_proof += 1;
        // In memory with its blocks, as a verified one is: it reaches `txs` with them (E3),
        // as its body alone.
        self.pending.hold_proven(body, after);
        for block_hash in self.pending.tx_arrived(tx_id) {
            self.try_validate(block_hash, now);
        }
        self.resume_deferred_proof_requests();
    }

    /// Whether `tx_id` is asked for as a body without its authorization (design §8.8): a
    /// verified proof names its pair, a pending block lists it, and the node keeps no
    /// authorization of proven transactions. A prover's node does keep them, so it asks for
    /// the whole transaction and verifies its signature. The peer asked must also take such
    /// requests ([`Self::takes_body_requests`]).
    pub(crate) fn wants_body_only(&self, tx_id: TxHash) -> bool {
        self.discards_proven_authorizations()
            && self.proven_sender(tx_id).is_some()
            && self.pending.lists(tx_id)
    }

    /// Design §8.8, serving `GetBodies`: the body of every requested transaction the node
    /// holds, with or without its authorization, in `txs`, held for pending blocks, or in
    /// `waiting`. Any node serves bodies: a body is public, and the requester checks it by its
    /// hash.
    pub(crate) fn on_get_bodies(&mut self, peer: PeerId, tx_ids: &[TxHash]) {
        let mut reply = BodiesReply::default();
        for tx_id in tx_ids {
            match self.held_body(*tx_id) {
                Some(body) => reply.bodies.push(body),
                None => reply.not_found.push(*tx_id),
            }
        }
        self.send(peer, Message::Bodies(reply));
    }

    /// Design §8.8, a `Bodies` reply. A peer that served a proof of other pairs is disconnected
    /// once the whole reply is handled, as for `Txs` (design §8.4 step 4).
    pub(crate) fn on_bodies(&mut self, peer: PeerId, reply: BodiesReply, now: u64) {
        let mut proof_servers = Vec::new();
        for body in reply.bodies {
            proof_servers.extend(self.on_body_received(peer, body, now));
        }
        for tx_id in reply.not_found {
            if self
                .in_flight
                .get(&tx_id)
                .is_some_and(|request| request.asked == peer && request.body_only)
            {
                self.retry_from_fallback(tx_id, now);
            }
        }
        for server in proof_servers {
            self.disconnect_proof_server(server, now);
        }
    }

    /// Design §8.8, one body asked for without its authorization. Its hash is its ID, so it is
    /// the body asked for. Naming the proven sender, it is held for its pending blocks (4.4
    /// step 3); naming another, the proof is of other pairs and goes (E12). Once no proof names
    /// it, its signature is needed, and it is asked for again with `GetTxs`. Returns the peer
    /// that served a proof of other pairs, which the caller disconnects.
    fn on_body_received(&mut self, peer: PeerId, body: TxBody, now: u64) -> Option<PeerId> {
        let tx_id = body.tx_hash();
        if !self
            .in_flight
            .get(&tx_id)
            .is_some_and(|request| request.asked == peer && request.body_only)
        {
            return None;
        }
        self.known(peer, tx_id.0);
        let mut proof_server = None;
        if let Some((proven_sender, after)) = self.proven_sender(tx_id)
            && body.sender != proven_sender
        {
            proof_server = self.drop_mismatched_proof(after);
        }
        if !self.is_body_includable(&body) {
            self.in_flight.remove(&tx_id);
            self.disconnect(peer, DisconnectReason::NeverIncludableTx, now);
            return proof_server;
        }
        if self.holds_usable_copy(tx_id) || !self.pending.lists(tx_id) {
            self.in_flight.remove(&tx_id);
            return proof_server;
        }
        match self.proven_sender(tx_id) {
            Some((_, after)) => {
                self.in_flight.remove(&tx_id);
                self.accept_proven(body, after, now);
            }
            // No proof names it any more: its signature is needed. The same request asks for it
            // whole, of this peer first, and keeps the other sources as its fallbacks.
            None => {
                if let Some(request) = self.in_flight.get_mut(&tx_id) {
                    // The deadline stays: a peer cannot keep a request from its fallbacks by
                    // answering.
                    request.body_only = false;
                    self.send(peer, Message::GetTxs(vec![tx_id]));
                }
            }
        }
        proof_server
    }

    /// A transaction a proof authorized, held as its body alone, that no pending block lists and
    /// no block of the current chain includes: a copy of it whose signature verifies is still
    /// wanted, to replace that row and pool it (design §8.5, §8.8).
    pub(crate) fn awaits_signature(&self, tx_id: TxHash) -> bool {
        self.storage.proven_by(tx_id).is_some()
            && !self.pending.lists(tx_id)
            && !self.is_included(tx_id)
    }

    /// A body accepted on the proof keyed by `after` was deleted unverified: while a held proof
    /// covers its pair, the pair is again one whose body the node does not hold (design §8.6).
    /// That proof is the one keyed by `after`, or, if it was dropped since and another range's
    /// proof covers the pair, that one: a row keeps the `after` of the proof it was taken on.
    pub(crate) fn restore_proven_sender(
        &mut self,
        tx_id: TxHash,
        sender: Address,
        after: BlockHash,
    ) {
        let Some(proofs) = self.proofs.as_ref() else {
            return;
        };
        let covering = if proofs.links.iter().any(|link| link.after == after) {
            Some(after)
        } else {
            // Rare: a proof dropped while a pending block held its body. The held proofs are
            // read until one names the pair.
            proofs
                .links
                .iter()
                .map(|link| link.after)
                .find(|held_after| {
                    self.storage
                        .authorization_proof(*held_after)
                        .is_some_and(|proof| {
                            proof
                                .blocks
                                .iter()
                                .flatten()
                                .any(|pair| pair.tx_id == tx_id && pair.sender == sender)
                        })
                })
        };
        if let (Some(covering), Some(proofs)) = (covering, self.proofs.as_mut()) {
            proofs.proven_senders.insert(tx_id, (sender, covering));
        }
    }

    /// Asks the peers a full `proven_senders` kept the node from asking, once there is room
    /// again.
    pub(crate) fn resume_deferred_proof_requests(&mut self) {
        let Some(proofs) = self.proofs.as_mut() else {
            return;
        };
        if proofs.deferred.is_empty()
            || proofs.proven_senders.len() >= proofs.settings.max_proven_senders
        {
            return;
        }
        let mut deferred: Vec<PeerId> = proofs.deferred.drain().collect();
        proofs.deferred_first_seen = None;
        deferred.sort();
        for peer in deferred {
            if self.peers.contains_key(&peer) {
                self.request_proofs(peer);
            }
        }
    }

    /// A proven transaction is held by another path (its signature verified, E1): its pair is
    /// settled against its body (design §8.6). The proven sender: the entry leaves. Another: the
    /// proof is of other pairs and is dropped (E12); returns the peer that served it.
    pub(crate) fn settle_proven_sender(&mut self, transaction: &Transaction) -> Option<PeerId> {
        let tx_id = transaction.tx_hash();
        let (proven_sender, after) = self.proven_sender(tx_id)?;
        if transaction.body.sender == proven_sender {
            if let Some(proofs) = self.proofs.as_mut() {
                proofs.proven_senders.remove(&tx_id);
            }
            self.resume_deferred_proof_requests();
            return None;
        }
        self.drop_mismatched_proof(after)
    }

    /// Design §8.5, abandoned headers: drops, with those after it, the first proof whose `last`
    /// no longer passes the test it passed when accepted ([`Self::on_chain_for`]) for any
    /// connected peer (E12), so the node asks from a block of its chain.
    fn drop_abandoned_proofs(&mut self) {
        let Some(proofs) = self.proofs.as_ref() else {
            return;
        };
        // Most of the chain of proofs is on the current chain: the peers' syncs are looked at
        // from the first proof that is not.
        let is_stored_or_pending = |block_hash: BlockHash| {
            self.chain.is_on_main_chain(block_hash) || self.pending.contains(block_hash)
        };
        let Some(first_elsewhere) = proofs
            .links
            .iter()
            .position(|link| !is_stored_or_pending(link.last))
        else {
            return;
        };
        // The test a proof passed when it was accepted, for any connected peer.
        let synced = self.synced_headers();
        let is_live = |block_hash: BlockHash| {
            self.peers
                .keys()
                .any(|peer| self.on_chain_for(&synced, *peer, block_hash))
        };
        if let Some(offset) = proofs.links[first_elsewhere..]
            .iter()
            .position(|link| !is_live(link.last))
        {
            let index = first_elsewhere + offset;
            let ops = self.drop_proofs_from(index);
            self.storage.write(ops);
            self.resume_deferred_proof_requests();
        }
    }

    /// Design §8.4 step 4, a body naming another sender than its proven pair: the proof keyed
    /// by `after` is of other pairs. It and the proofs after it are dropped (E12). Returns the
    /// peer that served it, for the caller to disconnect once the body is handled.
    pub(crate) fn drop_mismatched_proof(&mut self, after: BlockHash) -> Option<PeerId> {
        let proofs = self.proofs.as_ref()?;
        let index = proofs.links.iter().position(|link| link.after == after)?;
        let server = proofs.links[index].source;
        let ops = self.drop_proofs_from(index);
        self.storage.write(ops);
        self.resume_deferred_proof_requests();
        server
    }

    /// Disconnects `server`, which served a proof of other pairs (design §4.8), if it is still
    /// connected.
    pub(crate) fn disconnect_proof_server(&mut self, server: PeerId, now: u64) {
        if self.peers.contains_key(&server) {
            self.disconnect(
                server,
                DisconnectReason::InvalidAuthorizationProof {
                    defect: ProofDefect::SenderMismatch,
                },
                now,
            );
        }
    }

    /// The headers the connected peers' syncs hold now.
    fn synced_headers(&self) -> SyncedHeaders {
        let mut synced = SyncedHeaders {
            views: HashMap::new(),
            queued: HashMap::new(),
        };
        for (peer, state) in &self.peers {
            let mut queued = HashSet::new();
            for view in state.header_queue.iter().chain(&state.tx_ids_in_flight) {
                let block_hash = view.header.hash();
                queued.insert(block_hash);
                synced.views.insert(block_hash, *view);
            }
            if let Some(view) = state.last_header {
                synced.views.insert(view.header.hash(), view);
            }
            synced.queued.insert(*peer, queued);
        }
        synced
    }

    /// A header the node knows: stored, pending, or one a connected peer's sync holds.
    fn known_header(&self, synced: &SyncedHeaders, block_hash: BlockHash) -> Option<StoredHeader> {
        self.block_view(block_hash)
            .or_else(|| synced.views.get(&block_hash).copied())
    }

    /// Design §8.5: `block_hash`, at `height`, left the current chain, so the proof whose range
    /// holds it is dropped with every proof after it (E12). Ranges chain from genesis, so only
    /// the first proof whose range reaches `height` can hold it; it does if walking back from
    /// its last block, through stored, pending and synced headers, reaches `block_hash`. A range
    /// on another branch, the one the node is switching to among them, is kept. Returns the
    /// table deletions, for the caller to write with the tip move (design §5.1: one event, one
    /// write).
    pub(crate) fn drop_proofs_holding(
        &mut self,
        block_hash: BlockHash,
        height: Height,
    ) -> Vec<WriteOp> {
        match self.link_holding(block_hash, height) {
            Some(index) => self.drop_proofs_from(index),
            None => Vec::new(),
        }
    }

    /// The index in the chain of proofs of the proof whose range holds `block_hash`, at
    /// `height`. Ranges chain from genesis, so only the first proof whose range reaches
    /// `height` can hold it; it does if walking back from its last block, through stored,
    /// pending and synced headers, reaches `block_hash`.
    fn link_holding(&self, block_hash: BlockHash, height: Height) -> Option<usize> {
        let proofs = self.proofs.as_ref()?;
        let index = proofs
            .links
            .iter()
            .position(|link| link.last_height >= height)?;
        let synced = self.synced_headers();
        let mut current = proofs.links[index].last;
        loop {
            let view = self.known_header(&synced, current)?;
            if view.height <= height {
                return (current == block_hash).then_some(index);
            }
            current = view.header.parent_hash;
        }
    }

    /// E12 for the proof at `index` of the chain of proofs and every proof after it, in memory;
    /// returns the table deletions, which the caller writes with the rest of its event. The
    /// verdicts the proofs gave stand (design §8.5).
    fn drop_proofs_from(&mut self, index: usize) -> Vec<WriteOp> {
        let proofs = self
            .proofs
            .as_mut()
            .expect("only a node with a verifier drops proofs");
        let dropped: Vec<ProofLink> = proofs.links.split_off(index);
        let afters: HashSet<BlockHash> = dropped.iter().map(|link| link.after).collect();
        proofs
            .proven_senders
            .retain(|_, (_, after)| !afters.contains(after));
        if !dropped.is_empty() {
            proofs.dropped_since_asked = true;
        }
        self.metrics.authorization_proofs_dropped +=
            u64::try_from(dropped.len()).unwrap_or(u64::MAX);
        let mut ops: Vec<WriteOp> = dropped
            .iter()
            .map(|link| WriteOp::DeleteAuthorizationProof { after: link.after })
            .collect();
        // A chain proof that ends at a dropped range covers blocks that left the chain: it
        // goes too. The prover combines another from the ranges that are left.
        if proofs
            .chain_proof_last
            .is_some_and(|last| dropped.iter().any(|link| link.last == last))
        {
            proofs.chain_proof_last = None;
            ops.push(WriteOp::DeleteChainProof);
        }
        ops
    }

    /// Forgets the open proof request to a peer that left.
    pub(crate) fn proofs_forget_peer(&mut self, peer: PeerId) {
        if let Some(proofs) = self.proofs.as_mut() {
            proofs.requested.remove(&peer);
            proofs.answered_without_proofs.remove(&peer);
            proofs.excused_for_an_unknown_range.remove(&peer);
            proofs.stop_deferring(peer);
        }
    }
}

/// The output of `proof`'s own proof, by `verifier`; `None` for a range without transactions.
fn list_output(
    verifier: &(dyn AuthorizationProofVerifier + Send),
    proof: &AuthorizationProof,
) -> Option<ProofOutput> {
    let tx_senders = proof.tx_senders();
    (!tx_senders.is_empty()).then(|| verifier.list_output(&tx_senders))
}

/// The number of blocks of `proof`'s range, at most [`MAX_AUTHORIZATION_PROOF_BLOCKS`] once
/// decoded.
///
/// [`MAX_AUTHORIZATION_PROOF_BLOCKS`]: crate::authorization_proof::MAX_AUTHORIZATION_PROOF_BLOCKS
fn range_len(proof: &AuthorizationProof) -> u64 {
    u64::try_from(proof.blocks.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "proof_sync_test.rs"]
mod proof_sync_test;
