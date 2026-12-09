//! Fast sync (design §8): what a node serves of its proven chain, and how that chain grows over
//! blocks the node already holds on its current chain, from a prover's listings or from those
//! it asks its peers for. Part of [`Node`]. Syncing an interval of blocks the node does not
//! hold yet is the `interval_sync` module.

use core::fmt;
use std::sync::Arc;

use crate::authorization_proof::{CHECKPOINT_ENTRIES, ProofBytes, ProofOutput};
use crate::authorization_record::{
    AuthorizationRecord, DefaultRecordError, default_definition_entries,
};
use crate::chain::ChainIndex;
use crate::chain_proof::ChainProof;
use crate::hash::{BlockHash, TxHash};
use crate::interval_size::IntervalSize;
use crate::message::Message;
use crate::node::{Action, DisconnectReason, Node};
use crate::proof_verifier::{ProofCheckId, ProofVerifier};
use crate::proven_range::ProvenRange;
use crate::proven_ranges_reply::{
    ListedRange, MAX_PROVEN_RANGES_PER_REPLY, MAX_RECORDS_PER_REPLY, ProvenRangesReply,
    RangeListing,
};
use crate::rules::ConsensusRules;
use crate::storage::{Storage, WriteOp};
use crate::transaction::TxBody;
use crate::units::{Height, PeerId};

/// `PROOF_REQUEST_TIMEOUT` of design §8.10: how long a peer has to answer a request for proven
/// ranges before the node asks another.
pub const PROOF_REQUEST_TIMEOUT_SECS: u64 = 5;

/// `PROVEN_RANGES_ASK_INTERVAL` of design §8.10: how long a node waits before it asks a peer,
/// or another peer at its address, for proven ranges again, after a reply that did not
/// extend its proven chain or none at all.
pub const PROVEN_RANGES_ASK_INTERVAL_SECS: u64 = 10;

/// The number of transactions whose records, once read, end a tick's walk to replace
/// signatures at the end of the range it is in (design §8.7): a tick reads ranges whole, so
/// it reads this many and at most one range more. A local bound on the work of a tick: a node
/// set to replace them over a long proven chain goes through it a few ticks at a time.
pub const REPLACE_SIGNATURES_TXS_PER_TICK: usize = 8_192;

/// Whether [`PROVEN_RANGES_ASK_INTERVAL_SECS`] have passed at `now` since `asked_at`, both in
/// seconds since the Unix epoch.
const fn ask_interval_passed(asked_at: u64, now: u64) -> bool {
    now >= asked_at.saturating_add(PROVEN_RANGES_ASK_INTERVAL_SECS)
}

/// A request for proven ranges that waits for its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProvenRangesRequest {
    peer: PeerId,
    /// The block the request named: where the node's proven chain ended then.
    after: BlockHash,
    /// When the node stops waiting, in seconds since the Unix epoch.
    deadline: u64,
}

/// Where a node's proven chain ends, and how much of it lies past its last checkpoint. Kept in
/// memory and rebuilt from the storage at a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvenTip {
    /// The last block of the node's last range; genesis for a node with no range.
    pub end: BlockHash,
    /// The height of `end`.
    pub end_height: Height,
    /// The ranges after the node's last checkpoint, or after genesis if it has none.
    pub since_checkpoint: IntervalSize,
}

impl ProvenTip {
    /// The proven tip the rows of `storage` give, on the chain of `chain`: the ranges that
    /// follow one another from the last checkpoint, or from genesis.
    pub(crate) fn from_storage(storage: &impl Storage, chain: &ChainIndex) -> Self {
        let (mut end, mut end_height) = last_checkpoint(storage).map_or_else(
            || (chain.genesis_hash(), Height::GENESIS),
            |checkpoint| (checkpoint.last, checkpoint.last_height),
        );
        let mut since_checkpoint = IntervalSize::EMPTY;
        while let Some(range) = storage.proven_range(end) {
            // Rows that do not go forward are not a chain of ranges: stop at the last that
            // does.
            if range.last_height <= end_height {
                break;
            }
            let num_records: usize = (end_height.0 + 1..=range.last_height.0)
                .filter_map(|height| storage.main_chain_at(Height(height)))
                .filter_map(|block_hash| storage.block_records(block_hash))
                .map(|records| records.len())
                .sum();
            // A count past `u64::MAX` is of no range this node verified: the walk stops, as at
            // a row that does not go forward.
            let Some(with_range) = since_checkpoint.checked_plus(IntervalSize {
                num_ranges: 1,
                num_records: count_of(num_records),
                num_entries: range.num_entries,
            }) else {
                break;
            };
            since_checkpoint = with_range;
            (end, end_height) = (range.last, range.last_height);
        }
        Self {
            end,
            end_height,
            since_checkpoint,
        }
    }
}

/// Why a listing did not extend the node's proven chain. Nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtendProvenChainError {
    /// The node was given no verifier: it accepts no proof.
    NoVerifier,
    /// The proof is of format `found`, and the node's verifier is of another.
    WrongFormat { found: u8 },
    /// The listing does not start where the node's proven chain ends, which is `proven_end`;
    /// or that chain changed while the listing's proof was being verified, and the listing
    /// was not folded onto the chain that now ends there.
    NotAtProvenEnd { proven_end: BlockHash },
    /// The node's proven chain ends at `proven_end`, which is not a block of its current
    /// chain: a reorg reverted it, and no listing extends it until the reverted ranges are
    /// dropped (design §8.6).
    ProvenEndNotOnChain { proven_end: BlockHash },
    /// The range at `index` of the listing does not end at a block of the node's current
    /// chain above the range before it.
    RangeNotOnChain { index: usize },
    /// The range at `index` does not list one record per transaction of its blocks.
    RecordCount { index: usize },
    /// A record says the proof does not cover the transaction, and the node holds no
    /// signature of it.
    NotCoveredWithoutSignature { tx_id: TxHash },
    /// A covered record is not one the transaction's account can have.
    Record {
        tx_id: TxHash,
        error: DefaultRecordError,
    },
    /// The range at `index` has no entry: no proof covers it, and a prover closes no such
    /// range (design §8.4).
    EmptyRange { index: usize },
    /// The listing has more entries than [`CHECKPOINT_ENTRIES`]: `num_entries` of them.
    TooManyEntries { num_entries: u64 },
    /// The node no longer holds what the output of its proven chain is computed from: a
    /// range past its last checkpoint has lost its digest.
    NoOutputToFoldOnto,
    /// The proof is not a proof of the entries the listing gives.
    ProofRejected,
}

impl fmt::Display for ExtendProvenChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoVerifier => write!(formatter, "the node has no proof verifier"),
            Self::WrongFormat { found } => {
                write!(
                    formatter,
                    "a proof of format {found}, which is not the node's"
                )
            }
            Self::NotAtProvenEnd { proven_end } => write!(
                formatter,
                "the listing does not start at {proven_end}, where the proven chain ends"
            ),
            Self::ProvenEndNotOnChain { proven_end } => write!(
                formatter,
                "the proven chain ends at {proven_end}, which is not on the current chain"
            ),
            Self::RangeNotOnChain { index } => write!(
                formatter,
                "range {index} does not end on the current chain above the range before it"
            ),
            Self::RecordCount { index } => write!(
                formatter,
                "range {index} does not list one record per transaction of its blocks"
            ),
            Self::NotCoveredWithoutSignature { tx_id } => write!(
                formatter,
                "{tx_id} is listed as not covered, and the node holds no signature of it"
            ),
            Self::Record { tx_id, error } => write!(formatter, "the record of {tx_id}: {error}"),
            Self::EmptyRange { index } => write!(formatter, "range {index} has no entry"),
            Self::TooManyEntries { num_entries } => write!(
                formatter,
                "{num_entries} entries, over the {CHECKPOINT_ENTRIES} of an interval"
            ),
            Self::NoOutputToFoldOnto => write!(
                formatter,
                "a range past the last checkpoint has no digest to compute the output from"
            ),
            Self::ProofRejected => write!(formatter, "the proof does not prove the listing"),
        }
    }
}

impl std::error::Error for ExtendProvenChainError {}

impl ExtendProvenChainError {
    /// Whether a listing refused with this error is wrong whoever is given it: its sender's
    /// fault. The other errors are of the node's own state.
    pub const fn is_the_listing_s_fault(&self) -> bool {
        match self {
            Self::WrongFormat { .. }
            | Self::RecordCount { .. }
            | Self::Record { .. }
            | Self::EmptyRange { .. }
            | Self::TooManyEntries { .. }
            | Self::ProofRejected => true,
            Self::NoVerifier
            | Self::NotAtProvenEnd { .. }
            | Self::ProvenEndNotOnChain { .. }
            | Self::RangeNotOnChain { .. }
            | Self::NotCoveredWithoutSignature { .. }
            | Self::NoOutputToFoldOnto => false,
        }
    }
}

/// The checkpoint that ends at `last_height`, a height the storage lists a checkpoint at.
fn checkpoint_at(storage: &impl Storage, last_height: Height) -> ChainProof {
    storage
        .checkpoint(last_height)
        .expect("a height the storage lists a checkpoint at has the checkpoint's row")
}

/// The last checkpoint the storage holds, if it holds one.
fn last_checkpoint(storage: &impl Storage) -> Option<ChainProof> {
    storage
        .checkpoint_heights()
        .last()
        .map(|last_height| checkpoint_at(storage, *last_height))
}

/// A count of items held in memory, as the `u64` the stored rows and the interval sizes use.
pub(crate) fn count_of(num_items: usize) -> u64 {
    u64::try_from(num_items).expect("a count of items in memory fits a u64")
}

/// A range of a listing as the node derived it from its own blocks.
pub(crate) struct DerivedRange {
    pub(crate) range: ProvenRange,
    /// The records of each of the range's blocks, in chain order.
    pub(crate) block_records: Vec<(BlockHash, Vec<AuthorizationRecord>)>,
}

impl DerivedRange {
    /// The range at `index` of a listing, which starts after the block `after` and ends at
    /// `last`: its row, with the digest of its entries, and the records of its blocks.
    /// `blocks` are the range's blocks in chain order, each with the bodies of its
    /// transactions and one record per body; the entries are derived from them under the
    /// default definition (design §8.3).
    pub(crate) fn derive<'a>(
        verifier: &dyn ProofVerifier,
        index: usize,
        after: BlockHash,
        (last, last_height): (BlockHash, Height),
        blocks: impl IntoIterator<Item = (BlockHash, &'a [TxBody], &'a [AuthorizationRecord])>,
    ) -> Result<Self, ExtendProvenChainError> {
        let mut entries = Vec::new();
        let mut block_records = Vec::new();
        for (block_hash, bodies, records) in blocks {
            for (body, record) in bodies.iter().zip(records) {
                entries.extend(default_definition_entries(body, *record).map_err(|error| {
                    ExtendProvenChainError::Record {
                        tx_id: body.tx_hash(),
                        error,
                    }
                })?);
            }
            block_records.push((block_hash, records.to_vec()));
        }
        let digest = verifier
            .range_digest(&entries)
            .ok_or(ExtendProvenChainError::EmptyRange { index })?;
        Ok(Self {
            range: ProvenRange {
                after,
                last,
                last_height,
                num_entries: count_of(entries.len()),
                digest: Some(digest),
            },
            block_records,
        })
    }
}

/// The size of `derived_ranges`, every range of `listing` as the node derived it, and the
/// output the listing's proof must have: the ranges' digests folded onto `output`, the output
/// of the proven chain the listing extends (`None` for one with no range). The proof is not
/// looked at.
///
/// # Errors
///
/// [`ExtendProvenChainError::TooManyEntries`] for more entries than [`CHECKPOINT_ENTRIES`].
pub(crate) fn listed_size_and_output(
    verifier: &dyn ProofVerifier,
    listing: &RangeListing,
    mut output: Option<ProofOutput>,
    derived_ranges: &[DerivedRange],
) -> Result<(IntervalSize, ProofOutput), ExtendProvenChainError> {
    let mut listed = IntervalSize::EMPTY;
    for (listed_range, DerivedRange { range, .. }) in listing.ranges().iter().zip(derived_ranges) {
        listed = listed
            .checked_plus(IntervalSize {
                num_ranges: 1,
                num_records: count_of(listed_range.records.len()),
                num_entries: range.num_entries,
            })
            .expect("a listing is within the caps of a reply, far under u64::MAX");
        let digest = range.digest.expect("a derived range has its digest");
        output = Some(output.map_or(digest, |chain_output| {
            verifier.fold_output(&chain_output, &digest)
        }));
    }
    if listed.num_entries > CHECKPOINT_ENTRIES {
        return Err(ExtendProvenChainError::TooManyEntries {
            num_entries: listed.num_entries,
        });
    }
    Ok((listed, output.expect("a listing holds at least one range")))
}

/// The chain proof that ends at the last of `derived_ranges`: `proof`, of format `format`,
/// which verified with `output`.
pub(crate) fn chain_proof_at_end(
    format: u8,
    proof: ProofBytes,
    output: ProofOutput,
    derived_ranges: &[DerivedRange],
) -> ChainProof {
    let last = &derived_ranges
        .last()
        .expect("a listing holds at least one range")
        .range;
    ChainProof {
        format,
        last: last.last,
        last_height: last.last_height,
        output,
        proof,
    }
}

/// A listing over blocks the node holds, as the node derived it: what it writes if the
/// listing's proof verifies with `output`.
pub(crate) struct Extension {
    format: u8,
    proof: ProofBytes,
    /// The output the proof must have: the ranges' digests folded onto the output the proven
    /// chain ended with.
    output: ProofOutput,
    derived_ranges: Vec<DerivedRange>,
    /// The size of the listing.
    listed: IntervalSize,
    /// `Node::num_proven_tip_changes` when the listing was derived.
    num_proven_tip_changes: u64,
}

/// Who gave the node a listing whose proof is being verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListingOrigin {
    /// A peer, in a `ProvenRanges` reply.
    Peer(PeerId),
    /// The node's caller ([`Node::begin_extend_proven_chain`]): a prover.
    Caller,
}

impl<S: Storage, R: ConsensusRules> Node<S, R> {
    /// Gives the node the verifier of its network's proof format (design §8.8). Without one
    /// it extends its proven chain by no listing.
    pub fn set_proof_verifier(&mut self, verifier: Box<dyn ProofVerifier + Send + Sync>) {
        self.proof_verifier = Some(Arc::from(verifier));
    }

    /// The node's verifier, for the one that carries out [`Action::VerifyProof`]; `None` for
    /// a node that was given none, which asks for no proof to be verified.
    pub fn proof_verifier(&self) -> Option<Arc<dyn ProofVerifier + Send + Sync>> {
        self.proof_verifier.clone()
    }

    /// Sets where the node's proven chain ends: what was derived of a listing before no
    /// longer holds ([`Extension`]).
    pub(crate) fn set_proven_tip(&mut self, proven_tip: ProvenTip) {
        self.proven_tip = proven_tip;
        self.num_proven_tip_changes = self
            .num_proven_tip_changes
            .checked_add(1)
            .expect("a node's proven chain changes fewer than u64::MAX times while it runs");
    }

    /// How many times the node's proven tip was set since it started: what was derived of a
    /// listing at one count holds only while the count is the same.
    pub(crate) const fn num_proven_tip_changes(&self) -> u64 {
        self.num_proven_tip_changes
    }

    /// Asks for `proof` to be verified with `output` ([`Action::VerifyProof`]), and returns
    /// the name the verdict comes back under ([`Self::proof_verified`]).
    pub(crate) fn ask_for_verdict(
        &mut self,
        proof: ProofBytes,
        output: ProofOutput,
    ) -> ProofCheckId {
        let check = ProofCheckId(self.num_proof_checks);
        self.num_proof_checks = self
            .num_proof_checks
            .checked_add(1)
            .expect("a node asks for fewer than u64::MAX proofs to be verified while it runs");
        self.actions.push(Action::VerifyProof {
            check,
            proof,
            output,
        });
        check
    }

    /// Whether `proof`, which the node asked to have verified under the name `check`
    /// ([`Action::VerifyProof`]), verifies with the output it named. If it does, the node
    /// writes what it derived of the listing, provided its chain is still the one the
    /// listing was derived on; for an interval it first executes the blocks (design §8.5).
    /// A proof that does not verify is the fault of the peer that sent it, which is
    /// disconnected if it is still connected. A peer that left meanwhile changes nothing
    /// else: a listing whose proof verifies holds whoever sent it.
    ///
    /// Returns the result of a listing the caller gave
    /// ([`Self::begin_extend_proven_chain`]), and `None` for a peer's.
    ///
    /// # Panics
    ///
    /// If the node waits for no verdict under the name `check`: it asked for none, or was
    /// told already.
    pub fn proof_verified(
        &mut self,
        check: ProofCheckId,
        verifies: bool,
        now: u64,
    ) -> Option<Result<(), ExtendProvenChainError>> {
        if self.interval_proof_verified(check, verifies, now) {
            return None;
        }
        let (extension, origin) = self
            .extensions_awaiting_verdict
            .remove(&check)
            .expect("a verdict names a check the node asked for and was not told of yet");
        match origin {
            ListingOrigin::Caller => Some(if verifies {
                self.write_extension(extension)
            } else {
                Err(ExtendProvenChainError::ProofRejected)
            }),
            ListingOrigin::Peer(peer) => {
                let is_connected = self.peers.contains_key(&peer);
                if !verifies {
                    if is_connected {
                        self.disconnect(
                            peer,
                            DisconnectReason::InvalidProvenRanges(
                                ExtendProvenChainError::ProofRejected,
                            ),
                            now,
                        );
                    }
                    return None;
                }
                // A listing that is not written is one the node's chain moved under while its
                // proof was verified: that costs the peer nothing, as when it moved before
                // the reply.
                if self.write_extension(extension).is_ok()
                    && is_connected
                    && self.may_ask_for_proven_ranges()
                {
                    self.send_proven_ranges_request(peer, now);
                }
                None
            }
        }
    }

    /// Where the node's proven chain ends, and how much of it lies past its last checkpoint.
    pub const fn proven_tip(&self) -> ProvenTip {
        self.proven_tip
    }

    /// Asking for proven ranges (design §8.5), on a tick: gives up a request past its
    /// deadline, with no penalty, and asks if it is time to.
    pub(crate) fn proven_ranges_tick(&mut self, now: u64) {
        if let Some(request) = self
            .proven_ranges_request
            .filter(|request| request.deadline <= now)
        {
            // The peer is not asked again until its answer comes: see
            // `proven_ranges_unanswered`.
            self.proven_ranges_request = None;
            self.proven_ranges_unanswered.insert(request.peer);
        }
        self.proven_ranges_asked_at_ip
            .retain(|_, asked_at| !ask_interval_passed(*asked_at, now));
        self.ask_for_proven_ranges(now);
    }

    /// Whether the node has ranges to ask for and may ask now: it has a verifier, is synced,
    /// holds blocks past its proven chain's end, and waits for no such reply and for the
    /// verdict of no listing, which would move that end.
    ///
    /// The node extends its proven chain over blocks it holds only
    /// ([`Self::extend_proven_chain`]): one that is behind syncs the blocks first, by their
    /// signatures, and asks once it is synced.
    fn may_ask_for_proven_ranges(&self) -> bool {
        self.proof_verifier.is_some()
            && self.proven_ranges_request.is_none()
            && self.extensions_awaiting_verdict.is_empty()
            && self.is_synced()
            && self.chain.tip().height > self.proven_tip.end_height
    }

    /// Asks one peer for the ranges after the node's proven chain, if the node may ask
    /// ([`Self::may_ask_for_proven_ranges`]). The peer is the one asked longest ago, the
    /// lowest ID among equals, of those that owe no answer to an earlier request and whose
    /// address was not asked within [`PROVEN_RANGES_ASK_INTERVAL_SECS`], which covers the
    /// peer itself. The address is counted so that a peer that reconnects, which is a new
    /// peer to the node, waits like one that stayed.
    fn ask_for_proven_ranges(&mut self, now: u64) {
        if !self.may_ask_for_proven_ranges() {
            return;
        }
        let asked_at = |peer: &PeerId| self.proven_ranges_asked_at.get(peer).copied();
        let Some(peer) = self
            .peers
            .iter()
            .filter(|(peer, state)| {
                state.is_handshaken()
                    && !self.proven_ranges_unanswered.contains(peer)
                    && self
                        .proven_ranges_asked_at_ip
                        .get(&state.ip)
                        .is_none_or(|asked_at| ask_interval_passed(*asked_at, now))
            })
            .map(|(peer, _)| *peer)
            .min_by_key(|peer| (asked_at(peer), *peer))
        else {
            return;
        };
        self.send_proven_ranges_request(peer, now);
    }

    /// Sends `peer` the request for the ranges after the node's proven chain.
    fn send_proven_ranges_request(&mut self, peer: PeerId, now: u64) {
        let after = self.proven_tip.end;
        self.proven_ranges_asked_at.insert(peer, now);
        let ip = self
            .peers
            .get(&peer)
            .expect("a request goes to a connected peer: one chosen among them, or one whose reply is being handled")
            .ip;
        self.proven_ranges_asked_at_ip.insert(ip, now);
        self.proven_ranges_request = Some(ProvenRangesRequest {
            peer,
            after,
            deadline: now.saturating_add(PROOF_REQUEST_TIMEOUT_SECS),
        });
        self.send(peer, Message::GetProvenRanges(after));
    }

    /// Design §8.5, a `ProvenRanges` reply. One the node does not wait for from this peer is
    /// ignored: one it never asked for, or the late answer to a request it gave up, after
    /// which the peer can be asked again. The node derives what a listing must prove
    /// ([`Self::derive_extension`]) and asks for the proof to be verified; once it is
    /// ([`Self::proof_verified`]) the listing extends the proven chain and that peer is asked
    /// again at once: a reply is one interval, and more may follow. One that is the
    /// listing's fault ([`ExtendProvenChainError::is_the_listing_s_fault`]) disconnects the
    /// peer, and any other costs nothing.
    pub(crate) fn on_proven_ranges(&mut self, peer: PeerId, reply: ProvenRangesReply, now: u64) {
        if self.on_interval_listing(peer, &reply, now) {
            return;
        }
        let Some(request) = self
            .proven_ranges_request
            .filter(|request| request.peer == peer)
        else {
            self.proven_ranges_unanswered.remove(&peer);
            return;
        };
        self.proven_ranges_request = None;
        let ProvenRangesReply::Ranges(listing) = reply else {
            return;
        };
        match self.derive_extension(request.after, &listing) {
            Ok(extension) => {
                self.await_verdict(extension, ListingOrigin::Peer(peer));
            }
            Err(error) if error.is_the_listing_s_fault() => {
                self.disconnect(peer, DisconnectReason::InvalidProvenRanges(error), now);
            }
            Err(_) => {}
        }
    }

    /// Forgets what the node keeps of a peer that is gone for asking it for proven ranges.
    pub(crate) fn forget_proven_ranges_peer(&mut self, peer: PeerId) {
        self.proven_ranges_asked_at.remove(&peer);
        self.proven_ranges_unanswered.remove(&peer);
        if self
            .proven_ranges_request
            .is_some_and(|request| request.peer == peer)
        {
            self.proven_ranges_request = None;
        }
    }

    /// Extends the node's proven chain by `listing`, whose first range starts after the block
    /// `after`, over blocks the node holds on its current chain (design §8.4): what a prover
    /// gives its own node, range by range. The node takes nothing on trust. It derives each
    /// range's entries from the transactions it holds and the listing's records, folds the
    /// ranges' digests onto the output its proven chain ends with, and stores the listing
    /// only if the proof verifies for the result: the ranges with their digests, the records,
    /// and the proof as its latest chain proof. The chain proof it replaces is kept as a
    /// checkpoint if the interval it ends would not fit one reply with the new ranges
    /// ([`IntervalSize::ends_at_checkpoint_before`]). No signature is dropped here: a node set
    /// to replace them does so on a tick ([`Self::replace_signatures_tick`]).
    ///
    /// The proof is verified here, before this returns: for a caller that can wait that
    /// long. One that cannot uses [`Self::begin_extend_proven_chain`].
    ///
    /// # Errors
    ///
    /// [`ExtendProvenChainError`], with nothing written.
    pub fn extend_proven_chain(
        &mut self,
        after: BlockHash,
        listing: &RangeListing,
    ) -> Result<(), ExtendProvenChainError> {
        let extension = self.derive_extension(after, listing)?;
        let verifier = self
            .proof_verifier
            .as_deref()
            .expect("a listing is derived with the verifier");
        if !verifier.verifies(&extension.proof, &extension.output) {
            return Err(ExtendProvenChainError::ProofRejected);
        }
        self.write_extension(extension)
    }

    /// [`Self::extend_proven_chain`] without the wait for the proof: the node derives what
    /// `listing` must prove, asks for the proof to be verified ([`Action::VerifyProof`]),
    /// and returns the name of that check. The listing's result is what
    /// [`Self::proof_verified`] returns for it.
    ///
    /// # Errors
    ///
    /// [`ExtendProvenChainError`] for a listing that fails before its proof is looked at;
    /// nothing is asked for then.
    pub fn begin_extend_proven_chain(
        &mut self,
        after: BlockHash,
        listing: &RangeListing,
    ) -> Result<ProofCheckId, ExtendProvenChainError> {
        let extension = self.derive_extension(after, listing)?;
        Ok(self.await_verdict(extension, ListingOrigin::Caller))
    }

    /// Asks for the proof of `extension` to be verified, and keeps the extension until the
    /// verdict comes.
    fn await_verdict(&mut self, extension: Extension, origin: ListingOrigin) -> ProofCheckId {
        let check = self.ask_for_verdict(extension.proof.clone(), extension.output);
        self.extensions_awaiting_verdict
            .insert(check, (extension, origin));
        check
    }

    /// What `listing`, whose first range starts after the block `after`, must prove, and
    /// what the node writes if it does: every check of [`Self::extend_proven_chain`] but the
    /// proof's own. Nothing is written.
    fn derive_extension(
        &self,
        after: BlockHash,
        listing: &RangeListing,
    ) -> Result<Extension, ExtendProvenChainError> {
        let verifier = self
            .proof_verifier
            .as_deref()
            .ok_or(ExtendProvenChainError::NoVerifier)?;
        if listing.format() != verifier.format() {
            return Err(ExtendProvenChainError::WrongFormat {
                found: listing.format(),
            });
        }
        let tip = self.proven_tip;
        if after != tip.end {
            return Err(ExtendProvenChainError::NotAtProvenEnd {
                proven_end: tip.end,
            });
        }
        if !self.is_on_current_chain(tip.end, tip.end_height) {
            return Err(ExtendProvenChainError::ProvenEndNotOnChain {
                proven_end: tip.end,
            });
        }
        let output = self.output_at_proven_end(verifier)?;
        let mut derived_ranges = Vec::with_capacity(listing.ranges().len());
        let (mut range_start, mut range_start_height) = (tip.end, tip.end_height);
        for (index, listed_range) in listing.ranges().iter().enumerate() {
            let derived = self.derive_range(
                verifier,
                index,
                range_start,
                range_start_height,
                listed_range,
            )?;
            (range_start, range_start_height) = (derived.range.last, derived.range.last_height);
            derived_ranges.push(derived);
        }
        let (listed, output) = listed_size_and_output(verifier, listing, output, &derived_ranges)?;
        Ok(Extension {
            format: listing.format(),
            proof: listing.proof().clone(),
            output,
            derived_ranges,
            listed,
            num_proven_tip_changes: self.num_proven_tip_changes,
        })
    }

    /// Writes `extension`, whose proof verified, if the node's chain is still the one it was
    /// derived on: the proven chain as it was, under the same blocks.
    ///
    /// # Errors
    ///
    /// [`ExtendProvenChainError::NotAtProvenEnd`] if the proven chain changed since, and
    /// [`ExtendProvenChainError::RangeNotOnChain`] if a reorg took a listed block off the
    /// current chain. Nothing is written then.
    fn write_extension(&mut self, extension: Extension) -> Result<(), ExtendProvenChainError> {
        if extension.num_proven_tip_changes != self.num_proven_tip_changes {
            return Err(ExtendProvenChainError::NotAtProvenEnd {
                proven_end: self.proven_tip.end,
            });
        }
        // A block is on the current chain with every block below it, so the last block of
        // each range stands for the range.
        if let Some(index) = extension.derived_ranges.iter().position(|derived| {
            !self.is_on_current_chain(derived.range.last, derived.range.last_height)
        }) {
            return Err(ExtendProvenChainError::RangeNotOnChain { index });
        }
        let chain_proof = chain_proof_at_end(
            extension.format,
            extension.proof,
            extension.output,
            &extension.derived_ranges,
        );
        let (ops, proven_tip) =
            self.proven_chain_writes(extension.derived_ranges, extension.listed, chain_proof);
        self.storage.write(ops);
        self.set_proven_tip(proven_tip);
        Ok(())
    }

    /// The writes that extend the proven chain by `derived_ranges`, whose size is `listed`,
    /// under `chain_proof`, the verified chain proof that ends at the last of them; and the
    /// proven tip once they are written. The chain proof this one replaces ends the interval
    /// so far: it is kept as a checkpoint if the new ranges do not fit that interval, and
    /// they then start the next one.
    pub(crate) fn proven_chain_writes(
        &self,
        derived_ranges: Vec<DerivedRange>,
        listed: IntervalSize,
        chain_proof: ChainProof,
    ) -> (Vec<WriteOp>, ProvenTip) {
        let tip = self.proven_tip;
        let mut ops = Vec::new();
        let replaced = self
            .storage
            .chain_proof()
            .filter(|replaced| replaced.last == tip.end);
        let since_checkpoint = match replaced {
            Some(replaced) if tip.since_checkpoint.ends_at_checkpoint_before(listed) => {
                ops.extend(self.digest_drops_at_a_new_checkpoint());
                ops.push(WriteOp::PutCheckpoint {
                    chain_proof: replaced,
                });
                listed
            }
            _ => tip
                .since_checkpoint
                .checked_plus(listed)
                .expect("an interval grows by one reply's counts at a time, far under u64::MAX"),
        };
        for derived in derived_ranges {
            ops.push(WriteOp::PutProvenRange {
                range: derived.range,
            });
            ops.extend(
                derived
                    .block_records
                    .into_iter()
                    .map(|(block_hash, records)| WriteOp::PutBlockRecords {
                        block_hash,
                        records,
                    }),
            );
        }
        let proven_tip = ProvenTip {
            end: chain_proof.last,
            end_height: chain_proof.last_height,
            since_checkpoint,
        };
        ops.push(WriteOp::PutChainProof { chain_proof });
        (ops, proven_tip)
    }

    /// Replacing signatures (design §8.7), on a tick, for a node set to replace them.
    pub(crate) fn replace_signatures_tick(&mut self) {
        if self.config.replace_proven_signatures {
            self.replace_signatures(REPLACE_SIGNATURES_TXS_PER_TICK);
        }
    }

    /// Replaces with its body alone each covered transaction the node holds with its
    /// signature, in the ranges of its proven chain after the range end it last reached
    /// (genesis after a start), marked with the block its range starts after; in one write. It
    /// stops past the range in which it read the records of `max_txs` transactions, or at the
    /// proven chain's end.
    pub(crate) fn replace_signatures(&mut self, max_txs: usize) {
        let (mut range_start, mut range_start_height) = self.replaced_signatures_to;
        let mut ops = Vec::new();
        let mut num_txs = 0;
        while num_txs < max_txs
            && let Some(range) = self.storage.proven_range(range_start)
            // A row that does not go forward is not a chain of ranges.
            && range.last_height > range_start_height
        {
            for height in range_start_height.0 + 1..=range.last_height.0 {
                let block_hash = self
                    .chain
                    .main_chain_at(Height(height))
                    .expect("a height at or below a block of the current chain");
                let records = self.storage.block_records(block_hash).expect(
                    "a stored range's blocks have their records, written and dropped with it",
                );
                let tx_ids = self.stored_block_tx_ids(block_hash);
                assert_eq!(
                    records.len(),
                    tx_ids.len(),
                    "a block's records are one per transaction, checked when they are written"
                );
                num_txs += tx_ids.len();
                let signed_covered: Vec<TxHash> = tx_ids
                    .into_iter()
                    .zip(records)
                    .filter(|(tx_id, record)| {
                        *record != AuthorizationRecord::NotCovered
                            && self.storage.proven_by(*tx_id).is_none()
                    })
                    .map(|(tx_id, _)| tx_id)
                    .collect();
                ops.extend(self.block_bodies(&signed_covered).into_iter().map(|body| {
                    WriteOp::PutProvenBody {
                        body,
                        after: range.after,
                    }
                }));
            }
            (range_start, range_start_height) = (range.last, range.last_height);
        }
        if !ops.is_empty() {
            self.storage.write(ops);
        }
        self.replaced_signatures_to = (range_start, range_start_height);
    }

    /// The chain proof that ends where the node's proven chain does, if it holds one: its
    /// latest chain proof, or its last checkpoint when a reorg left the proven chain ending
    /// there (design §8.6). `None` at genesis, and where the proven chain ends at a range
    /// whose chain proof the node replaced or dropped.
    pub fn proven_end_proof(&self) -> Option<ChainProof> {
        let end = self.proven_tip.end;
        self.storage
            .chain_proof()
            .filter(|chain_proof| chain_proof.last == end)
            .or_else(|| last_checkpoint(&self.storage).filter(|checkpoint| checkpoint.last == end))
    }

    /// Takes the node's proven chain back to its last checkpoint, or to genesis if it has
    /// none: the ranges after it, their records and the latest chain proof are dropped. For
    /// a prover that holds no chain proof to fold the next range onto: it proves the ranges
    /// after the checkpoint again (design §8.6).
    pub fn rewind_proven_chain_to_last_checkpoint(&mut self) {
        let (start, start_height) = last_checkpoint(&self.storage).map_or_else(
            || (self.chain.genesis_hash(), Height::GENESIS),
            |checkpoint| (checkpoint.last, checkpoint.last_height),
        );
        let mut ops = self.range_drops_from(start, start_height);
        ops.push(WriteOp::DeleteChainProof);
        self.storage.write(ops);
        self.proven_chain_cut_back();
    }

    /// Rebuilds the proven tip from the rows once a write dropped ranges of the proven chain,
    /// and takes the range end the node has replaced signatures up to back to the new end if
    /// it was past it: the ranges that follow that end from then on are new.
    pub(crate) fn proven_chain_cut_back(&mut self) {
        self.set_proven_tip(ProvenTip::from_storage(&self.storage, &self.chain));
        if self.replaced_signatures_to.1 > self.proven_tip.end_height {
            self.replaced_signatures_to = (self.proven_tip.end, self.proven_tip.end_height);
        }
    }

    /// The writes that drop what a reorg reverts of the proven chain (design §8.6), for the
    /// write that disconnects the tip, the block at `height`: none for a block above the
    /// proven chain's end. Otherwise the range that holds the block goes, and every range
    /// after it, with their records; so do the latest chain proof and the checkpoints that
    /// end at or above the block. The ranges below stay up to the first, after the last
    /// checkpoint left, that has lost its digest: the node cannot compute the output past
    /// it. The caller rebuilds the proven tip once the write is done.
    pub(crate) fn proven_drops_at_disconnect(&self, height: Height) -> Vec<WriteOp> {
        if height > self.proven_tip.end_height {
            return Vec::new();
        }
        let mut ops = Vec::new();
        let mut kept_checkpoint = None;
        for checkpoint_height in self.storage.checkpoint_heights() {
            if checkpoint_height < height {
                kept_checkpoint = Some(checkpoint_height);
            } else {
                ops.push(WriteOp::DeleteCheckpoint {
                    last_height: checkpoint_height,
                });
            }
        }
        if self
            .storage
            .chain_proof()
            .is_some_and(|chain_proof| chain_proof.last_height >= height)
        {
            ops.push(WriteOp::DeleteChainProof);
        }
        let (mut range_start, mut range_start_height) = kept_checkpoint
            .map(|checkpoint_height| checkpoint_at(&self.storage, checkpoint_height))
            .map_or_else(
                || (self.chain.genesis_hash(), Height::GENESIS),
                |checkpoint| (checkpoint.last, checkpoint.last_height),
            );
        // The ranges that stay: below the block, each with its digest.
        while let Some(range) = self.storage.proven_range(range_start) {
            if range.last_height >= height
                || range.last_height <= range_start_height
                || range.digest.is_none()
            {
                break;
            }
            (range_start, range_start_height) = (range.last, range.last_height);
        }
        ops.extend(self.range_drops_from(range_start, range_start_height));
        ops
    }

    /// The writes that drop every range from the one that starts after `range_start`, at
    /// `range_start_height`, with the records of their blocks.
    fn range_drops_from(&self, range_start: BlockHash, range_start_height: Height) -> Vec<WriteOp> {
        let mut ops = Vec::new();
        let (mut range_start, mut range_start_height) = (range_start, range_start_height);
        while let Some(range) = self.storage.proven_range(range_start) {
            ops.push(WriteOp::DeleteProvenRange { after: range_start });
            if range.last_height <= range_start_height {
                // Not a range that goes forward: nothing follows it.
                break;
            }
            // The blocks are still on the current chain: a reorg disconnects from the tip
            // down, and drops a range at the first of its blocks that goes.
            ops.extend(
                (range_start_height.0 + 1..=range.last_height.0)
                    .filter_map(|height| self.chain.main_chain_at(Height(height)))
                    .map(|block_hash| WriteOp::DeleteBlockRecords { block_hash }),
            );
            (range_start, range_start_height) = (range.last, range.last_height);
        }
        ops
    }

    /// One range of a listing, the one at `index`, which starts after the block `range_start`
    /// at `range_start_height`: its row with the digest of its entries, and the records of
    /// each of its blocks. The entries are derived from the bodies the node holds (design
    /// §8.3), under the default definition.
    fn derive_range(
        &self,
        verifier: &dyn ProofVerifier,
        index: usize,
        range_start: BlockHash,
        range_start_height: Height,
        listed_range: &ListedRange,
    ) -> Result<DerivedRange, ExtendProvenChainError> {
        let last_height = self
            .chain
            .get(listed_range.last)
            .map(|stored| stored.height)
            .filter(|height| {
                *height > range_start_height && self.chain.is_on_main_chain(listed_range.last)
            })
            .ok_or(ExtendProvenChainError::RangeNotOnChain { index })?;
        let mut records_left = listed_range.records.as_slice();
        let mut blocks = Vec::new();
        for height in range_start_height.0 + 1..=last_height.0 {
            let block_hash = self
                .chain
                .main_chain_at(Height(height))
                .expect("a height at or below a block of the current chain");
            let tx_ids = self.stored_block_tx_ids(block_hash);
            let (records, rest) = records_left
                .split_at_checked(tx_ids.len())
                .ok_or(ExtendProvenChainError::RecordCount { index })?;
            records_left = rest;
            if let Some((tx_id, _)) = tx_ids.iter().zip(records).find(|(tx_id, record)| {
                **record == AuthorizationRecord::NotCovered
                    && self.storage.proven_by(**tx_id).is_some()
            }) {
                return Err(ExtendProvenChainError::NotCoveredWithoutSignature { tx_id: *tx_id });
            }
            blocks.push((block_hash, self.block_bodies(&tx_ids), records));
        }
        if !records_left.is_empty() {
            return Err(ExtendProvenChainError::RecordCount { index });
        }
        DerivedRange::derive(
            verifier,
            index,
            range_start,
            (listed_range.last, last_height),
            blocks
                .iter()
                .map(|(block_hash, bodies, records)| (*block_hash, bodies.as_slice(), *records)),
        )
    }

    /// The output of the chain proof that ends where the node's proven chain does; `None` for
    /// a node with no range. It is the output of the node's latest chain proof when that one
    /// ends there, and otherwise the output of its last checkpoint with the digests of the
    /// ranges after it folded on.
    pub(crate) fn output_at_proven_end(
        &self,
        verifier: &dyn ProofVerifier,
    ) -> Result<Option<ProofOutput>, ExtendProvenChainError> {
        let tip = self.proven_tip;
        if let Some(chain_proof) = self.storage.chain_proof()
            && chain_proof.last == tip.end
        {
            return Ok(Some(chain_proof.output));
        }
        let (mut output, mut range_start) = last_checkpoint(&self.storage).map_or_else(
            || (None, self.chain.genesis_hash()),
            |checkpoint| (Some(checkpoint.output), checkpoint.last),
        );
        while range_start != tip.end {
            let range = self
                .storage
                .proven_range(range_start)
                .ok_or(ExtendProvenChainError::NoOutputToFoldOnto)?;
            let digest = range
                .digest
                .ok_or(ExtendProvenChainError::NoOutputToFoldOnto)?;
            output = Some(output.map_or(digest, |chain_output| {
                verifier.fold_output(&chain_output, &digest)
            }));
            range_start = range.last;
        }
        Ok(output)
    }

    /// The writes that drop the digests a node stops keeping when it makes a new checkpoint
    /// (design §8.4). Call the node's checkpoints so far `C1`, …, `Cn`, and the new one
    /// `Cn+1`. A node keeps a digest for each range after the checkpoint before its last:
    /// with `Cn+1` the last, that is each range after `Cn`. So every range up to `Cn` loses
    /// its digest here. Those up to `Cn-1` lost theirs when `Cn` was made, which leaves the
    /// ranges after `Cn-1` up to `Cn`: the walk starts at `Cn-1`, or at genesis without one,
    /// and stops at `Cn`.
    fn digest_drops_at_a_new_checkpoint(&self) -> Vec<WriteOp> {
        let checkpoint_heights = self.storage.checkpoint_heights();
        let Some((last_height, earlier_heights)) = checkpoint_heights.split_last() else {
            return Vec::new();
        };
        let mut range_start = earlier_heights.last().map_or_else(
            || self.chain.genesis_hash(),
            |height| checkpoint_at(&self.storage, *height).last,
        );
        let mut ops = Vec::new();
        while let Some(range) = self.storage.proven_range(range_start) {
            if range.last_height > *last_height {
                break;
            }
            if range.digest.is_some() {
                ops.push(WriteOp::PutProvenRange {
                    range: ProvenRange {
                        digest: None,
                        ..range
                    },
                });
            }
            range_start = range.last;
        }
        ops
    }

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
pub(crate) mod fast_sync_test;
