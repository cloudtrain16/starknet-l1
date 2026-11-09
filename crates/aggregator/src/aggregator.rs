//! The aggregator itself: its configuration, admission entry points, batch closing, and the
//! prove, self-check and publish pipeline.

use std::collections::{HashMap, HashSet};

use core::fmt;

use ledger_core::gas::{BLOCK_GAS_LIMIT, GAS_MAX};
use ledger_core::output::{BATCH_OUTPUT_HEADER_BYTES, MAX_BATCH_ENTRY_BYTES, MAX_BATCH_TXS};
use ledger_core::{
    AccountRecord, Address, AllowedPrograms, Amount, Authorization, Batch, BatchHash, BatchOutput,
    Nonce, ProofEnvelope, ProofError, ProofSystem, SignatureScheme, SigningError, SigningKey,
    Transaction, TxBody, TxHash, decode_exact, required_balance, tx_gas,
};

use crate::admission::{self, Admission, AdmissionError, MalformedReason};
use crate::batch_network::{BatchNetwork, NetworkError};
use crate::batch_prover::{BatchProver, ProveError};
use crate::chain_view::ChainView;
use crate::pool::Pool;

/// What an aggregator is configured with. Its address is not here: it is the address of the
/// aggregator's signing key, whose scheme is the aggregator's own choice, apart from the schemes it
/// accepts.
#[derive(Clone, Debug)]
pub struct AggregatorConfig {
    /// The signature schemes admission accepts. An aggregator's cost per transaction is mostly
    /// proving the verification of its authorization, which depends on the scheme (Section 3.5),
    /// so it accepts the schemes it prices.
    pub accepted_schemes: Vec<SignatureScheme>,
    /// The aggregator fee every transaction must pay at least, in STRK base units. Wallets read it
    /// here before signing, since the fee is part of the signed body. Zero accepts any fee.
    pub price_per_tx: Amount,
    /// The batch programs whose proofs the self-check accepts.
    pub allowed_programs: AllowedPrograms,
    /// Most transactions the pool holds; a full pool rejects transactions of new senders.
    pub max_pool_txs: usize,
    /// Most transactions in one batch; at least 1 and at most `MAX_BATCH_TXS`.
    pub max_batch_txs: usize,
    /// Longest batch output, in encoded bytes; at least [`MIN_BATCH_OUTPUT_BYTES`], so that
    /// every admissible transaction fits a batch on its own. Batches close before they would
    /// exceed it, so a prover with a size limit is only given batches it can prove.
    pub max_batch_output_bytes: usize,
    /// Most gas in one batch; at least `GAS_MAX`, so every transaction fits a batch on its own,
    /// and at most `BLOCK_GAS_LIMIT`, since a batch is included whole (Section 3.4).
    pub max_batch_gas: u64,
}

/// The smallest allowed [`AggregatorConfig::max_batch_output_bytes`]: a batch output holding one
/// transaction of the longest body.
pub const MIN_BATCH_OUTPUT_BYTES: usize = BATCH_OUTPUT_HEADER_BYTES + MAX_BATCH_ENTRY_BYTES;

/// The sequence number of a batch: the aggregator numbers the batches it closes 0, 1, 2, … in
/// order. A label for logs and status; it is not part of the batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BatchSeq(pub u64);

impl fmt::Display for BatchSeq {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

/// A batch taken from the pool, anchored, hashed and signed, waiting to be proven, with the
/// witness its proof needs (Section 3.3). Holds no secret: the authorizations are signatures, and
/// the records are public state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedBatch {
    /// The batch's sequence number.
    pub batch_seq: BatchSeq,
    /// What the batch publishes: aggregator, anchor and transaction bodies.
    pub output: BatchOutput,
    /// Each transaction's authorization, in batch order. Never published; kept until the batch
    /// is published.
    pub authorizations: Vec<Authorization>,
    /// Each sender's record at the anchor, in batch order. The batch proof reads them through
    /// inclusion proofs against the anchor once the state tree exists; until then they are taken
    /// as given.
    pub sender_records: Vec<AccountRecord>,
    /// The aggregator's own authorization of the batch: its signature on the batch hash.
    pub aggregator_authorization: Authorization,
    /// The aggregator's record at the anchor, whose definition its authorization is checked under.
    pub aggregator_record: AccountRecord,
}

/// A batch that reached the batch network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedBatch {
    pub batch_seq: BatchSeq,
    /// The hash of the published output, which the proof was checked against.
    pub batch_hash: BatchHash,
    pub num_txs: usize,
}

/// Why no batch was closed. The pool and the batches in flight are unchanged, except that
/// pooled transactions whose nonce the anchor shows used are evicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseError {
    /// The aggregator's own account has a written definition at the anchor. It signs batches under
    /// the default definition only.
    UnsupportedAggregatorDefinition,
    /// Signing the batch hash failed.
    Signing(SigningError),
    /// Every batch sequence number has been used.
    SequenceExhausted,
}

impl fmt::Display for CloseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAggregatorDefinition => write!(
                formatter,
                "the aggregator's account has a written definition, so it cannot sign the batch"
            ),
            Self::Signing(error) => write!(formatter, "signing the batch failed: {error}"),
            Self::SequenceExhausted => write!(formatter, "batch sequence numbers exhausted"),
        }
    }
}

impl std::error::Error for CloseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signing(error) => Some(error),
            Self::UnsupportedAggregatorDefinition | Self::SequenceExhausted => None,
        }
    }
}

/// Why a batch was not published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PipelineError {
    /// The prover refused the batch statement.
    Prove(ProveError),
    /// The batch proof failed the aggregator's own check, so it was never published.
    SelfCheck(ProofError),
    /// The batch network refused the batch.
    Network(NetworkError),
    /// The prover proves batch outputs of at most `max_output_bytes`, shorter than the
    /// `max_batch_output_bytes` the aggregator closes batches up to, so it was not asked to prove.
    ProverTooSmall {
        max_output_bytes: usize,
        max_batch_output_bytes: usize,
    },
    /// The prover proves batches of at most `max_txs` transactions, fewer than the
    /// `max_batch_txs` the aggregator closes batches up to, so it was not asked to prove.
    ProverTooFewTxs {
        max_txs: usize,
        max_batch_txs: usize,
    },
    /// Batch `batch_seq` was dropped, or every one of its transactions has executed or been
    /// superseded, so it is neither proven nor published again.
    BatchNotOpen { batch_seq: BatchSeq },
    /// The prover does not prove signatures of `scheme`, which the aggregator accepts or signs
    /// with, so it was not asked to prove.
    ProverLacksScheme { scheme: SignatureScheme },
}

impl fmt::Display for PipelineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prove(error) => write!(formatter, "proving failed: {error}"),
            Self::SelfCheck(error) => {
                write!(formatter, "batch proof failed the self-check: {error}")
            }
            Self::Network(error) => write!(formatter, "publishing failed: {error}"),
            Self::ProverTooSmall {
                max_output_bytes,
                max_batch_output_bytes,
            } => write!(
                formatter,
                "the prover proves outputs of at most {max_output_bytes} bytes, below \
                 max_batch_output_bytes ({max_batch_output_bytes})"
            ),
            Self::ProverTooFewTxs {
                max_txs,
                max_batch_txs,
            } => write!(
                formatter,
                "the prover's limit of {max_txs} per batch is below max_batch_txs \
                 ({max_batch_txs})"
            ),
            Self::BatchNotOpen { batch_seq } => write!(
                formatter,
                "batch {batch_seq} was dropped or its transactions have executed"
            ),
            Self::ProverLacksScheme { scheme } => {
                write!(formatter, "the prover does not prove {scheme} signatures")
            }
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Prove(error) => Some(error),
            Self::SelfCheck(error) => Some(error),
            Self::Network(error) => Some(error),
            Self::ProverTooSmall { .. }
            | Self::ProverTooFewTxs { .. }
            | Self::BatchNotOpen { .. }
            | Self::ProverLacksScheme { .. } => None,
        }
    }
}

/// A batch that was not published, returned whole. Its transactions stay in flight, so their
/// senders cannot submit again until the batch is retried or dropped with
/// [`Aggregator::drop_batch`]; once dropped, it can no longer be retried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedBatch {
    /// Why the batch was not published.
    pub error: PipelineError,
    /// The batch, unchanged. Pass it to [`Aggregator::prove_and_publish`] again to retry, as long
    /// as it has not been dropped. Boxed to keep the error small.
    pub batch: Box<ClosedBatch>,
}

impl fmt::Display for FailedBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "batch {} failed: {}",
            self.batch.batch_seq, self.error
        )
    }
}

impl std::error::Error for FailedBatch {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// A transaction in a closed batch that the anchor does not yet show executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlightTx {
    tx_hash: TxHash,
    nonce: Nonce,
    batch_seq: BatchSeq,
}

/// Whether a pooled transaction goes into the batch being closed.
enum Eligibility {
    /// Valid at the anchor: it can be batched.
    Ready,
    /// Not valid at the anchor now, but may be later: its nonce is ahead, its price below the
    /// expected base price, or its balance short. It stays in the pool.
    Held,
    /// Can never be valid again: its nonce is used, or the sender has rotated its definition. It
    /// is evicted.
    Stale,
}

/// The aggregator.
///
/// It admits signed transactions against the state its [`ChainView`] anchors to, keeps at most
/// one per sender in an arrival-ordered pool, closes batches of the transactions still valid at
/// the anchor, signs each batch with its own key, proves it with a [`BatchProver`], checks the
/// proof itself, and publishes it on a [`BatchNetwork`].
#[derive(Debug)]
pub struct Aggregator<P> {
    config: AggregatorConfig,
    proof_system: P,
    signing_key: SigningKey,
    address: Address,
    pool: Pool,
    /// Senders with a transaction in a closed batch, which may not submit another until the anchor
    /// shows it executed or the batch is dropped (Section 3.4).
    in_flight: HashMap<Address, InFlightTx>,
    /// Closed batches that are not dropped and still hold a transaction in flight: the only ones
    /// [`Self::prove_and_publish`] proves and publishes. A dropped batch must never be published,
    /// since its senders may since have signed replacements with the same nonces.
    open_batches: HashSet<BatchSeq>,
    /// The sequence number of the next batch; `None` once exhausted.
    next_batch_seq: Option<u64>,
    num_authorizations_verified: u64,
}

impl<P: ProofSystem> Aggregator<P> {
    /// An aggregator with an empty pool, whose account is the one `signing_key` controls under the
    /// default definition.
    ///
    /// # Panics
    ///
    /// If `config.max_pool_txs` is 0, if `config.max_batch_txs` is 0 or above `MAX_BATCH_TXS`, if
    /// `config.max_batch_output_bytes` is below [`MIN_BATCH_OUTPUT_BYTES`], or if
    /// `config.max_batch_gas` is below `GAS_MAX` or above `BLOCK_GAS_LIMIT`.
    pub fn new(config: AggregatorConfig, proof_system: P, signing_key: SigningKey) -> Self {
        assert!(config.max_pool_txs >= 1, "max_pool_txs must be at least 1");
        assert!(
            (1..=MAX_BATCH_TXS).contains(&config.max_batch_txs),
            "max_batch_txs must be between 1 and MAX_BATCH_TXS"
        );
        assert!(
            config.max_batch_output_bytes >= MIN_BATCH_OUTPUT_BYTES,
            "max_batch_output_bytes must be at least MIN_BATCH_OUTPUT_BYTES"
        );
        assert!(
            (GAS_MAX..=BLOCK_GAS_LIMIT).contains(&config.max_batch_gas),
            "max_batch_gas must be between GAS_MAX and BLOCK_GAS_LIMIT"
        );
        let address = signing_key.address();
        Self {
            config,
            proof_system,
            signing_key,
            address,
            pool: Pool::default(),
            in_flight: HashMap::new(),
            open_batches: HashSet::new(),
            next_batch_seq: Some(0),
            num_authorizations_verified: 0,
        }
    }

    /// The configuration.
    pub fn config(&self) -> &AggregatorConfig {
        &self.config
    }

    /// The aggregator's account address, which transactions must name.
    pub fn address(&self) -> Address {
        self.address
    }

    /// The pool of admitted transactions, in arrival order.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The closed batch holding `sender`'s transaction, if the aggregator still counts it in
    /// flight.
    pub fn in_flight_batch(&self, sender: &Address) -> Option<BatchSeq> {
        self.in_flight
            .get(sender)
            .map(|in_flight| in_flight.batch_seq)
    }

    /// How many authorizations admission has verified, valid or not. Every other admission check
    /// runs first, so a transaction that fails one costs no verification.
    pub fn num_authorizations_verified(&self) -> u64 {
        self.num_authorizations_verified
    }

    /// Admits a transaction from its canonical encoding: the size gate and decoding, then the
    /// checks of [`Self::submit`].
    pub fn submit_bytes(
        &mut self,
        transaction_bytes: &[u8],
        chain: &impl ChainView,
    ) -> Result<Admission, AdmissionError> {
        admission::check_size(transaction_bytes)?;
        let transaction = decode_exact::<Transaction>(transaction_bytes)
            .map_err(|error| AdmissionError::Malformed(MalformedReason::Decode(error)))?;
        self.submit(transaction, chain)
    }

    /// Admits a decoded transaction against the state `chain` anchors to, with every check before
    /// the signature verification:
    ///
    /// 1. the body names this aggregator;
    /// 2. a transaction already pooled, or already in a batch still in flight, returns its status
    ///    instead of failing; a pooled transaction of the sender that the anchor shows stale is
    ///    evicted first, so resubmitting it fails the checks below;
    /// 3. the authorization's scheme is one of `accepted_schemes`;
    /// 4. the aggregator fee is at least `price_per_tx`;
    /// 5. the price is at least the expected base price;
    /// 6. the sender's account is under the default definition at the anchor;
    /// 7. the sender has no transaction in a batch still in flight;
    /// 8. the nonce is the sender's nonce at the anchor;
    /// 9. the sender's balance at the anchor covers the required balance;
    /// 10. the pool has room, unless the transaction replaces the sender's pooled one;
    /// 11. the authorization verifies: the public key's address is the sender, and the signature
    ///     is on the transaction hash.
    ///
    /// An admitted transaction replaces a pooled transaction of the same sender.
    pub fn submit(
        &mut self,
        transaction: Transaction,
        chain: &impl ChainView,
    ) -> Result<Admission, AdmissionError> {
        let body = &transaction.body;
        admission::check_binding(body, &self.address)?;
        let tx_hash = body.tx_hash();
        let sender = body.sender;
        let record = chain.account(&sender);
        self.evict_if_stale(&sender, &record);
        if self
            .pool
            .get(&sender)
            .is_some_and(|pooled| pooled.tx_hash == tx_hash)
        {
            return Ok(Admission::AlreadyPooled { tx_hash });
        }
        self.release_if_executed(&sender, &record);
        if let Some(in_flight) = self.in_flight.get(&sender)
            && in_flight.tx_hash == tx_hash
        {
            return Ok(Admission::AlreadyBatched {
                tx_hash,
                batch_seq: in_flight.batch_seq,
            });
        }
        admission::check_scheme(&transaction.authorization, &self.config.accepted_schemes)?;
        admission::check_fee_agg(body, self.config.price_per_tx)?;
        admission::check_price(body, chain.expected_base_price())?;
        admission::check_definition(&record)?;
        if let Some(in_flight) = self.in_flight.get(&sender) {
            return Err(AdmissionError::AccountInFlight {
                batch_seq: in_flight.batch_seq,
            });
        }
        admission::check_nonce(body, &record)?;
        admission::check_balance(body, &record)?;
        if self.pool.get(&sender).is_none() && self.pool.len() >= self.config.max_pool_txs {
            return Err(AdmissionError::PoolFull {
                capacity: self.config.max_pool_txs,
            });
        }
        self.num_authorizations_verified += 1;
        transaction
            .authorization
            .verify_tx(&sender, &tx_hash)
            .map_err(AdmissionError::InvalidAuthorization)?;
        Ok(match self.pool.insert(tx_hash, transaction) {
            None => Admission::Pooled { tx_hash },
            Some(replaced) => Admission::Replaced {
                tx_hash,
                replaced: replaced.tx_hash,
            },
        })
    }

    /// Closes a batch anchored at `chain`'s anchor: the oldest pooled transactions still valid
    /// there, as many as fit `max_batch_txs`, `max_batch_output_bytes` and `max_batch_gas`.
    /// Returns `None` when no pooled transaction is valid at the anchor.
    ///
    /// Every pooled transaction is checked again at the anchor, which may be newer than the one it
    /// was admitted at, before anything else: one whose nonce is used, or whose sender has
    /// rotated its definition, is evicted, whatever happens after. Of the rest, one whose nonce is
    /// ahead, whose price is below the expected base price, or whose sender's balance falls short
    /// is held in the pool. Arrival order becomes execution order, and the batch stops at the
    /// first valid transaction that does not fit.
    ///
    /// The batch is signed with the aggregator's key, and its transactions leave the pool and go
    /// in flight: their senders cannot submit again until the anchor shows the transaction
    /// executed, or the batch is dropped with [`Self::drop_batch`].
    ///
    /// # Errors
    ///
    /// [`CloseError`] if the aggregator cannot sign the batch or has no sequence number left.
    /// Nothing is batched then: the pool keeps every transaction but the evicted ones.
    pub fn close_batch(
        &mut self,
        chain: &impl ChainView,
    ) -> Result<Option<ClosedBatch>, CloseError> {
        self.release_executed(chain);
        self.evict_stale(chain);
        if self.pool.is_empty() {
            return Ok(None);
        }
        let aggregator_record = chain.account(&self.address);
        if aggregator_record.definition.is_some() {
            return Err(CloseError::UnsupportedAggregatorDefinition);
        }
        let batch_seq = BatchSeq(self.next_batch_seq.ok_or(CloseError::SequenceExhausted)?);
        let selected = self.select_ready(chain);
        if selected.is_empty() {
            return Ok(None);
        }
        let bodies = selected
            .iter()
            .map(|(sender, _)| {
                self.pool
                    .get(sender)
                    .expect("selected from the pool above")
                    .transaction
                    .body
                    .clone()
            })
            .collect();
        let output = BatchOutput::new(self.address, chain.anchor(), bodies).expect(
            "1 to max_batch_txs transactions, max_batch_txs <= MAX_BATCH_TXS, and admission \
             checked every body names this aggregator",
        );
        let aggregator_authorization = self
            .signing_key
            .authorize_batch(&output.batch_hash())
            .map_err(CloseError::Signing)?;
        // Nothing fails from here on: commit.
        self.next_batch_seq = batch_seq.0.checked_add(1);
        self.open_batches.insert(batch_seq);
        let mut authorizations = Vec::with_capacity(selected.len());
        let mut sender_records = Vec::with_capacity(selected.len());
        for (sender, record) in selected {
            let pooled = self
                .pool
                .remove(&sender)
                .expect("selected from the pool above");
            self.in_flight.insert(
                sender,
                InFlightTx {
                    tx_hash: pooled.tx_hash,
                    nonce: pooled.transaction.body.nonce,
                    batch_seq,
                },
            );
            authorizations.push(pooled.transaction.authorization);
            sender_records.push(record);
        }
        Ok(Some(ClosedBatch {
            batch_seq,
            output,
            authorizations,
            sender_records,
            aggregator_authorization,
            aggregator_record,
        }))
    }

    /// Evicts every pooled transaction that `chain`'s anchor shows can never be valid again.
    fn evict_stale(&mut self, chain: &impl ChainView) {
        let stale_senders: Vec<Address> = self
            .pool
            .iter()
            .map(|pooled| pooled.transaction.body.sender)
            .filter(|sender| {
                let pooled = self.pool.get(sender).expect("listed from the pool");
                is_stale(&pooled.transaction.body, &chain.account(sender))
            })
            .collect();
        for sender in &stale_senders {
            self.pool.remove(sender);
        }
    }

    /// [`Self::evict_stale`] for one sender, whose record at the anchor is `record`.
    fn evict_if_stale(&mut self, sender: &Address, record: &AccountRecord) {
        if self
            .pool
            .get(sender)
            .is_some_and(|pooled| is_stale(&pooled.transaction.body, record))
        {
            self.pool.remove(sender);
        }
    }

    /// The senders of the oldest ready transactions that fit one batch, each with its record at
    /// `chain`'s anchor.
    fn select_ready(&self, chain: &impl ChainView) -> Vec<(Address, AccountRecord)> {
        let expected_base_price = chain.expected_base_price();
        let mut selected = Vec::new();
        let mut num_output_bytes = BATCH_OUTPUT_HEADER_BYTES;
        let mut batch_gas = 0u64;
        for pooled in self.pool.iter() {
            if selected.len() == self.config.max_batch_txs {
                break;
            }
            let body = &pooled.transaction.body;
            let record = chain.account(&body.sender);
            // Stale ones were evicted before, under the same anchor.
            match eligibility(&pooled.transaction, &record, expected_base_price) {
                Eligibility::Stale | Eligibility::Held => continue,
                Eligibility::Ready => {}
            }
            // The first ready transaction always fits: max_batch_output_bytes is at least
            // MIN_BATCH_OUTPUT_BYTES and max_batch_gas at least GAS_MAX.
            let entry_bytes = body.encoded_len_in_batch();
            let gas = tx_gas(body);
            if num_output_bytes + entry_bytes > self.config.max_batch_output_bytes
                || batch_gas + gas > self.config.max_batch_gas
            {
                break;
            }
            num_output_bytes += entry_bytes;
            batch_gas += gas;
            selected.push((body.sender, record));
        }
        selected
    }

    /// Stops counting the transactions of batch `batch_seq` as in flight, so their senders can
    /// submit again: for a batch that failed and will not be retried, or one that expired before
    /// a block included it. Returns how many transactions were released. The transactions are
    /// not pooled again; a sender re-signs or resubmits. The batch is never proven or published
    /// again: [`Self::prove_and_publish`] refuses it with [`PipelineError::BatchNotOpen`].
    pub fn drop_batch(&mut self, batch_seq: BatchSeq) -> usize {
        self.open_batches.remove(&batch_seq);
        let num_in_flight = self.in_flight.len();
        self.in_flight
            .retain(|_, in_flight| in_flight.batch_seq != batch_seq);
        num_in_flight - self.in_flight.len()
    }

    /// Releases every in-flight transaction whose sender's nonce at `chain`'s anchor is past it:
    /// it executed, or another transaction with its nonce did. A batch left with none in flight
    /// is closed for good.
    fn release_executed(&mut self, chain: &impl ChainView) {
        self.in_flight
            .retain(|sender, in_flight| chain.account(sender).nonce <= in_flight.nonce);
        let referenced: HashSet<BatchSeq> = self
            .in_flight
            .values()
            .map(|in_flight| in_flight.batch_seq)
            .collect();
        self.open_batches
            .retain(|batch_seq| referenced.contains(batch_seq));
    }

    /// [`Self::release_executed`] for one sender, whose record at the anchor is `record`.
    fn release_if_executed(&mut self, sender: &Address, record: &AccountRecord) {
        let Some(in_flight) = self.in_flight.get(sender).copied() else {
            return;
        };
        if record.nonce > in_flight.nonce {
            self.in_flight.remove(sender);
            let still_referenced = self
                .in_flight
                .values()
                .any(|other| other.batch_seq == in_flight.batch_seq);
            if !still_referenced {
                self.open_batches.remove(&in_flight.batch_seq);
            }
        }
    }

    /// Proves `batch`, checks the proof, and publishes it.
    ///
    /// The proof is verified locally before it is published, because producers ban a peer that
    /// sends an invalid proof. On success the batch, with its witness, is dropped. On failure it
    /// comes back unchanged in the [`FailedBatch`], so it can be retried: producers deduplicate a
    /// batch published twice.
    ///
    /// A batch that was dropped with [`Self::drop_batch`], or whose transactions have all
    /// executed or been superseded, is neither proven nor published: it comes back with
    /// [`PipelineError::BatchNotOpen`].
    ///
    /// A prover that proves shorter outputs than `max_batch_output_bytes`, fewer transactions than
    /// `max_batch_txs`, or not every accepted scheme and the aggregator's own, is not asked to
    /// prove: the batch comes back with [`PipelineError::ProverTooSmall`],
    /// [`PipelineError::ProverTooFewTxs`] or [`PipelineError::ProverLacksScheme`], to retry with a
    /// prover that fits. See [`BatchProver::max_output_bytes`], [`BatchProver::max_txs`] and
    /// [`BatchProver::proves_scheme`].
    pub fn prove_and_publish<B, Net>(
        &self,
        batch: ClosedBatch,
        prover: &B,
        network: &mut Net,
    ) -> Result<PublishedBatch, FailedBatch>
    where
        B: BatchProver,
        Net: BatchNetwork,
    {
        let proof = match self
            .check_open(&batch)
            .and_then(|()| self.check_prover_fits(prover))
            .and_then(|()| self.prove_and_check(&batch, prover))
        {
            Ok(proof) => proof,
            Err(error) => {
                return Err(FailedBatch {
                    error,
                    batch: Box::new(batch),
                });
            }
        };
        // The hash of the output the proof was checked against.
        let published = PublishedBatch {
            batch_seq: batch.batch_seq,
            batch_hash: batch.output.batch_hash(),
            num_txs: batch.output.txs().len(),
        };
        let wire_batch = Batch {
            output: batch.output.clone(),
            proof,
        };
        match network.publish(&wire_batch) {
            Ok(()) => Ok(published),
            Err(error) => Err(FailedBatch {
                error: PipelineError::Network(error),
                batch: Box::new(batch),
            }),
        }
    }

    /// Checks that `batch` is still open: closed by this aggregator, not dropped, and holding a
    /// transaction in flight.
    fn check_open(&self, batch: &ClosedBatch) -> Result<(), PipelineError> {
        if !self.open_batches.contains(&batch.batch_seq) {
            return Err(PipelineError::BatchNotOpen {
                batch_seq: batch.batch_seq,
            });
        }
        Ok(())
    }

    /// Proves `batch` and checks the proof with the aggregator's own verifier, against the output
    /// that will be published: a proof that does not verify fails here instead of getting the
    /// aggregator banned.
    fn prove_and_check<B: BatchProver>(
        &self,
        batch: &ClosedBatch,
        prover: &B,
    ) -> Result<ProofEnvelope, PipelineError> {
        let proof = prover.prove(batch).map_err(PipelineError::Prove)?;
        self.proof_system
            .verify_batch(&proof, &batch.output, &self.config.allowed_programs)
            .map_err(PipelineError::SelfCheck)?;
        Ok(proof)
    }

    /// Checks that `prover` proves every batch output this aggregator can close.
    fn check_prover_fits<B: BatchProver>(&self, prover: &B) -> Result<(), PipelineError> {
        let max_output_bytes = prover.max_output_bytes();
        if max_output_bytes < self.config.max_batch_output_bytes {
            return Err(PipelineError::ProverTooSmall {
                max_output_bytes,
                max_batch_output_bytes: self.config.max_batch_output_bytes,
            });
        }
        let max_txs = prover.max_txs();
        if max_txs < self.config.max_batch_txs {
            return Err(PipelineError::ProverTooFewTxs {
                max_txs,
                max_batch_txs: self.config.max_batch_txs,
            });
        }
        let own_scheme = self.signing_key.scheme();
        if let Some(scheme) = self
            .config
            .accepted_schemes
            .iter()
            .copied()
            .chain([own_scheme])
            .find(|scheme| !prover.proves_scheme(*scheme))
        {
            return Err(PipelineError::ProverLacksScheme { scheme });
        }
        Ok(())
    }
}

/// Whether the transaction with `body` can never be valid again, its sender's record at the
/// anchor being `record`: its nonce is used, or the sender has rotated its definition.
fn is_stale(body: &TxBody, record: &AccountRecord) -> bool {
    record.definition.is_some() || record.nonce > body.nonce
}

/// Whether `transaction`, whose sender's record at the anchor is `record`, can go into a batch
/// expected to be included at base price `expected_base_price`.
fn eligibility(
    transaction: &Transaction,
    record: &AccountRecord,
    expected_base_price: Amount,
) -> Eligibility {
    let body = &transaction.body;
    if is_stale(body, record) {
        return Eligibility::Stale;
    }
    let funded = required_balance(body).is_some_and(|required| record.balance >= required);
    if record.nonce < body.nonce || body.price < expected_base_price || !funded {
        return Eligibility::Held;
    }
    Eligibility::Ready
}

#[cfg(test)]
#[path = "aggregator_test.rs"]
mod aggregator_test;
