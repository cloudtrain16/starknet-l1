use aggregator::{
    Aggregator, AggregatorConfig, BatchProver, BatchSeq, ClosedBatch, ProveError, StateSnapshot,
    StatementDefect,
};
use fakes::{FakeTxGenerator, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE};
use ledger_core::output::MAX_DEFINITION_BYTES;
use ledger_core::{
    AccountRecord, Address, Amount, AuthorizationError, BLOCK_GAS_LIMIT, BatchOutput, Definition,
    Digest, DomainTag, LedgerHash, LedgerHasher, MAX_PROOF_BYTES, Nonce, ProgramId, ProofSystemId,
    SignatureScheme, SigningKey, StateRoot, Transfers, TxBody,
};
use mocks::with_tampered_signature;

use crate::batch_circuit::{MAX_CIRCUIT_TXS, MAX_PROVABLE_OUTPUT_BYTES, batch_circuit_program};
use crate::batch_prover::{CircuitBatchProver, batch_proof_envelope};
use crate::proof_system::{CircuitProofSystem, circuit_allowed_programs};

#[test]
fn test_batch_proof_over_the_proof_cap_is_an_error() {
    assert_eq!(
        batch_proof_envelope(vec![0; MAX_PROOF_BYTES + 1]),
        Err(ProveError::ProofTooLarge {
            proof_bytes: MAX_PROOF_BYTES + 1
        })
    );
    let envelope = batch_proof_envelope(vec![7; MAX_PROOF_BYTES]).expect("at the cap");
    assert_eq!(envelope.system, ProofSystemId::StwoCircuit);
    assert_eq!(envelope.program, batch_circuit_program());
    assert_eq!(
        envelope.bytes.as_slice(),
        vec![7; MAX_PROOF_BYTES].as_slice()
    );
}

#[test]
fn test_circuit_prover_advertises_the_circuit_limits() {
    // The aggregator checks these before proving, so it never closes a batch the circuit refuses.
    assert_eq!(CircuitBatchProver.max_txs(), MAX_CIRCUIT_TXS);
    assert_eq!(MAX_CIRCUIT_TXS, 16);
    assert_eq!(
        CircuitBatchProver.max_output_bytes(),
        MAX_PROVABLE_OUTPUT_BYTES
    );
    let proven: Vec<SignatureScheme> = SignatureScheme::ALL
        .into_iter()
        .filter(|scheme| CircuitBatchProver.proves_scheme(*scheme))
        .collect();
    assert_eq!(proven, vec![SignatureScheme::SlhBlake2s128s]);
}

#[test]
fn test_prover_refuses_signatures_of_other_schemes() {
    let batch = closed_batch(SignatureScheme::MlDsa44, 1);
    assert_eq!(
        CircuitBatchProver.prove(&batch),
        Err(ProveError::UnsupportedScheme {
            scheme: SignatureScheme::MlDsa44
        })
    );
}

#[test]
fn test_prover_refuses_more_transactions_than_the_circuit_proves() {
    // The count is checked before anything else, so the witness can be empty.
    let aggregator = Address(Digest([0xa9; 32]));
    let bodies: Vec<TxBody> = (0..=MAX_CIRCUIT_TXS)
        .map(|index| TxBody {
            sender: Address(Digest([u8::try_from(index).expect("small"); 32])),
            nonce: Nonce(0),
            aggregator,
            fee_agg: Amount(1),
            price: Amount(1),
            transfers: Transfers::new(Vec::new()).expect("empty"),
            definition: None,
        })
        .collect();
    let output = BatchOutput::new(aggregator, StateRoot(Digest([1; 32])), bodies)
        .expect("under the transaction cap");
    let signing_key = SigningKey::ml_dsa_44(&[0x0a; 32]);
    let batch = ClosedBatch {
        batch_seq: BatchSeq(0),
        aggregator_authorization: signing_key
            .authorize_batch(&output.batch_hash())
            .expect("signs"),
        output,
        authorizations: Vec::new(),
        sender_records: Vec::new(),
        aggregator_record: AccountRecord::default(),
    };
    assert_eq!(
        CircuitBatchProver.prove(&batch),
        Err(ProveError::TooManyTxs {
            num_txs: MAX_CIRCUIT_TXS + 1,
            max_txs: MAX_CIRCUIT_TXS
        })
    );
}

#[test]
fn test_batch_circuit_program_is_pinned_to_this_circuit_version() {
    // The circuit is unreleased, so its tag stays at v1 until a release. The literal here fails
    // when the tag changes; after a release, every circuit change bumps it by hand.
    assert_eq!(
        batch_circuit_program(),
        ProgramId(LedgerHasher::hash(
            DomainTag::new("SNPQ/BATCH-CIRCUIT-PROGRAM/v1"),
            b"batch"
        ))
    );
}

#[test]
fn test_prover_refuses_a_false_statement_before_proving() {
    let mut batch = closed_batch(SignatureScheme::SlhBlake2s128s, 2);
    batch.authorizations[1] = with_tampered_signature(ledger_core::Transaction {
        body: batch.output.txs()[1].clone(),
        authorization: batch.authorizations[1].clone(),
    })
    .authorization;
    assert_eq!(
        CircuitBatchProver.prove(&batch),
        Err(ProveError::FalseStatement(StatementDefect::Unauthorized {
            tx_index: 1,
            error: AuthorizationError::InvalidSignature
        }))
    );
}

#[test]
fn test_prover_refuses_a_batch_over_the_size_cap_before_checking_it() {
    // Sixteen transactions with the largest definition: over 256 KiB. The witness is empty, so a
    // statement check would fail; the size check comes first.
    let aggregator = Address(Digest([0xa9; 32]));
    let bodies: Vec<TxBody> = (0..16u8)
        .map(|index| TxBody {
            sender: Address(Digest([index; 32])),
            nonce: Nonce(0),
            aggregator,
            fee_agg: Amount(1),
            price: Amount(1),
            transfers: Transfers::new(Vec::new()).expect("empty"),
            definition: Some(
                Definition::new(vec![index; MAX_DEFINITION_BYTES]).expect("at the cap"),
            ),
        })
        .collect();
    let output = BatchOutput::new(aggregator, StateRoot(Digest([1; 32])), bodies)
        .expect("under the transaction cap");
    let output_bytes = output.encoded_len();
    assert!(output_bytes > MAX_PROVABLE_OUTPUT_BYTES);
    let signing_key = SigningKey::ml_dsa_44(&[0x0a; 32]);
    let batch = ClosedBatch {
        batch_seq: BatchSeq(0),
        aggregator_authorization: signing_key
            .authorize_batch(&output.batch_hash())
            .expect("signs"),
        output,
        authorizations: Vec::new(),
        sender_records: Vec::new(),
        aggregator_record: AccountRecord::default(),
    };
    assert_eq!(
        CircuitBatchProver.prove(&batch),
        Err(ProveError::OutputTooLarge {
            output_bytes,
            max_output_bytes: MAX_PROVABLE_OUTPUT_BYTES
        })
    );
}

/// A batch of `num_txs` fresh, funded transactions, signed with `scheme` by their senders and
/// the aggregator, closed by an aggregator that verifies with this crate.
fn closed_batch(scheme: SignatureScheme, num_txs: usize) -> ClosedBatch {
    let signing_key =
        SigningKey::from_seed(scheme, &vec![0x0a; scheme.seed_bytes()]).expect("the seed length");
    let mut generator = FakeTxGenerator::with_scheme(3, signing_key.address(), scheme);
    let mut aggregator = Aggregator::new(
        AggregatorConfig {
            accepted_schemes: vec![scheme],
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: circuit_allowed_programs(),
            max_pool_txs: 100,
            max_batch_txs: num_txs,
            max_batch_output_bytes: MAX_PROVABLE_OUTPUT_BYTES,
            max_batch_gas: BLOCK_GAS_LIMIT,
        },
        CircuitProofSystem,
        signing_key,
    );
    let mut chain = StateSnapshot::new(StateRoot(Digest([0x99; 32])), MIN_FAKE_PRICE);
    for _ in 0..num_txs {
        let fake = generator.transaction().expect("signs");
        chain.set_account(fake.transaction.body.sender, fake.sender_record);
        aggregator
            .submit(fake.transaction, &chain)
            .expect("admitted");
    }
    aggregator
        .close_batch(&chain)
        .expect("closes")
        .expect("ready transactions")
}
