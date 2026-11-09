//! Admission: every rejection path with its exact error and code, one transaction per sender
//! (replacement and transactions in flight), and the ordering that runs every other check before
//! the signature verification, so an invalid transaction costs no verification.

use aggregator::{
    Admission, AdmissionError, Aggregator, AggregatorConfig, BatchSeq, ChainView,
    MIN_BATCH_OUTPUT_BYTES, MalformedReason, StateSnapshot,
};
use fakes::{
    FakeAccount, FakeTx, FakeTxGenerator, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE, funded_record,
};
use ledger_core::output::{MAX_DEFINITION_BYTES, MAX_RECIPIENTS};
use ledger_core::{
    AccountRecord, Address, Amount, AuthorizationError, BLOCK_GAS_LIMIT, DecodeError, Definition,
    Digest, Encode, MAX_TRANSACTION_BYTES, Nonce, SignatureScheme, SigningKey, StateRoot,
    Transaction, Transfer, Transfers, TxBody, required_balance,
};
use mocks::{
    BindingMock, mock_allowed_programs, with_authorization_of, with_malformed_signature,
    with_tampered_signature,
};

type TestAggregator = Aggregator<BindingMock>;

#[test]
fn test_valid_transactions_are_pooled_in_arrival_order() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fakes: Vec<FakeTx> = (0..10)
        .map(|_| funded(&mut chain, &mut generator))
        .collect();
    for fake in &fakes {
        assert_eq!(
            aggregator.submit(fake.transaction.clone(), &chain),
            Ok(Admission::Pooled {
                tx_hash: fake.transaction.body.tx_hash()
            })
        );
    }
    let pooled: Vec<_> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.tx_hash)
        .collect();
    let submitted: Vec<_> = fakes
        .iter()
        .map(|fake| fake.transaction.body.tx_hash())
        .collect();
    assert_eq!(pooled, submitted);
    assert_eq!(aggregator.num_authorizations_verified(), 10);
}

#[test]
fn test_encoded_transactions_are_admitted() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    assert_eq!(
        aggregator.submit_bytes(&fake.transaction.encode(), &chain),
        Ok(Admission::Pooled {
            tx_hash: fake.transaction.body.tx_hash()
        })
    );
}

#[test]
fn test_largest_transaction_is_admitted_from_its_encoding() {
    // SLH-DSA's authorization is the longer one.
    let (mut aggregator, mut chain, _) = setup();
    let mut generator =
        FakeTxGenerator::with_scheme(2027, aggregator.address(), SignatureScheme::SlhDsaSha2_128s);
    let account = generator.account();
    let body = TxBody {
        transfers: Transfers::new(
            (0..MAX_RECIPIENTS)
                .map(|index| Transfer {
                    recipient: Address(Digest([u8::try_from(index).expect("< 16"); 32])),
                    amount: Amount(1),
                })
                .collect(),
        )
        .expect("at the cap"),
        definition: Some(Definition::new(vec![7; MAX_DEFINITION_BYTES]).expect("at the cap")),
        ..generator.body(account.address())
    };
    let transaction = account.sign(body).expect("signs");
    fund_body(&mut chain, &transaction.body);
    let bytes = transaction.encode();
    assert_eq!(bytes.len(), MAX_TRANSACTION_BYTES);
    assert_eq!(
        aggregator.submit_bytes(&bytes, &chain),
        Ok(Admission::Pooled {
            tx_hash: transaction.body.tx_hash()
        })
    );
}

#[test]
fn test_resubmitting_a_pooled_transaction_returns_its_status_without_reverifying() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    aggregator
        .submit(fake.transaction.clone(), &chain)
        .expect("first submission is admitted");
    // Even with a tampered signature: the pool keeps the authorization it verified.
    assert_eq!(
        aggregator.submit(with_tampered_signature(fake.transaction.clone()), &chain),
        Ok(Admission::AlreadyPooled {
            tx_hash: fake.transaction.body.tx_hash()
        })
    );
    assert_eq!(aggregator.pool().len(), 1);
    assert_eq!(aggregator.num_authorizations_verified(), 1);
    let pooled: Vec<&Transaction> = aggregator
        .pool()
        .iter()
        .map(|pooled| &pooled.transaction)
        .collect();
    assert_eq!(pooled, vec![&fake.transaction]);
}

#[test]
fn test_resubmitting_a_pooled_transaction_the_anchor_shows_stale_evicts_it() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    aggregator
        .submit(fake.transaction.clone(), &chain)
        .expect("first submission is admitted");
    let nonce = fake.transaction.body.nonce;
    let mut record = fake.sender_record.clone();
    record.nonce = Nonce(*nonce + 1);
    chain.set_account(fake.transaction.body.sender, record);
    assert_eq!(
        aggregator.submit(fake.transaction, &chain),
        Err(AdmissionError::NonceUsed {
            nonce,
            expected: Nonce(*nonce + 1)
        })
    );
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_oversized_request_is_rejected_before_decoding() {
    let (mut aggregator, chain, _) = setup();
    let error = aggregator
        .submit_bytes(&vec![0; MAX_TRANSACTION_BYTES + 1], &chain)
        .expect_err("too large");
    assert_eq!(
        error,
        AdmissionError::Malformed(MalformedReason::TooLarge {
            len: MAX_TRANSACTION_BYTES + 1
        })
    );
    assert_eq!(error.code(), 1001);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_undecodable_request_is_malformed() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let mut bytes = funded(&mut chain, &mut generator).transaction.encode();
    bytes.push(0);
    assert_eq!(
        aggregator.submit_bytes(&bytes, &chain),
        Err(AdmissionError::Malformed(MalformedReason::Decode(
            DecodeError::TrailingBytes { num_bytes: 1 }
        )))
    );
    assert_eq!(
        aggregator.submit_bytes(&[1, 2, 3], &chain),
        Err(AdmissionError::Malformed(MalformedReason::Decode(
            DecodeError::UnexpectedEnd {
                needed: 32,
                remaining: 3
            }
        )))
    );
}

#[test]
fn test_transaction_for_another_aggregator_is_rejected_first() {
    let (mut aggregator, chain, mut generator) = setup();
    let other = Address(Digest([0x5e; 32]));
    let fake = generator.transaction_for(other).expect("signs");
    // Unfunded and badly signed too: the binding is checked first.
    let error = aggregator
        .submit(with_tampered_signature(fake.transaction), &chain)
        .expect_err("bound elsewhere");
    assert_eq!(error, AdmissionError::WrongAggregator { named: other });
    assert_eq!(error.code(), 1002);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_a_scheme_the_aggregator_does_not_accept_is_rejected_without_verifying() {
    let (mut aggregator, mut chain, _) = setup_accepting(vec![SignatureScheme::MlDsa44], 100);
    let mut generator =
        FakeTxGenerator::with_scheme(2027, aggregator.address(), SignatureScheme::SlhDsaSha2_128s);
    let fake = funded(&mut chain, &mut generator);
    let error = aggregator
        .submit(fake.transaction, &chain)
        .expect_err("ML-DSA-44 only");
    assert_eq!(
        error,
        AdmissionError::UnsupportedScheme {
            scheme: SignatureScheme::SlhDsaSha2_128s
        }
    );
    assert_eq!(error.code(), 1015);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_an_aggregator_that_accepts_slh_dsa_admits_and_verifies_it() {
    let (mut aggregator, mut chain, _) =
        setup_accepting(vec![SignatureScheme::SlhDsaSha2_128s], 100);
    let mut generator =
        FakeTxGenerator::with_scheme(2027, aggregator.address(), SignatureScheme::SlhDsaSha2_128s);
    let fake = funded(&mut chain, &mut generator);
    assert_eq!(
        aggregator.submit_bytes(&fake.transaction.encode(), &chain),
        Ok(Admission::Pooled {
            tx_hash: fake.transaction.body.tx_hash()
        })
    );
    let other = funded(&mut chain, &mut generator);
    assert_eq!(
        aggregator.submit(with_tampered_signature(other.transaction), &chain),
        Err(AdmissionError::InvalidAuthorization(
            AuthorizationError::InvalidSignature
        ))
    );
    let ml_dsa = funded(
        &mut chain,
        &mut FakeTxGenerator::new(1, aggregator.address()),
    );
    assert_eq!(
        aggregator.submit(ml_dsa.transaction, &chain),
        Err(AdmissionError::UnsupportedScheme {
            scheme: SignatureScheme::MlDsa44
        })
    );
    assert_eq!(aggregator.num_authorizations_verified(), 2);
}

#[test]
fn test_aggregator_fee_below_the_price_is_rejected_without_verifying() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = signed_with(&mut chain, &mut generator, |body| {
        body.fee_agg = Amount(*MIN_FAKE_FEE_AGG - 1);
    });
    let error = aggregator
        .submit(fake.transaction, &chain)
        .expect_err("fee too low");
    assert_eq!(
        error,
        AdmissionError::FeeAggTooLow {
            offered: Amount(*MIN_FAKE_FEE_AGG - 1),
            price: MIN_FAKE_FEE_AGG
        }
    );
    assert_eq!(error.code(), 1006);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_aggregator_fee_at_the_price_is_admitted() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = signed_with(&mut chain, &mut generator, |body| {
        body.fee_agg = MIN_FAKE_FEE_AGG;
    });
    assert_eq!(
        aggregator.submit(fake.transaction.clone(), &chain),
        Ok(Admission::Pooled {
            tx_hash: fake.transaction.body.tx_hash()
        })
    );
}

#[test]
fn test_price_below_the_expected_base_price_is_rejected_and_at_it_admitted() {
    let (mut aggregator, mut chain, mut generator) = setup();
    chain.set_expected_base_price(Amount(5));
    let below = signed_with(&mut chain, &mut generator, |body| body.price = Amount(4));
    let error = aggregator
        .submit(below.transaction, &chain)
        .expect_err("price too low");
    assert_eq!(
        error,
        AdmissionError::PriceBelowBasePrice {
            offered: Amount(4),
            expected: Amount(5)
        }
    );
    assert_eq!(error.code(), 1007);
    let at = signed_with(&mut chain, &mut generator, |body| body.price = Amount(5));
    assert_eq!(
        aggregator.submit(at.transaction.clone(), &chain),
        Ok(Admission::Pooled {
            tx_hash: at.transaction.body.tx_hash()
        })
    );
    assert_eq!(aggregator.num_authorizations_verified(), 1);
}

#[test]
fn test_sender_with_a_written_definition_is_unsupported() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    let mut record = fake.sender_record.clone();
    record.definition = Some(Definition::new(vec![1, 2, 3]).expect("three bytes"));
    chain.set_account(fake.transaction.body.sender, record);
    let error = aggregator
        .submit(fake.transaction, &chain)
        .expect_err("written definition");
    assert_eq!(error, AdmissionError::UnsupportedDefinition);
    assert_eq!(error.code(), 1008);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_a_rotation_by_an_account_under_the_default_definition_is_admitted() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = signed_with(&mut chain, &mut generator, |body| {
        body.definition = Some(Definition::new(vec![0xde; 64]).expect("64 bytes"));
    });
    assert_eq!(
        aggregator.submit(fake.transaction.clone(), &chain),
        Ok(Admission::Pooled {
            tx_hash: fake.transaction.body.tx_hash()
        })
    );
}

#[test]
fn test_used_nonce_is_rejected_without_verifying() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    let nonce = fake.transaction.body.nonce;
    let mut record = fake.sender_record.clone();
    record.nonce = Nonce(*nonce + 1);
    chain.set_account(fake.transaction.body.sender, record);
    let error = aggregator
        .submit(fake.transaction, &chain)
        .expect_err("nonce used");
    assert_eq!(
        error,
        AdmissionError::NonceUsed {
            nonce,
            expected: Nonce(*nonce + 1)
        }
    );
    assert_eq!(error.code(), 1010);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_nonce_ahead_of_the_anchor_is_rejected_without_verifying() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = signed_with(&mut chain, &mut generator, |body| body.nonce = Nonce(3));
    let mut record = fake.sender_record.clone();
    record.nonce = Nonce(2);
    chain.set_account(fake.transaction.body.sender, record);
    let error = aggregator
        .submit(fake.transaction, &chain)
        .expect_err("nonce ahead");
    assert_eq!(
        error,
        AdmissionError::NonceAhead {
            nonce: Nonce(3),
            expected: Nonce(2)
        }
    );
    assert_eq!(error.code(), 1011);
    assert_eq!(aggregator.num_authorizations_verified(), 0);
}

#[test]
fn test_balance_one_short_is_rejected_and_exactly_the_required_balance_is_admitted() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    let sender = fake.transaction.body.sender;
    let required = fake.sender_record.balance;
    let mut short = fake.sender_record.clone();
    short.balance = Amount(*required - 1);
    chain.set_account(sender, short);
    let error = aggregator
        .submit(fake.transaction.clone(), &chain)
        .expect_err("one short");
    assert_eq!(
        error,
        AdmissionError::InsufficientBalance {
            balance: Amount(*required - 1),
            required: Some(required)
        }
    );
    assert_eq!(error.code(), 1012);
    assert_eq!(aggregator.num_authorizations_verified(), 0);

    chain.set_account(sender, fake.sender_record.clone());
    assert_eq!(
        aggregator.submit(fake.transaction.clone(), &chain),
        Ok(Admission::Pooled {
            tx_hash: fake.transaction.body.tx_hash()
        })
    );
}

#[test]
fn test_a_sender_without_a_record_has_no_balance() {
    let (mut aggregator, chain, mut generator) = setup();
    let account = generator.account();
    let body = TxBody {
        nonce: Nonce(0),
        ..generator.body(account.address())
    };
    let required = required_balance(&body);
    let error = aggregator
        .submit(account.sign(body).expect("signs"), &chain)
        .expect_err("no record");
    assert_eq!(
        error,
        AdmissionError::InsufficientBalance {
            balance: Amount(0),
            required
        }
    );
}

#[test]
fn test_tampered_signature_is_rejected_after_one_verification() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    let error = aggregator
        .submit(with_tampered_signature(fake.transaction), &chain)
        .expect_err("tampered");
    assert_eq!(
        error,
        AdmissionError::InvalidAuthorization(AuthorizationError::InvalidSignature)
    );
    assert_eq!(error.code(), 1013);
    assert_eq!(aggregator.num_authorizations_verified(), 1);
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_malformed_signature_is_rejected() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    assert_eq!(
        aggregator.submit(with_malformed_signature(fake.transaction), &chain),
        Err(AdmissionError::InvalidAuthorization(
            AuthorizationError::MalformedSignature
        ))
    );
    assert!(aggregator.pool().is_empty());
}

#[test]
fn test_authorization_by_another_account_is_a_key_mismatch() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let fake = funded(&mut chain, &mut generator);
    let other = funded(&mut chain, &mut generator);
    assert_eq!(
        aggregator.submit(
            with_authorization_of(fake.transaction, &other.transaction),
            &chain
        ),
        Err(AdmissionError::InvalidAuthorization(
            AuthorizationError::KeyMismatch {
                key_address: other.transaction.body.sender
            }
        ))
    );
}

#[test]
fn test_full_pool_rejects_a_new_sender_before_verifying() {
    let (mut aggregator, mut chain, mut generator) = setup_with_capacity(2);
    for _ in 0..2 {
        let fake = funded(&mut chain, &mut generator);
        aggregator.submit(fake.transaction, &chain).expect("room");
    }
    let fake = funded(&mut chain, &mut generator);
    let error = aggregator
        .submit(with_tampered_signature(fake.transaction), &chain)
        .expect_err("full");
    assert_eq!(error, AdmissionError::PoolFull { capacity: 2 });
    assert_eq!(error.code(), 1014);
    assert_eq!(aggregator.num_authorizations_verified(), 2);
}

#[test]
fn test_full_pool_still_accepts_a_replacement_and_a_resubmission() {
    let (mut aggregator, mut chain, mut generator) = setup_with_capacity(1);
    let account = generator.account();
    let first = sign_funded(&mut chain, &account, generator.body(account.address()));
    aggregator.submit(first.clone(), &chain).expect("room");
    assert_eq!(
        aggregator.submit(first.clone(), &chain),
        Ok(Admission::AlreadyPooled {
            tx_hash: first.body.tx_hash()
        })
    );
    let replacement = sign_funded(
        &mut chain,
        &account,
        TxBody {
            fee_agg: Amount(*first.body.fee_agg + 1),
            ..first.body.clone()
        },
    );
    assert_eq!(
        aggregator.submit(replacement.clone(), &chain),
        Ok(Admission::Replaced {
            tx_hash: replacement.body.tx_hash(),
            replaced: first.body.tx_hash()
        })
    );
}

#[test]
fn test_a_second_transaction_with_the_same_nonce_replaces_the_pooled_one_at_the_back() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let account = generator.account();
    let first = sign_funded(&mut chain, &account, generator.body(account.address()));
    aggregator.submit(first.clone(), &chain).expect("valid");
    let later = funded(&mut chain, &mut generator);
    aggregator
        .submit(later.transaction.clone(), &chain)
        .expect("valid");
    let replacement = sign_funded(
        &mut chain,
        &account,
        TxBody {
            transfers: Transfers::new(Vec::new()).expect("empty"),
            ..first.body.clone()
        },
    );
    assert_ne!(replacement.body.tx_hash(), first.body.tx_hash());
    assert_eq!(
        aggregator.submit(replacement.clone(), &chain),
        Ok(Admission::Replaced {
            tx_hash: replacement.body.tx_hash(),
            replaced: first.body.tx_hash()
        })
    );
    let pooled: Vec<_> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.tx_hash)
        .collect();
    assert_eq!(
        pooled,
        vec![later.transaction.body.tx_hash(), replacement.body.tx_hash()]
    );
}

#[test]
fn test_a_replacement_with_a_bad_signature_leaves_the_pooled_transaction() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let account = generator.account();
    let first = sign_funded(&mut chain, &account, generator.body(account.address()));
    aggregator.submit(first.clone(), &chain).expect("valid");
    let replacement = sign_funded(
        &mut chain,
        &account,
        TxBody {
            fee_agg: Amount(*first.body.fee_agg + 1),
            ..first.body.clone()
        },
    );
    assert_eq!(
        aggregator.submit(with_tampered_signature(replacement), &chain),
        Err(AdmissionError::InvalidAuthorization(
            AuthorizationError::InvalidSignature
        ))
    );
    let pooled: Vec<_> = aggregator
        .pool()
        .iter()
        .map(|pooled| pooled.tx_hash)
        .collect();
    assert_eq!(pooled, vec![first.body.tx_hash()]);
}

#[test]
fn test_a_sender_with_a_batched_transaction_waits_until_it_executes() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let account = generator.account();
    let first = sign_funded(&mut chain, &account, generator.body(account.address()));
    aggregator.submit(first.clone(), &chain).expect("valid");
    let batch = aggregator
        .close_batch(&chain)
        .expect("closes")
        .expect("one ready");

    // The batched transaction itself reports its batch.
    assert_eq!(
        aggregator.submit(first.clone(), &chain),
        Ok(Admission::AlreadyBatched {
            tx_hash: first.body.tx_hash(),
            batch_seq: batch.batch_seq
        })
    );
    // Another with the same nonce is refused while the batch is in flight, before verifying.
    let same_nonce = sign_funded(
        &mut chain,
        &account,
        TxBody {
            fee_agg: Amount(*first.body.fee_agg + 1),
            ..first.body.clone()
        },
    );
    let error = aggregator
        .submit(same_nonce, &chain)
        .expect_err("in flight");
    assert_eq!(
        error,
        AdmissionError::AccountInFlight {
            batch_seq: batch.batch_seq
        }
    );
    assert_eq!(error.code(), 1009);
    assert_eq!(aggregator.num_authorizations_verified(), 1);

    // So is the next nonce: the in-flight check comes before the nonce check.
    let next = account
        .sign(TxBody {
            nonce: Nonce(*first.body.nonce + 1),
            ..first.body.clone()
        })
        .expect("signs");
    assert_eq!(
        aggregator.submit(next.clone(), &chain),
        Err(AdmissionError::AccountInFlight {
            batch_seq: batch.batch_seq
        })
    );

    // Once the anchor shows it executed, the next nonce is admitted and the old one is used.
    fund_body(&mut chain, &next.body);
    chain.set_anchor(StateRoot(Digest([0x98; 32])));
    assert_eq!(
        aggregator.submit(next.clone(), &chain),
        Ok(Admission::Pooled {
            tx_hash: next.body.tx_hash()
        })
    );
    assert_eq!(aggregator.in_flight_batch(&account.address()), None);
    assert_eq!(
        aggregator.submit(first.clone(), &chain),
        Err(AdmissionError::NonceUsed {
            nonce: first.body.nonce,
            expected: next.body.nonce
        })
    );
}

#[test]
fn test_dropping_a_batch_lets_its_senders_submit_again() {
    let (mut aggregator, mut chain, mut generator) = setup();
    let account = generator.account();
    let first = sign_funded(&mut chain, &account, generator.body(account.address()));
    aggregator.submit(first.clone(), &chain).expect("valid");
    let batch = aggregator
        .close_batch(&chain)
        .expect("closes")
        .expect("one ready");
    assert_eq!(aggregator.drop_batch(BatchSeq(batch.batch_seq.0 + 1)), 0);
    assert_eq!(aggregator.drop_batch(batch.batch_seq), 1);
    let replacement = sign_funded(
        &mut chain,
        &account,
        TxBody {
            fee_agg: Amount(*first.body.fee_agg + 1),
            ..first.body.clone()
        },
    );
    assert_eq!(
        aggregator.submit(replacement.clone(), &chain),
        Ok(Admission::Pooled {
            tx_hash: replacement.body.tx_hash()
        })
    );
}

#[test]
fn test_checks_run_in_the_documented_order() {
    let (mut aggregator, mut chain, mut generator) = setup_with_capacity(1);
    let filler = funded(&mut chain, &mut generator);
    aggregator.submit(filler.transaction, &chain).expect("room");
    chain.set_expected_base_price(Amount(2));
    let account = generator.account();
    // Every defect at once; each step fixes the one reported and finds the next.
    let mut body = TxBody {
        fee_agg: Amount(0),
        price: Amount(1),
        nonce: Nonce(1),
        ..generator.body(account.address())
    };
    let mut record = AccountRecord {
        balance: Amount(0),
        nonce: Nonce(0),
        definition: Some(Definition::new(vec![1]).expect("one byte")),
    };
    let mut expected_errors = Vec::new();
    for step in 0..6 {
        chain.set_account(account.address(), record.clone());
        let transaction = with_tampered_signature(account.sign(body.clone()).expect("signs"));
        let error = aggregator
            .submit(transaction, &chain)
            .expect_err("still a defect left");
        expected_errors.push(error.code());
        match step {
            0 => body.fee_agg = MIN_FAKE_FEE_AGG,
            1 => body.price = Amount(2),
            2 => record.definition = None,
            3 => record.nonce = Nonce(1),
            4 => record = funded_record(&body).expect("small amounts"),
            _ => {}
        }
    }
    assert_eq!(expected_errors, vec![1006, 1007, 1008, 1011, 1012, 1014]);
    assert_eq!(aggregator.num_authorizations_verified(), 1);
}

fn setup() -> (TestAggregator, StateSnapshot, FakeTxGenerator) {
    setup_with_capacity(100)
}

fn setup_with_capacity(max_pool_txs: usize) -> (TestAggregator, StateSnapshot, FakeTxGenerator) {
    setup_accepting(SignatureScheme::ALL.to_vec(), max_pool_txs)
}

/// An aggregator accepting `accepted_schemes`, an empty chain, and an ML-DSA-44 generator.
fn setup_accepting(
    accepted_schemes: Vec<SignatureScheme>,
    max_pool_txs: usize,
) -> (TestAggregator, StateSnapshot, FakeTxGenerator) {
    let signing_key = SigningKey::ml_dsa_44(&[0x0a; 32]);
    let generator = FakeTxGenerator::new(2026, signing_key.address());
    let aggregator = Aggregator::new(
        AggregatorConfig {
            accepted_schemes,
            price_per_tx: MIN_FAKE_FEE_AGG,
            allowed_programs: mock_allowed_programs(),
            max_pool_txs,
            max_batch_txs: 4,
            max_batch_output_bytes: MIN_BATCH_OUTPUT_BYTES,
            max_batch_gas: BLOCK_GAS_LIMIT,
        },
        BindingMock,
        signing_key,
    );
    let chain = StateSnapshot::new(StateRoot(Digest([0x99; 32])), MIN_FAKE_PRICE);
    (aggregator, chain, generator)
}

/// A fresh transaction whose sender `chain` funds exactly.
fn funded(chain: &mut StateSnapshot, generator: &mut FakeTxGenerator) -> FakeTx {
    let fake = generator.transaction().expect("signs");
    chain.set_account(fake.transaction.body.sender, fake.sender_record.clone());
    fake
}

/// A fresh account's random body, changed by `change`, signed, and funded exactly in `chain`.
fn signed_with(
    chain: &mut StateSnapshot,
    generator: &mut FakeTxGenerator,
    change: impl FnOnce(&mut TxBody),
) -> FakeTx {
    let account = generator.account();
    let mut body = generator.body(account.address());
    change(&mut body);
    let transaction = sign_funded(chain, &account, body);
    let sender_record = chain.account(&transaction.body.sender);
    FakeTx {
        transaction,
        sender_record,
    }
}

/// `body` signed by `account`, whose record `chain` sets to fund it exactly.
fn sign_funded(chain: &mut StateSnapshot, account: &FakeAccount, body: TxBody) -> Transaction {
    fund_body(chain, &body);
    account.sign(body).expect("signs")
}

fn fund_body(chain: &mut StateSnapshot, body: &TxBody) {
    chain.set_account(body.sender, funded_record(body).expect("small amounts"));
}
