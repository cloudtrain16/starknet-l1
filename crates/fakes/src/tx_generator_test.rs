use std::collections::{BTreeSet, HashSet};

use ledger_core::{Address, Amount, Digest, Nonce, SignatureScheme, required_balance};

use crate::{FakeTxGenerator, MAX_FAKE_PRICE, MIN_FAKE_FEE_AGG, MIN_FAKE_PRICE, funded_record};

#[test]
fn test_generated_transactions_are_authorized_bound_and_funded_exactly() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    for _ in 0..20 {
        let fake = generator.transaction().expect("signs");
        let body = &fake.transaction.body;
        assert_eq!(body.aggregator, aggregator());
        assert_eq!(
            fake.transaction.authorization.public_key().address(),
            body.sender
        );
        assert_eq!(
            fake.transaction
                .authorization
                .verify_tx(&body.sender, &body.tx_hash()),
            Ok(())
        );
        assert_eq!(fake.sender_record.nonce, body.nonce);
        assert_eq!(Some(fake.sender_record.balance), required_balance(body));
        assert_eq!(fake.sender_record.definition, None);
    }
}

#[test]
fn test_accounts_sign_with_the_generators_scheme() {
    for scheme in SignatureScheme::ALL {
        let mut generator = FakeTxGenerator::with_scheme(8, aggregator(), scheme);
        assert_eq!(generator.scheme(), scheme);
        let fake = generator.transaction().expect("signs");
        assert_eq!(fake.transaction.authorization.scheme(), scheme);
        assert_eq!(
            fake.transaction.authorization.verify_tx(
                &fake.transaction.body.sender,
                &fake.transaction.body.tx_hash()
            ),
            Ok(())
        );
    }
    assert_eq!(
        FakeTxGenerator::new(8, aggregator()).scheme(),
        SignatureScheme::MlDsa44
    );
}

#[test]
fn test_generated_bodies_stay_within_the_documented_ranges() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    for _ in 0..200 {
        let body = generator.body(Address(Digest([1; 32])));
        assert!(*body.nonce <= 3, "nonce {}", body.nonce);
        assert!(
            (*MIN_FAKE_FEE_AGG..=999).contains(&*body.fee_agg),
            "fee {}",
            body.fee_agg
        );
        assert!(
            (MIN_FAKE_PRICE..=MAX_FAKE_PRICE).contains(&body.price),
            "price {}",
            body.price
        );
        assert!(
            body.transfers.len() <= 3,
            "{} transfers",
            body.transfers.len()
        );
        for transfer in body.transfers.as_slice() {
            assert!((1..=10_000).contains(&*transfer.amount), "{transfer:?}");
        }
        if let Some(definition) = &body.definition {
            assert!((16..=128).contains(&definition.len()), "{definition:?}");
        }
    }
}

#[test]
fn test_generator_produces_every_shape_it_documents() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    let mut nonces = BTreeSet::new();
    let mut transfer_counts = BTreeSet::new();
    let mut prices = BTreeSet::new();
    let (mut num_with_definition, mut num_without_definition) = (0, 0);
    for _ in 0..200 {
        let body = generator.body(Address(Digest([1; 32])));
        nonces.insert(*body.nonce);
        transfer_counts.insert(body.transfers.len());
        prices.insert(*body.price);
        match body.definition {
            Some(_) => num_with_definition += 1,
            None => num_without_definition += 1,
        }
    }
    assert_eq!(nonces, BTreeSet::from([0, 1, 2, 3]));
    assert_eq!(transfer_counts, BTreeSet::from([0, 1, 2, 3]));
    assert_eq!(prices, (1..=10).collect());
    assert!(num_with_definition > 0 && num_without_definition > num_with_definition);
}

#[test]
fn test_every_transaction_comes_from_a_fresh_account() {
    let mut generator = FakeTxGenerator::new(8, aggregator());
    let senders: HashSet<Address> = (0..20)
        .map(|_| {
            generator
                .transaction()
                .expect("signs")
                .transaction
                .body
                .sender
        })
        .collect();
    assert_eq!(senders.len(), 20);
}

#[test]
fn test_same_seed_reproduces_and_another_seed_differs() {
    let first: Vec<_> = (0..3)
        .map({
            let mut generator = FakeTxGenerator::new(8, aggregator());
            move |_| generator.transaction().expect("signs")
        })
        .collect();
    let again: Vec<_> = (0..3)
        .map({
            let mut generator = FakeTxGenerator::new(8, aggregator());
            move |_| generator.transaction().expect("signs")
        })
        .collect();
    let other = FakeTxGenerator::new(9, aggregator())
        .transaction()
        .expect("signs");
    assert_eq!(first, again);
    assert_ne!(
        first[0].transaction.body.sender,
        other.transaction.body.sender
    );
}

#[test]
fn test_transaction_for_binds_to_the_given_aggregator() {
    let other = Address(Digest([0x5e; 32]));
    let mut generator = FakeTxGenerator::new(8, aggregator());
    let fake = generator.transaction_for(other).expect("signs");
    assert_eq!(fake.transaction.body.aggregator, other);
    assert_eq!(generator.aggregator(), aggregator());
}

#[test]
fn test_funded_record_is_none_when_the_required_balance_overflows() {
    let mut body = FakeTxGenerator::new(8, aggregator()).body(Address(Digest([1; 32])));
    body.nonce = Nonce(5);
    let record = funded_record(&body).expect("small amounts");
    assert_eq!(record.nonce, Nonce(5));
    body.fee_agg = Amount(u128::MAX);
    assert_eq!(funded_record(&body), None);
}

fn aggregator() -> Address {
    Address(Digest([0xa9; 32]))
}
