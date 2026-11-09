//! Canonical encoding and hashing of transaction bodies and batch outputs.
//!
//! The spec of record is this crate's documented encoding (see the `encoding` module) and the
//! hash definitions on `tx_hash` and `batch_hash`. No external spec or reference vectors exist
//! yet, so the expected bytes and preimages below are written out by hand from that
//! documentation, not produced by the code under test, and the domain tags are spelled out.

use crate::output::{
    BATCH_OUTPUT_HEADER_BYTES, MAX_BATCH_ENTRY_BYTES, MAX_BATCH_TXS, MAX_DEFINITION_BYTES,
    MAX_RECIPIENTS, MAX_TX_BODY_BYTES, MIN_TX_BODY_BYTES,
};
use crate::{
    Address, Amount, BatchOutput, BatchOutputError, DecodeError, Definition, DefinitionError,
    Digest, DomainTag, Encode, LedgerHash, LedgerHasher, Nonce, StateRoot, Transfer, Transfers,
    TxBody, decode_exact,
};
use proptest::prelude::*;

#[test]
fn test_tx_body_encoding_matches_the_spec_layout() {
    assert_eq!(sample_body().encode(), sample_body_expected_bytes());
}

#[test]
fn test_tx_body_without_a_definition_ends_with_a_zero_length() {
    let body = TxBody {
        definition: None,
        ..sample_body()
    };
    let mut expected = sample_body_expected_bytes();
    expected.truncate(expected.len() - 7); // The definition's length and three bytes.
    expected.extend(0u32.to_le_bytes());
    assert_eq!(body.encode(), expected);
    assert_eq!(decode_exact::<TxBody>(&expected), Ok(body));
}

#[test]
fn test_tx_hash_is_the_tagged_hash_of_the_encoding() {
    // The tag is spelled out, not taken from the constant under test.
    let expected = LedgerHasher::hash(DomainTag::new("SNPQ/TX/v0"), &sample_body_expected_bytes());
    assert_eq!(sample_body().tx_hash().0, expected);
}

#[test]
fn test_batch_encoding_names_the_aggregator_once_and_omits_it_from_each_body() {
    let batch = sample_batch();
    let mut expected = Vec::new();
    expected.extend([0x22; 32]); // Aggregator.
    expected.extend([0x99; 32]); // Anchor.
    expected.extend(2u32.to_le_bytes()); // Number of transactions.
    for body in batch.txs() {
        let body_bytes = body.encode();
        expected.extend(&body_bytes[..40]); // Sender and nonce.
        expected.extend(&body_bytes[72..]); // Everything after the aggregator.
    }
    assert_eq!(batch.encode(), expected);
    // The second body has no definition, so it is three bytes shorter than the first.
    let first_entry_len = sample_body_expected_bytes().len() - 32;
    assert_eq!(
        expected.len(),
        BATCH_OUTPUT_HEADER_BYTES + first_entry_len + (first_entry_len - 3)
    );
}

#[test]
fn test_batch_hash_is_the_tagged_hash_of_the_flat_encoding() {
    let batch = sample_batch();
    assert_eq!(
        batch.batch_hash().0,
        LedgerHasher::hash(DomainTag::new("SNPQ/BATCH/v0"), &batch.encode())
    );
}

#[test]
fn test_batch_tx_hashes_hash_each_full_body_with_the_aggregator() {
    let batch = sample_batch();
    let expected: Vec<Digest> = batch
        .txs()
        .iter()
        .map(|body| LedgerHasher::hash(DomainTag::new("SNPQ/TX/v0"), &body.encode()))
        .collect();
    let tx_hashes: Vec<Digest> = batch.tx_hashes().into_iter().map(|hash| hash.0).collect();
    assert_eq!(tx_hashes, expected);
}

#[test]
fn test_decoded_batch_puts_the_aggregator_back_into_every_body() {
    let batch = sample_batch();
    let decoded = decode_exact::<BatchOutput>(&batch.encode()).expect("canonical");
    assert_eq!(decoded.aggregator(), &Address(digest(0x22)));
    assert_eq!(decoded.anchor(), &StateRoot(digest(0x99)));
    assert_eq!(decoded.txs(), batch.txs());
    assert_eq!(decoded.txs()[1].aggregator, Address(digest(0x22)));
}

#[test]
fn test_empty_batch_is_rejected() {
    assert_eq!(
        BatchOutput::new(Address(digest(1)), StateRoot(digest(2)), Vec::new()),
        Err(BatchOutputError::Empty)
    );
    let mut bytes = Vec::new();
    bytes.extend([1; 32]);
    bytes.extend([2; 32]);
    bytes.extend(0u32.to_le_bytes());
    assert_eq!(
        decode_exact::<BatchOutput>(&bytes),
        Err(DecodeError::Empty {
            type_name: "BatchOutput.txs"
        })
    );
}

#[test]
fn test_oversized_batch_is_rejected() {
    let bodies = vec![minimal_body(); MAX_BATCH_TXS + 1];
    assert_eq!(
        BatchOutput::new(Address(digest(0x22)), StateRoot(digest(2)), bodies),
        Err(BatchOutputError::OverCap {
            num_txs: MAX_BATCH_TXS + 1
        })
    );
}

#[test]
fn test_batch_with_too_many_transactions_is_rejected_before_reading_them() {
    let mut bytes = Vec::new();
    bytes.extend([1; 32]);
    bytes.extend([2; 32]);
    bytes.extend(4_097u32.to_le_bytes());
    assert_eq!(
        decode_exact::<BatchOutput>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "BatchOutput.txs",
            len: 4_097,
            cap: MAX_BATCH_TXS
        })
    );
}

#[test]
fn test_batch_at_the_transaction_cap_round_trips() {
    let batch = BatchOutput::new(
        Address(digest(0x22)),
        StateRoot(digest(2)),
        vec![minimal_body(); MAX_BATCH_TXS],
    )
    .expect("at the cap");
    assert_eq!(decode_exact::<BatchOutput>(&batch.encode()), Ok(batch));
}

#[test]
fn test_body_bound_to_another_aggregator_is_rejected() {
    let foreign = TxBody {
        aggregator: Address(digest(0x5e)),
        ..sample_body()
    };
    let error = BatchOutput::new(
        Address(digest(0x22)),
        StateRoot(digest(2)),
        vec![sample_body(), foreign],
    )
    .expect_err("the second body names another aggregator");
    assert_eq!(
        error,
        BatchOutputError::ForeignAggregator {
            index: 1,
            named: Address(digest(0x5e))
        }
    );
    assert_eq!(
        error.to_string(),
        format!(
            "transaction 1 is bound to aggregator {}, not the batch's",
            digest(0x5e)
        )
    );
}

#[test]
fn test_too_many_transfers_are_rejected_before_reading_them() {
    let mut bytes = sample_body_expected_bytes();
    // The transfer count sits after the sender, nonce, aggregator and two amounts.
    bytes[104..108].copy_from_slice(&17u32.to_le_bytes());
    assert_eq!(
        decode_exact::<TxBody>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "TxBody.transfers",
            len: 17,
            cap: MAX_RECIPIENTS
        })
    );
}

#[test]
fn test_overlong_definition_is_rejected_before_reading_it() {
    let mut bytes = sample_body_expected_bytes();
    let length_at = bytes.len() - 7;
    bytes[length_at..length_at + 4].copy_from_slice(&16_385u32.to_le_bytes());
    assert_eq!(
        decode_exact::<TxBody>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "TxBody.definition",
            len: 16_385,
            cap: MAX_DEFINITION_BYTES
        })
    );
}

#[test]
fn test_trailing_bytes_are_rejected() {
    let mut bytes = sample_body().encode();
    bytes.push(0);
    assert_eq!(
        decode_exact::<TxBody>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
    let mut bytes = sample_batch().encode();
    bytes.extend([0, 0]);
    assert_eq!(
        decode_exact::<BatchOutput>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 2 })
    );
}

#[test]
fn test_definition_must_have_one_to_the_cap_bytes() {
    assert_eq!(Definition::new(Vec::new()), Err(DefinitionError::Empty));
    assert_eq!(
        Definition::new(vec![0; MAX_DEFINITION_BYTES + 1]),
        Err(DefinitionError::OverCap {
            len: MAX_DEFINITION_BYTES + 1
        })
    );
    let at_cap = Definition::new(vec![7; MAX_DEFINITION_BYTES]).expect("at the cap");
    assert_eq!(at_cap.len(), MAX_DEFINITION_BYTES);
    assert!(!at_cap.is_empty());
    assert_eq!(
        DefinitionError::Empty.to_string(),
        "a definition cannot be empty"
    );
    assert_eq!(
        DefinitionError::OverCap { len: 16_385 }.to_string(),
        "a definition of 16385 bytes is above the cap 16384"
    );
}

#[test]
fn test_body_with_every_field_at_its_cap_is_the_longest_and_round_trips() {
    let body = maximal_body();
    let bytes = body.encode();
    assert_eq!(bytes.len(), MAX_TX_BODY_BYTES);
    assert_eq!(body.encoded_len(), MAX_TX_BODY_BYTES);
    assert_eq!(body.encoded_len_in_batch(), MAX_BATCH_ENTRY_BYTES);
    assert_eq!(decode_exact::<TxBody>(&bytes), Ok(body));
}

#[test]
fn test_body_sizes_are_written_out() {
    // 32 + 8 + 32 + 16 + 16 + 4 + 4, then 16 transfers of 48 bytes and a 16,384-byte definition.
    assert_eq!(MIN_TX_BODY_BYTES, 112);
    assert_eq!(MAX_TX_BODY_BYTES, 112 + 768 + 16_384);
    assert_eq!(MAX_BATCH_ENTRY_BYTES, MAX_TX_BODY_BYTES - 32);
    assert_eq!(minimal_body().encode().len(), MIN_TX_BODY_BYTES);
}

#[test]
fn test_total_transferred_sums_the_amounts_and_reports_overflow() {
    assert_eq!(sample_body().total_transferred(), Some(Amount(1_002)));
    assert_eq!(minimal_body().total_transferred(), Some(Amount(0)));
    let overflowing = TxBody {
        transfers: transfers(vec![(digest(1), Amount(u128::MAX)), (digest(2), Amount(1))]),
        ..sample_body()
    };
    assert_eq!(overflowing.total_transferred(), None);
}

#[test]
fn test_amount_and_nonce_display_their_values() {
    assert_eq!(Amount(1_234).to_string(), "1234");
    assert_eq!(Nonce(42).to_string(), "42");
}

#[test]
fn test_newtypes_deref_to_their_inner_value() {
    assert_eq!(*Amount(9), 9);
    assert_eq!(*Nonce(3), 3);
    assert_eq!(*Address(digest(4)), digest(4));
}

proptest! {
    #[test]
    fn test_tx_body_round_trips(body in arb_body()) {
        prop_assert_eq!(decode_exact::<TxBody>(&body.encode()), Ok(body));
    }

    #[test]
    fn test_batch_output_round_trips(batch in arb_batch()) {
        prop_assert_eq!(decode_exact::<BatchOutput>(&batch.encode()), Ok(batch));
    }

    #[test]
    fn test_encoded_lengths_agree_with_the_encodings(batch in arb_batch()) {
        prop_assert_eq!(batch.encoded_len(), batch.encode().len());
        for body in batch.txs() {
            prop_assert_eq!(body.encoded_len(), body.encode().len());
            prop_assert_eq!(body.encoded_len_in_batch(), body.encode().len() - 32);
        }
    }

    #[test]
    fn test_every_strict_prefix_of_a_body_is_an_unexpected_end(
        body in arb_body(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = body.encode();
        let prefix = &bytes[..cut.index(bytes.len())];
        let is_unexpected_end = matches!(
            decode_exact::<TxBody>(prefix),
            Err(DecodeError::UnexpectedEnd { .. })
        );
        prop_assert!(is_unexpected_end);
    }

    #[test]
    fn test_every_strict_prefix_of_a_batch_is_an_unexpected_end(
        batch in arb_batch(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = batch.encode();
        let prefix = &bytes[..cut.index(bytes.len())];
        let is_unexpected_end = matches!(
            decode_exact::<BatchOutput>(prefix),
            Err(DecodeError::UnexpectedEnd { .. })
        );
        prop_assert!(is_unexpected_end);
    }

    #[test]
    fn test_mutated_tx_body_decodes_only_canonically(
        body in arb_body(),
        position in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        // Overwrite one byte of a valid encoding; whatever still decodes must re-encode exactly.
        let mut bytes = body.encode();
        let index = position.index(bytes.len());
        bytes[index] = byte;
        if let Ok(decoded) = decode_exact::<TxBody>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }

    #[test]
    fn test_mutated_batch_output_decodes_only_canonically(
        batch in arb_batch(),
        position in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = batch.encode();
        let index = position.index(bytes.len());
        bytes[index] = byte;
        if let Ok(decoded) = decode_exact::<BatchOutput>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }
}

fn digest(byte: u8) -> Digest {
    Digest([byte; 32])
}

fn transfers(pairs: Vec<(Digest, Amount)>) -> Transfers {
    Transfers::new(
        pairs
            .into_iter()
            .map(|(recipient, amount)| Transfer {
                recipient: Address(recipient),
                amount,
            })
            .collect(),
    )
    .expect("within the cap")
}

fn sample_body() -> TxBody {
    TxBody {
        sender: Address(digest(0x11)),
        nonce: Nonce(7),
        aggregator: Address(digest(0x22)),
        fee_agg: Amount(5),
        price: Amount(3),
        transfers: transfers(vec![
            (digest(0x33), Amount(1_000)),
            (digest(0x44), Amount(2)),
        ]),
        definition: Some(Definition::new(vec![0xd0, 0xd1, 0xd2]).expect("three bytes")),
    }
}

/// [`sample_body`]'s encoding, written out field by field from the documented layout.
fn sample_body_expected_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend([0x11; 32]); // Sender.
    bytes.extend(7u64.to_le_bytes()); // Nonce.
    bytes.extend([0x22; 32]); // Aggregator.
    bytes.extend(5u128.to_le_bytes()); // Aggregator fee.
    bytes.extend(3u128.to_le_bytes()); // Price.
    bytes.extend(2u32.to_le_bytes()); // Number of transfers.
    bytes.extend([0x33; 32]);
    bytes.extend(1_000u128.to_le_bytes());
    bytes.extend([0x44; 32]);
    bytes.extend(2u128.to_le_bytes());
    bytes.extend(3u32.to_le_bytes()); // Definition length.
    bytes.extend([0xd0, 0xd1, 0xd2]);
    bytes
}

/// Two bodies of different senders, both bound to aggregator `0x22…`, anchored at `0x99…`.
fn sample_batch() -> BatchOutput {
    let second = TxBody {
        sender: Address(digest(0x55)),
        nonce: Nonce(0),
        definition: None,
        ..sample_body()
    };
    BatchOutput::new(
        Address(digest(0x22)),
        StateRoot(digest(0x99)),
        vec![sample_body(), second],
    )
    .expect("two transactions for the batch's aggregator")
}

/// A body with no transfers and no definition, bound to aggregator `0x22…`.
fn minimal_body() -> TxBody {
    TxBody {
        transfers: Transfers::new(Vec::new()).expect("empty"),
        definition: None,
        ..sample_body()
    }
}

/// A body with every capped field at its cap.
fn maximal_body() -> TxBody {
    TxBody {
        transfers: transfers(
            (0..MAX_RECIPIENTS)
                .map(|index| (digest(u8::try_from(index).expect("< 16")), Amount(1)))
                .collect(),
        ),
        definition: Some(Definition::new(vec![0xee; MAX_DEFINITION_BYTES]).expect("at the cap")),
        ..sample_body()
    }
}

fn arb_digest() -> impl Strategy<Value = Digest> {
    any::<[u8; 32]>().prop_map(Digest)
}

fn arb_transfer() -> impl Strategy<Value = Transfer> {
    (arb_digest(), any::<u128>()).prop_map(|(recipient, amount)| Transfer {
        recipient: Address(recipient),
        amount: Amount(amount),
    })
}

fn arb_body() -> impl Strategy<Value = TxBody> {
    (
        (arb_digest(), any::<u64>(), arb_digest()),
        (any::<u128>(), any::<u128>()),
        prop::collection::vec(arb_transfer(), 0..4),
        prop::option::of(prop::collection::vec(any::<u8>(), 1..64)),
    )
        .prop_map(
            |((sender, nonce, aggregator), (fee_agg, price), transfers, definition)| TxBody {
                sender: Address(sender),
                nonce: Nonce(nonce),
                aggregator: Address(aggregator),
                fee_agg: Amount(fee_agg),
                price: Amount(price),
                transfers: Transfers::new(transfers).expect("< 4 transfers"),
                definition: definition.map(|bytes| Definition::new(bytes).expect("1..64 bytes")),
            },
        )
}

fn arb_batch() -> impl Strategy<Value = BatchOutput> {
    (
        arb_digest(),
        arb_digest(),
        prop::collection::vec(arb_body(), 1..4),
    )
        .prop_map(|(aggregator, anchor, bodies)| {
            let aggregator = Address(aggregator);
            let bodies = bodies
                .into_iter()
                .map(|body| TxBody { aggregator, ..body })
                .collect();
            BatchOutput::new(aggregator, StateRoot(anchor), bodies)
                .expect("1..4 transactions bound to the batch's aggregator")
        })
}
