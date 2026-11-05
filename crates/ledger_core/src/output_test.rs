//! Canonical encoding and hashing of transaction and batch outputs.
//!
//! The spec of record is this crate's documented encoding (see the `encoding` module) and the
//! hash definitions on `tx_hash` and `batch_hash`. No external spec or reference vectors exist
//! yet, so the expected bytes and preimages below are written out by hand from that
//! documentation, not produced by the code under test, and the domain tags are spelled out.

use crate::output::{
    BATCH_OUTPUT_HEADER_BYTES, MAX_ACTIONS_PER_PART, MAX_BATCH_TXS, MAX_CELL_VALUE_BYTES,
    MAX_CHANNEL_ENTRY_BYTES, MAX_TX_BODY_BYTES, MAX_TX_OUTPUT_BYTES,
};
use crate::{
    ActionList, Address, Amount, BatchOutput, BatchOutputError, CellId, CellValue, CellValueError,
    ChannelEntry, DecodeError, Digest, DomainTag, Encode, LedgerHash, LedgerHasher, OpenNoteName,
    ServerAction, StateRoot, TxBody, TxHash, TxOutput, decode_exact,
};
use proptest::prelude::*;

#[test]
fn test_tx_output_encoding_matches_the_spec_layout() {
    assert_eq!(sample_output().encode(), sample_output_expected_bytes());
}

#[test]
fn test_tx_output_encoding_is_aggregator_then_body() {
    let output = sample_output();
    let mut expected = output.aggregator.encode();
    expected.extend(output.body.encode());
    assert_eq!(output.encode(), expected);
}

#[test]
fn test_tx_hash_of_an_encoded_output_matches_the_output_hash() {
    let output = sample_output();
    assert_eq!(
        TxHash::of_encoded_output(&output.encode()),
        output.tx_hash()
    );
}

#[test]
fn test_tx_hash_is_the_tagged_hash_of_the_encoding() {
    let output = sample_output();
    // The tag is spelled out, not taken from the constant under test.
    let expected = LedgerHasher::hash(
        DomainTag::new("SNPQ/TX/v0"),
        &sample_output_expected_bytes(),
    );
    assert_eq!(output.tx_hash().0, expected);
}

#[test]
fn test_batch_hash_is_the_tagged_hash_of_the_flat_encoding() {
    let output = sample_output();
    let note_fee = OpenNoteName {
        cell: CellId(digest(0x55)),
        owner_commitment: digest(0x66),
    };
    let batch = BatchOutput::new(output.aggregator, note_fee, vec![output.body.clone()])
        .expect("one transaction");
    let mut expected_preimage = Vec::new();
    expected_preimage.extend([0x11; 32]); // Aggregator.
    expected_preimage.extend([0x55; 32]); // Fee note cell.
    expected_preimage.extend([0x66; 32]); // Fee note owner commitment.
    expected_preimage.extend(1u32.to_le_bytes()); // Number of transactions.
    expected_preimage.extend(&sample_output_expected_bytes()[32..]); // The one body.
    assert_eq!(
        batch.batch_hash().0,
        LedgerHasher::hash(DomainTag::new("SNPQ/BATCH/v0"), &expected_preimage)
    );
}

#[test]
fn test_batch_tx_hashes_match_each_transaction_hash() {
    let first = sample_output();
    let mut second = sample_output();
    second.body.fee_agg = Amount(9);
    let batch = BatchOutput::new(
        first.aggregator,
        zero_note(),
        vec![first.body.clone(), second.body.clone()],
    )
    .expect("two transactions");
    assert_eq!(batch.tx_hashes(), vec![first.tx_hash(), second.tx_hash()]);
}

#[test]
fn test_truncated_encoding_is_rejected() {
    let bytes = sample_output_expected_bytes();
    assert_eq!(
        decode_exact::<TxOutput>(&bytes[..bytes.len() - 1]),
        Err(DecodeError::UnexpectedEnd {
            needed: 2,
            remaining: 1
        })
    );
    assert_eq!(
        decode_exact::<TxOutput>(&[]),
        Err(DecodeError::UnexpectedEnd {
            needed: 32,
            remaining: 0
        })
    );
}

#[test]
fn test_trailing_bytes_are_rejected() {
    let mut bytes = sample_output_expected_bytes();
    bytes.extend([0, 0]);
    assert_eq!(
        decode_exact::<TxOutput>(&bytes),
        Err(DecodeError::TrailingBytes { num_bytes: 2 })
    );
}

#[test]
fn test_unknown_action_tag_is_rejected() {
    let mut bytes = sample_output_expected_bytes();
    // Byte 100 is the first fee action's tag: 32 + 32 + 16 + 16 + 4.
    assert_eq!(bytes[100], 0);
    bytes[100] = 2;
    assert_eq!(
        decode_exact::<TxOutput>(&bytes),
        Err(DecodeError::UnknownTag {
            type_name: "ServerAction",
            tag: 2
        })
    );
}

#[test]
fn test_too_many_actions_are_rejected_before_reading_them() {
    let mut bytes = Vec::new();
    bytes.extend([0x11; 32]);
    bytes.extend([0x22; 32]);
    bytes.extend(0u128.to_le_bytes());
    bytes.extend(0u128.to_le_bytes());
    bytes.extend(
        u32::try_from(MAX_ACTIONS_PER_PART + 1)
            .expect("small")
            .to_le_bytes(),
    );
    assert_eq!(
        decode_exact::<TxOutput>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "TxBody.actions_fee",
            len: 65,
            cap: MAX_ACTIONS_PER_PART
        })
    );
}

#[test]
fn test_overlong_cell_value_is_rejected_before_reading_it() {
    let mut bytes = vec![0]; // WriteOnce tag.
    bytes.extend([0x33; 32]);
    bytes.extend(
        u32::try_from(MAX_CELL_VALUE_BYTES + 1)
            .expect("small")
            .to_le_bytes(),
    );
    assert_eq!(
        decode_exact::<ServerAction>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "CellValue",
            len: 16_385,
            cap: MAX_CELL_VALUE_BYTES
        })
    );
}

#[test]
fn test_empty_write_once_value_is_rejected() {
    let mut bytes = vec![0]; // WriteOnce tag.
    bytes.extend([0x33; 32]);
    bytes.extend(0u32.to_le_bytes());
    assert_eq!(
        decode_exact::<ServerAction>(&bytes),
        Err(DecodeError::Empty {
            type_name: "CellValue"
        })
    );
    assert_eq!(CellValue::new(Vec::new()), Err(CellValueError::Empty));
    assert_eq!(
        CellValue::new(vec![0; MAX_CELL_VALUE_BYTES + 1]),
        Err(CellValueError::OverCap { len: 16_385 })
    );
}

#[test]
fn test_empty_batch_is_rejected() {
    assert_eq!(
        BatchOutput::new(Address(digest(0)), zero_note(), Vec::new()),
        Err(BatchOutputError::Empty)
    );
    let mut bytes = vec![0; 96]; // Aggregator, fee note cell and owner commitment.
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
    let body = sample_output().body;
    assert_eq!(
        BatchOutput::new(
            Address(digest(0)),
            zero_note(),
            vec![body; MAX_BATCH_TXS + 1]
        ),
        Err(BatchOutputError::OverCap { num_txs: 4_097 })
    );
}

#[test]
fn test_batch_encoding_is_the_header_then_the_bodies() {
    let bodies = vec![sample_output().body, sample_output().body];
    let body_bytes: usize = bodies.iter().map(|body| body.encode().len()).sum();
    let batch = BatchOutput::new(Address(digest(0)), zero_note(), bodies).expect("two bodies");
    assert_eq!(BATCH_OUTPUT_HEADER_BYTES, 100);
    assert_eq!(batch.encode().len(), BATCH_OUTPUT_HEADER_BYTES + body_bytes);
}

#[test]
fn test_encoded_len_within_reports_the_length_up_to_the_bound() {
    let bodies = vec![
        sample_output().body,
        sample_output().body,
        sample_output().body,
    ];
    let batch = BatchOutput::new(Address(digest(0)), zero_note(), bodies).expect("three bodies");
    let encoded_len = batch.encode().len();
    assert_eq!(batch.encoded_len_within(usize::MAX), Some(encoded_len));
    assert_eq!(batch.encoded_len_within(encoded_len), Some(encoded_len));
    assert_eq!(batch.encoded_len_within(encoded_len - 1), None);
    assert_eq!(batch.encoded_len_within(BATCH_OUTPUT_HEADER_BYTES), None);
    assert_eq!(batch.encoded_len_within(0), None);
}

#[test]
fn test_batch_with_a_body_over_the_cap_is_rejected() {
    // An output one byte over the cap has a body one byte over the body cap.
    let over_cap_body = output_with_values([16_384, 16_384, 16_384, 16_133]).body;
    assert_eq!(over_cap_body.encode().len(), MAX_TX_BODY_BYTES + 1);
    assert_eq!(
        BatchOutput::new(
            Address(digest(0)),
            zero_note(),
            vec![sample_output().body, over_cap_body]
        ),
        Err(BatchOutputError::BodyTooLong {
            index: 1,
            num_bytes: 65_505
        })
    );
}

#[test]
fn test_batch_with_a_body_at_the_cap_is_built_and_decodes() {
    let at_cap_body = output_with_values([16_384, 16_384, 16_384, 16_132]).body;
    assert_eq!(at_cap_body.encode().len(), MAX_TX_BODY_BYTES);
    let batch = BatchOutput::new(Address(digest(0)), zero_note(), vec![at_cap_body])
        .expect("a body at the cap is allowed");
    assert_eq!(decode_exact::<BatchOutput>(&batch.encode()), Ok(batch));
}

#[test]
fn test_amount_displays_its_base_units() {
    assert_eq!(Amount(0).to_string(), "0");
    assert_eq!(Amount(1_000).to_string(), "1000");
    assert_eq!(
        Amount(u128::MAX).to_string(),
        "340282366920938463463374607431768211455"
    );
}

#[test]
fn test_newtypes_deref_to_their_inner_value() {
    let mut amount = Amount(5);
    *amount += 2;
    assert_eq!(*amount, 7);
    let mut cell = CellId(digest(0x33));
    assert_eq!(cell.as_bytes(), &[0x33; 32]);
    *cell = digest(0x44);
    assert_eq!(cell, CellId(digest(0x44)));
}

#[test]
fn test_constructor_errors_display_their_values_and_caps() {
    assert_eq!(
        CellValueError::Empty.to_string(),
        "a cell value cannot be empty"
    );
    assert_eq!(
        CellValueError::OverCap { len: 16_385 }.to_string(),
        "a cell value of 16385 bytes is above the cap 16384"
    );
    assert_eq!(
        BatchOutputError::Empty.to_string(),
        "a batch needs at least one transaction"
    );
    assert_eq!(
        BatchOutputError::OverCap { num_txs: 4_097 }.to_string(),
        "a batch of 4097 transactions is above the cap 4096"
    );
    assert_eq!(
        BatchOutputError::BodyTooLong {
            index: 1,
            num_bytes: 65_505
        }
        .to_string(),
        "transaction 1 encodes to 65505 bytes, above the body cap 65504"
    );
    let boxed: Box<dyn std::error::Error> = Box::new(CellValueError::Empty);
    assert_eq!(boxed.to_string(), "a cell value cannot be empty");
}

proptest! {
    #[test]
    fn test_tx_output_round_trips(output in arb_output()) {
        prop_assert_eq!(decode_exact::<TxOutput>(&output.encode()), Ok(output));
    }

    #[test]
    fn test_batch_output_round_trips(batch in arb_batch()) {
        prop_assert_eq!(decode_exact::<BatchOutput>(&batch.encode()), Ok(batch));
    }

    #[test]
    fn test_encoded_len_within_agrees_with_the_encoding(
        batch in arb_batch(),
        max_bytes in 0usize..400_000,
    ) {
        let encoded_len = batch.encode().len();
        let expected = (encoded_len <= max_bytes).then_some(encoded_len);
        prop_assert_eq!(batch.encoded_len_within(max_bytes), expected);
    }

    #[test]
    fn test_every_strict_prefix_fails_to_decode(
        output in arb_output(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = output.encode();
        let prefix = &bytes[..cut.index(bytes.len())];
        let is_unexpected_end = matches!(
            decode_exact::<TxOutput>(prefix),
            Err(DecodeError::UnexpectedEnd { .. })
        );
        prop_assert!(is_unexpected_end);
    }

    #[test]
    fn test_every_strict_prefix_of_a_batch_is_an_unexpected_end(
        batch in arb_batch(),
        cut in any::<prop::sample::Index>(),
    ) {
        // Truncated input always leaves less than a body's cap, so it is never misreported as
        // a body over the cap.
        let bytes = batch.encode();
        let prefix = &bytes[..cut.index(bytes.len())];
        let is_unexpected_end = matches!(
            decode_exact::<BatchOutput>(prefix),
            Err(DecodeError::UnexpectedEnd { .. })
        );
        prop_assert!(is_unexpected_end);
    }

    #[test]
    fn test_mutated_tx_output_decodes_only_canonically(
        output in arb_output(),
        position in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        // Overwrite one byte of a valid encoding; whatever still decodes must re-encode exactly.
        let mut bytes = output.encode();
        let index = position.index(bytes.len());
        bytes[index] = byte;
        if let Ok(decoded) = decode_exact::<TxOutput>(&bytes) {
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

#[test]
fn test_tx_output_exactly_at_the_byte_cap_decodes() {
    // 104 fixed bytes, plus 4 actions of 1 + 32 + 4 bytes each, plus 65,284 value bytes.
    let output = output_with_values([16_384, 16_384, 16_384, 16_132]);
    let bytes = output.encode();
    assert_eq!(bytes.len(), MAX_TX_OUTPUT_BYTES);
    assert_eq!(decode_exact::<TxOutput>(&bytes), Ok(output));
}

#[test]
fn test_tx_output_one_byte_over_the_cap_is_rejected() {
    let output = output_with_values([16_384, 16_384, 16_384, 16_133]);
    let bytes = output.encode();
    assert_eq!(bytes.len(), MAX_TX_OUTPUT_BYTES + 1);
    assert_eq!(
        decode_exact::<TxOutput>(&bytes),
        Err(DecodeError::TooLong {
            type_name: "TxBody",
            cap: MAX_TX_BODY_BYTES
        })
    );
}

#[test]
fn test_body_needing_more_than_the_cap_is_too_long_even_when_input_ends_at_the_cap() {
    // The one-byte-over output without its last byte: the body section is exactly the cap, and
    // the last value's length prefix claims one byte more than is left.
    let mut bytes = output_with_values([16_384, 16_384, 16_384, 16_133]).encode();
    bytes.pop();
    assert_eq!(bytes.len(), MAX_TX_OUTPUT_BYTES);
    assert_eq!(
        decode_exact::<TxOutput>(&bytes),
        Err(DecodeError::TooLong {
            type_name: "TxBody",
            cap: MAX_TX_BODY_BYTES
        })
    );
}

#[test]
fn test_body_cut_short_below_the_cap_is_an_unexpected_end() {
    let mut bytes = output_with_values([16_384, 16_384, 16_384, 16_132]).encode();
    bytes.pop();
    assert_eq!(bytes.len(), MAX_TX_OUTPUT_BYTES - 1);
    assert_eq!(
        decode_exact::<TxOutput>(&bytes),
        Err(DecodeError::UnexpectedEnd {
            needed: 16_132,
            remaining: 16_131
        })
    );
}

#[test]
fn test_values_at_their_caps_are_accepted() {
    let max_actions: Vec<ServerAction> = (0..MAX_ACTIONS_PER_PART)
        .map(|index| write_once(u8::try_from(index).expect("< 64"), vec![1]))
        .collect();
    let mut output = sample_output();
    output.body.actions_main = ActionList::new(max_actions).expect("exactly at the cap");
    assert_eq!(decode_exact::<TxOutput>(&output.encode()), Ok(output));

    let max_value = write_once(0x33, vec![1; MAX_CELL_VALUE_BYTES]);
    assert_eq!(
        decode_exact::<ServerAction>(&max_value.encode()),
        Ok(max_value)
    );

    let max_entry = append(0x44, vec![1; MAX_CHANNEL_ENTRY_BYTES]);
    assert_eq!(
        decode_exact::<ServerAction>(&max_entry.encode()),
        Ok(max_entry)
    );
}

#[test]
fn test_batch_at_the_transaction_cap_round_trips() {
    let batch = BatchOutput::new(
        Address(digest(0)),
        zero_note(),
        vec![sample_output().body; MAX_BATCH_TXS],
    )
    .expect("exactly at the cap");
    assert_eq!(decode_exact::<BatchOutput>(&batch.encode()), Ok(batch));
}

#[test]
fn test_batch_with_too_many_transactions_is_rejected_on_decode() {
    let mut bytes = vec![0; 96]; // Aggregator, fee note cell and owner commitment.
    bytes.extend(
        u32::try_from(MAX_BATCH_TXS + 1)
            .expect("small")
            .to_le_bytes(),
    );
    assert_eq!(
        decode_exact::<BatchOutput>(&bytes),
        Err(DecodeError::LengthOverCap {
            type_name: "BatchOutput.txs",
            len: 4_097,
            cap: MAX_BATCH_TXS
        })
    );
}

fn digest(byte: u8) -> Digest {
    Digest([byte; 32])
}

fn write_once(cell: u8, value: Vec<u8>) -> ServerAction {
    ServerAction::WriteOnce {
        cell: CellId(digest(cell)),
        value: CellValue::new(value).expect("valid cell value"),
    }
}

fn append(list: u8, entry: Vec<u8>) -> ServerAction {
    ServerAction::AppendToVec {
        list: Address(digest(list)),
        entry: ChannelEntry::new(entry).expect("valid channel entry"),
    }
}

fn sample_output() -> TxOutput {
    TxOutput {
        aggregator: Address(digest(0x11)),
        body: TxBody {
            anchor: StateRoot(digest(0x22)),
            fee_agg: Amount(5),
            fee_cong: Amount(7),
            actions_fee: ActionList::new(vec![write_once(0x33, vec![0xaa])]).expect("within cap"),
            actions_main: ActionList::new(vec![append(0x44, vec![0xbb, 0xcc])])
                .expect("within cap"),
        },
    }
}

/// The encoding of `sample_output()`, written out by hand from the encoding rules.
fn sample_output_expected_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend([0x11; 32]); // Aggregator.
    bytes.extend([0x22; 32]); // Anchor.
    bytes.extend(5u128.to_le_bytes()); // Aggregator fee.
    bytes.extend(7u128.to_le_bytes()); // Congestion fee.
    bytes.extend(1u32.to_le_bytes()); // One fee action.
    bytes.push(0); // WriteOnce tag.
    bytes.extend([0x33; 32]); // Cell.
    bytes.extend(1u32.to_le_bytes()); // Value length.
    bytes.push(0xaa);
    bytes.extend(1u32.to_le_bytes()); // One main action.
    bytes.push(1); // AppendToVec tag.
    bytes.extend([0x44; 32]); // List.
    bytes.extend(2u32.to_le_bytes()); // Entry length.
    bytes.extend([0xbb, 0xcc]);
    bytes
}

fn arb_digest() -> impl Strategy<Value = Digest> {
    any::<[u8; 32]>().prop_map(Digest)
}

fn arb_action() -> impl Strategy<Value = ServerAction> {
    prop_oneof![
        (arb_digest(), prop::collection::vec(any::<u8>(), 1..64)).prop_map(|(cell, value)| {
            ServerAction::WriteOnce {
                cell: CellId(cell),
                value: CellValue::new(value).expect("1..64 bytes"),
            }
        }),
        (arb_digest(), prop::collection::vec(any::<u8>(), 0..64)).prop_map(|(list, entry)| {
            ServerAction::AppendToVec {
                list: Address(list),
                entry: ChannelEntry::new(entry).expect("0..64 bytes"),
            }
        }),
    ]
}

fn arb_body() -> impl Strategy<Value = TxBody> {
    (
        arb_digest(),
        any::<u128>(),
        any::<u128>(),
        prop::collection::vec(arb_action(), 0..4),
        prop::collection::vec(arb_action(), 0..4),
    )
        .prop_map(
            |(anchor, fee_agg, fee_cong, actions_fee, actions_main)| TxBody {
                anchor: StateRoot(anchor),
                fee_agg: Amount(fee_agg),
                fee_cong: Amount(fee_cong),
                actions_fee: ActionList::new(actions_fee).expect("< 4 actions"),
                actions_main: ActionList::new(actions_main).expect("< 4 actions"),
            },
        )
}

fn arb_output() -> impl Strategy<Value = TxOutput> {
    (arb_digest(), arb_body()).prop_map(|(aggregator, body)| TxOutput {
        aggregator: Address(aggregator),
        body,
    })
}

fn arb_batch() -> impl Strategy<Value = BatchOutput> {
    (
        arb_digest(),
        arb_digest(),
        arb_digest(),
        prop::collection::vec(arb_body(), 1..4),
    )
        .prop_map(|(aggregator, cell, owner, bodies)| {
            BatchOutput::new(
                Address(aggregator),
                OpenNoteName {
                    cell: CellId(cell),
                    owner_commitment: owner,
                },
                bodies,
            )
            .expect("1..4 transactions")
        })
}

/// An output whose main part holds four WriteOnce actions with values of the given lengths.
fn output_with_values(value_lens: [usize; 4]) -> TxOutput {
    let mut output = sample_output();
    output.body.actions_fee = ActionList::new(Vec::new()).expect("empty");
    output.body.actions_main = ActionList::new(
        value_lens
            .iter()
            .enumerate()
            .map(|(index, len)| write_once(u8::try_from(index).expect("< 4"), vec![1; *len]))
            .collect(),
    )
    .expect("4 actions");
    output
}

/// A fee-note name whose fields are all zero, for tests that do not look at it.
fn zero_note() -> OpenNoteName {
    OpenNoteName {
        cell: CellId(digest(0)),
        owner_commitment: digest(0),
    }
}
