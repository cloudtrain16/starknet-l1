use proptest::prelude::*;
use serde_json::json;

use super::*;

/// `02 03 .. 21`, written as `GetHex` writes the hash whose bytes are `21 20 .. 02`.
const HASH_HEX: &str = "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021";
const PREVIOUS_HASH_HEX: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0";
/// The number `0x00000000ffff0000..00`, least significant byte first.
const TARGET_HEX: &str = "0000000000000000000000000000000000000000000000000000ffff00000000";

/// The bytes `first`, `first + 1`, and so on.
fn counting_bytes(first: u8) -> [u8; 32] {
    core::array::from_fn(|index| first + u8::try_from(index).unwrap())
}

fn reversed(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes.reverse();
    bytes
}

fn answer() -> Value {
    json!({
        "hash": HASH_HEX,
        "chainid": 0x5350,
        "previousblockhash": PREVIOUS_HASH_HEX,
        "coinbasevalue": 5_000_000_000u64,
        "bits": "1d00ffff",
        "height": 1_234_567,
        "target": TARGET_HEX,
    })
}

fn aux_block() -> AuxBlock {
    let mut full_target = [0u8; 32];
    full_target[4] = 0xff;
    full_target[5] = 0xff;
    AuxBlock {
        block_hash: BlockHash(Digest(reversed(counting_bytes(0x02)))),
        chain_id: ChainId(0x5350),
        previous_block_hash: BlockHash(Digest(reversed(counting_bytes(0xa1)))),
        coinbase_value: 5_000_000_000,
        bits: CompactTarget(0x1d00_ffff),
        height: Height(1_234_567),
        full_target: FullTarget(full_target),
    }
}

/// `answer()` with `value` in the field `name`.
fn answer_with(name: &str, value: Value) -> Value {
    let mut answer = answer();
    answer[name] = value;
    answer
}

/// `answer()` without the field `name`.
fn answer_without(name: &str) -> Value {
    let mut answer = answer();
    answer.as_object_mut().unwrap().remove(name).unwrap();
    answer
}

#[test]
fn a_good_answer_parses_to_its_exact_values() {
    assert_eq!(AuxBlock::from_json(&answer()), Ok(aux_block()));
}

#[test]
fn the_full_target_is_read_under_either_name_and_not_under_both() {
    let mut underscored = answer_without("target");
    underscored["_target"] = json!(TARGET_HEX);
    assert_eq!(AuxBlock::from_json(&underscored), Ok(aux_block()));

    let both = answer_with("_target", json!(TARGET_HEX));
    assert_eq!(
        AuxBlock::from_json(&both),
        Err(AuxBlockError::TwoFullTargets)
    );
    assert_eq!(
        AuxBlock::from_json(&answer_without("target")),
        Err(AuxBlockError::MissingField { name: "target" })
    );
    let mut invalid_underscored = answer_without("target");
    invalid_underscored["_target"] = json!("00");
    assert_eq!(
        AuxBlock::from_json(&invalid_underscored),
        Err(AuxBlockError::InvalidField { name: "_target" })
    );
}

#[test]
fn fields_other_than_the_seven_are_not_read() {
    let answer = answer_with("extra", json!([1, 2, 3]));
    assert_eq!(AuxBlock::from_json(&answer), Ok(aux_block()));
}

#[test]
fn an_answer_that_is_not_an_object_is_refused() {
    for not_an_object in [json!(null), json!(true), json!("hash"), json!([answer()])] {
        assert_eq!(
            AuxBlock::from_json(&not_an_object),
            Err(AuxBlockError::NotAnObject)
        );
    }
}

#[test]
fn every_missing_field_is_named() {
    for name in [
        "hash",
        "chainid",
        "previousblockhash",
        "coinbasevalue",
        "bits",
        "height",
        "target",
    ] {
        assert_eq!(
            AuxBlock::from_json(&answer_without(name)),
            Err(AuxBlockError::MissingField { name })
        );
    }
}

#[test]
fn a_field_of_the_wrong_type_length_or_digits_is_refused() {
    let hex_of_33_bytes = format!("{HASH_HEX}00");
    let uppercase_hash = HASH_HEX.to_uppercase();
    let prefixed_hash = format!("0x{}", &HASH_HEX[2..]);
    let invalid_fields = [
        // Hashes: a number, one digit short, one byte long, uppercase, a prefix, not hex.
        ("hash", json!(7)),
        ("hash", json!(&HASH_HEX[1..])),
        ("hash", json!(hex_of_33_bytes)),
        ("hash", json!(uppercase_hash)),
        ("hash", json!(prefixed_hash)),
        ("hash", json!("g".repeat(64))),
        ("hash", json!("")),
        ("previousblockhash", json!(null)),
        ("previousblockhash", json!(&PREVIOUS_HASH_HEX[..62])),
        ("target", json!(&TARGET_HEX[..62])),
        ("target", json!([TARGET_HEX])),
        // Bits: a number, seven digits, nine digits, uppercase.
        ("bits", json!(0x1d00_ffff)),
        ("bits", json!("1d00fff")),
        ("bits", json!("1d00ffff0")),
        ("bits", json!("1D00FFFF")),
        // Numbers: a string, negative, a fraction, past the field's range.
        ("chainid", json!("21328")),
        ("chainid", json!(-1)),
        ("chainid", json!(u64::from(u32::MAX) + 1)),
        ("coinbasevalue", json!(-5)),
        ("coinbasevalue", json!(1.5)),
        ("coinbasevalue", json!(18_446_744_073_709_551_616.0)),
        ("height", json!("1")),
        ("height", json!(-1)),
        ("height", json!(0.5)),
    ];
    for (name, value) in invalid_fields {
        assert_eq!(
            AuxBlock::from_json(&answer_with(name, value.clone())),
            Err(AuxBlockError::InvalidField { name }),
            "{name}: {value}"
        );
    }
}

#[test]
fn the_largest_numbers_of_each_field_are_accepted() {
    let mut answer = answer();
    answer["chainid"] = json!(u32::MAX);
    answer["coinbasevalue"] = json!(u64::MAX);
    answer["height"] = json!(u64::MAX);
    answer["bits"] = json!("ffffffff");
    assert_eq!(
        AuxBlock::from_json(&answer),
        Ok(AuxBlock {
            chain_id: ChainId(u32::MAX),
            coinbase_value: u64::MAX,
            height: Height(u64::MAX),
            bits: CompactTarget(u32::MAX),
            ..aux_block()
        })
    );
}

#[test]
fn a_block_hash_is_written_as_get_hex_writes_it() {
    let block_hash = BlockHash(Digest(reversed(counting_bytes(0x02))));
    assert_eq!(block_hash_to_get_hex(&block_hash), HASH_HEX);
}

proptest! {
    /// Writing a hash and reading it back gives the hash.
    #[test]
    fn a_written_block_hash_reads_back(hash_bytes: [u8; 32]) {
        let block_hash = BlockHash(Digest(hash_bytes));
        let answer = answer_with("hash", json!(block_hash_to_get_hex(&block_hash)));
        prop_assert_eq!(AuxBlock::from_json(&answer).map(|aux_block| aux_block.block_hash), Ok(block_hash));
    }

    /// No string in a hex field makes the parser panic, and one it accepts is the field's
    /// exact length in lowercase hex.
    #[test]
    fn any_string_in_a_hex_field_is_parsed_or_refused(hex in "[0-9a-f]{64}|[0-9a-fA-Fg]{62,66}|.{0,70}") {
        let is_hash_hex = hex.len() == 64
            && hex.bytes().all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit));
        let parsed = AuxBlock::from_json(&answer_with("hash", json!(hex)));
        if is_hash_hex {
            prop_assert!(parsed.is_ok());
        } else {
            prop_assert_eq!(parsed, Err(AuxBlockError::InvalidField { name: "hash" }));
        }
    }
}
