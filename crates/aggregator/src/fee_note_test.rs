use ledger_core::{Address, CellId, Digest, DomainTag, LedgerHash, LedgerHasher};

use crate::fee_note::{BatchSeq, FeeNoteNamer, NamedFeeNote, NamerError, SeededNamer};

const SEED: [u8; 32] = [0x5a; 32];
const AGGREGATOR: Address = Address(Digest([0xa9; 32]));

#[test]
fn test_names_follow_the_documented_derivation() {
    let named = SeededNamer::new(SEED, AGGREGATOR)
        .next_name()
        .expect("fresh namer");
    // The tags are spelled out, not taken from the constants under test.
    let mut salt_preimage = SEED.to_vec();
    salt_preimage.extend(0u64.to_le_bytes());
    let salt = tagged("SNPQ/FEE-NOTE-SALT/v0", &salt_preimage).0;
    let mut commitment_preimage = [0xa9; 32].to_vec();
    commitment_preimage.extend(salt);
    let mut cell_preimage = [0xa9; 32].to_vec();
    cell_preimage.extend(0u64.to_le_bytes());
    cell_preimage.extend(salt);
    assert_eq!(named.batch_seq, BatchSeq(0));
    assert_eq!(
        named.name.owner_commitment,
        tagged("SNPQ/FEE-NOTE-OWNER/v0", &commitment_preimage)
    );
    assert_eq!(
        named.name.cell,
        CellId(tagged("SNPQ/FEE-NOTE-CELL/v0", &cell_preimage))
    );
}

#[test]
fn test_witness_salt_opens_the_owner_commitment() {
    let mut namer = SeededNamer::new(SEED, AGGREGATOR);
    let named = namer.next_name().expect("fresh namer");
    let witness = namer.witness(named.batch_seq);
    let mut commitment_preimage = [0xa9; 32].to_vec();
    commitment_preimage.extend(witness.salt());
    assert_eq!(
        named.name.owner_commitment,
        tagged("SNPQ/FEE-NOTE-OWNER/v0", &commitment_preimage)
    );
}

#[test]
fn test_sequence_numbers_increase_and_names_are_fresh() {
    let mut namer = SeededNamer::new(SEED, AGGREGATOR);
    let names: Vec<NamedFeeNote> = (0..5).map(|_| namer.next_name().expect("room")).collect();
    let seqs: Vec<u64> = names.iter().map(|named| *named.batch_seq).collect();
    assert_eq!(seqs, vec![0, 1, 2, 3, 4]);
    let cells: std::collections::HashSet<CellId> =
        names.iter().map(|named| named.name.cell).collect();
    assert_eq!(cells.len(), 5);
}

#[test]
fn test_restarted_namer_continues_with_the_same_names() {
    let mut original = SeededNamer::new(SEED, AGGREGATOR);
    original.next_name().expect("room");
    original.next_name().expect("room");
    let persisted = original.next_seq();
    assert_eq!(persisted, Some(BatchSeq(2)));
    let third = original.next_name().expect("room");
    let mut restarted = SeededNamer::starting_at(SEED, AGGREGATOR, persisted);
    assert_eq!(restarted.next_seq(), Some(BatchSeq(2)));
    assert_eq!(restarted.next_name(), Ok(third));
}

#[test]
fn test_restarting_from_zero_reissues_used_names() {
    let mut original = SeededNamer::new(SEED, AGGREGATOR);
    let first = original.next_name().expect("room");
    let mut restarted_from_zero = SeededNamer::new(SEED, AGGREGATOR);
    assert_eq!(restarted_from_zero.next_name(), Ok(first));
}

#[test]
fn test_namer_reports_its_aggregator() {
    assert_eq!(SeededNamer::new(SEED, AGGREGATOR).aggregator(), AGGREGATOR);
}

#[test]
fn test_witness_opens_its_own_name_only() {
    let mut namer = SeededNamer::new(SEED, AGGREGATOR);
    let first = namer.next_name().expect("room");
    let second = namer.next_name().expect("room");
    let first_witness = namer.witness(first.batch_seq);
    assert!(SeededNamer::verify_opening(
        &AGGREGATOR,
        &first.name,
        &first_witness
    ));
    assert!(!SeededNamer::verify_opening(
        &AGGREGATOR,
        &second.name,
        &first_witness
    ));
    let other_aggregator = Address(Digest([0x5e; 32]));
    assert!(!SeededNamer::verify_opening(
        &other_aggregator,
        &first.name,
        &first_witness
    ));
}

#[test]
fn test_exhausted_sequence_is_an_error() {
    let mut namer = SeededNamer::starting_at(SEED, AGGREGATOR, Some(BatchSeq(u64::MAX)));
    assert_eq!(
        namer.next_name().map(|named| named.batch_seq),
        Ok(BatchSeq(u64::MAX))
    );
    assert_eq!(namer.next_seq(), None);
    assert_eq!(namer.next_name(), Err(NamerError::SequenceExhausted));
}

#[test]
fn test_namer_restored_after_exhaustion_stays_exhausted() {
    let mut original = SeededNamer::starting_at(SEED, AGGREGATOR, Some(BatchSeq(u64::MAX)));
    original.next_name().expect("the last name");
    let persisted = original.next_seq();
    assert_eq!(persisted, None);
    let mut restarted = SeededNamer::starting_at(SEED, AGGREGATOR, persisted);
    assert_eq!(restarted.next_seq(), None);
    assert_eq!(restarted.next_name(), Err(NamerError::SequenceExhausted));
}

#[test]
fn test_debug_output_redacts_the_seed() {
    assert_eq!(
        format!("{:?}", SeededNamer::new(SEED, AGGREGATOR)),
        format!(
            "SeededNamer {{ seed: \"<redacted>\", aggregator: Address({}), next_seq: Some(0) }}",
            "a9".repeat(32)
        )
    );
}

#[test]
fn test_batch_seq_derefs_to_its_number() {
    let mut batch_seq = BatchSeq(5);
    assert_eq!(*batch_seq, 5);
    *batch_seq += 1;
    assert_eq!(batch_seq, BatchSeq(6));
    assert_eq!(batch_seq.to_string(), "6");
}

fn tagged(tag: &'static str, preimage: &[u8]) -> Digest {
    LedgerHasher::hash(DomainTag::new(tag), preimage)
}
