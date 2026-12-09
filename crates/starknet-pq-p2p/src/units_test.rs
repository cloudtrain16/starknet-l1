use super::*;
use ledger_core::decode_exact;

#[test]
fn target_easiest_accepts_every_hash_and_has_unit_work() {
    assert!(Target::EASIEST.is_met_by(&Digest([0xff; 32])));
    assert_eq!(Target::EASIEST.work(), Work(1));
}

#[test]
fn target_compares_first_16_bytes_big_endian() {
    let target = Target(0x0100_0000_0000_0000_0000_0000_0000_0000);
    let mut hash = Digest([0xff; 32]);
    hash.0[..16].copy_from_slice(&target.0.to_be_bytes());
    assert!(target.is_met_by(&hash));
    hash.0[15] = 1;
    assert!(!target.is_met_by(&hash));
    let mut zero_prefix = Digest([0xff; 32]);
    zero_prefix.0[..16].fill(0);
    assert!(target.is_met_by(&zero_prefix));
}

#[test]
fn work_halves_as_target_doubles() {
    assert_eq!(Target(u128::MAX / 2).work(), Work(2));
    assert_eq!(Target(u128::MAX / 4).work(), Work(4));
    assert_eq!(Target(0).work(), Work(u128::MAX));
    assert_eq!(Work(u128::MAX).plus(Work(1)), Work(u128::MAX));
}

#[test]
fn height_arithmetic_saturates() {
    assert_eq!(Height(5) + 3, Height(8));
    assert_eq!(Height(5) - Height(3), 2);
    assert_eq!(Height(3) - Height(5), 0);
    assert_eq!(Height(3).minus(4), None);
    assert_eq!(Height(3).minus(3), Some(Height::GENESIS));
    assert_eq!(Height(u64::MAX).plus(1), Height(u64::MAX));
}

#[test]
fn units_round_trip() {
    assert_eq!(decode_exact::<Height>(&Height(7).encode()), Ok(Height(7)));
    assert_eq!(decode_exact::<Work>(&Work(9).encode()), Ok(Work(9)));
    assert_eq!(decode_exact::<Target>(&Target(11).encode()), Ok(Target(11)));
    assert_eq!(
        decode_exact::<NetworkId>(&NetworkId(3).encode()),
        Ok(NetworkId(3))
    );
    assert_eq!(
        decode_exact::<ProtocolVersion>(&ProtocolVersion::V9.encode()),
        Ok(ProtocolVersion::V9)
    );
}
