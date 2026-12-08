use proptest::prelude::*;

use crate::account_definition::{DefinitionChange, MAX_KEYS, MAX_WATCHTOWERS};
use crate::account_delays::RecoveryDelay;
use crate::encoding::{BoundedVec, DecodeError, Encode, decode_exact};
use crate::hash::{DIGEST_LEN, Digest};
use crate::pending_change::PendingChange;
use crate::signer_set::SignerSet;
use crate::transaction::{Address, KeyHash};

fn address(byte: u8) -> Address {
    Address(Digest([byte; DIGEST_LEN]))
}

/// A change of the delay alone, signed by the owner.
fn delay_change() -> PendingChange {
    PendingChange {
        change: DefinitionChange {
            transfer_delay_seconds: Some(3_600),
            owner_delay_seconds: Some(3_600),
            ..DefinitionChange::default()
        },
        signer_set: SignerSet::Owner,
        requested_at: 1_700_000_000,
    }
}

#[test]
fn test_a_pending_change_encodes_as_the_change_the_signer_set_and_the_time() {
    let pending_change = delay_change();
    let mut expected = pending_change.change.encode();
    expected.push(0);
    expected.extend_from_slice(&1_700_000_000_u64.to_le_bytes());
    let bytes = pending_change.encode();
    assert_eq!(bytes, expected);
    // Seven presence bytes and the two delays, then the signer set and the time.
    assert_eq!(bytes.len(), 7 + 2 * 8 + 1 + 8);
    assert_eq!(decode_exact::<PendingChange>(&bytes), Ok(pending_change));
}

#[test]
fn test_the_trivial_change_stores_no_field() {
    let trivial = PendingChange {
        change: DefinitionChange::default(),
        signer_set: SignerSet::Both,
        requested_at: 7,
    };
    let mut expected = vec![0; 7];
    expected.push(1);
    expected.extend_from_slice(&7_u64.to_le_bytes());
    assert_eq!(trivial.encode(), expected);
    assert_eq!(decode_exact::<PendingChange>(&expected), Ok(trivial));
}

#[test]
fn test_each_signer_set_is_stored_as_its_byte() {
    for signer_set in SignerSet::ALL {
        let pending_change = PendingChange {
            signer_set,
            ..delay_change()
        };
        let bytes = pending_change.encode();
        // The byte follows the change's 23 bytes.
        assert_eq!(bytes[23..24], signer_set.encode());
        assert_eq!(decode_exact::<PendingChange>(&bytes), Ok(pending_change));
    }
}

#[test]
fn test_a_signer_set_byte_that_names_none_is_rejected() {
    let mut bytes = delay_change().encode();
    for tag in [3, u8::MAX] {
        bytes[23] = tag;
        assert_eq!(
            decode_exact::<PendingChange>(&bytes),
            Err(DecodeError::UnknownTag {
                type_name: "SignerSet",
                tag
            })
        );
    }
}

#[test]
fn test_a_truncated_or_padded_pending_change_is_rejected() {
    let bytes = delay_change().encode();
    for len in 0..bytes.len() {
        assert!(
            matches!(
                decode_exact::<PendingChange>(&bytes[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes did not fail as truncated"
        );
    }
    let mut padded = bytes;
    padded.push(0);
    assert_eq!(
        decode_exact::<PendingChange>(&padded),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

fn arbitrary_pending_change() -> impl Strategy<Value = PendingChange> {
    (
        proptest::option::of(proptest::collection::vec(any::<u8>(), 0..=MAX_KEYS)),
        proptest::option::of(any::<u8>()),
        (
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(prop_oneof![
                Just(RecoveryDelay::Never),
                any::<u64>().prop_map(RecoveryDelay::After),
            ]),
        ),
        proptest::option::of(proptest::collection::vec(any::<u8>(), 0..=MAX_WATCHTOWERS)),
        proptest::option::of(proptest::option::of(any::<u8>())),
        proptest::sample::select(SignerSet::ALL.to_vec()),
        any::<u64>(),
    )
        .prop_map(
            |(
                keys,
                threshold,
                (transfer_delay_seconds, owner_delay_seconds, recovery_delay),
                watchtowers,
                custody,
                signer_set,
                requested_at,
            )| {
                PendingChange {
                    change: DefinitionChange {
                        key_hashes: keys.map(|keys| {
                            let key_hashes = keys
                                .into_iter()
                                .map(|byte| KeyHash(Digest([byte; DIGEST_LEN])))
                                .collect();
                            BoundedVec::new(key_hashes).expect("at most MAX_KEYS")
                        }),
                        threshold,
                        transfer_delay_seconds,
                        owner_delay_seconds,
                        recovery_delay,
                        watchtowers: watchtowers.map(|watchtowers| {
                            BoundedVec::new(watchtowers.into_iter().map(address).collect())
                                .expect("at most MAX_WATCHTOWERS")
                        }),
                        guardian: custody.map(|guardian| guardian.map(address)),
                    },
                    signer_set,
                    requested_at,
                }
            },
        )
}

proptest! {
    #[test]
    fn test_every_pending_change_round_trips(pending_change in arbitrary_pending_change()) {
        prop_assert_eq!(
            decode_exact::<PendingChange>(&pending_change.encode()),
            Ok(pending_change)
        );
    }

    /// No two byte strings are one pending change: bytes that decode are the encoding of what
    /// they decode to.
    #[test]
    fn test_bytes_that_decode_as_a_pending_change_are_its_encoding(
        pending_change in arbitrary_pending_change(),
        position in any::<proptest::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = pending_change.encode();
        let position = position.index(bytes.len());
        bytes[position] = byte;
        if let Ok(decoded) = decode_exact::<PendingChange>(&bytes) {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }
}
