use crate::encoding::{DecodeError, Encode, decode_exact};
use crate::signer_set::SignerSet;

#[test]
fn test_each_signer_set_is_one_byte() {
    for (signer_set, byte) in [
        (SignerSet::Owner, 0),
        (SignerSet::Both, 1),
        (SignerSet::Guardian, 2),
    ] {
        assert_eq!(signer_set.encode(), [byte]);
        assert_eq!(decode_exact::<SignerSet>(&[byte]), Ok(signer_set));
    }
}

#[test]
fn test_a_byte_that_names_no_signer_set_is_rejected() {
    for tag in [3, 4, u8::MAX] {
        assert_eq!(
            decode_exact::<SignerSet>(&[tag]),
            Err(DecodeError::UnknownTag {
                type_name: "SignerSet",
                tag
            })
        );
    }
}

#[test]
fn test_an_empty_or_padded_signer_set_is_rejected() {
    assert_eq!(
        decode_exact::<SignerSet>(&[]),
        Err(DecodeError::UnexpectedEnd {
            needed: 1,
            remaining: 0
        })
    );
    assert_eq!(
        decode_exact::<SignerSet>(&[1, 0]),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

#[test]
fn test_both_is_stronger_than_the_owner_which_is_stronger_than_the_guardian() {
    assert_eq!(SignerSet::Guardian.strength(), 1);
    assert_eq!(SignerSet::Owner.strength(), 2);
    assert_eq!(SignerSet::Both.strength(), 3);
    assert_eq!(
        SignerSet::ALL,
        [SignerSet::Guardian, SignerSet::Owner, SignerSet::Both]
    );
}

#[test]
fn test_a_signer_set_displays_as_its_name() {
    assert_eq!(SignerSet::Owner.to_string(), "owner");
    assert_eq!(SignerSet::Both.to_string(), "both");
    assert_eq!(SignerSet::Guardian.to_string(), "guardian");
}
