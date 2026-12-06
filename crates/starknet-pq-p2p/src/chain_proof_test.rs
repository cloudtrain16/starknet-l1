use ledger_core::{DecodeError, Digest, Encode, decode_exact};
use proptest::prelude::*;

use crate::authorization_proof::{
    MAX_AUTHORIZATION_PROOF_BYTES, ProofBytes, ProofBytesError, ProofOutput,
};
use crate::chain_proof::ChainProof;
use crate::hash::BlockHash;
use crate::units::Height;

fn chain_proof(proof: Vec<u8>) -> ChainProof {
    ChainProof {
        format: 255,
        last: BlockHash(Digest([2; 32])),
        last_height: Height(0x0102),
        output: ProofOutput([5; 32]),
        proof: ProofBytes::new(proof).expect("under the cap"),
    }
}

/// The encoding up to the proof's length prefix.
fn header() -> Vec<u8> {
    [vec![255], vec![2; 32], 0x0102u64.encode(), vec![5; 32]].concat()
}

#[test]
fn a_chain_proof_is_its_fields_in_order_then_the_length_prefixed_proof() {
    let encoded = chain_proof(vec![7, 8, 9]).encode();
    let expected = [header(), 3u32.encode(), vec![7, 8, 9]].concat();
    assert_eq!(encoded, expected);
    assert_eq!(
        decode_exact::<ChainProof>(&expected),
        Ok(chain_proof(vec![7, 8, 9]))
    );
}

#[test]
fn a_chain_proof_without_proof_bytes_or_over_the_cap_is_refused() {
    // No such value can be made, so none can be written; the bytes of one are refused too.
    assert_eq!(ProofBytes::new(vec![]), Err(ProofBytesError::Empty));
    let empty = [header(), 0u32.encode()].concat();
    assert_eq!(
        decode_exact::<ChainProof>(&empty),
        Err(DecodeError::Empty {
            type_name: "ChainProof.proof"
        })
    );
    // The length is refused before any byte of the proof is read.
    let over = u32::try_from(MAX_AUTHORIZATION_PROOF_BYTES + 1).expect("fits a u32");
    let over_the_cap = [header(), over.encode()].concat();
    assert_eq!(
        decode_exact::<ChainProof>(&over_the_cap),
        Err(DecodeError::LengthOverCap {
            type_name: "ChainProof.proof",
            len: u64::from(over),
            cap: MAX_AUTHORIZATION_PROOF_BYTES,
        })
    );
    // At the cap it is taken.
    let at_the_cap = chain_proof(vec![1; MAX_AUTHORIZATION_PROOF_BYTES]);
    assert_eq!(
        decode_exact::<ChainProof>(&at_the_cap.encode()),
        Ok(at_the_cap)
    );
}

#[test]
fn a_truncated_or_extended_chain_proof_is_refused() {
    let encoded = chain_proof(vec![7, 8, 9]).encode();
    for len in [0, 1, 33, 41, 73, 76, encoded.len() - 1] {
        assert!(
            matches!(
                decode_exact::<ChainProof>(&encoded[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "a prefix of {len} bytes"
        );
    }
    let mut extended = encoded;
    extended.push(0);
    assert_eq!(
        decode_exact::<ChainProof>(&extended),
        Err(DecodeError::TrailingBytes { num_bytes: 1 })
    );
}

proptest! {
    #[test]
    fn any_chain_proof_round_trips(
        format in any::<u8>(),
        last in any::<[u8; 32]>(),
        last_height in any::<u64>(),
        output in any::<[u8; 32]>(),
        proof in proptest::collection::vec(any::<u8>(), 1..200),
    ) {
        let chain_proof = ChainProof {
            format,
            last: BlockHash(Digest(last)),
            last_height: Height(last_height),
            output: ProofOutput(output),
            proof: ProofBytes::new(proof).expect("under the cap"),
        };
        prop_assert_eq!(decode_exact::<ChainProof>(&chain_proof.encode()), Ok(chain_proof));
    }
}
