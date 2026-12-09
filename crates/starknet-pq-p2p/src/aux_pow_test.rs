use ledger_core::{BoundedBytes, BoundedVec};
use proptest::prelude::*;

use super::*;
use crate::seal::seal_test::{
    DOGECOIN_CHAIN_ID, DOGECOIN_CHAIN_INDEX, DOGECOIN_CHAIN_MERKLE_BRANCH, DOGECOIN_COINBASE_TX,
    DOGECOIN_MERKLE_BRANCH, DOGECOIN_PARENT_HEADER, arbitrary_hashes, coinbase_with_script,
    dogecoin_block_hash, dogecoin_seal, hash_from_display, hex,
};
use crate::seal::{MAX_AUX_BRANCH_LEN, MAX_COINBASE_BRANCH_LEN, MAX_COINBASE_TX_BYTES};
use crate::units::Target;

/// The `blockhash` of the coinbase transaction in the Dogecoin block's `auxpow` object (see
/// the fixture in `seal_test.rs`): the hash of the Litecoin block it was mined on, in display
/// order.
const DOGECOIN_PARENT_BLOCK_HASH: &str =
    "c1bcdc2fe2ad6aa3fae2d6dcdd063b571b11d2eda2e3cf66773b05f843f4e3ae";

/// The fields of a proof, each as it is serialized.
#[derive(Clone)]
struct AuxPowParts {
    coinbase_tx: Vec<u8>,
    parent_block_hash: [u8; 32],
    coinbase_branch: Vec<Sha256dHash>,
    coinbase_index: u32,
    aux_branch: Vec<Sha256dHash>,
    chain_index: u32,
    bitcoin_header: [u8; BITCOIN_HEADER_BYTES],
}

impl AuxPowParts {
    /// Namecoin's serialization of `CAuxPow`, with each branch behind a one-byte count.
    fn serialize(&self) -> Vec<u8> {
        let mut bytes = self.coinbase_tx.clone();
        bytes.extend_from_slice(&self.parent_block_hash);
        push_branch(&mut bytes, &self.coinbase_branch);
        bytes.extend_from_slice(&self.coinbase_index.to_le_bytes());
        push_branch(&mut bytes, &self.aux_branch);
        bytes.extend_from_slice(&self.chain_index.to_le_bytes());
        bytes.extend_from_slice(&self.bitcoin_header);
        bytes
    }

    /// The seal these fields are, when the coinbase is serialized without a witness.
    fn seal(&self) -> Seal {
        Seal {
            bitcoin_header: self.bitcoin_header,
            coinbase_tx: BoundedBytes::new(self.coinbase_tx.clone()).expect("under the cap"),
            coinbase_branch: BoundedVec::new(self.coinbase_branch.clone()).expect("under the cap"),
            aux_branch: BoundedVec::new(self.aux_branch.clone()).expect("under the cap"),
        }
    }
}

fn push_branch(bytes: &mut Vec<u8>, branch: &[Sha256dHash]) {
    bytes.push(u8::try_from(branch.len()).expect("a count under 0xfd"));
    for hash in branch {
        bytes.extend_from_slice(&hash.0);
    }
}

/// A proof with two hashes in each branch.
fn parts() -> AuxPowParts {
    AuxPowParts {
        coinbase_tx: coinbase_with_script(&[0x51; 80]),
        parent_block_hash: [0u8; 32],
        coinbase_branch: vec![Sha256dHash([1; 32]), Sha256dHash([2; 32])],
        coinbase_index: 0,
        aux_branch: vec![Sha256dHash([3; 32]), Sha256dHash([4; 32])],
        chain_index: 3,
        bitcoin_header: [7; BITCOIN_HEADER_BYTES],
    }
}

/// The Dogecoin block's proof, from the fields of its `auxpow` object.
fn dogecoin_parts() -> AuxPowParts {
    AuxPowParts {
        coinbase_tx: hex(DOGECOIN_COINBASE_TX),
        parent_block_hash: hash_from_display(DOGECOIN_PARENT_BLOCK_HASH).0,
        coinbase_branch: DOGECOIN_MERKLE_BRANCH.map(hash_from_display).to_vec(),
        coinbase_index: 0,
        aux_branch: DOGECOIN_CHAIN_MERKLE_BRANCH.map(hash_from_display).to_vec(),
        chain_index: DOGECOIN_CHAIN_INDEX,
        bitcoin_header: hex(DOGECOIN_PARENT_HEADER).try_into().expect("80 bytes"),
    }
}

/// `coinbase_tx`, which has one input, serialized with a witness of one item, `witness_item`
/// (BIP 144). The item is shorter than 0x1_0000 bytes.
fn with_witness(coinbase_tx: &[u8], witness_item: &[u8]) -> Vec<u8> {
    let (version, rest) = coinbase_tx.split_at(4);
    let (inputs_and_outputs, lock_time) = rest.split_at(rest.len() - 4);
    let mut tx = version.to_vec();
    tx.extend_from_slice(&[0x00, 0x01]);
    tx.extend_from_slice(inputs_and_outputs);
    tx.push(1);
    match u8::try_from(witness_item.len()) {
        Ok(short) if short < 0xfd => tx.push(short),
        _ => {
            tx.push(0xfd);
            let len = u16::try_from(witness_item.len()).expect("under 0x1_0000 bytes");
            tx.extend_from_slice(&len.to_le_bytes());
        }
    }
    tx.extend_from_slice(witness_item);
    tx.extend_from_slice(lock_time);
    tx
}

/// A coinbase transaction of exactly `num_bytes` bytes, at least 395: below that its last
/// script is too short for the three-byte length it is written behind.
fn coinbase_of_len(num_bytes: usize) -> Vec<u8> {
    let mut coinbase_tx = coinbase_with_script(&[0x51; 80]);
    // The last output's script is 3 bytes behind a one-byte length. Replace it with one that
    // fills the transaction, behind a three-byte length.
    let lock_time = coinbase_tx.split_off(coinbase_tx.len() - 4);
    coinbase_tx.truncate(coinbase_tx.len() - 4);
    let script_len = num_bytes - coinbase_tx.len() - 3 - lock_time.len();
    coinbase_tx.push(0xfd);
    coinbase_tx.extend_from_slice(&u16::try_from(script_len).expect("fits").to_le_bytes());
    coinbase_tx.extend(std::iter::repeat_n(0x6a, script_len));
    coinbase_tx.extend_from_slice(&lock_time);
    assert_eq!(coinbase_tx.len(), num_bytes);
    coinbase_tx
}

#[test]
fn a_real_dogecoin_auxpow_reads_as_the_seal_of_its_block() {
    let seal = seal_from_aux_pow(&dogecoin_parts().serialize());
    assert_eq!(seal, Ok(dogecoin_seal()));
    // The target of the Dogecoin block, bits 1a010be6, is far above the parent's hash.
    assert_eq!(
        dogecoin_seal().check(&dogecoin_block_hash(), DOGECOIN_CHAIN_ID, Target::EASIEST),
        Ok(())
    );
}

#[test]
fn a_proof_reads_as_its_seal() {
    assert_eq!(seal_from_aux_pow(&parts().serialize()), Ok(parts().seal()));
}

#[test]
fn empty_branches_are_read() {
    let alone = AuxPowParts {
        coinbase_branch: vec![],
        aux_branch: vec![],
        ..parts()
    };
    assert_eq!(seal_from_aux_pow(&alone.serialize()), Ok(alone.seal()));
}

#[test]
fn a_coinbase_with_a_witness_is_kept_without_it() {
    let with_witness = AuxPowParts {
        coinbase_tx: with_witness(&parts().coinbase_tx, &[0u8; 32]),
        ..parts()
    };
    assert_eq!(
        seal_from_aux_pow(&with_witness.serialize()),
        Ok(parts().seal())
    );
}

#[test]
fn a_witness_marker_without_its_flag_is_refused() {
    let mut coinbase_tx = with_witness(&parts().coinbase_tx, &[0u8; 32]);
    assert_eq!(coinbase_tx[4..6], [0x00, 0x01]);
    for flag in [0x00, 0x02, 0xff] {
        coinbase_tx[5] = flag;
        let proof = AuxPowParts {
            coinbase_tx: coinbase_tx.clone(),
            ..parts()
        };
        assert_eq!(
            seal_from_aux_pow(&proof.serialize()),
            Err(AuxPowError::WitnessFlag)
        );
    }
}

#[test]
fn a_witness_in_which_no_input_has_an_item_is_refused() {
    // The marker and the flag, then no item for the coinbase's one input.
    let without_witness = parts().coinbase_tx;
    let (version, rest) = without_witness.split_at(4);
    let (inputs_and_outputs, lock_time) = rest.split_at(rest.len() - 4);
    let mut coinbase_tx = version.to_vec();
    coinbase_tx.extend_from_slice(&[0x00, 0x01]);
    coinbase_tx.extend_from_slice(inputs_and_outputs);
    coinbase_tx.push(0);
    coinbase_tx.extend_from_slice(lock_time);
    let no_item = AuxPowParts {
        coinbase_tx,
        ..parts()
    };
    assert_eq!(
        seal_from_aux_pow(&no_item.serialize()),
        Err(AuxPowError::SuperfluousWitness)
    );

    // One item, though it is empty, is a witness.
    let empty_item = AuxPowParts {
        coinbase_tx: with_witness(&parts().coinbase_tx, &[]),
        ..parts()
    };
    assert_eq!(
        seal_from_aux_pow(&empty_item.serialize()),
        Ok(parts().seal())
    );
}

#[test]
fn the_parent_block_hash_and_the_chain_index_are_not_kept() {
    let other = AuxPowParts {
        parent_block_hash: [0xab; 32],
        chain_index: u32::MAX,
        ..parts()
    };
    assert_eq!(seal_from_aux_pow(&other.serialize()), Ok(parts().seal()));
}

#[test]
fn a_coinbase_that_is_not_first_is_refused() {
    for coinbase_index in [1, 2, u32::MAX] {
        let proof = AuxPowParts {
            coinbase_index,
            ..parts()
        };
        assert_eq!(
            seal_from_aux_pow(&proof.serialize()),
            Err(AuxPowError::CoinbaseNotFirst)
        );
    }
}

#[test]
fn a_proof_cut_short_is_refused() {
    for proof in [
        parts().serialize(),
        AuxPowParts {
            coinbase_tx: with_witness(&parts().coinbase_tx, &[0u8; 32]),
            ..parts()
        }
        .serialize(),
    ] {
        for len in 0..proof.len() {
            assert_eq!(
                seal_from_aux_pow(&proof[..len]),
                Err(AuxPowError::Truncated),
                "cut to {len} bytes"
            );
        }
    }
}

#[test]
fn bytes_after_a_proof_are_refused() {
    let mut proof = parts().serialize();
    proof.push(0);
    assert_eq!(seal_from_aux_pow(&proof), Err(AuxPowError::TrailingBytes));
}

#[test]
fn branches_are_read_up_to_their_caps() {
    let full = AuxPowParts {
        coinbase_branch: vec![Sha256dHash([1; 32]); MAX_COINBASE_BRANCH_LEN],
        aux_branch: vec![Sha256dHash([3; 32]); MAX_AUX_BRANCH_LEN],
        ..parts()
    };
    assert_eq!(seal_from_aux_pow(&full.serialize()), Ok(full.seal()));

    let coinbase_branch_over = AuxPowParts {
        coinbase_branch: vec![Sha256dHash([1; 32]); MAX_COINBASE_BRANCH_LEN + 1],
        ..parts()
    };
    assert_eq!(
        seal_from_aux_pow(&coinbase_branch_over.serialize()),
        Err(AuxPowError::CoinbaseBranchTooLong)
    );
    let aux_branch_over = AuxPowParts {
        aux_branch: vec![Sha256dHash([3; 32]); MAX_AUX_BRANCH_LEN + 1],
        ..parts()
    };
    assert_eq!(
        seal_from_aux_pow(&aux_branch_over.serialize()),
        Err(AuxPowError::AuxBranchTooLong)
    );
}

#[test]
fn a_branch_count_is_refused_before_its_hashes_are_read() {
    // A count of 2^64 - 1 with no hash behind it: the cap answers, not the missing bytes.
    let mut proof = parts().coinbase_tx;
    proof.extend_from_slice(&[0u8; 32]);
    proof.push(0xff);
    proof.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        seal_from_aux_pow(&proof),
        Err(AuxPowError::CoinbaseBranchTooLong)
    );
}

#[test]
fn a_count_in_a_longer_encoding_is_refused() {
    // The coinbase branch's count, 2, written in three bytes.
    let serialized = parts().serialize();
    let count_offset = parts().coinbase_tx.len() + 32;
    assert_eq!(serialized[count_offset], 2);
    let mut proof = serialized[..count_offset].to_vec();
    proof.extend_from_slice(&[0xfd, 0x02, 0x00]);
    proof.extend_from_slice(&serialized[count_offset + 1..]);
    assert_eq!(
        seal_from_aux_pow(&proof),
        Err(AuxPowError::NonCanonicalLength)
    );
}

#[test]
fn a_coinbase_is_read_up_to_the_cap_of_a_seal() {
    let largest = AuxPowParts {
        coinbase_tx: coinbase_of_len(MAX_COINBASE_TX_BYTES),
        ..parts()
    };
    assert_eq!(seal_from_aux_pow(&largest.serialize()), Ok(largest.seal()));

    let over = AuxPowParts {
        coinbase_tx: coinbase_of_len(MAX_COINBASE_TX_BYTES + 1),
        ..parts()
    };
    assert_eq!(
        seal_from_aux_pow(&over.serialize()),
        Err(AuxPowError::CoinbaseTooLong)
    );
}

#[test]
fn a_proof_is_read_up_to_its_cap() {
    // A witness item sized so that the proof is exactly the cap, then one byte more.
    let proof_len = |witness_item_len: usize| {
        AuxPowParts {
            coinbase_tx: with_witness(&parts().coinbase_tx, &vec![0u8; witness_item_len]),
            ..parts()
        }
        .serialize()
        .len()
    };
    // An item of 0xfd bytes or more has its length in three bytes.
    let witness_item_len = MAX_AUX_POW_BYTES - (proof_len(0xfd) - 0xfd);
    for (extra, expected) in [(0, Ok(parts().seal())), (1, Err(AuxPowError::TooLong))] {
        let proof = AuxPowParts {
            coinbase_tx: with_witness(&parts().coinbase_tx, &vec![0u8; witness_item_len + extra]),
            ..parts()
        }
        .serialize();
        assert_eq!(proof.len(), MAX_AUX_POW_BYTES + extra);
        assert_eq!(seal_from_aux_pow(&proof), expected);
    }
}

proptest! {
    #[test]
    fn any_seal_reads_back_from_its_proof(
        input_script in prop::collection::vec(any::<u8>(), 0..=200),
        witness_item in prop::option::of(prop::collection::vec(any::<u8>(), 0..=64)),
        parent_block_hash in any::<[u8; 32]>(),
        coinbase_branch in arbitrary_hashes(MAX_COINBASE_BRANCH_LEN),
        aux_branch in arbitrary_hashes(MAX_AUX_BRANCH_LEN),
        chain_index in any::<u32>(),
        header_seed in any::<[u8; 32]>(),
    ) {
        let mut bitcoin_header = [0u8; BITCOIN_HEADER_BYTES];
        bitcoin_header[..32].copy_from_slice(&header_seed);
        bitcoin_header[48..].copy_from_slice(&header_seed);
        let without_witness = AuxPowParts {
            coinbase_tx: coinbase_with_script(&input_script),
            parent_block_hash,
            coinbase_branch,
            coinbase_index: 0,
            aux_branch,
            chain_index,
            bitcoin_header,
        };
        let sent = match &witness_item {
            Some(witness_item) => AuxPowParts {
                coinbase_tx: with_witness(&without_witness.coinbase_tx, witness_item),
                ..without_witness.clone()
            },
            None => without_witness.clone(),
        };
        prop_assert_eq!(seal_from_aux_pow(&sent.serialize()), Ok(without_witness.seal()));
    }

    #[test]
    fn no_bytes_make_the_reader_panic(bytes in prop::collection::vec(any::<u8>(), 0..=600)) {
        // Whatever the answer, it is an answer.
        let _ = seal_from_aux_pow(&bytes);
    }
}
