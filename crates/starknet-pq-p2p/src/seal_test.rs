use ledger_core::decode_exact;
use proptest::prelude::*;

use super::*;

const TEST_CHAIN_ID: ChainId = ChainId(0x5350);

fn hex(digits: &str) -> Vec<u8> {
    assert_eq!(digits.len() % 2, 0, "an even number of hex digits");
    (0..digits.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&digits[offset..offset + 2], 16).expect("hex digits"))
        .collect()
}

/// A hash as a block explorer prints it: the reverse of the bytes Bitcoin hashes.
fn hash_from_display(digits: &str) -> Sha256dHash {
    let mut bytes: [u8; 32] = hex(digits).try_into().expect("32 bytes");
    bytes.reverse();
    Sha256dHash(bytes)
}

fn block_hash() -> BlockHash {
    BlockHash::from([0x11; 32])
}

fn miner_address() -> Address {
    Address::from([0x22; 32])
}

/// A coinbase transaction whose input script is `input_script`, with one output.
fn coinbase_with_script(input_script: &[u8]) -> Vec<u8> {
    let mut coinbase_tx = Vec::new();
    coinbase_tx.extend_from_slice(&1u32.to_le_bytes());
    coinbase_tx.push(1);
    coinbase_tx.extend_from_slice(&[0u8; 32]);
    coinbase_tx.extend_from_slice(&u32::MAX.to_le_bytes());
    coinbase_tx.push(u8::try_from(input_script.len()).expect("a short script"));
    coinbase_tx.extend_from_slice(input_script);
    coinbase_tx.extend_from_slice(&u32::MAX.to_le_bytes());
    coinbase_tx.push(1);
    coinbase_tx.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    coinbase_tx.push(3);
    coinbase_tx.extend_from_slice(&[0x51, 0x52, 0x53]);
    coinbase_tx.extend_from_slice(&0u32.to_le_bytes());
    coinbase_tx
}

/// The input script that commits to `aux_root` in a tree of `tree_size` leaves.
fn commitment_script(aux_root: &Sha256dHash, tree_size: u32, slot_nonce: u32) -> Vec<u8> {
    let mut input_script = vec![0x03, 0x01, 0x02, 0x03];
    input_script.extend_from_slice(&MERGED_MINING_MAGIC);
    input_script.extend_from_slice(&aux_root.reversed());
    input_script.extend_from_slice(&tree_size.to_le_bytes());
    input_script.extend_from_slice(&slot_nonce.to_le_bytes());
    input_script
}

/// A Bitcoin header whose Merkle root is `merkle_root`.
fn header_with_merkle_root(merkle_root: &Sha256dHash) -> [u8; BITCOIN_HEADER_BYTES] {
    let mut bitcoin_header = [0u8; BITCOIN_HEADER_BYTES];
    bitcoin_header[..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    bitcoin_header[MERKLE_ROOT_OFFSET..MERKLE_ROOT_OFFSET + 32].copy_from_slice(&merkle_root.0);
    bitcoin_header
}

/// A seal of [`block_hash`] by [`miner_address`] whose coinbase has the input script
/// `input_script`, under the transaction-tree siblings `coinbase_branch`.
fn seal_from_parts(
    input_script: &[u8],
    coinbase_branch: Vec<Sha256dHash>,
    aux_branch: Vec<Sha256dHash>,
) -> Seal {
    let coinbase_tx = coinbase_with_script(input_script);
    let merkle_root = merkle_root_from_branch(&Sha256dHash::of(&coinbase_tx), &coinbase_branch, 0);
    Seal {
        miner_address: miner_address(),
        bitcoin_header: header_with_merkle_root(&merkle_root),
        coinbase_tx: BoundedBytes::new(coinbase_tx).expect("under the cap"),
        coinbase_branch: BoundedVec::new(coinbase_branch).expect("under the cap"),
        aux_branch: BoundedVec::new(aux_branch).expect("under the cap"),
    }
}

/// A valid seal of [`block_hash`] by [`miner_address`] in a tree with the siblings
/// `aux_branch`, in the slot of `chain_id`.
fn seal_in_tree(chain_id: ChainId, aux_branch: Vec<Sha256dHash>, slot_nonce: u32) -> Seal {
    let leaf = Sha256dHash(Seal::commitment(&block_hash(), &miner_address()).0);
    let slot = expected_slot(slot_nonce, chain_id, aux_branch.len());
    let aux_root = merkle_root_from_branch(&leaf, &aux_branch, slot);
    let tree_size = 1u32 << aux_branch.len();
    seal_from_parts(
        &commitment_script(&aux_root, tree_size, slot_nonce),
        vec![Sha256dHash([0xa1; 32]), Sha256dHash([0xa2; 32])],
        aux_branch,
    )
}

fn valid_seal() -> Seal {
    seal_in_tree(
        TEST_CHAIN_ID,
        vec![Sha256dHash([0xb1; 32]), Sha256dHash([0xb2; 32])],
        7,
    )
}

fn check(seal: &Seal) -> Result<(), SealError> {
    seal.check(&block_hash(), TEST_CHAIN_ID, Target::EASIEST)
}

// Dogecoin block 5,000,000 (hash 5ae6eadf…e469), merge-mined on a Litecoin block: the `auxpow`
// object of Dogecoin Core's `getblock <hash> 2`, fetched on 2026-11-19 from
// https://api.blockchair.com/dogecoin/raw/block/5000000. Dogecoin's AuxPoW check is Namecoin's
// code, with chain ID 0x62. Hashes are in display order, as the RPC prints them.
const DOGECOIN_CHAIN_ID: ChainId = ChainId(0x62);
const DOGECOIN_BLOCK_HASH: &str =
    "5ae6eadfe5fd98fa7f388b671c4863db4b62e46eecc054465a276d419500e469";
const DOGECOIN_CHAIN_INDEX: u32 = 56;
const DOGECOIN_COINBASE_TX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff44037c972704657554cc2cfabe6d6d4c1f71474784c58c3cfaa6bd5ee373cf9367ae2c018fdc6d2af6848dfb3f1fde4000000000000000042f4c502f0822ef79d7c5f90100ffffffff02793e8d25000000001976a91457757edb1eb11d4421090ef539cd4952a249dfee88ac0000000000000000266a24aa21a9ed2d82841cf60d0f5bd0af260c12fbe6286cdf583ce762a019c01f7fd328b908dc00000000";
const DOGECOIN_COINBASE_TXID: &str =
    "e169b94d2633949614bd716b0a48b03d3a8a31b72a2bab29715c80d5ec193c25";
const DOGECOIN_PARENT_HEADER: &str = "00000020bfe9ea9267ca035645d478c0873acd7c7eb739441fc0dc29612698880c3f315f7646e8126d5c42c5447987a441ffa3ac2548bbd3077af749cf8e65a22b880b58c75475651696001a56d90b1e";
const DOGECOIN_MERKLE_BRANCH: [&str; 9] = [
    "735f53fa627a18264a42374cf9e5feb28f2fefba6c6de38cc40fe9ea4c9d7c2b",
    "5f9762a3a9d8610b9c3a3877205f5c84ad55eeaad805c5a1c55551a4547cda20",
    "c25fe635b085dc0fe385ee1e668c35206f11103e9cb72288c73e9d8f620eebe5",
    "4999ba8d94cc89c7ced99adbe2a3656ff9ec9a74fec4212a7cfc18016f926cf3",
    "c602e3c1a8a379ebe5832ed6a4c47ff1d867f54ed2b59390a5da9fa5bf668976",
    "d967d291a7dc79c45cd14551ea9725128a741596f3f8ac5681662d90dac73b4a",
    "e7342a0427b4dfc05e7c0845ebf64924a33c8ef45a794a2bae8d8d5c69d8f110",
    "178e0cea6dee9ef27ee5b8aa67b473648a67529b9ef458e76efef07953fc551d",
    "218fd95addd253bcbf0d73920ea4f0235b8629dffdacb873cb3ca1c5036ffb48",
];
const DOGECOIN_CHAIN_MERKLE_BRANCH: [&str; 6] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "f98c4e9736d8eb8bb46299798906695c755369a3df99a93ffdded1713f1cf6e2",
    "48e55233b9707330def98c80a2105eaa5fac8f687d872ffb4b4741fa2bdb247d",
    "c77d206e2f3cc38e18b85aaa89a8f142a9bf0f4106925d39708f91083e7d8594",
    "6d3c9a3825beb83cca9c135e1f0c7eb098ee2a84c38816abb35034a087715f2e",
    "f818926d996189fd6e2417caee768ef684c4097dba07f55245f130b600b38e28",
];

fn dogecoin_seal() -> Seal {
    Seal {
        miner_address: miner_address(),
        bitcoin_header: hex(DOGECOIN_PARENT_HEADER).try_into().expect("80 bytes"),
        coinbase_tx: BoundedBytes::new(hex(DOGECOIN_COINBASE_TX)).expect("under the cap"),
        coinbase_branch: BoundedVec::new(DOGECOIN_MERKLE_BRANCH.map(hash_from_display).to_vec())
            .expect("under the cap"),
        aux_branch: BoundedVec::new(DOGECOIN_CHAIN_MERKLE_BRANCH.map(hash_from_display).to_vec())
            .expect("under the cap"),
    }
}

#[test]
fn a_real_dogecoin_auxpow_commits_to_its_block() {
    let seal = dogecoin_seal();
    assert_eq!(
        Sha256dHash::of(seal.coinbase_tx.as_slice()),
        hash_from_display(DOGECOIN_COINBASE_TXID)
    );
    assert_eq!(
        expected_slot(0, DOGECOIN_CHAIN_ID, DOGECOIN_CHAIN_MERKLE_BRANCH.len()),
        DOGECOIN_CHAIN_INDEX
    );
    assert_eq!(
        seal.check_commits_to(&hash_from_display(DOGECOIN_BLOCK_HASH), DOGECOIN_CHAIN_ID),
        Ok(())
    );
}

#[test]
fn a_real_dogecoin_auxpow_commits_to_no_other_block_or_chain() {
    let seal = dogecoin_seal();
    let next_block_hash =
        hash_from_display("f0fdd1e4234f28fa81e3550785c5f6a15b879949fceae8677d1d523dbff3eb2e");
    assert_eq!(
        seal.check_commits_to(&next_block_hash, DOGECOIN_CHAIN_ID),
        Err(SealError::WrongAuxRoot)
    );
    // Namecoin's chain ID: another slot of the same tree.
    assert_eq!(
        seal.check_commits_to(&hash_from_display(DOGECOIN_BLOCK_HASH), ChainId(1)),
        Err(SealError::WrongAuxRoot)
    );
}

#[test]
fn sha256d_is_two_rounds_of_sha256() {
    // The Bitcoin genesis block header and its hash, in display order.
    let genesis_header = hex(
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
    );
    assert_eq!(
        Sha256dHash::of(&genesis_header),
        hash_from_display("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
    );
}

#[test]
fn pow_digest_is_the_header_hash_as_bitcoin_compares_it() {
    let mut seal = valid_seal();
    seal.bitcoin_header = hex(
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
    )
    .try_into()
    .expect("80 bytes");
    let display: [u8; 32] = hex("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
        .try_into()
        .expect("32 bytes");
    assert_eq!(seal.pow_digest(), Digest(display));
    // The hash starts with 0x00000000_0019d668…: it meets a target of that prefix, not one below.
    let prefix = u128::from_be_bytes(display[..16].try_into().expect("16 bytes"));
    assert!(Target(prefix).is_met_by(&seal.pow_digest()));
    assert!(!Target(prefix - 1).is_met_by(&seal.pow_digest()));
}

#[test]
fn a_valid_seal_passes() {
    assert_eq!(check(&valid_seal()), Ok(()));
}

#[test]
fn a_seal_alone_in_its_tree_passes() {
    assert_eq!(check(&seal_in_tree(TEST_CHAIN_ID, Vec::new(), 0)), Ok(()));
}

#[test]
fn work_above_the_target_is_refused_first() {
    let seal = valid_seal();
    let digest_prefix =
        u128::from_be_bytes(seal.pow_digest().0[..16].try_into().expect("16 bytes"));
    assert_eq!(
        seal.check(&block_hash(), TEST_CHAIN_ID, Target(digest_prefix)),
        Ok(())
    );
    assert_eq!(
        seal.check(&block_hash(), TEST_CHAIN_ID, Target(digest_prefix - 1)),
        Err(SealError::WorkNotMet)
    );
}

#[test]
fn a_seal_is_for_one_block_one_miner_and_one_chain() {
    let seal = valid_seal();
    assert_eq!(
        seal.check(&BlockHash::from([0x12; 32]), TEST_CHAIN_ID, Target::EASIEST),
        Err(SealError::WrongAuxRoot)
    );
    assert_eq!(
        seal.check(&block_hash(), ChainId(TEST_CHAIN_ID.0 + 1), Target::EASIEST),
        Err(SealError::WrongAuxRoot)
    );
    let mut other_miner = seal;
    other_miner.miner_address = Address::from([0x23; 32]);
    assert_eq!(check(&other_miner), Err(SealError::WrongAuxRoot));
}

#[test]
fn the_commitment_covers_the_block_hash_and_the_miner_address() {
    let commitment = Seal::commitment(&block_hash(), &miner_address());
    let mut preimage = block_hash().as_bytes().to_vec();
    preimage.extend_from_slice(&miner_address().encode());
    assert_eq!(commitment, ledger_hash(SEAL_COMMITMENT_TAG, &[&preimage]));
    assert_eq!(preimage.len(), 64);
}

#[test]
fn a_coinbase_outside_the_header_is_refused() {
    let mut seal = valid_seal();
    seal.bitcoin_header[MERKLE_ROOT_OFFSET] ^= 1;
    assert_eq!(check(&seal), Err(SealError::CoinbaseNotInHeader));
}

#[test]
fn a_coinbase_that_is_not_the_first_leaf_is_refused() {
    // The header's root is computed with the coinbase as the second leaf.
    let mut seal = valid_seal();
    let coinbase_txid = Sha256dHash::of(seal.coinbase_tx.as_slice());
    let root_at_index_one =
        merkle_root_from_branch(&coinbase_txid, seal.coinbase_branch.as_slice(), 1);
    seal.bitcoin_header = header_with_merkle_root(&root_at_index_one);
    assert_eq!(check(&seal), Err(SealError::CoinbaseNotInHeader));
}

#[test]
fn a_script_without_the_magic_is_refused() {
    let seal = seal_from_parts(&[0x03, 0x01, 0x02, 0x03, 0xfa, 0xbe, 0x6d], vec![], vec![]);
    assert_eq!(check(&seal), Err(SealError::NoMagic));
}

#[test]
fn a_script_with_the_magic_twice_is_refused() {
    let leaf = Sha256dHash(Seal::commitment(&block_hash(), &miner_address()).0);
    let mut input_script = commitment_script(&leaf, 1, 0);
    assert_eq!(
        check(&seal_from_parts(&input_script, vec![], vec![])),
        Ok(())
    );
    input_script.extend_from_slice(&MERGED_MINING_MAGIC);
    assert_eq!(
        check(&seal_from_parts(&input_script, vec![], vec![])),
        Err(SealError::RepeatedMagic)
    );
}

#[test]
fn a_commitment_cut_short_is_refused() {
    let leaf = Sha256dHash(Seal::commitment(&block_hash(), &miner_address()).0);
    let input_script = commitment_script(&leaf, 1, 0);
    assert_eq!(
        check(&seal_from_parts(&input_script, vec![], vec![])),
        Ok(())
    );
    // Every cut after the magic: in the aux root, the tree size or the slot nonce.
    let after_magic = 4 + MERGED_MINING_MAGIC.len();
    for script_len in after_magic..input_script.len() {
        assert_eq!(
            check(&seal_from_parts(
                &input_script[..script_len],
                vec![],
                vec![]
            )),
            Err(SealError::CommitmentTruncated),
            "script of {script_len} bytes"
        );
    }
}

#[test]
fn a_tree_size_that_disagrees_with_the_branch_is_refused() {
    let leaf = Sha256dHash(Seal::commitment(&block_hash(), &miner_address()).0);
    // A tree of two leaves, with no sibling given.
    let seal = seal_from_parts(&commitment_script(&leaf, 2, 0), vec![], vec![]);
    assert_eq!(check(&seal), Err(SealError::TreeSizeMismatch));
}

#[test]
fn a_leaf_in_another_slot_is_refused() {
    let aux_branch = vec![Sha256dHash([0xb1; 32]), Sha256dHash([0xb2; 32])];
    let slot_nonce = 7;
    let slot = expected_slot(slot_nonce, TEST_CHAIN_ID, aux_branch.len());
    let other_slot = (slot + 1) % 4;
    let leaf = Sha256dHash(Seal::commitment(&block_hash(), &miner_address()).0);
    let aux_root = merkle_root_from_branch(&leaf, &aux_branch, other_slot);
    let seal = seal_from_parts(
        &commitment_script(&aux_root, 4, slot_nonce),
        vec![],
        aux_branch,
    );
    assert_eq!(check(&seal), Err(SealError::WrongAuxRoot));
}

#[test]
fn expected_slot_follows_namecoin() {
    // rand = 12345; rand += 1; rand = rand * 1103515245 + 12345 (mod 2^32).
    let after_chain_id = 12_345u32 + 1;
    let slot = after_chain_id
        .wrapping_mul(1_103_515_245)
        .wrapping_add(12_345);
    assert_eq!(expected_slot(0, ChainId(1), 30), slot % (1 << 30));
    assert_eq!(expected_slot(0, ChainId(1), 0), 0);
    assert_eq!(expected_slot(u32::MAX, ChainId(u32::MAX), 3) >> 3, 0);
}

#[test]
fn merkle_root_from_branch_orders_nodes_by_the_leaf_index() {
    let leaf = Sha256dHash([1; 32]);
    let sibling = Sha256dHash([2; 32]);
    let mut left_then_right = [1u8; 64];
    left_then_right[32..].fill(2);
    let mut right_then_left = [2u8; 64];
    right_then_left[32..].fill(1);
    assert_eq!(
        merkle_root_from_branch(&leaf, &[sibling], 0),
        Sha256dHash::of(&left_then_right)
    );
    assert_eq!(
        merkle_root_from_branch(&leaf, &[sibling], 1),
        Sha256dHash::of(&right_then_left)
    );
    assert_eq!(merkle_root_from_branch(&leaf, &[], 0), leaf);
}

#[test]
fn coinbase_input_script_returns_the_script() {
    let input_script = [0xaa; 70];
    let coinbase_tx = coinbase_with_script(&input_script);
    assert_eq!(coinbase_input_script(&coinbase_tx), Ok(&input_script[..]));
}

#[test]
fn a_coinbase_no_longer_than_a_merkle_node_is_refused() {
    // A well-formed coinbase of exactly 64 bytes: a 1-byte input script and a 3-byte output
    // script.
    let coinbase_tx = coinbase_with_script(&[0x01]);
    assert_eq!(coinbase_tx.len(), 64);
    assert_eq!(
        coinbase_input_script(&coinbase_tx),
        Err(CoinbaseError::NotLongerThanAMerkleNode)
    );
    let one_byte_longer = coinbase_with_script(&[0x01, 0x02]);
    assert_eq!(
        coinbase_input_script(&one_byte_longer),
        Ok(&[0x01, 0x02][..])
    );
}

#[test]
fn malformed_coinbases_are_refused() {
    let coinbase_tx = coinbase_with_script(&[0xaa; 70]);

    for len in 65..coinbase_tx.len() {
        assert_eq!(
            coinbase_input_script(&coinbase_tx[..len]),
            Err(CoinbaseError::Truncated),
            "cut to {len} bytes"
        );
    }

    let mut trailing = coinbase_tx.clone();
    trailing.push(0);
    assert_eq!(
        coinbase_input_script(&trailing),
        Err(CoinbaseError::TrailingBytes)
    );

    // Offset 4 is the input count.
    let mut two_inputs = coinbase_tx.clone();
    two_inputs[4] = 2;
    assert_eq!(
        coinbase_input_script(&two_inputs),
        Err(CoinbaseError::NotOneInput)
    );
    // A witness serialization puts a zero marker there.
    let mut with_witness_marker = coinbase_tx.clone();
    with_witness_marker[4] = 0;
    assert_eq!(
        coinbase_input_script(&with_witness_marker),
        Err(CoinbaseError::NotOneInput)
    );

    // Offsets 5..37 are the previous transaction, 37..41 the previous output index.
    let mut spends_a_tx = coinbase_tx.clone();
    spends_a_tx[5] = 1;
    assert_eq!(
        coinbase_input_script(&spends_a_tx),
        Err(CoinbaseError::PreviousOutputNotNull)
    );
    let mut spends_an_output = coinbase_tx.clone();
    spends_an_output[37] = 0;
    assert_eq!(
        coinbase_input_script(&spends_an_output),
        Err(CoinbaseError::PreviousOutputNotNull)
    );

    // Offset 41 is the script length, 70: written in three bytes it is not canonical.
    let mut long_length = coinbase_tx[..41].to_vec();
    long_length.extend_from_slice(&[0xfd, 70, 0]);
    long_length.extend_from_slice(&coinbase_tx[42..]);
    assert_eq!(
        coinbase_input_script(&long_length),
        Err(CoinbaseError::NonCanonicalLength)
    );
}

#[test]
fn compact_sizes_are_read_at_every_width_and_only_when_canonical() {
    let read = |bytes: &[u8]| read_compact_size(&mut Reader::new(bytes));
    assert_eq!(read(&[0xfc]), Ok(0xfc));
    assert_eq!(read(&[0xfd, 0xfd, 0x00]), Ok(0xfd));
    assert_eq!(
        read(&[0xfd, 0xfc, 0x00]),
        Err(CoinbaseError::NonCanonicalLength)
    );
    assert_eq!(read(&[0xfe, 0x00, 0x00, 0x01, 0x00]), Ok(0x1_0000));
    assert_eq!(
        read(&[0xfe, 0xff, 0xff, 0x00, 0x00]),
        Err(CoinbaseError::NonCanonicalLength)
    );
    assert_eq!(read(&[0xff, 0, 0, 0, 0, 1, 0, 0, 0]), Ok(0x1_0000_0000));
    assert_eq!(
        read(&[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]),
        Err(CoinbaseError::NonCanonicalLength)
    );
    assert_eq!(read(&[0xfd, 0xfd]), Err(CoinbaseError::Truncated));
    assert_eq!(read(&[]), Err(CoinbaseError::Truncated));
}

#[test]
fn a_seal_with_a_malformed_coinbase_is_refused() {
    let mut seal = valid_seal();
    let mut coinbase_tx = seal.coinbase_tx.as_slice().to_vec();
    coinbase_tx.push(0);
    seal.coinbase_tx = BoundedBytes::new(coinbase_tx).expect("under the cap");
    assert_eq!(
        check(&seal),
        Err(SealError::Coinbase(CoinbaseError::TrailingBytes))
    );
}

#[test]
fn decoding_refuses_values_over_their_caps() {
    let seal = valid_seal();
    let encoded = seal.encode();
    assert_eq!(decode_exact::<Seal>(&encoded), Ok(seal));

    // The coinbase length follows the 32-byte address and the 80-byte header.
    let coinbase_len_offset = 32 + BITCOIN_HEADER_BYTES;
    let mut long_coinbase = encoded.clone();
    let over_cap = u32::try_from(MAX_COINBASE_TX_BYTES + 1).expect("fits");
    long_coinbase[coinbase_len_offset..coinbase_len_offset + 4]
        .copy_from_slice(&over_cap.to_le_bytes());
    assert_eq!(
        decode_exact::<Seal>(&long_coinbase),
        Err(DecodeError::LengthOverCap {
            type_name: "Seal.coinbase_tx",
            len: u64::from(over_cap),
            cap: MAX_COINBASE_TX_BYTES,
        })
    );

    assert!(
        BoundedVec::<Sha256dHash, MAX_AUX_BRANCH_LEN>::new(vec![
            Sha256dHash([0; 32]);
            MAX_AUX_BRANCH_LEN + 1
        ])
        .is_err()
    );

    for len in 0..encoded.len() {
        assert!(
            matches!(
                decode_exact::<Seal>(&encoded[..len]),
                Err(DecodeError::UnexpectedEnd { .. })
            ),
            "cut to {len} bytes"
        );
    }
}

#[test]
fn the_largest_seal_encodes_to_the_largest_size() {
    let largest = Seal {
        miner_address: miner_address(),
        bitcoin_header: [0xff; BITCOIN_HEADER_BYTES],
        coinbase_tx: BoundedBytes::new(vec![0xff; MAX_COINBASE_TX_BYTES]).expect("at the cap"),
        coinbase_branch: BoundedVec::new(vec![Sha256dHash([0xff; 32]); MAX_COINBASE_BRANCH_LEN])
            .expect("at the cap"),
        aux_branch: BoundedVec::new(vec![Sha256dHash([0xff; 32]); MAX_AUX_BRANCH_LEN])
            .expect("at the cap"),
    };
    let encoded = largest.encode();
    assert_eq!(encoded.len(), Seal::MAX_ENCODED_BYTES);
    assert_eq!(Seal::MAX_ENCODED_BYTES, 18_492);
    assert_eq!(decode_exact::<Seal>(&encoded), Ok(largest));
}

fn arbitrary_hashes(max_len: usize) -> impl Strategy<Value = Vec<Sha256dHash>> {
    prop::collection::vec(any::<[u8; 32]>().prop_map(Sha256dHash), 0..=max_len)
}

proptest! {
    #[test]
    fn seal_encoding_round_trips(
        miner_address in any::<[u8; 32]>(),
        header_seed in any::<[u8; 32]>(),
        coinbase_tx in prop::collection::vec(any::<u8>(), 0..512),
        coinbase_branch in arbitrary_hashes(MAX_COINBASE_BRANCH_LEN),
        aux_branch in arbitrary_hashes(MAX_AUX_BRANCH_LEN),
    ) {
        let mut bitcoin_header = [0u8; BITCOIN_HEADER_BYTES];
        bitcoin_header[..32].copy_from_slice(&header_seed);
        bitcoin_header[48..].copy_from_slice(&header_seed);
        let seal = Seal {
            miner_address: Address::from(miner_address),
            bitcoin_header,
            coinbase_tx: BoundedBytes::new(coinbase_tx).expect("under the cap"),
            coinbase_branch: BoundedVec::new(coinbase_branch).expect("under the cap"),
            aux_branch: BoundedVec::new(aux_branch).expect("under the cap"),
        };
        prop_assert_eq!(decode_exact::<Seal>(&seal.encode()), Ok(seal));
    }

    #[test]
    fn a_seal_in_any_tree_passes(
        aux_branch in arbitrary_hashes(8),
        slot_nonce in any::<u32>(),
        chain_id in any::<u32>(),
    ) {
        let seal = seal_in_tree(ChainId(chain_id), aux_branch, slot_nonce);
        prop_assert_eq!(seal.check(&block_hash(), ChainId(chain_id), Target::EASIEST), Ok(()));
    }
}
