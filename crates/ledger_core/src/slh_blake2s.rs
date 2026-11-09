//! SLH-BLAKE2s-128s: SLH-DSA (FIPS 205) at the 128s parameters, with its six hash functions
//! instantiated with BLAKE2s-256, the ledger's hash, as design Section 7.3 suggests: verifying a
//! signature is then about four thousand BLAKE2s compressions, which the batch circuit proves
//! with its native BLAKE2s gate.
//!
//! This is not a FIPS 205 parameter set, and no official vectors exist for it. The algorithms are
//! the `slh_dsa` module's, which pass the FIPS 205 vectors under SHAKE; only the instantiation
//! below is this repository's own. It follows FIPS 205's SHAKE instantiation (Section 11.1), every
//! function hashing its inputs concatenated, with two changes made for the circuit:
//!
//! 1. Each function is the ledger hash under its own 8-byte domain tag (see `hash`), so the
//!    framing before the inputs is 12 bytes and every input starts on a 32-bit word.
//! 2. The address is 20 bytes, five little-endian words, rather than FIPS 205's 32: the layer and
//!    the type share a word (low and high 16 bits), the tree takes two words (low, then high),
//!    the key pair and the chain address or tree height share a word, and the hash address or
//!    tree index takes the last. Every value the 128s parameters produce fits its field.
//!
//! So `F(PK.seed, ADRS, M1)` hashes 12 + 16 + 20 + 16 = 64 bytes, one BLAKE2s block, as does
//! `PRF`; every output is cut to its first n = 16 bytes, and `H_msg`'s to m = 30. The hash is
//! named here rather than through `LedgerHasher`, since the circuit proves BLAKE2s and nothing
//! else.
//!
//! `PRF` and `PRF_msg` take secrets: the buffers this module assembles them in are zeroized, but
//! the `blake2` hasher's own copy of its input is not, since `blake2` 0.10 has no zeroize support.

use zeroize::{Zeroize, Zeroizing};

use crate::hash::{Blake2s256, DomainTag, LedgerHash};
use crate::slh_dsa::{Adrs, DIGEST_BYTES, N, Node, SlhHash};

/// Domain tag of `F`, a chain step or FORS leaf.
pub const F_TAG: DomainTag = DomainTag::new("SLH-F/v0");
/// Domain tag of `H`, a tree node.
pub const H_TAG: DomainTag = DomainTag::new("SLH-H/v0");
/// Domain tag of `T_l`, a WOTS+ key or the FORS roots.
pub const T_TAG: DomainTag = DomainTag::new("SLH-T/v0");
/// Domain tag of `PRF`, a secret WOTS+ or FORS value.
pub const PRF_TAG: DomainTag = DomainTag::new("SLH-P/v0");
/// Domain tag of `PRF_msg`, the randomizer R.
pub const PRF_MSG_TAG: DomainTag = DomainTag::new("SLH-R/v0");
/// Domain tag of `H_msg`, the message digest.
pub const H_MSG_TAG: DomainTag = DomainTag::new("SLH-D/v0");

/// Words of an encoded address.
pub const ADRS_WORDS: usize = 5;

const _: () = {
    let tags = [F_TAG, H_TAG, T_TAG, PRF_TAG, PRF_MSG_TAG, H_MSG_TAG];
    let mut index = 0;
    while index < tags.len() {
        assert!(
            tags[index].as_str().len() == 8,
            "8-byte tags keep inputs word-aligned"
        );
        index += 1;
    }
};

/// The address as five 32-bit words: layer | type << 16, the tree's low and high 32 bits,
/// key pair | (chain address or tree height) << 16, and the hash address or tree index.
pub fn adrs_words(adrs: &Adrs) -> [u32; ADRS_WORDS] {
    debug_assert!(
        adrs.layer < 1 << 16
            && adrs.kind < 1 << 16
            && adrs.keypair < 1 << 16
            && adrs.chain_or_height < 1 << 16,
        "the 128s parameters keep these fields under 16 bits"
    );
    [
        adrs.layer | (adrs.kind << 16),
        adrs.tree as u32,
        (adrs.tree >> 32) as u32,
        adrs.keypair | (adrs.chain_or_height << 16),
        adrs.hash_or_index,
    ]
}

/// The address's 20 bytes: its words, little-endian.
fn adrs_bytes(adrs: &Adrs) -> [u8; 4 * ADRS_WORDS] {
    let mut bytes = [0; 4 * ADRS_WORDS];
    for (chunk, word) in bytes
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(adrs_words(adrs))
    {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// The first n bytes of the ledger hash of `parts`, concatenated, under `tag`.
fn hash_n(tag: DomainTag, parts: &[&[u8]]) -> Node {
    truncate(Blake2s256::hash(tag, &parts.concat()).0)
}

/// The first n bytes of the ledger hash under `tag` of the public seed, the address and the
/// `M` values, assembled on the stack, which is zeroized after: `F`, `PRF` and `H`, millions of
/// calls per signature.
fn hash_n_fixed<const VALUES: usize>(
    tag: DomainTag,
    pk_seed: &Node,
    adrs: &Adrs,
    values: [&Node; VALUES],
) -> Node {
    const HEADER: usize = N + 4 * ADRS_WORDS;
    let mut data = [0u8; HEADER + 2 * N];
    data[..N].copy_from_slice(pk_seed);
    data[N..HEADER].copy_from_slice(&adrs_bytes(adrs));
    for (chunk, value) in data[HEADER..].as_chunks_mut::<N>().0.iter_mut().zip(values) {
        chunk.copy_from_slice(value);
    }
    let node = truncate(Blake2s256::hash(tag, &data[..HEADER + VALUES * N]).0);
    data.zeroize();
    node
}

fn truncate(digest: [u8; 32]) -> Node {
    digest[..N]
        .try_into()
        .expect("a 32-byte digest has n bytes")
}

/// The BLAKE2s instantiation of SLH-DSA's hash functions.
#[derive(Clone, Copy, Debug, Default)]
pub struct Blake2sSlh;

impl SlhHash for Blake2sSlh {
    fn prf(pk_seed: &Node, sk_seed: &Node, adrs: &Adrs) -> Node {
        hash_n_fixed(PRF_TAG, pk_seed, adrs, [sk_seed])
    }

    fn prf_msg(sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Node {
        let data = Zeroizing::new([sk_prf.as_slice(), opt_rand, message].concat());
        truncate(Blake2s256::hash(PRF_MSG_TAG, &data).0)
    }

    fn h_msg(
        randomizer: &Node,
        pk_seed: &Node,
        pk_root: &Node,
        message: &[u8],
    ) -> [u8; DIGEST_BYTES] {
        let data = [randomizer.as_slice(), pk_seed, pk_root, message].concat();
        Blake2s256::hash(H_MSG_TAG, &data).0[..DIGEST_BYTES]
            .try_into()
            .expect("a 32-byte digest has m bytes")
    }

    fn f(pk_seed: &Node, adrs: &Adrs, value: &Node) -> Node {
        hash_n_fixed(F_TAG, pk_seed, adrs, [value])
    }

    fn h(pk_seed: &Node, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        hash_n_fixed(H_TAG, pk_seed, adrs, [left, right])
    }

    fn t(pk_seed: &Node, adrs: &Adrs, values: &[Node]) -> Node {
        let adrs_bytes = adrs_bytes(adrs);
        let mut parts: Vec<&[u8]> = Vec::with_capacity(2 + values.len());
        parts.push(pk_seed);
        parts.push(&adrs_bytes);
        parts.extend(values.iter().map(|value| value.as_slice()));
        hash_n(T_TAG, &parts)
    }
}

#[cfg(test)]
#[path = "slh_blake2s_test.rs"]
mod slh_blake2s_test;
