//! SLH-DSA (FIPS 205), generic over its hash functions, at the 128s parameters.
//!
//! FIPS 205 defines SLH-DSA in terms of six tweakable hash functions (Section 4.1): `PRF`,
//! `PRF_msg`, `H_msg`, `F`, `H` and `T_l`, and instantiates them with SHA2 or SHAKE (Section 11).
//! This module implements the algorithms once, over any [`SlhHash`], so the same code runs under a
//! standard instantiation, checked against the FIPS 205 known-answer vectors, and under the
//! BLAKE2s instantiation of the `slh_blake2s` module, which a batch circuit can verify cheaply.
//!
//! The parameters are those of the 128s sets (FIPS 205 Table 2): n = 16, h = 63, d = 7, h' = 9,
//! a = 12, k = 14, lg_w = 4, m = 30. Function names and numbers follow FIPS 205.
//!
//! Signing walks the trees in the same order whatever the secret key; the indices it branches on
//! come from the message digest, which the signature reveals.

use zeroize::Zeroize;

/// The security parameter n: bytes of a hash value, a seed and a tree node.
pub const N: usize = 16;
/// The total tree height h.
pub const FULL_HEIGHT: usize = 63;
/// The number of hypertree layers d.
pub const LAYERS: usize = 7;
/// The height h' of one XMSS tree, h / d.
pub const TREE_HEIGHT: usize = 9;
/// The height a of one FORS tree.
pub const FORS_HEIGHT: usize = 12;
/// The number k of FORS trees.
pub const FORS_TREES: usize = 14;
/// lg_w, the bits per WOTS+ digit.
pub const LG_W: usize = 4;
/// The Winternitz parameter w, 2^lg_w.
pub const W: usize = 1 << LG_W;
/// len1, the WOTS+ digits of an n-byte message.
pub const LEN1: usize = 8 * N / LG_W;
/// len2, the WOTS+ digits of the checksum.
pub const LEN2: usize = 3;
/// len, the WOTS+ chains of one key.
pub const LEN: usize = LEN1 + LEN2;
/// m, the bytes of the message digest `H_msg` returns.
pub const DIGEST_BYTES: usize = 30;
/// Bytes of the digest that select the FORS leaves: ceil(k·a / 8).
pub const MD_BYTES: usize = (FORS_TREES * FORS_HEIGHT).div_ceil(8);
/// Bytes of the digest that select the hypertree's bottom tree: ceil((h - h/d) / 8).
pub const TREE_INDEX_BYTES: usize = (FULL_HEIGHT - TREE_HEIGHT).div_ceil(8);
/// Bytes of the digest that select the leaf in that tree: ceil(h / 8d).
pub const LEAF_INDEX_BYTES: usize = FULL_HEIGHT.div_ceil(8 * LAYERS);
/// Bytes of a public key: PK.seed || PK.root.
pub const PUBLIC_KEY_BYTES: usize = 2 * N;
/// Bytes of a key-generation seed: SK.seed || SK.prf || PK.seed.
pub const SEED_BYTES: usize = 3 * N;
/// Bytes of one FORS signature: k secret values and k authentication paths of a nodes.
pub const FORS_SIGNATURE_BYTES: usize = FORS_TREES * (1 + FORS_HEIGHT) * N;
/// Bytes of one XMSS signature: len WOTS+ values and an authentication path of h' nodes.
pub const XMSS_SIGNATURE_BYTES: usize = (LEN + TREE_HEIGHT) * N;
/// Bytes of a signature: the randomizer R, the FORS signature and d XMSS signatures.
pub const SIGNATURE_BYTES: usize = N + FORS_SIGNATURE_BYTES + LAYERS * XMSS_SIGNATURE_BYTES;

const _: () = assert!(MD_BYTES + TREE_INDEX_BYTES + LEAF_INDEX_BYTES == DIGEST_BYTES);
const _: () = assert!(
    SIGNATURE_BYTES == 7_856,
    "the 128s signature size of FIPS 205 Table 2"
);

/// One hash value of n bytes.
pub type Node = [u8; N];

/// The kinds of address (FIPS 205 Section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AdrsType {
    WotsHash = 0,
    WotsPk = 1,
    Tree = 2,
    ForsTree = 3,
    ForsRoots = 4,
    WotsPrf = 5,
    ForsPrf = 6,
}

/// A hash address (FIPS 205 Section 4.2): which tree, key, chain and position a hash call is for.
/// Its fields hold the values; each [`SlhHash`] encodes them its own way. The last three words
/// are named by their WOTS+ and tree roles: the key pair, the chain address or tree height, and
/// the hash address or tree index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs {
    pub layer: u32,
    /// The tree address; at most 2^54 here, under FIPS 205's 96 bits.
    pub tree: u64,
    pub kind: u32,
    pub keypair: u32,
    pub chain_or_height: u32,
    pub hash_or_index: u32,
}

impl Adrs {
    /// `setTypeAndClear`: sets the type and zeroes the three words after it.
    fn set_type_and_clear(&mut self, kind: AdrsType) {
        self.kind = kind as u32;
        self.keypair = 0;
        self.chain_or_height = 0;
        self.hash_or_index = 0;
    }

    /// FIPS 205's 32-byte encoding: the layer (4 bytes), the tree (12 bytes), the type, the key
    /// pair, the chain or height, and the hash or index (4 bytes each), all big-endian.
    pub fn fips_bytes(&self) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[0..4].copy_from_slice(&self.layer.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.tree.to_be_bytes());
        bytes[16..20].copy_from_slice(&self.kind.to_be_bytes());
        bytes[20..24].copy_from_slice(&self.keypair.to_be_bytes());
        bytes[24..28].copy_from_slice(&self.chain_or_height.to_be_bytes());
        bytes[28..32].copy_from_slice(&self.hash_or_index.to_be_bytes());
        bytes
    }
}

/// The six tweakable hash functions SLH-DSA is defined over (FIPS 205 Section 4.1), each taking
/// the public seed and a hash address where FIPS 205 does.
pub trait SlhHash {
    /// `PRF(PK.seed, SK.seed, ADRS)`: a secret WOTS+ or FORS value.
    fn prf(pk_seed: &Node, sk_seed: &Node, adrs: &Adrs) -> Node;
    /// `PRF_msg(SK.prf, opt_rand, M)`: the signature's randomizer R.
    fn prf_msg(sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Node;
    /// `H_msg(R, PK.seed, PK.root, M)`: the m-byte message digest.
    fn h_msg(
        randomizer: &Node,
        pk_seed: &Node,
        pk_root: &Node,
        message: &[u8],
    ) -> [u8; DIGEST_BYTES];
    /// `F(PK.seed, ADRS, M1)`: one chain step or one FORS leaf.
    fn f(pk_seed: &Node, adrs: &Adrs, value: &Node) -> Node;
    /// `H(PK.seed, ADRS, M2)`: a tree node from its two children.
    fn h(pk_seed: &Node, adrs: &Adrs, left: &Node, right: &Node) -> Node;
    /// `T_l(PK.seed, ADRS, M_l)`: compression of l values, a WOTS+ key or the FORS roots.
    fn t(pk_seed: &Node, adrs: &Adrs, values: &[Node]) -> Node;
}

/// FIPS 205 Algorithm 4, `base_2b`: the first `out_len` `b`-bit digits of `bytes`, read as a
/// big-endian bit string. `b` is at most 16, and `bytes` must hold `out_len·b` bits.
pub fn base_2b(bytes: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut digits = Vec::with_capacity(out_len);
    let mut byte_index = 0;
    let mut num_bits = 0;
    let mut total: u32 = 0;
    for _ in 0..out_len {
        while num_bits < b {
            total = (total << 8) | u32::from(bytes[byte_index]);
            byte_index += 1;
            num_bits += 8;
        }
        num_bits -= b;
        digits.push((total >> num_bits) & ((1 << b) - 1));
        total &= (1 << num_bits) - 1;
    }
    digits
}

/// The len WOTS+ digits of an n-byte message: its len1 base-w digits, then the len2 digits of its
/// checksum (FIPS 205 Algorithms 7 and 8, lines 1 to 9).
pub fn wots_digits(message: &Node) -> [u32; LEN] {
    let mut digits = [0; LEN];
    let message_digits = base_2b(message, LG_W, LEN1);
    let checksum: u32 = message_digits
        .iter()
        .map(|digit| (W as u32 - 1) - digit)
        .sum();
    // Shifted left so the len2 digits fill whole bytes: (8 - (len2·lg_w mod 8)) mod 8 = 4.
    let checksum = checksum << ((8 - ((LEN2 * LG_W) % 8)) % 8);
    let checksum_bytes = (checksum as u16).to_be_bytes();
    digits[..LEN1].copy_from_slice(&message_digits);
    digits[LEN1..].copy_from_slice(&base_2b(&checksum_bytes, LG_W, LEN2));
    digits
}

/// FIPS 205 Algorithm 5, `chain`: `steps` applications of F from `value`, starting at hash
/// address `start`.
fn chain<Hs: SlhHash>(
    value: &Node,
    start: u32,
    steps: u32,
    pk_seed: &Node,
    adrs: &mut Adrs,
) -> Node {
    let mut node = *value;
    for hash_address in start..start + steps {
        adrs.hash_or_index = hash_address;
        node = Hs::f(pk_seed, adrs, &node);
    }
    node
}

/// FIPS 205 Algorithm 6, `wots_pkGen`.
fn wots_pk_gen<Hs: SlhHash>(sk_seed: &Node, pk_seed: &Node, adrs: &mut Adrs) -> Node {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(AdrsType::WotsPrf);
    sk_adrs.keypair = adrs.keypair;
    let mut ends = [[0; N]; LEN];
    for (chain_index, end) in (0u32..).zip(ends.iter_mut()) {
        sk_adrs.chain_or_height = chain_index;
        let mut secret = Hs::prf(pk_seed, sk_seed, &sk_adrs);
        adrs.chain_or_height = chain_index;
        *end = chain::<Hs>(&secret, 0, W as u32 - 1, pk_seed, adrs);
        secret.zeroize();
    }
    wots_compress::<Hs>(&ends, pk_seed, adrs)
}

/// The end of `wots_pkGen` and `wots_pkFromSig`: T_len of the chain ends under a WOTS_PK address
/// for `adrs`'s key pair.
fn wots_compress<Hs: SlhHash>(ends: &[Node; LEN], pk_seed: &Node, adrs: &Adrs) -> Node {
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(AdrsType::WotsPk);
    pk_adrs.keypair = adrs.keypair;
    Hs::t(pk_seed, &pk_adrs, ends)
}

/// FIPS 205 Algorithm 7, `wots_sign`.
fn wots_sign<Hs: SlhHash>(
    message: &Node,
    sk_seed: &Node,
    pk_seed: &Node,
    adrs: &mut Adrs,
    signature: &mut Vec<u8>,
) {
    let digits = wots_digits(message);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(AdrsType::WotsPrf);
    sk_adrs.keypair = adrs.keypair;
    for (chain_index, digit) in (0u32..).zip(digits) {
        sk_adrs.chain_or_height = chain_index;
        let mut secret = Hs::prf(pk_seed, sk_seed, &sk_adrs);
        adrs.chain_or_height = chain_index;
        signature.extend_from_slice(&chain::<Hs>(&secret, 0, digit, pk_seed, adrs));
        secret.zeroize();
    }
}

/// FIPS 205 Algorithm 8, `wots_pkFromSig`.
fn wots_pk_from_sig<Hs: SlhHash>(
    signature: &[Node],
    message: &Node,
    pk_seed: &Node,
    adrs: &mut Adrs,
) -> Node {
    let digits = wots_digits(message);
    let mut ends = [[0; N]; LEN];
    for (chain_index, ((end, value), digit)) in
        (0u32..).zip(ends.iter_mut().zip(signature).zip(digits))
    {
        adrs.chain_or_height = chain_index;
        *end = chain::<Hs>(value, digit, W as u32 - 1 - digit, pk_seed, adrs);
    }
    wots_compress::<Hs>(&ends, pk_seed, adrs)
}

/// FIPS 205 Algorithm 9, `xmss_node`: the node at height `height` and index `index`.
fn xmss_node<Hs: SlhHash>(
    sk_seed: &Node,
    index: u32,
    height: u32,
    pk_seed: &Node,
    adrs: &mut Adrs,
) -> Node {
    if height == 0 {
        adrs.set_type_and_clear(AdrsType::WotsHash);
        adrs.keypair = index;
        return wots_pk_gen::<Hs>(sk_seed, pk_seed, adrs);
    }
    let left = xmss_node::<Hs>(sk_seed, 2 * index, height - 1, pk_seed, adrs);
    let right = xmss_node::<Hs>(sk_seed, 2 * index + 1, height - 1, pk_seed, adrs);
    adrs.set_type_and_clear(AdrsType::Tree);
    adrs.chain_or_height = height;
    adrs.hash_or_index = index;
    Hs::h(pk_seed, adrs, &left, &right)
}

/// FIPS 205 Algorithm 10, `xmss_sign`.
fn xmss_sign<Hs: SlhHash>(
    message: &Node,
    sk_seed: &Node,
    leaf: u32,
    pk_seed: &Node,
    adrs: &mut Adrs,
    signature: &mut Vec<u8>,
) {
    let mut auth = [[0; N]; TREE_HEIGHT];
    for (height, node) in (0u32..).zip(auth.iter_mut()) {
        let sibling = (leaf >> height) ^ 1;
        *node = xmss_node::<Hs>(sk_seed, sibling, height, pk_seed, adrs);
    }
    adrs.set_type_and_clear(AdrsType::WotsHash);
    adrs.keypair = leaf;
    wots_sign::<Hs>(message, sk_seed, pk_seed, adrs, signature);
    for node in &auth {
        signature.extend_from_slice(node);
    }
}

/// FIPS 205 Algorithm 11, `xmss_pkFromSig`.
fn xmss_pk_from_sig<Hs: SlhHash>(
    leaf: u32,
    signature: &[Node],
    message: &Node,
    pk_seed: &Node,
    adrs: &mut Adrs,
) -> Node {
    let (wots_signature, auth) = signature.split_at(LEN);
    adrs.set_type_and_clear(AdrsType::WotsHash);
    adrs.keypair = leaf;
    let mut node = wots_pk_from_sig::<Hs>(wots_signature, message, pk_seed, adrs);
    adrs.set_type_and_clear(AdrsType::Tree);
    adrs.hash_or_index = leaf;
    for (height, sibling) in (0u32..).zip(auth) {
        adrs.chain_or_height = height + 1;
        if (leaf >> height).is_multiple_of(2) {
            adrs.hash_or_index /= 2;
            node = Hs::h(pk_seed, adrs, &node, sibling);
        } else {
            adrs.hash_or_index = (adrs.hash_or_index - 1) / 2;
            node = Hs::h(pk_seed, adrs, sibling, &node);
        }
    }
    node
}

/// The layer-`layer` tree and leaf of the hypertree path to bottom tree `tree`, leaf `leaf`
/// (FIPS 205 Algorithms 12 and 13, lines 6 and 7).
fn layer_position(tree: u64, leaf: u32, layer: usize) -> (u64, u32) {
    if layer == 0 {
        return (tree, leaf);
    }
    let shift = TREE_HEIGHT * (layer - 1);
    let layer_leaf = ((tree >> shift) & ((1 << TREE_HEIGHT) - 1)) as u32;
    (tree >> (shift + TREE_HEIGHT), layer_leaf)
}

/// FIPS 205 Algorithm 12, `ht_sign`.
fn ht_sign<Hs: SlhHash>(
    message: &Node,
    sk_seed: &Node,
    pk_seed: &Node,
    tree: u64,
    leaf: u32,
    signature: &mut Vec<u8>,
) {
    let mut root = *message;
    for layer in 0..LAYERS {
        let (layer_tree, layer_leaf) = layer_position(tree, leaf, layer);
        let mut adrs = Adrs {
            layer: layer as u32,
            tree: layer_tree,
            ..Adrs::default()
        };
        let start = signature.len();
        xmss_sign::<Hs>(&root, sk_seed, layer_leaf, pk_seed, &mut adrs, signature);
        if layer < LAYERS - 1 {
            let xmss_signature = nodes(&signature[start..]);
            root = xmss_pk_from_sig::<Hs>(layer_leaf, &xmss_signature, &root, pk_seed, &mut adrs);
        }
    }
}

/// FIPS 205 Algorithm 13, `ht_verify`, returning the root it computes.
fn ht_root<Hs: SlhHash>(
    message: &Node,
    signature: &[Node],
    pk_seed: &Node,
    tree: u64,
    leaf: u32,
) -> Node {
    let mut node = *message;
    let (xmss_signatures, _) = signature.as_chunks::<{ LEN + TREE_HEIGHT }>();
    for (layer, xmss_signature) in xmss_signatures.iter().enumerate() {
        let (layer_tree, layer_leaf) = layer_position(tree, leaf, layer);
        let mut adrs = Adrs {
            layer: layer as u32,
            tree: layer_tree,
            ..Adrs::default()
        };
        node = xmss_pk_from_sig::<Hs>(layer_leaf, xmss_signature, &node, pk_seed, &mut adrs);
    }
    node
}

/// FIPS 205 Algorithm 14, `fors_skGen`.
fn fors_sk_gen<Hs: SlhHash>(sk_seed: &Node, pk_seed: &Node, adrs: &Adrs, index: u32) -> Node {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(AdrsType::ForsPrf);
    sk_adrs.keypair = adrs.keypair;
    sk_adrs.hash_or_index = index;
    Hs::prf(pk_seed, sk_seed, &sk_adrs)
}

/// FIPS 205 Algorithm 15, `fors_node`.
fn fors_node<Hs: SlhHash>(
    sk_seed: &Node,
    index: u32,
    height: u32,
    pk_seed: &Node,
    adrs: &mut Adrs,
) -> Node {
    if height == 0 {
        let mut secret = fors_sk_gen::<Hs>(sk_seed, pk_seed, adrs, index);
        adrs.chain_or_height = 0;
        adrs.hash_or_index = index;
        let node = Hs::f(pk_seed, adrs, &secret);
        secret.zeroize();
        return node;
    }
    let left = fors_node::<Hs>(sk_seed, 2 * index, height - 1, pk_seed, adrs);
    let right = fors_node::<Hs>(sk_seed, 2 * index + 1, height - 1, pk_seed, adrs);
    adrs.chain_or_height = height;
    adrs.hash_or_index = index;
    Hs::h(pk_seed, adrs, &left, &right)
}

/// The k FORS leaf indices a message digest selects (FIPS 205 Algorithms 16 and 17, line 1).
pub fn fors_indices(md: &[u8]) -> Vec<u32> {
    base_2b(md, FORS_HEIGHT, FORS_TREES)
}

/// FIPS 205 Algorithm 16, `fors_sign`.
fn fors_sign<Hs: SlhHash>(
    md: &[u8],
    sk_seed: &Node,
    pk_seed: &Node,
    adrs: &mut Adrs,
    signature: &mut Vec<u8>,
) {
    for (tree_index, leaf) in (0u32..).zip(fors_indices(md)) {
        let mut secret =
            fors_sk_gen::<Hs>(sk_seed, pk_seed, adrs, (tree_index << FORS_HEIGHT) + leaf);
        signature.extend_from_slice(&secret);
        secret.zeroize();
        for height in 0..FORS_HEIGHT as u32 {
            let sibling = (leaf >> height) ^ 1;
            let index = (tree_index << (FORS_HEIGHT as u32 - height)) + sibling;
            signature.extend_from_slice(&fors_node::<Hs>(sk_seed, index, height, pk_seed, adrs));
        }
    }
}

/// FIPS 205 Algorithm 17, `fors_pkFromSig`.
fn fors_pk_from_sig<Hs: SlhHash>(
    signature: &[Node],
    md: &[u8],
    pk_seed: &Node,
    adrs: &mut Adrs,
) -> Node {
    let mut roots = [[0; N]; FORS_TREES];
    for ((tree_index, leaf), (root, tree_signature)) in (0u32..).zip(fors_indices(md)).zip(
        roots
            .iter_mut()
            .zip(signature.as_chunks::<{ 1 + FORS_HEIGHT }>().0),
    ) {
        let (secret, auth) = tree_signature.split_at(1);
        adrs.chain_or_height = 0;
        adrs.hash_or_index = (tree_index << FORS_HEIGHT) + leaf;
        let mut node = Hs::f(pk_seed, adrs, &secret[0]);
        for (height, sibling) in (0u32..).zip(auth) {
            adrs.chain_or_height = height + 1;
            if (leaf >> height).is_multiple_of(2) {
                adrs.hash_or_index /= 2;
                node = Hs::h(pk_seed, adrs, &node, sibling);
            } else {
                adrs.hash_or_index = (adrs.hash_or_index - 1) / 2;
                node = Hs::h(pk_seed, adrs, sibling, &node);
            }
        }
        *root = node;
    }
    let mut roots_adrs = *adrs;
    roots_adrs.set_type_and_clear(AdrsType::ForsRoots);
    roots_adrs.keypair = adrs.keypair;
    Hs::t(pk_seed, &roots_adrs, &roots)
}

/// The FORS digest, the bottom tree and the leaf in it that a message digest selects (FIPS 205
/// Algorithms 19 and 20, lines 6 to 9).
pub fn split_digest(digest: &[u8; DIGEST_BYTES]) -> (&[u8], u64, u32) {
    let (md, rest) = digest.split_at(MD_BYTES);
    let (tree_bytes, leaf_bytes) = rest.split_at(TREE_INDEX_BYTES);
    let tree = tree_bytes
        .iter()
        .fold(0u64, |total, byte| (total << 8) | u64::from(*byte))
        & ((1 << (FULL_HEIGHT - TREE_HEIGHT)) - 1);
    let leaf = leaf_bytes
        .iter()
        .fold(0u32, |total, byte| (total << 8) | u32::from(*byte))
        & ((1 << TREE_HEIGHT) - 1);
    (md, tree, leaf)
}

/// FIPS 205 Algorithm 18, `slh_keygen_internal`: PK.root for the seeds.
pub fn keygen_internal<Hs: SlhHash>(sk_seed: &Node, pk_seed: &Node) -> Node {
    let mut adrs = Adrs {
        layer: LAYERS as u32 - 1,
        ..Adrs::default()
    };
    xmss_node::<Hs>(sk_seed, 0, TREE_HEIGHT as u32, pk_seed, &mut adrs)
}

/// A secret key: SK.seed, SK.prf, PK.seed and PK.root. Zeroized on drop.
pub struct SecretKey {
    pub sk_seed: Node,
    pub sk_prf: Node,
    pub pk_seed: Node,
    pub pk_root: Node,
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

/// FIPS 205 Algorithm 19, `slh_sign_internal`: the [`SIGNATURE_BYTES`]-byte signature of
/// `message` with randomness `opt_rand`, which is PK.seed for deterministic signing.
pub fn sign_internal<Hs: SlhHash>(message: &[u8], key: &SecretKey, opt_rand: &Node) -> Vec<u8> {
    let mut signature = Vec::with_capacity(SIGNATURE_BYTES);
    let randomizer = Hs::prf_msg(&key.sk_prf, opt_rand, message);
    signature.extend_from_slice(&randomizer);
    let digest = Hs::h_msg(&randomizer, &key.pk_seed, &key.pk_root, message);
    let (md, tree, leaf) = split_digest(&digest);
    let mut adrs = Adrs {
        tree,
        ..Adrs::default()
    };
    adrs.set_type_and_clear(AdrsType::ForsTree);
    adrs.keypair = leaf;
    let fors_start = signature.len();
    fors_sign::<Hs>(md, &key.sk_seed, &key.pk_seed, &mut adrs, &mut signature);
    let fors_signature = nodes(&signature[fors_start..]);
    let fors_pk = fors_pk_from_sig::<Hs>(&fors_signature, md, &key.pk_seed, &mut adrs);
    ht_sign::<Hs>(
        &fors_pk,
        &key.sk_seed,
        &key.pk_seed,
        tree,
        leaf,
        &mut signature,
    );
    debug_assert_eq!(signature.len(), SIGNATURE_BYTES);
    signature
}

/// FIPS 205 Algorithm 20, `slh_verify_internal`: whether `signature` signs `message` for the
/// public key PK.seed || PK.root. A signature of any other length does not.
pub fn verify_internal<Hs: SlhHash>(
    message: &[u8],
    signature: &[u8],
    pk_seed: &Node,
    pk_root: &Node,
) -> bool {
    if signature.len() != SIGNATURE_BYTES {
        return false;
    }
    let signature = nodes(signature);
    let (randomizer, rest) = signature.split_at(1);
    let (fors_signature, ht_signature) = rest.split_at(FORS_TREES * (1 + FORS_HEIGHT));
    let digest = Hs::h_msg(&randomizer[0], pk_seed, pk_root, message);
    let (md, tree, leaf) = split_digest(&digest);
    let mut adrs = Adrs {
        tree,
        ..Adrs::default()
    };
    adrs.set_type_and_clear(AdrsType::ForsTree);
    adrs.keypair = leaf;
    let fors_pk = fors_pk_from_sig::<Hs>(fors_signature, md, pk_seed, &mut adrs);
    ht_root::<Hs>(&fors_pk, ht_signature, pk_seed, tree, leaf) == *pk_root
}

/// The message pure SLH-DSA signs for `message` under `context` (FIPS 205 Algorithms 22 and 24):
/// `0x00 || |context| || context || message`. `None` if `context` is over 255 bytes.
pub fn pure_message(context: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let context_len = u8::try_from(context.len()).ok()?;
    Some([&[0, context_len], context, message].concat())
}

/// `bytes` as n-byte nodes. Its length must be a multiple of n.
fn nodes(bytes: &[u8]) -> Vec<Node> {
    let (nodes, rest) = bytes.as_chunks::<N>();
    debug_assert!(rest.is_empty(), "a whole number of nodes");
    nodes.to_vec()
}

#[cfg(test)]
#[path = "slh_dsa_test.rs"]
mod slh_dsa_test;
