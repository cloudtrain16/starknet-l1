//! Recursive authorization proofs end to end, under a small config so they prove in seconds on a
//! laptop: one signature per leaf, a 2^19-row trace and 4 FRI queries, which is no security at all
//! but the same circuits, tree and checks as the standard config. On a CI runner each takes
//! minutes, so they are ignored there except in the merge queue.
//!
//! Three transactions make three leaves: the first two fold, and the third is carried up and
//! folded with that fold. The proof verifies for exactly their `(tx_id, key_hash)` entries, in
//! order. A reordered, shortened, extended or changed list, a verifier of another config, and
//! changed, truncated or extended proof bytes are each refused with their exact error.
//!
//! A proof whose transactions are pushed one by one as they arrive is the same proof, and a
//! transaction the circuit cannot prove is refused on its push without ending the proof.
//!
//! The proofs of three lists combine, one after the other, into one proof of the same size
//! that verifies for those lists in that order, up to the repeats that fill a leaf or a fold
//! (a list's last entry repeated gives the same tree, as within one list).

use circuit_common::finalize::ComponentSizes;
use circuit_proofs::{
    AuthorizationProofConfig, AuthorizationProver, AuthorizationVerifier, CombinedSide,
    ProofFormat, ProveError, TxSignature, VerifyError, circuit_keys,
};
use fakes::FakeTxGenerator;
use ledger_core::{
    Authorization, AuthorizationError, Digest, KeyHash, Signature, SignatureScheme, TxHash,
};
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;
use stwo::core::fri::FriConfig;

/// The first byte after the 16-byte channel salt, where the serializer writes the trace
/// commitment today. The tamper check does not depend on that layout: a flipped bit anywhere in
/// the proof must be refused.
const TRACE_ROOT_OFFSET: usize = 16;

#[test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
fn test_a_proof_verifies_for_its_own_list_only() {
    let config = small_config(1, 1 << 19);
    let prover = AuthorizationProver::new(&config).expect("the config fits");
    let verifier = verifier_of(&config);
    let signatures = signed(4);
    let [first, second, third, fourth] = [0, 1, 2, 3].map(|index| signatures[index].entry());
    let proof = prover
        .prove(&signatures[..3])
        .expect("all three are authorized");
    assert_eq!(verifier.verify(&proof, &[first, second, third]), Ok(()));

    let other_key_hash = AuthorizationEntry {
        key_hash: KeyHash(Digest([0x5e; 32])),
        ..second
    };
    let other_tx_id = AuthorizationEntry {
        tx_id: TxHash(Digest([0x5f; 32])),
        ..second
    };
    let refused: [(&str, Vec<AuthorizationEntry>); 7] = [
        ("first two swapped", vec![second, first, third]),
        ("last two swapped", vec![first, third, second]),
        ("another key hash", vec![first, other_key_hash, third]),
        ("another transaction ID", vec![first, other_tx_id, third]),
        ("another transaction", vec![first, second, fourth]),
        ("the last entry dropped", vec![first, second]),
        ("an entry added", vec![first, second, third, fourth]),
    ];
    for (change, list) in refused {
        assert_eq!(
            verifier.verify(&proof, &list),
            Err(VerifyError::Rejected),
            "{change}"
        );
    }

    // One flipped bit anywhere in the proof is refused: just past the salt, where the trace
    // commitment sits in today's layout, then a spread of offsets through the rest.
    let num_bytes = proof.len();
    let tamper_offsets = [TRACE_ROOT_OFFSET]
        .into_iter()
        .chain((1..8).map(|eighth| num_bytes * eighth / 8));
    for offset in tamper_offsets {
        let mut tampered = proof.clone();
        tampered[offset] ^= 1;
        assert_eq!(
            verifier.verify(&tampered, &[first, second, third]),
            Err(VerifyError::Rejected),
            "bit flipped at byte {offset} of {num_bytes}"
        );
    }
    assert_eq!(
        verifier.verify(&proof[..num_bytes - 1], &[first, second, third]),
        Err(VerifyError::Malformed),
        "truncated"
    );
    let mut extended = proof.clone();
    extended.push(0);
    assert_eq!(
        verifier.verify(&extended, &[first, second, third]),
        Err(VerifyError::Malformed),
        "extended"
    );
}

#[test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
fn test_one_transaction_is_a_leaf_folded_with_itself() {
    let config = small_config(1, 1 << 19);
    let prover = AuthorizationProver::new(&config).expect("the config fits");
    let verifier = verifier_of(&config);
    let signatures = signed(2);
    let [first, second] = [0, 1].map(|index| signatures[index].entry());
    let proof = prover.prove(&signatures[..1]).expect("authorized");
    assert_eq!(verifier.verify(&proof, &[first]), Ok(()));
    // The same entry twice is the same tree: every entry of the list is proven.
    assert_eq!(verifier.verify(&proof, &[first, first]), Ok(()));
    assert_eq!(
        verifier.verify(&proof, &[second]),
        Err(VerifyError::Rejected)
    );
}

#[test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
fn test_a_proof_pushed_as_transactions_arrive_is_the_same_proof_and_another_config_refuses_it() {
    // Two signatures per leaf: three transactions make the leaves [a, b] and [c, c], so the
    // last leaf is filled with its last transaction.
    let config = small_config(2, 1 << 20);
    let prover = AuthorizationProver::new(&config).expect("the config fits");
    let verifier = verifier_of(&config);
    let signatures = signed(3);
    let list: Vec<AuthorizationEntry> = signatures.iter().map(TxSignature::entry).collect();

    assert_eq!(prover.start().finish(), Err(ProveError::Empty));

    let mut proof = prover.start();
    // Refused on their push, at the position they would have had, and not added.
    let mut tampered = signatures[0].clone();
    let mut signature_bytes = tampered.authorization.signature().as_bytes().to_vec();
    signature_bytes[100] ^= 1;
    tampered.authorization = Authorization::new(
        tampered.authorization.public_key().clone(),
        Signature::new(SignatureScheme::SlhBlake2s128s, &signature_bytes).expect("same length"),
    )
    .expect("same scheme");
    assert_eq!(
        proof.push(&tampered),
        Err(ProveError::InvalidSignature {
            signature_index: 0,
            error: AuthorizationError::InvalidSignature,
        })
    );
    proof.push(&signatures[0]).expect("authorized");
    let slh_dsa_sha2 = TxSignature::of_transaction(
        &FakeTxGenerator::with_scheme(12, SignatureScheme::SlhDsaSha2_128s)
            .transaction()
            .expect("signs")
            .transaction,
    );
    assert_eq!(
        proof.push(&slh_dsa_sha2),
        Err(ProveError::UnsupportedScheme {
            signature_index: 1,
            scheme: SignatureScheme::SlhDsaSha2_128s,
        })
    );
    for signature in &signatures[1..] {
        proof.push(signature).expect("authorized");
    }
    assert_eq!(proof.num_signatures(), 3);
    let pushed = proof.finish().expect("proves");

    assert_eq!(verifier.verify(&pushed, &list), Ok(()));
    let at_once = prover.prove(&signatures).expect("all three are authorized");
    assert!(
        pushed == at_once,
        "the pushed proof differs from the one proven at once"
    );

    // A verifier of another config, here one signature per leaf on a smaller trace, rejects it.
    let one_per_leaf = verifier_of(&small_config(1, 1 << 19));
    assert_eq!(
        one_per_leaf.verify(&pushed, &list),
        Err(VerifyError::Rejected)
    );
}

#[test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
fn test_the_proofs_of_three_lists_combine_into_one_proof_of_those_lists_in_order() {
    let config = small_config(1, 1 << 19);
    let prover = AuthorizationProver::new(&config).expect("the config fits");
    let verifier = verifier_of(&config);
    let signatures = signed(4);
    let entries: Vec<AuthorizationEntry> = signatures.iter().map(TxSignature::entry).collect();
    // Three lists, as three ranges of blocks would give: one, two and one transactions.
    let lists = [&entries[..1], &entries[1..3], &entries[3..]];
    let proofs = [
        prover.prove(&signatures[..1]).expect("authorized"),
        prover.prove(&signatures[1..3]).expect("authorized"),
        prover.prove(&signatures[3..]).expect("authorized"),
    ];
    let outputs = lists.map(|list| verifier.list_output(list).expect("not empty"));
    assert_eq!(verifier.list_output(&[]), None);
    assert_eq!(verifier.chain_output(&[]), None);
    assert_eq!(verifier.chain_output(&outputs[..1]), Some(outputs[0]));

    // The first two, then the third onto them.
    let two = prover
        .combine(&proofs[0], &outputs[0], &proofs[1], &outputs[1])
        .expect("both are proofs of their outputs");
    let two_output = verifier.combined_output(&outputs[0], &outputs[1]);
    assert_eq!(verifier.chain_output(&outputs[..2]), Some(two_output));
    assert_eq!(verifier.verify_output(&two, &two_output), Ok(()));
    let three = prover
        .combine(&two, &two_output, &proofs[2], &outputs[2])
        .expect("both are proofs of their outputs");
    let three_output = verifier.chain_output(&outputs).expect("three lists");
    assert_eq!(verifier.verify_output(&three, &three_output), Ok(()));
    // One proof, of the size of one list's.
    assert_eq!(three.len(), proofs[0].len());

    // It is a proof of those lists in that order, and of no other up to the repeats that fill
    // a leaf or a fold: the first list with its only entry twice has the same output.
    assert_eq!(
        verifier.list_output(&[entries[0], entries[0]]),
        Some(outputs[0])
    );
    let refused: [(&str, Vec<_>); 5] = [
        (
            "the first two lists swapped",
            vec![outputs[1], outputs[0], outputs[2]],
        ),
        (
            "the last two lists swapped",
            vec![outputs[0], outputs[2], outputs[1]],
        ),
        ("the last list dropped", vec![outputs[0], outputs[1]]),
        ("the first list dropped", vec![outputs[1], outputs[2]]),
        (
            "a list added",
            vec![outputs[0], outputs[1], outputs[2], outputs[0]],
        ),
    ];
    for (change, list_outputs) in refused {
        let output = verifier.chain_output(&list_outputs).expect("not empty");
        assert_eq!(
            verifier.verify_output(&three, &output),
            Err(VerifyError::Rejected),
            "{change}"
        );
    }
    // The entries cut into lists elsewhere are another statement: a transaction moved from the
    // second list to the first.
    let moved = [&entries[..2], &entries[2..3], &entries[3..]]
        .map(|list| verifier.list_output(list).expect("not empty"));
    assert_eq!(
        verifier.verify_output(&three, &verifier.chain_output(&moved).expect("three lists")),
        Err(VerifyError::Rejected)
    );
    // Combined from the right instead, it is another proof, with another output.
    let right_first = verifier.combined_output(
        &outputs[0],
        &verifier.combined_output(&outputs[1], &outputs[2]),
    );
    assert_eq!(
        verifier.verify_output(&three, &right_first),
        Err(VerifyError::Rejected)
    );
    // The combined proof is not a proof of all four transactions as one list.
    assert_eq!(
        verifier.verify(&three, &entries),
        Err(VerifyError::Rejected)
    );

    // The prover refuses a proof that is not what it is said to be, naming its side.
    assert_eq!(
        prover.combine(&proofs[0], &outputs[1], &proofs[1], &outputs[1]),
        Err(ProveError::RejectedProof {
            side: CombinedSide::Left
        })
    );
    assert_eq!(
        prover.combine(&proofs[0], &outputs[0], &proofs[1], &outputs[2]),
        Err(ProveError::RejectedProof {
            side: CombinedSide::Right
        })
    );
    assert_eq!(
        prover.combine(
            &proofs[0],
            &outputs[0],
            &proofs[1][..proofs[1].len() - 1],
            &outputs[1]
        ),
        Err(ProveError::MalformedProof {
            side: CombinedSide::Right
        })
    );
    let mut tampered = proofs[0].clone();
    tampered[TRACE_ROOT_OFFSET] ^= 1;
    assert_eq!(
        prover.combine(&tampered, &outputs[0], &proofs[1], &outputs[1]),
        Err(ProveError::RejectedProof {
            side: CombinedSide::Left
        })
    );
}

/// A config with `leaf_signatures` per leaf and every component padded to at most `max_rows`,
/// under a 4-query FRI config with 10 bits of grinding.
fn small_config(leaf_signatures: usize, max_rows: usize) -> AuthorizationProofConfig {
    AuthorizationProofConfig {
        leaf_signatures,
        fri_config: FriConfig {
            pow_bits: 10,
            log_blowup_factor: 1,
            log_last_layer_degree_bound: 0,
            n_queries: 4,
            fold_step: 4,
        },
        target_sizes: ComponentSizes {
            eq: max_rows >> 5,
            qm31_ops: max_rows >> 1,
            m31_to_u32: max_rows >> 4,
            triple_xor: max_rows >> 2,
            blake_g_gate: max_rows,
        },
    }
}

/// The signatures of `count` transactions, each from a fresh account and signed by it with
/// SLH-BLAKE2s-128s.
fn signed(count: usize) -> Vec<TxSignature> {
    let mut generator = FakeTxGenerator::with_scheme(11, SignatureScheme::SlhBlake2s128s);
    (0..count)
        .map(|_| TxSignature::of_transaction(&generator.transaction().expect("signs").transaction))
        .collect()
}

/// Seed of the fake signatures of the committed proof vector; the stable workspace's test
/// derives the same entries from it.
const VECTOR_SEED: u64 = 41;
/// The committed proof of two signatures under the insecure test format, which the stable
/// workspace verifies with the keys it pins (`starknet-pq-proof-verifier`, `tests/pinned_proof.rs`).
const VECTOR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/starknet-pq-proof-verifier/tests/vectors/insecure_test_two_signatures.proof"
);

/// The committed vector is what this prover makes of its signatures today, byte for byte, so
/// the stable workspace's test checks a proof this workspace still produces. With
/// `SPQ_WRITE_PROOF_VECTOR=1` the test writes the file first: for a new format, or a new
/// proving revision, with the pinned keys.
#[test]
#[ignore = "proves: minutes on a CI runner, so only the merge queue runs it"]
fn test_the_committed_proof_vector_is_the_proof_of_its_signatures() {
    let format = ProofFormat::InsecureTest;
    let mut generator = FakeTxGenerator::with_scheme(VECTOR_SEED, SignatureScheme::SlhBlake2s128s);
    let signatures: Vec<TxSignature> = (0..2)
        .map(|_| TxSignature::of_transaction(&generator.transaction().expect("signs").transaction))
        .collect();
    let proof = AuthorizationProver::new(&format.config())
        .expect("the format's config fits")
        .prove(&signatures)
        .expect("valid signatures");
    if std::env::var_os("SPQ_WRITE_PROOF_VECTOR").is_some() {
        std::fs::write(VECTOR_PATH, &proof).expect("the vector's directory exists");
    }
    let committed = std::fs::read(VECTOR_PATH).expect("the vector is committed");
    assert!(
        proof == committed,
        "the prover no longer makes the committed proof"
    );
    let entries: Vec<AuthorizationEntry> = signatures.iter().map(TxSignature::entry).collect();
    assert_eq!(
        AuthorizationVerifier::of_format(format).verify(&committed, &entries),
        Ok(())
    );
}

/// A verifier of `config`'s proofs, made apart from any prover: with the keys of circuits it
/// builds itself.
fn verifier_of(config: &AuthorizationProofConfig) -> AuthorizationVerifier {
    AuthorizationVerifier::new(config, &circuit_keys(config).expect("the config fits"))
        .expect("the config's leaf verifies a signature")
}
