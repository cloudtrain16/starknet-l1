//! A node's verifier accepts a proof the prover workspace made, with nothing but the keys this
//! crate pins: no circuit is built and no nightly toolchain is used.
//!
//! The proof is committed (`tests/vectors/insecure_test_two_signatures.proof`): the prover
//! workspace made it of two fake signatures under the insecure test format, and a test there
//! checks that it still makes the same bytes
//! (`test_the_committed_proof_vector_is_the_proof_of_its_signatures`). The entries are derived
//! here from the same seed.

use fakes::FakeTxGenerator;
use ledger_core::{Digest, KeyHash, SignatureScheme};
use starknet_pq_p2p::authorization_proof::{AuthorizationEntry, ProofBytes, ProofOutput};
use starknet_pq_p2p::proof_verifier::ProofVerifier;
use starknet_pq_proof_verifier::{AuthorizationVerifier, FormatVerifier, ProofFormat, VerifyError};

/// The seed of the vector's signatures in the prover workspace's test.
const VECTOR_SEED: u64 = 41;
const VECTOR: &[u8] = include_bytes!("vectors/insecure_test_two_signatures.proof");

/// The entries of the vector's two signatures: each a fresh account's key on a body of its own.
fn vector_entries() -> Vec<AuthorizationEntry> {
    let mut generator = FakeTxGenerator::with_scheme(VECTOR_SEED, SignatureScheme::SlhBlake2s128s);
    (0..2)
        .map(|_| {
            let account = generator.account();
            AuthorizationEntry {
                tx_id: generator.body(account.address()).tx_hash(),
                key_hash: account.signing_key().public_key().key_hash(),
            }
        })
        .collect()
}

#[test]
fn the_pinned_keys_verify_a_proof_of_the_prover_for_its_entries_only() {
    let verifier = AuthorizationVerifier::of_format(ProofFormat::InsecureTest);
    let entries = vector_entries();
    assert_eq!(VECTOR.len(), 33_056);
    assert_eq!(verifier.verify(VECTOR, &entries), Ok(()));
    // By its output, as a node checks a chain proof.
    let output = verifier.list_output(&entries).expect("two entries");
    assert_eq!(verifier.verify_output(VECTOR, &output), Ok(()));

    // Other entries: swapped, one dropped, and a key that did not sign.
    let swapped = [entries[1], entries[0]];
    let other_key = [
        entries[0],
        AuthorizationEntry {
            key_hash: KeyHash(Digest([0x5e; 32])),
            ..entries[1]
        },
    ];
    for (name, other) in [
        ("swapped", &swapped[..]),
        ("one dropped", &entries[..1]),
        ("another key hash", &other_key[..]),
    ] {
        assert_eq!(
            verifier.verify(VECTOR, other),
            Err(VerifyError::Rejected),
            "{name}"
        );
    }
}

#[test]
fn changed_truncated_and_extended_bytes_are_refused() {
    let verifier = AuthorizationVerifier::of_format(ProofFormat::InsecureTest);
    let entries = vector_entries();
    // A flipped bit near the start, in the middle and in the last byte.
    for offset in [16, VECTOR.len() / 2, VECTOR.len() - 1] {
        let mut changed = VECTOR.to_vec();
        changed[offset] ^= 1;
        assert!(
            verifier.verify(&changed, &entries).is_err(),
            "a bit flipped at byte {offset}"
        );
    }
    assert_eq!(
        verifier.verify(&VECTOR[..VECTOR.len() - 1], &entries),
        Err(VerifyError::Malformed)
    );
    let mut extended = VECTOR.to_vec();
    extended.push(0);
    assert_eq!(
        verifier.verify(&extended, &entries),
        Err(VerifyError::Malformed)
    );
}

#[test]
fn a_verifier_of_another_format_refuses_the_proof() {
    // The standard format's proofs have another layout, so the bytes are not one of them.
    let verifier = AuthorizationVerifier::of_format(ProofFormat::Standard);
    assert_eq!(
        verifier.verify(VECTOR, &vector_entries()),
        Err(VerifyError::Malformed)
    );
}

#[test]
fn the_verifier_a_node_is_given_answers_as_the_format_s_own() {
    let verifier = FormatVerifier::new(ProofFormat::InsecureTest);
    let direct = AuthorizationVerifier::of_format(ProofFormat::InsecureTest);
    let entries = vector_entries();
    let proof = ProofBytes::new(VECTOR.to_vec()).expect("under the cap");
    assert_eq!(verifier.format(), 255);

    // A range's digest is the output of its proof, and none for no entries.
    let digest = verifier.range_digest(&entries).expect("two entries");
    assert_eq!(
        digest.0,
        direct.list_output(&entries).expect("two entries").0
    );
    assert_eq!(verifier.range_digest(&[]), None);
    assert!(verifier.verifies(&proof, &digest));

    // Folding is the prover's combination, in this order: onto the chain's output.
    let other = verifier.range_digest(&entries[..1]).expect("one entry");
    let folded = verifier.fold_output(&digest, &other);
    assert_eq!(
        Some(folded.0),
        direct
            .chain_output(&[
                direct.list_output(&entries).expect("two entries"),
                direct.list_output(&entries[..1]).expect("one entry"),
            ])
            .map(|output| output.0)
    );
    // The order matters: the other way round it is the other combination.
    assert_eq!(
        Some(verifier.fold_output(&other, &digest).0),
        direct
            .chain_output(&[
                direct.list_output(&entries[..1]).expect("one entry"),
                direct.list_output(&entries).expect("two entries"),
            ])
            .map(|output| output.0)
    );

    // Another output, and bytes that are no proof.
    assert!(!verifier.verifies(&proof, &other));
    assert!(!verifier.verifies(&proof, &ProofOutput([0; 32])));
    let not_a_proof = ProofBytes::new(vec![7; 64]).expect("under the cap");
    assert!(!verifier.verifies(&not_a_proof, &digest));
}
