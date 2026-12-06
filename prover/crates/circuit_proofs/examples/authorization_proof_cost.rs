//! Measures a recursive authorization proof of a given number of SLH-BLAKE2s-128s signatures under
//! the standard config: setup and proving time and proof size in one process, setup and
//! verification time in another. Peak memory is the process's, so run each phase under
//! `/usr/bin/time -l` (macOS) or `/usr/bin/time -v` (Linux), in release:
//!
//! ```text
//! cargo run --release --example authorization_proof_cost -- prove 24 proof-24.bin
//! cargo run --release --example authorization_proof_cost -- verify 24 proof-24.bin
//! ```
//!
//! The transactions come from a fixed seed, so both phases see the same list.

use std::time::Instant;

use circuit_proofs::{
    AuthorizationProofConfig, AuthorizationProver, AuthorizationVerifier, ProofFormat, TxSignature,
};
use fakes::FakeTxGenerator;
use ledger_core::SignatureScheme;
use starknet_pq_p2p::authorization_proof::AuthorizationEntry;

/// Seed of the fake transactions both phases generate.
const SEED: u64 = 0xa17;
/// Bytes of one SLH-BLAKE2s-128s signature.
const SIGNATURE_BYTES: usize = 7_856;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [phase, num_signatures, proof_path] = args.as_slice() else {
        return Err(
            "usage: authorization_proof_cost <prove|verify> <signatures> <proof file>".into(),
        );
    };
    let num_signatures: usize = num_signatures.parse()?;
    match phase.as_str() {
        "prove" => prove(num_signatures, proof_path),
        "verify" => verify(num_signatures, proof_path),
        other => Err(format!("unknown phase {other}").into()),
    }
}

fn prove(num_signatures: usize, proof_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let config = AuthorizationProofConfig::STANDARD;
    let mut generator = FakeTxGenerator::with_scheme(SEED, SignatureScheme::SlhBlake2s128s);
    let signatures = (0..num_signatures)
        .map(|_| {
            generator
                .transaction()
                .map(|fake| TxSignature::of_transaction(&fake.transaction))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let start = Instant::now();
    let prover = AuthorizationProver::new(&config)?;
    let setup_time = start.elapsed();
    let start = Instant::now();
    let proof = prover.prove(&signatures)?;
    let prove_time = start.elapsed();
    std::fs::write(proof_path, &proof)?;
    let num_leaves = num_signatures.div_ceil(config.leaf_signatures);
    let num_folds = num_leaves.saturating_sub(1).max(1);
    let signature_bytes = SIGNATURE_BYTES * num_signatures;
    println!(
        "signatures={num_signatures} leaves={num_leaves} folds={num_folds} setup_ms={} prove_ms={} proof_bytes={} signature_bytes={signature_bytes} proof_over_signatures={:.2}",
        setup_time.as_millis(),
        prove_time.as_millis(),
        proof.len(),
        proof.len() as f64 / signature_bytes as f64,
    );
    Ok(())
}

fn verify(num_signatures: usize, proof_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut generator = FakeTxGenerator::with_scheme(SEED, SignatureScheme::SlhBlake2s128s);
    // The same stream as `prove`: signing draws nothing from it.
    let entries: Vec<AuthorizationEntry> = (0..num_signatures)
        .map(|_| {
            let account = generator.account();
            AuthorizationEntry {
                tx_id: generator.body(account.address()).tx_hash(),
                key_hash: account.signing_key().public_key().key_hash(),
            }
        })
        .collect();
    let proof = std::fs::read(proof_path)?;
    let start = Instant::now();
    let verifier = AuthorizationVerifier::of_format(ProofFormat::Standard);
    let setup_time = start.elapsed();
    let start = Instant::now();
    verifier.verify(&proof, &entries)?;
    let verify_time = start.elapsed();
    println!(
        "signatures={num_signatures} verifier_setup_ms={} verify_ms={}",
        setup_time.as_millis(),
        verify_time.as_millis(),
    );
    Ok(())
}
