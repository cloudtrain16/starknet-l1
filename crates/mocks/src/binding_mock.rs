//! The binding mock proof system.
//!
//! A mock proof is the hash of its statement: `H(tag, program || batch_hash)`. It binds a proof
//! to exactly one batch, so every rejection path is testable, but anyone can compute it. It has no
//! soundness at all and must never run on a network that carries value.

use ledger_core::{
    BatchHash, BatchOutput, DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher, ProgramId,
    ProofBytes, ProofEnvelope, ProofSystemId,
};

use ledger_core::{AllowedPrograms, ProofError, ProofSystem};

/// Domain tag of a mock batch proof.
pub const MOCK_BATCH_PROOF_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-BATCH-PROOF/v0");
/// Domain tag of the mock program identity.
pub const MOCK_PROGRAM_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-PROGRAM/v0");

/// The program identity of mock batch proofs. A placeholder: a hash of a fixed tag, not the
/// identity of a real batch program.
pub fn mock_batch_program() -> ProgramId {
    ProgramId(LedgerHasher::hash(MOCK_PROGRAM_TAG, b"batch"))
}

/// The allowed set for the mock: the mock batch program.
pub fn mock_allowed_programs() -> AllowedPrograms {
    AllowedPrograms {
        batch: vec![mock_batch_program()],
    }
}

fn mock_proof_bytes(program: &ProgramId, batch_hash: &BatchHash) -> Digest {
    let mut preimage = Vec::with_capacity(2 * DIGEST_LEN);
    preimage.extend_from_slice(program.0.as_bytes());
    preimage.extend_from_slice(batch_hash.as_bytes());
    LedgerHasher::hash(MOCK_BATCH_PROOF_TAG, &preimage)
}

/// A mock proof that `batch_hash` is the output of `program`. It checks nothing: callers must
/// check the batch statement themselves before asking for a proof of it.
pub fn mock_batch_proof(program: ProgramId, batch_hash: &BatchHash) -> ProofEnvelope {
    ProofEnvelope {
        system: ProofSystemId::Mock,
        program,
        bytes: ProofBytes::new(mock_proof_bytes(&program, batch_hash).0.to_vec())
            .expect("a 32-byte proof is within the cap"),
    }
}

/// Verifies mock proofs by recomputing them.
#[derive(Clone, Copy, Debug, Default)]
pub struct BindingMock;

impl ProofSystem for BindingMock {
    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        if proof.system != ProofSystemId::Mock {
            return Err(ProofError::UnsupportedSystem {
                system: proof.system,
            });
        }
        if !allowed.batch.contains(&proof.program) {
            return Err(ProofError::UnknownProgram {
                program: proof.program,
            });
        }
        if proof.bytes.len() != DIGEST_LEN {
            return Err(ProofError::Malformed);
        }
        let expected = mock_proof_bytes(&proof.program, &batch.batch_hash());
        if proof.bytes.as_slice() != expected.as_bytes() {
            return Err(ProofError::StatementMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "binding_mock_test.rs"]
mod binding_mock_test;
