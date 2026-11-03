//! The binding mock proof system.
//!
//! A mock proof is the hash of its statement: `H(tag, program || digest)`. It binds a proof to
//! exactly one transaction or batch, so every rejection path is testable, but anyone can compute
//! it. It has no soundness at all and must never run on a network that carries value.

use ledger_core::{
    BatchHash, BatchOutput, DIGEST_LEN, Digest, DomainTag, LedgerHash, LedgerHasher, ProgramId,
    ProofBytes, ProofEnvelope, ProofSystemId, TxHash,
};

use ledger_core::{AllowedPrograms, ProofError, ProofSystem};

/// Domain tag of a mock transaction proof.
pub const MOCK_TX_PROOF_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-TX-PROOF/v0");
/// Domain tag of a mock batch proof.
pub const MOCK_BATCH_PROOF_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-BATCH-PROOF/v0");
/// Domain tag of the mock program identities.
pub const MOCK_PROGRAM_TAG: DomainTag = DomainTag::new("SNPQ/MOCK-PROGRAM/v0");

/// The program identity of mock transaction proofs. A placeholder: a hash of a fixed tag, not the
/// circuit hash a real program identity is.
pub fn mock_tx_program() -> ProgramId {
    ProgramId(LedgerHasher::hash(MOCK_PROGRAM_TAG, b"transaction"))
}

/// The program identity of mock batch proofs. A placeholder: a hash of a fixed tag, not the
/// circuit hash a real program identity is.
pub fn mock_batch_program() -> ProgramId {
    ProgramId(LedgerHasher::hash(MOCK_PROGRAM_TAG, b"batch"))
}

/// The allowed set for the mock: one transaction program and one batch program.
pub fn mock_allowed_programs() -> AllowedPrograms {
    AllowedPrograms {
        tx: vec![mock_tx_program()],
        batch: vec![mock_batch_program()],
    }
}

fn mock_proof_bytes(tag: DomainTag, program: &ProgramId, statement: &Digest) -> Digest {
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(program.0.as_bytes());
    preimage.extend_from_slice(statement.as_bytes());
    LedgerHasher::hash(tag, &preimage)
}

fn envelope(program: ProgramId, bytes: Digest) -> ProofEnvelope {
    ProofEnvelope {
        system: ProofSystemId::Mock,
        program,
        bytes: ProofBytes::new(bytes.0.to_vec()).expect("a 32-byte proof is within the cap"),
    }
}

/// "Proves" any transaction statement. Its existence is the clearest statement that mock proofs
/// prove nothing; it is for tests, fake wallets and demos.
#[derive(Clone, Debug)]
pub struct MockTxProver {
    program: ProgramId,
}

impl MockTxProver {
    /// A prover for the mock transaction program.
    pub fn new() -> Self {
        Self::for_program(mock_tx_program())
    }

    /// A prover that claims `program`, for testing rejection of unknown programs.
    pub fn for_program(program: ProgramId) -> Self {
        Self { program }
    }

    /// A mock proof that `tx_hash` is the output of this prover's program.
    pub fn prove(&self, tx_hash: &TxHash) -> ProofEnvelope {
        envelope(
            self.program,
            mock_proof_bytes(MOCK_TX_PROOF_TAG, &self.program, &tx_hash.0),
        )
    }
}

impl Default for MockTxProver {
    fn default() -> Self {
        Self::new()
    }
}

/// A mock proof that `batch_hash` is the output of `program`. It checks nothing: callers must
/// check the batch statement themselves before asking for a proof of it.
pub fn mock_batch_proof(program: ProgramId, batch_hash: &BatchHash) -> ProofEnvelope {
    envelope(
        program,
        mock_proof_bytes(MOCK_BATCH_PROOF_TAG, &program, &batch_hash.0),
    )
}

/// Verifies mock proofs by recomputing them.
#[derive(Clone, Copy, Debug, Default)]
pub struct BindingMock;

/// Checks a mock proof of `statement` under `tag`, from one of `allowed_programs`.
fn verify_mock_proof(
    tag: DomainTag,
    proof: &ProofEnvelope,
    statement: &Digest,
    allowed_programs: &[ProgramId],
) -> Result<(), ProofError> {
    if proof.system != ProofSystemId::Mock {
        return Err(ProofError::UnsupportedSystem {
            system: proof.system,
        });
    }
    if !allowed_programs.contains(&proof.program) {
        return Err(ProofError::UnknownProgram {
            program: proof.program,
        });
    }
    if proof.bytes.len() != DIGEST_LEN {
        return Err(ProofError::Malformed);
    }
    let expected = mock_proof_bytes(tag, &proof.program, statement);
    if proof.bytes.as_slice() != expected.as_bytes() {
        return Err(ProofError::StatementMismatch);
    }
    Ok(())
}

impl ProofSystem for BindingMock {
    fn verify_tx(
        &self,
        proof: &ProofEnvelope,
        tx_hash: &TxHash,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        verify_mock_proof(MOCK_TX_PROOF_TAG, proof, &tx_hash.0, &allowed.tx)
    }

    fn verify_batch(
        &self,
        proof: &ProofEnvelope,
        batch: &BatchOutput,
        allowed: &AllowedPrograms,
    ) -> Result<(), ProofError> {
        verify_mock_proof(
            MOCK_BATCH_PROOF_TAG,
            proof,
            &batch.batch_hash().0,
            &allowed.batch,
        )
    }
}

#[cfg(test)]
#[path = "binding_mock_test.rs"]
mod binding_mock_test;
