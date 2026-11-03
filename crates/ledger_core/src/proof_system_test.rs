use crate::envelope::ProofSystemId;
use crate::hash::Digest;
use crate::output::ProgramId;
use crate::proof_system::ProofError;

const SOME_PROGRAM: ProgramId = ProgramId(Digest([0x11; 32]));

#[test]
fn test_unknown_program_message_holds_for_an_allowed_program_too() {
    // A verifier also refuses an allowed program that is not the one it verifies, so the message
    // must not claim the program is outside the allowed set.
    assert_eq!(
        ProofError::UnknownProgram {
            program: SOME_PROGRAM
        }
        .to_string(),
        format!("program {} is not accepted for this proof", SOME_PROGRAM)
    );
}

#[test]
fn test_statement_mismatch_message_covers_statements_no_proof_proves() {
    assert_eq!(
        ProofError::StatementMismatch.to_string(),
        "proof does not prove the statement, or no proof of this system can prove it"
    );
}

#[test]
fn test_unsupported_system_message_names_the_system() {
    assert_eq!(
        ProofError::UnsupportedSystem {
            system: ProofSystemId::Mock
        }
        .to_string(),
        "proof system Mock is not supported"
    );
}
