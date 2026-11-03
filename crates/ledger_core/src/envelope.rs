//! Proof envelopes and the proof-carrying wire objects: transactions and batches.
//!
//! The envelope says which proof system and program produced the proof, so a proof from one
//! system can never verify under another. Verification itself is the [`ProofSystem`] trait.
//!
//! [`ProofSystem`]: crate::ProofSystem

use crate::encoding::{BoundedBytes, Decode, DecodeError, Encode, Reader};
use crate::hash::DIGEST_LEN;
use crate::output::{BatchOutput, MAX_TX_OUTPUT_BYTES, ProgramId, TxOutput};

/// Longest proof, in bytes. Circuit proofs run from about 173 KB (a transaction proof) to 546 KB
/// (the largest batch proof); the mock proof is 32 bytes.
pub const MAX_PROOF_BYTES: usize = 1 << 20;

/// Longest decodable [`Transaction`], in bytes: an output, the envelope header and a proof.
/// Decoding enforces the output and proof caps, so no decoded transaction is longer, and code
/// that receives raw requests can reject anything longer before decoding it. A transaction built
/// in memory is not checked here and can encode longer, as [`MAX_TX_OUTPUT_BYTES`] explains.
pub const MAX_TRANSACTION_BYTES: usize = MAX_TX_OUTPUT_BYTES + 1 + DIGEST_LEN + 4 + MAX_PROOF_BYTES;

/// Proof bytes, at most [`MAX_PROOF_BYTES`].
pub type ProofBytes = BoundedBytes<MAX_PROOF_BYTES>;

/// The proof system that produced a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProofSystemId {
    /// The binding mock: a proof is the hash of its statement. No soundness.
    Mock,
    /// A stwo circuit proof: a Circle STARK over M31 with BLAKE2s Merkle commitments, from the
    /// proving stack's circuit prover. No soundness yet: the circuits that produce these proofs
    /// are placeholders and prove nothing about whether a transaction is valid.
    StwoCircuit,
}

impl ProofSystemId {
    const MOCK_TAG: u8 = 0;
    // Tag 1 is unassigned, and stays so: an envelope that carries it fails to decode.
    const STWO_CIRCUIT_TAG: u8 = 2;
}

impl Encode for ProofSystemId {
    fn encode_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Mock => out.push(Self::MOCK_TAG),
            Self::StwoCircuit => out.push(Self::STWO_CIRCUIT_TAG),
        }
    }
}

impl Decode for ProofSystemId {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match reader.read_u8()? {
            Self::MOCK_TAG => Ok(Self::Mock),
            Self::STWO_CIRCUIT_TAG => Ok(Self::StwoCircuit),
            tag => Err(DecodeError::UnknownTag {
                type_name: "ProofSystemId",
                tag,
            }),
        }
    }
}

/// A proof together with the system and program it claims to be for.
///
/// Encoded as `system || program || bytes`: the system's one-byte tag, the program's 32 bytes,
/// then the proof bytes with their `u32` length prefix. Any length up to [`MAX_PROOF_BYTES`] is
/// legal on the wire, including zero: decoding never checks the length a system expects, and the
/// proof system rejects a wrong length when it verifies.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProofEnvelope {
    pub system: ProofSystemId,
    pub program: ProgramId,
    pub bytes: ProofBytes,
}

impl Encode for ProofEnvelope {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.system.encode_to(out);
        self.program.encode_to(out);
        self.bytes.encode_to(out);
    }
}

impl Decode for ProofEnvelope {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            system: ProofSystemId::decode_from(reader)?,
            program: ProgramId::decode_from(reader)?,
            bytes: ProofBytes::decode_named(reader, "ProofEnvelope.bytes")?,
        })
    }
}

/// A transaction: a proof of the transaction program and its output.
/// Identified by `output.tx_hash()`, never by the proof bytes. The derived equality and `Hash`
/// compare the whole value, proof included, so two proofs of one output are unequal values of
/// the same transaction: key maps and deduplication on the tx_hash, not on `Transaction`.
///
/// Encoded as `output || proof`, with no framing between them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Transaction {
    pub output: TxOutput,
    pub proof: ProofEnvelope,
}

impl Encode for Transaction {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.output.encode_to(out);
        self.proof.encode_to(out);
    }
}

impl Decode for Transaction {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            output: TxOutput::decode_from(reader)?,
            proof: ProofEnvelope::decode_from(reader)?,
        })
    }
}

/// A batch: a proof of the batch program and its output.
///
/// Encoded as `output || proof`, with no framing between them. Unlike [`Transaction`], a batch
/// has no pre-decode byte cap: decoding is bounded by the per-field caps (at most
/// `MAX_BATCH_TXS` bodies of at most `MAX_TX_BODY_BYTES` each, and a proof of at most
/// [`MAX_PROOF_BYTES`]), about 269 MB in all. A consumer reading batches off the network caps the
/// request itself; the protocol does not fix that cap yet.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Batch {
    pub output: BatchOutput,
    pub proof: ProofEnvelope,
}

impl Encode for Batch {
    fn encode_to(&self, out: &mut Vec<u8>) {
        self.output.encode_to(out);
        self.proof.encode_to(out);
    }
}

impl Decode for Batch {
    fn decode_from(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            output: BatchOutput::decode_from(reader)?,
            proof: ProofEnvelope::decode_from(reader)?,
        })
    }
}

#[cfg(test)]
#[path = "envelope_test.rs"]
mod envelope_test;
