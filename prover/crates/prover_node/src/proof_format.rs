//! The proof formats a prover node makes and checks, by the one-byte tag a proof names its
//! format with (design §8.1).

use core::fmt;
use std::io;
use std::path::Path;

use circuit_common::finalize::ComponentSizes;
use circuit_proofs::AuthorizationProofConfig;
use starknet_pq_p2p::authorization_proof::STANDARD_PROOF_FORMAT;
use stwo::core::fri::FriConfig;

/// The tag of [`ProofFormat::InsecureTest`].
pub const INSECURE_TEST_PROOF_FORMAT: u8 = 255;
/// The file in a node's data directory that names the format of the proofs it keeps there.
pub const PROOF_FORMAT_FILE_NAME: &str = "proof_format";
/// The most bytes [`bind_data_dir`] reads of [`PROOF_FORMAT_FILE_NAME`]: a tag in decimal and a
/// newline take four.
const MAX_PROOF_FORMAT_FILE_BYTES: u64 = 16;

/// A proof format: the parameters of the proofs a network uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofFormat {
    /// [`AuthorizationProofConfig::STANDARD`]: 96 bits of security, a 173,300-byte proof, about
    /// 13 GB to prove.
    Standard,
    /// One signature per leaf, a 2^19-row trace and 4 FRI queries with 10 bits of grinding: **no
    /// security at all**. The same circuits and tree, a prover in 3.4 GB at its peak and a
    /// verifier in 0.6 GB (measured on 2026-11-18), for tests and local runs on a laptop; never
    /// for a network that settles anything. It is no faster per signature than the standard
    /// format, and its proof is 33,056 bytes.
    InsecureTest,
}

impl ProofFormat {
    /// The tag proofs of this format carry.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Standard => STANDARD_PROOF_FORMAT,
            Self::InsecureTest => INSECURE_TEST_PROOF_FORMAT,
        }
    }

    /// The format a tag names; `None` for a tag this build does not know.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            STANDARD_PROOF_FORMAT => Some(Self::Standard),
            INSECURE_TEST_PROOF_FORMAT => Some(Self::InsecureTest),
            _ => None,
        }
    }

    /// The parameters proofs of this format are made and checked with.
    pub fn config(self) -> AuthorizationProofConfig {
        match self {
            Self::Standard => AuthorizationProofConfig::STANDARD,
            Self::InsecureTest => AuthorizationProofConfig {
                leaf_signatures: 1,
                fri_config: FriConfig {
                    pow_bits: 10,
                    log_blowup_factor: 1,
                    log_last_layer_degree_bound: 0,
                    n_queries: 4,
                    fold_step: 4,
                },
                target_sizes: ComponentSizes {
                    eq: 1 << 14,
                    qm31_ops: 1 << 18,
                    m31_to_u32: 1 << 15,
                    triple_xor: 1 << 17,
                    blake_g_gate: 1 << 19,
                },
            },
        }
    }
}

/// Why [`bind_data_dir`] refused a data directory.
#[derive(Debug)]
pub enum DataDirFormatError {
    /// The directory or its format file could not be created, read or written.
    Io(io::Error),
    /// The format file does not hold a tag in decimal.
    Malformed(String),
    /// The directory keeps the proofs of another format.
    Mismatch { stored: u8, configured: u8 },
}

impl fmt::Display for DataDirFormatError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "{PROOF_FORMAT_FILE_NAME}: {error}"),
            Self::Malformed(contents) => write!(
                formatter,
                "{PROOF_FORMAT_FILE_NAME}: not a proof format tag: {contents:?}"
            ),
            Self::Mismatch { stored, configured } => write!(
                formatter,
                "the data directory keeps proofs of format {stored}, and this run checks format \
                 {configured}: run with the same --insecure-test-proofs setting, or another data \
                 directory"
            ),
        }
    }
}

impl std::error::Error for DataDirFormatError {}

impl From<io::Error> for DataDirFormatError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Binds `data_dir` to `format`: records the format on the first run, and refuses a run of
/// another format later. The node restores the proofs it stored without checking them again
/// (design §5.3 E9), so a run of another format would authorize transactions on proofs its
/// verifier never checked, and serve them to peers that refuse their format.
///
/// # Errors
///
/// The directory or its format file could not be created, read or written; the file does not
/// hold a tag; or it holds another format's.
pub fn bind_data_dir(data_dir: &Path, format: ProofFormat) -> Result<(), DataDirFormatError> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join(PROOF_FORMAT_FILE_NAME);
    let mut contents = String::new();
    match std::fs::File::open(&path) {
        Ok(file) => {
            io::Read::read_to_string(
                &mut io::Read::take(file, MAX_PROOF_FORMAT_FILE_BYTES),
                &mut contents,
            )?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Written aside and renamed into place, so a crash leaves no partial file.
            let written = data_dir.join(format!("{PROOF_FORMAT_FILE_NAME}.new"));
            std::fs::write(&written, format!("{}\n", format.tag()))?;
            std::fs::rename(&written, &path)?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }
    // Only what this function writes: the tag in canonical decimal, then a newline.
    let stored = contents
        .strip_suffix('\n')
        .and_then(|tag| {
            tag.parse::<u8>()
                .ok()
                .filter(|parsed| parsed.to_string() == tag)
        })
        .ok_or_else(|| DataDirFormatError::Malformed(contents.clone()))?;
    if stored != format.tag() {
        return Err(DataDirFormatError::Mismatch {
            stored,
            configured: format.tag(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "proof_format_test.rs"]
mod proof_format_test;
