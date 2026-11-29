//! Where the node's chain of proofs ends, as the prover loop reads it before it opens a range:
//! on the current chain for a node that holds no proof, and off it for a node whose last proof
//! names a block its chain does not have, which no range can extend.

use std::net::SocketAddr;

use starknet_pq_devnet::chain_params::{ChainParams, FundedAccounts};
use starknet_pq_p2p::authorization_proof::{
    AuthorizationProof, AuthorizationProofSettings, AuthorizationProofVerifier, ProofBytes,
    ProofOutput, ProofRejected, TxSender,
};
use starknet_pq_p2p::hash::{BlockHash, Digest};
use starknet_pq_p2p::storage::{MemoryStorage, Storage, WriteOp};
use starknet_pq_p2p::transaction::SignatureScheme;
use starknet_pq_p2p::units::{Height, NetworkId};
use starknet_pq_producer::runner::{
    ProofVerification, RunConfig, RunningProducer, launch_on_storage_with,
};

use crate::proof_format::INSECURE_TEST_PROOF_FORMAT;
use crate::prover_loop::{ProofsEnd, proofs_end};

const PARAMS: ChainParams = ChainParams {
    network: NetworkId(46),
    difficulty: 100_000,
    // The fastest scheme to derive the funded accounts' keys with; nothing is signed.
    scheme: SignatureScheme::MlDsa44,
    num_funded_accounts: 2,
    block_interval_secs: 10,
    difficulty_period_blocks: None,
};

/// A verifier that refuses every proof; the nodes here are never served one.
struct RefusingVerifier;

impl AuthorizationProofVerifier for RefusingVerifier {
    fn format(&self) -> u8 {
        INSECURE_TEST_PROOF_FORMAT
    }

    fn verify(&self, _tx_senders: &[TxSender], _proof: &[u8]) -> Result<(), ProofRejected> {
        Err(ProofRejected)
    }

    fn list_output(&self, _tx_senders: &[TxSender]) -> ProofOutput {
        ProofOutput([0; 32])
    }

    fn combined_output(&self, _left: &ProofOutput, _right: &ProofOutput) -> ProofOutput {
        ProofOutput([0; 32])
    }

    fn verify_output(&self, _output: &ProofOutput, _proof: &[u8]) -> Result<(), ProofRejected> {
        Err(ProofRejected)
    }
}

/// A node of [`PARAMS`] on `storage`, with a verifier, that does not mine and has no peers, so
/// it keeps its chain at genesis and the proofs it restored as they are.
async fn launch_node(storage: MemoryStorage) -> RunningProducer {
    let accounts = FundedAccounts::new(&PARAMS);
    let config = PARAMS.node_config(accounts.genesis_accounts(), false, None);
    let run = RunConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        peers: vec![],
        peer_names: vec![],
    };
    let proofs = ProofVerification {
        verifier: Box::new(RefusingVerifier),
        settings: AuthorizationProofSettings::DEFAULT,
    };
    launch_on_storage_with(config, storage, PARAMS.rules(), &run, Some(proofs))
        .await
        .expect("a node on a free port starts")
}

#[tokio::test]
async fn test_a_node_without_proofs_ends_its_chain_of_proofs_at_genesis() {
    let node = launch_node(MemoryStorage::new()).await;
    assert_eq!(
        proofs_end(&node.handle).await,
        Ok(ProofsEnd::OnChain {
            hash: PARAMS.genesis().hash(),
            height: Height::GENESIS,
        })
    );
    node.shutdown().await;
}

#[tokio::test]
async fn test_a_last_proof_off_the_current_chain_is_found_off_it() {
    // A one-block range after genesis whose block the node's chain does not have: a range
    // whose block a reorg reverted, or that a peer's sync held and then gave up.
    let off_chain = BlockHash(Digest([0xbb; 32]));
    let mut storage = MemoryStorage::new();
    storage.write(vec![WriteOp::PutAuthorizationProof {
        proof: AuthorizationProof {
            format: INSECURE_TEST_PROOF_FORMAT,
            after: PARAMS.genesis().hash(),
            last: off_chain,
            blocks: vec![vec![]],
            proof: ProofBytes::new(Vec::new()).expect("empty fits"),
        },
    }]);
    let node = launch_node(storage).await;
    assert_eq!(
        node.handle.authorization_proofs_end().await,
        Ok(Some((off_chain, Height(1)))),
        "the node restored the proof"
    );
    assert_eq!(
        proofs_end(&node.handle).await,
        Ok(ProofsEnd::OffChain {
            hash: off_chain,
            height: Height(1),
        })
    );
    node.shutdown().await;
}
