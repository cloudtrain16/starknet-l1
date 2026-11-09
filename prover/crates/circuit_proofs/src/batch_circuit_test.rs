//! The batch circuit: its hash preimages, and that it holds exactly for batches whose every
//! transaction and whose aggregator signed it, with distinct senders.

use blake2::{Blake2s256, Digest as _};
use circuits::context::FinalizedContext;
use circuits::ivalue::IValue;
use fakes::{FakeAccount, FakeTxGenerator};
use ledger_core::hash::domain_prefix;
use ledger_core::output::{BATCH_HASH_TAG, TX_HASH_TAG};
use ledger_core::{
    BatchOutput, Digest, Encode, Nonce, SignatureScheme, SigningKey, StateRoot, TxBody,
};
use stwo::core::fields::qm31::QM31;

use crate::batch_circuit::{BatchLayout, SignerWitness, circuit_shape, circuit_with_witness};
use crate::batch_prover::signer_witness;

/// Address of the first reserved wire; the circuit's eight output words sit there in order.
const FIRST_OUTPUT_WIRE: usize = 3;

#[test]
fn test_batch_tag_framing_is_the_tag_length_then_the_tag() {
    let mut expected = 13u32.to_le_bytes().to_vec();
    expected.extend_from_slice(b"SNPQ/BATCH/v0");
    assert_eq!(domain_prefix(BATCH_HASH_TAG), expected);
}

#[test]
fn test_layout_locates_every_transaction_and_its_hash_preimage() {
    let batch = SignedBatch::new(&[0, 1]);
    let layout = BatchLayout::of(&batch.output);
    let encoded = &layout.encoded_output;
    // The batch hash preimage: the batch tag's framing, then the output's encoding.
    let batch_digest: [u8; 32] =
        Blake2s256::digest([domain_prefix(BATCH_HASH_TAG), encoded.clone()].concat()).into();
    assert_eq!(batch_digest, batch.output.batch_hash().0.0);
    for ((range, body), tx_hash) in layout
        .tx_ranges
        .iter()
        .zip(batch.output.txs())
        .zip(batch.output.tx_hashes())
    {
        // The circuit's transaction hash preimage: the body's sender and nonce, the batch's
        // aggregator, then the rest of the body.
        let in_batch = &encoded[range.clone()];
        let preimage = [
            domain_prefix(TX_HASH_TAG).as_slice(),
            &in_batch[..40],
            &encoded[..32],
            &in_batch[40..],
        ]
        .concat();
        assert_eq!(preimage[domain_prefix(TX_HASH_TAG).len()..], body.encode());
        let digest: [u8; 32] = Blake2s256::digest(preimage).into();
        assert_eq!(digest, tx_hash.0.0);
    }
}

#[test]
fn test_circuit_holds_for_a_signed_batch_and_outputs_its_hash() {
    let batch = SignedBatch::new(&[0, 1]);
    let circuit = batch.circuit(batch.tx_signers(), batch.aggregator_signer());
    assert!(circuit.is_circuit_valid());
    assert_outputs_are_the_batch_hash(&circuit, &batch.output);
}

#[test]
fn test_signers_of_other_transactions_fail_the_circuit() {
    // Each transaction carries the other's key and signature: neither key is its sender's.
    let batch = SignedBatch::new(&[0, 1]);
    let mut swapped = batch.tx_signers();
    swapped.swap(0, 1);
    assert!(
        !batch
            .circuit(swapped, batch.aggregator_signer())
            .is_circuit_valid()
    );
}

#[test]
fn test_a_changed_transaction_signature_fails_the_circuit() {
    let batch = SignedBatch::new(&[0]);
    let mut signers = batch.tx_signers();
    signers[0].signature_words[7] ^= 1;
    assert!(
        !batch
            .circuit(signers, batch.aggregator_signer())
            .is_circuit_valid()
    );
}

#[test]
fn test_an_aggregator_signature_on_another_batch_fails_the_circuit() {
    let batch = SignedBatch::new(&[0]);
    let other = SignedBatch::new(&[1]);
    assert!(
        !batch
            .circuit(batch.tx_signers(), other.aggregator_signer())
            .is_circuit_valid()
    );
}

#[test]
fn test_two_transactions_of_one_sender_fail_the_circuit() {
    // Both are signed by their sender, and the aggregator signed the batch: only the distinct
    // senders check fails.
    let batch = SignedBatch::new(&[0, 0]);
    let circuit = batch.circuit(batch.tx_signers(), batch.aggregator_signer());
    assert!(!circuit.is_circuit_valid());
}

#[test]
fn test_shape_matches_the_witness_circuit_and_fits_2_pow_20_rows() {
    let batch = SignedBatch::new(&[0, 1]);
    let layout = BatchLayout::of(&batch.output);
    let shape = circuit_shape(&layout);
    let with_witness = circuit_with_witness(
        BatchLayout::of(&batch.output),
        batch.tx_signers(),
        batch.aggregator_signer(),
    );
    assert_eq!(shape.preprocessed, with_witness.preprocessed);
    assert_eq!(shape.pcs_config, with_witness.pcs_config);
    assert_eq!(shape.preprocessed.trace_log_size(), 20);
    // Another layout gives another circuit.
    let other = circuit_shape(&BatchLayout::of(&SignedBatch::new(&[0]).output));
    assert!(other.preprocessed != shape.preprocessed);
}

/// Asserts that `context`'s eight output wires hold `output`'s batch hash, word by word.
fn assert_outputs_are_the_batch_hash(context: &FinalizedContext<QM31>, output: &BatchOutput) {
    let values = context.values();
    for (index, word) in output.batch_hash().0.0.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes(word.try_into().expect("4-byte chunk"));
        assert_eq!(
            values[FIRST_OUTPUT_WIRE + index],
            *QM31::pack_u32(word).raw(),
            "word {index}"
        );
    }
}

/// A batch output signed by its senders and by its aggregator, all SLH-BLAKE2s-128s keys.
struct SignedBatch {
    output: BatchOutput,
    tx_authorizations: Vec<ledger_core::Authorization>,
    aggregator_authorization: ledger_core::Authorization,
}

impl SignedBatch {
    /// One transaction per entry of `senders`, each an index into a fixed set of accounts, with
    /// nonces counting up per sender.
    fn new(senders: &[usize]) -> Self {
        let aggregator_key = SigningKey::slh_blake2s_128s(&[0x0a; 48]);
        let mut generator = FakeTxGenerator::with_scheme(
            5,
            aggregator_key.address(),
            SignatureScheme::SlhBlake2s128s,
        );
        let accounts: Vec<FakeAccount> = (0..2).map(|_| generator.account()).collect();
        let mut bodies = Vec::new();
        let mut tx_authorizations = Vec::new();
        for (position, sender) in senders.iter().enumerate() {
            let account = &accounts[*sender];
            let body = TxBody {
                nonce: Nonce(position as u64),
                ..generator.body(account.address())
            };
            tx_authorizations.push(account.sign(body.clone()).expect("signs").authorization);
            bodies.push(body);
        }
        let output = BatchOutput::new(
            aggregator_key.address(),
            StateRoot(Digest([0x99; 32])),
            bodies,
        )
        .expect("bound to the aggregator");
        let aggregator_authorization = aggregator_key
            .authorize_batch(&output.batch_hash())
            .expect("signs");
        Self {
            output,
            tx_authorizations,
            aggregator_authorization,
        }
    }

    fn tx_signers(&self) -> Vec<SignerWitness> {
        self.tx_authorizations.iter().map(signer_witness).collect()
    }

    fn aggregator_signer(&self) -> SignerWitness {
        signer_witness(&self.aggregator_authorization)
    }

    fn circuit(
        &self,
        tx_signers: Vec<SignerWitness>,
        aggregator_signer: SignerWitness,
    ) -> FinalizedContext<QM31> {
        circuit_with_witness(BatchLayout::of(&self.output), tx_signers, aggregator_signer).context
    }
}
