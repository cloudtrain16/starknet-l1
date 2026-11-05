//! Fake transaction outputs.

use ledger_core::{
    ActionList, Address, Amount, CellId, CellValue, ChannelEntry, ServerAction, StateRoot, TxBody,
    TxOutput,
};

use crate::rng::FakeRng;

/// The lowest aggregator fee [`FakeTxGenerator`] generates, in base units. An aggregator whose
/// price per transaction is at most this accepts the aggregator fee of every generated output.
pub const MIN_FAKE_FEE_AGG: Amount = Amount(100);

/// Generates plausible fake transaction outputs bound to one aggregator. It makes no proofs: the
/// `mocks` crate adds whole transactions with mock proofs on top of it.
///
/// The shape this generator produces: a fee part of one or two WriteOnce actions with 1-byte
/// values, sometimes followed by one more with a 16-byte value, and a main part of zero to three
/// actions, each a WriteOnce with a 1- to 48-byte value or an AppendToVec with a 32- to 255-byte
/// entry. The aggregator fee is [`MIN_FAKE_FEE_AGG`] (100) to 999 base units and the congestion
/// fee 1 to 10,000, both inclusive. Nothing in the encoding marks these as nullifiers or notes;
/// cells, anchors and payloads are random.
#[derive(Clone, Debug)]
pub struct FakeTxGenerator {
    rng: FakeRng,
    aggregator: Address,
}

impl FakeTxGenerator {
    /// A generator for transactions bound to `aggregator`, seeded with `seed`.
    pub fn new(seed: u64, aggregator: Address) -> Self {
        Self {
            rng: FakeRng::from_seed(seed),
            aggregator,
        }
    }

    /// The default aggregator, which [`Self::output`] binds to. [`Self::output_for`] binds to the
    /// aggregator it is given.
    pub fn aggregator(&self) -> Address {
        self.aggregator
    }

    /// A fake transaction output bound to this generator's aggregator.
    pub fn output(&mut self) -> TxOutput {
        self.output_for(self.aggregator)
    }

    /// A fake transaction output bound to `aggregator`.
    pub fn output_for(&mut self, aggregator: Address) -> TxOutput {
        let num_fee_writes = 1 + self.rng.below(2);
        let mut actions_fee: Vec<ServerAction> =
            (0..num_fee_writes).map(|_| self.write_once(1)).collect();
        if self.rng.below(2) == 1 {
            actions_fee.push(self.write_once(16));
        }
        let actions_main: Vec<ServerAction> = (0..self.rng.below(4))
            .map(|_| {
                if self.rng.below(2) == 0 {
                    let value_len = 1 + self.rng.below(48);
                    self.write_once(value_len)
                } else {
                    self.append()
                }
            })
            .collect();
        TxOutput {
            aggregator,
            body: TxBody {
                anchor: StateRoot(self.rng.digest()),
                fee_agg: Amount(*MIN_FAKE_FEE_AGG + u128::from(self.rng.below(900))),
                fee_cong: Amount((1 + self.rng.below(10_000)).into()),
                actions_fee: ActionList::new(actions_fee).expect("at most 3 fee actions"),
                actions_main: ActionList::new(actions_main).expect("at most 3 main actions"),
            },
        }
    }

    fn write_once(&mut self, value_len: u64) -> ServerAction {
        let value_len: usize = value_len
            .try_into()
            .expect("value lengths here are below 64");
        ServerAction::WriteOnce {
            cell: CellId(self.rng.digest()),
            value: CellValue::new(self.rng.bytes(value_len)).expect("1 to 48 bytes"),
        }
    }

    fn append(&mut self) -> ServerAction {
        let entry_len: usize = (32 + self.rng.below(224)).try_into().expect("below 256");
        ServerAction::AppendToVec {
            list: Address(self.rng.digest()),
            entry: ChannelEntry::new(self.rng.bytes(entry_len)).expect("below the entry cap"),
        }
    }
}

#[cfg(test)]
#[path = "tx_generator_test.rs"]
mod tx_generator_test;
