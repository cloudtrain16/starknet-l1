//! What the tests of the account design's rules share ([`crate::tx_execution`],
//! [`crate::release_phase`]): a network's parameters, accounts named by the hashes of their
//! keys, the transactions they send, and a chain's state with the blocks a test applies to it.

use ledger_core::{
    AccountDeclaration, AccountDelays, Action, ActionBody, AlertDelays, BLOCK_GAS_LIMIT,
    ConfigInForce, DefinitionChange, DelayBounds, DelayParams, DelayedTransfer, DelayedTransferKey,
    Digest, KIND_GAS_MAX, KeyHash, NetworkId, RecoveryDelay, Salt, SignerSet, TipCaps,
    TransactionBody, TransactionVersion, WatchtowerWhitelist,
};

use crate::block::BlockHeader;
use crate::block::test_support::header;
use crate::block_state::BlockState;
use crate::executor::{Executor, SignedBody, StateFailure};
use crate::hash::{Address, BlockHash, TxHash};
use crate::release_outcome::{ReleaseOutcome, release_commitment};
use crate::release_phase::run_release_phase;
use crate::rules::test_support::rules;
use crate::storage::{
    AccountConfig, AccountDefinition, AccountRecord, AlertLevel, MemoryStorage, StateRow,
    StateStorage, Storage, WriteOp,
};
use crate::transaction::{Amount, Nonce, Transfer, Transfers};
use crate::tx_execution::{ExecutionParams, Pricing, Signers, TxFailure, TxOutcome, execute_tx};

pub(crate) const NETWORK: NetworkId = NetworkId(9);
pub(crate) const HOUR: u64 = 60 * 60;
pub(crate) const DAY: u64 = 24 * HOUR;
/// The time grid of the test network, in seconds.
pub(crate) const GRID: u64 = 60;
/// The alert steps of the requirements: 24 hours, 48 hours and 7 days.
pub(crate) const STEPS: [u64; 3] = [DAY, 2 * DAY, 7 * DAY];
/// The shortest transfer delay of an account with a guardian on the test network.
pub(crate) const MIN_TRANSFER_DELAY: u64 = 2 * HOUR;
/// The timestamp of the first block of a test: on the grid.
pub(crate) const START: u64 = 1_800_000_000;
/// What the test rules mint per block.
pub(crate) const REWARD: u128 = 1_000_000;
/// What a funded test account starts with.
pub(crate) const FUNDS: u128 = 1_000_000_000;
/// The prices of every test transaction: at the test rules' base price of 1 it pays 4 per
/// unit of gas, 1 burned and 3 to the producer.
pub(crate) const PRICE: u128 = 4;
pub(crate) const PRIORITY: u128 = 3;
/// The cap of the test network on the tip of a config change and of an alert.
pub(crate) const TIP_CAP: u128 = 1_000;
/// Where the test blocks' reward goes.
pub(crate) const PRODUCER: Address = Address(Digest([0xee; 32]));

/// The watchtower of the test network with this number, 1 to 3: an account with no delay,
/// on the network's whitelist.
pub(crate) fn tower(number: u8) -> TestAccount {
    assert!(
        (1..=3).contains(&number),
        "the test network has towers 1 to 3"
    );
    plain(0xa0 + number)
}

/// The test network with these alert steps and this limit on the weight a block releases: a
/// transfer delay of 2 hours to 7 days, 365 days for the other two delays, a grid of a
/// minute, the three [`tower`]s on the whitelist, and tips of at most [`TIP_CAP`].
pub(crate) fn params_with(step_seconds: &[u64], block_release_gas_limit: u64) -> ExecutionParams {
    let mut whitelist: Vec<Address> = (1..=3).map(|number| tower(number).address).collect();
    whitelist.sort();
    ExecutionParams {
        network: NETWORK,
        gas_max: KIND_GAS_MAX,
        delay_params: DelayParams::new(
            2,
            DelayBounds::new(MIN_TRANSFER_DELAY, 7 * DAY, 365 * DAY, 365 * DAY, GRID)
                .expect("the bounds are in order, and the grid is within the shortest delay"),
            AlertDelays::new(step_seconds).expect("steps in rising order"),
            WatchtowerWhitelist::new(&whitelist).expect("three sorted addresses"),
            TipCaps {
                max_config_change_tip: Amount(TIP_CAP),
                max_alert_tip: Amount(TIP_CAP),
            },
            block_release_gas_limit,
        )
        .expect("within the bounds"),
    }
}

/// The test network with the steps [`STEPS`] and a release limit of a full block.
pub(crate) fn params() -> ExecutionParams {
    params_with(&STEPS, BLOCK_GAS_LIMIT)
}

pub(crate) fn key_hash(seed: u8) -> KeyHash {
    KeyHash(Digest([seed; 32]))
}

/// A test account: its keys are named by their hashes alone, since execution reads no key.
#[derive(Clone, Debug)]
pub(crate) struct TestAccount {
    /// The hash of its one key, unless a test builds it with more.
    pub key_hash: KeyHash,
    pub declaration: AccountDeclaration,
    pub address: Address,
}

impl TestAccount {
    pub(crate) fn definition(&self) -> &AccountDefinition {
        &self.declaration.definition
    }
}

/// The account that declares `definition`, whose salt and first key come from `seed`.
pub(crate) fn account_of(seed: u8, definition: AccountDefinition) -> TestAccount {
    let declaration = AccountDeclaration {
        definition,
        salt: Salt([seed; 32]),
    };
    TestAccount {
        key_hash: key_hash(seed),
        address: declaration.address(),
        declaration,
    }
}

/// The account whose one key hashes to `key_hash(seed)`, with the delays, the watchtowers
/// and the guardian given.
pub(crate) fn account(
    seed: u8,
    delays: AccountDelays,
    mut watchtowers: Vec<Address>,
    guardian: Option<Address>,
) -> TestAccount {
    watchtowers.sort();
    let definition = AccountDefinition::new(vec![key_hash(seed)], 1, delays, watchtowers, guardian)
        .expect("one key of one, sorted watchtowers, a recovery delay only with a guardian");
    account_of(seed, definition)
}

/// An account with no delay and no watchtowers or guardian.
pub(crate) fn plain(seed: u8) -> TestAccount {
    account(seed, AccountDelays::NONE, vec![], None)
}

/// An account with the guardian `guardian` and these watchtowers: its transfers wait 2
/// hours, its owner's changes a day, and its guardian alone changes nothing.
pub(crate) fn guarded(seed: u8, guardian: &TestAccount, watchtowers: Vec<Address>) -> TestAccount {
    account(
        seed,
        AccountDelays::new(MIN_TRANSFER_DELAY, DAY, RecoveryDelay::Never)
            .expect("two hours, a day, never"),
        watchtowers,
        Some(guardian.address),
    )
}

/// A transaction as a test builds it: a body and the keys said to have signed it.
#[derive(Clone, Debug)]
pub(crate) struct Tx {
    pub body: TransactionBody,
    pub owner: Vec<KeyHash>,
    pub custodian: Vec<KeyHash>,
}

impl Tx {
    pub(crate) fn signed(&self) -> SignedBody<'_> {
        SignedBody {
            body: &self.body,
            signers: Signers {
                owner: &self.owner,
                custodian: &self.custodian,
            },
        }
    }

    /// The body of the action. Every transaction a test builds here is one.
    pub(crate) fn action_body(&self) -> &ActionBody {
        match &self.body {
            TransactionBody::Action(body) => body,
            TransactionBody::Cancel(_) | TransactionBody::Execute(_) => {
                panic!("the transaction is not an action")
            }
        }
    }

    /// The ID a delayed transfer keeps of the transaction that requested it.
    pub(crate) fn tx_id(&self) -> TxHash {
        self.action_body().action_hash()
    }

    /// The same transaction with its body changed by `change`. The signers stay.
    pub(crate) fn with_body(mut self, change: impl FnOnce(&mut ActionBody)) -> Self {
        match &mut self.body {
            TransactionBody::Action(body) => change(body),
            TransactionBody::Cancel(_) | TransactionBody::Execute(_) => {
                panic!("the transaction is not an action")
            }
        }
        self
    }

    /// The same transaction as its sender's first: at nonce 0, with the declaration of
    /// `sender`.
    pub(crate) fn first(self, sender: &TestAccount) -> Self {
        self.with_body(|body| {
            body.nonce = Nonce(0);
            body.declaration = Some(sender.declaration.clone());
        })
    }

    /// The same transaction signed by both: its body says so, and the key of `guardian`
    /// signs beside the owner's.
    pub(crate) fn by_both(self, guardian: &TestAccount) -> Self {
        self.with_body(|body| body.signer_set = SignerSet::Both)
            .with_custodian_signers(&[guardian.key_hash])
    }

    /// The same transaction, said to be signed by `custodian` too. The body is not changed.
    pub(crate) fn with_custodian_signers(mut self, custodian: &[KeyHash]) -> Self {
        self.custodian = custodian.to_vec();
        self
    }

    /// The same transaction, said to be signed by `owner` in place of its sender's key.
    pub(crate) fn with_owner_signers(mut self, owner: &[KeyHash]) -> Self {
        self.owner = owner.to_vec();
        self
    }
}

pub(crate) fn transfers(list: &[(Address, u128)]) -> Transfers {
    Transfers::new(
        list.iter()
            .map(|(recipient, amount)| Transfer {
                recipient: *recipient,
                amount: Amount(*amount),
            })
            .collect(),
    )
    .expect("within the cap")
}

/// The action `action` of `sender` at `nonce`, at the test prices, with no declaration,
/// signed by the owner alone: by the key of `sender`.
pub(crate) fn action(sender: &TestAccount, nonce: u64, action: Action) -> Tx {
    Tx {
        body: TransactionBody::Action(Box::new(ActionBody {
            version: TransactionVersion::V1,
            network: NETWORK,
            sender: sender.address,
            nonce: Nonce(nonce),
            price: Amount(PRICE),
            priority: Amount(PRIORITY),
            signer_set: SignerSet::Owner,
            declaration: None,
            action,
        })),
        owner: vec![sender.key_hash],
        custodian: Vec::new(),
    }
}

/// A transfer of `sender` at `nonce`, signed by the owner alone.
pub(crate) fn transfer(sender: &TestAccount, nonce: u64, list: &[(Address, u128)]) -> Tx {
    action(sender, nonce, Action::Transfers(transfers(list)))
}

/// A config change of `sender` at `nonce`, signed by the owner alone.
pub(crate) fn change(sender: &TestAccount, nonce: u64, change: DefinitionChange) -> Tx {
    action(sender, nonce, Action::ChangeDefinition(change))
}

/// The trivial change of `sender` at `nonce`, signed by the owner alone.
pub(crate) fn trivial_change(sender: &TestAccount, nonce: u64) -> Tx {
    change(sender, nonce, DefinitionChange::default())
}

/// An alert of `sender` to `level` at `nonce`.
pub(crate) fn alert(sender: &TestAccount, nonce: u64, level: AlertLevel) -> Tx {
    action(sender, nonce, Action::Alert(level))
}

/// A block that was applied: its header, the gas of each of its transactions, and the
/// outcomes of its release phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Applied {
    pub header: BlockHeader,
    pub gas: Vec<u64>,
    pub releases: Vec<ReleaseOutcome>,
}

impl Applied {
    pub(crate) fn gas_sum(&self) -> u128 {
        self.gas.iter().map(|gas| u128::from(*gas)).sum()
    }
}

/// A chain's state and its executor, with the blocks a test applies to it.
pub(crate) struct World {
    pub storage: MemoryStorage,
    pub executor: Executor,
    pub params: ExecutionParams,
    num_blocks: u64,
}

impl World {
    pub(crate) fn new() -> Self {
        Self::on(params())
    }

    /// A chain with no block, on a network with `params`.
    pub(crate) fn on(params: ExecutionParams) -> Self {
        Self {
            storage: MemoryStorage::new(),
            executor: Executor::new(1_024),
            params,
            num_blocks: 0,
        }
    }

    /// Writes rows to the state, behind the executor's back: its cache is rebuilt.
    pub(crate) fn seed(&mut self, rows: Vec<StateRow>) {
        self.storage
            .write(rows.into_iter().map(WriteOp::PutStateRow).collect());
        self.executor = Executor::new(1_024);
    }

    /// Gives `address` a balance of [`FUNDS`], at nonce 0 and with no config: an account
    /// that has not sent its first action.
    pub(crate) fn fund(&mut self, address: Address) {
        self.seed(vec![StateRow::Account(address, record(FUNDS, 0))]);
    }

    /// Makes `account` one that already sent its first action: [`FUNDS`], nonce 1, and its
    /// config in the state.
    pub(crate) fn declare(&mut self, account: &TestAccount) {
        self.seed(vec![
            StateRow::Account(account.address, record(FUNDS, 1)),
            StateRow::AccountConfig(
                account.address,
                Some(AccountConfig::new(account.definition().clone())),
            ),
        ]);
    }

    /// Sets the balance of `address` behind the executor's back.
    pub(crate) fn set_balance(&mut self, address: Address, balance: u128) {
        let record = AccountRecord {
            balance: Amount(balance),
            ..self.record(address)
        };
        self.seed(vec![StateRow::Account(address, record)]);
    }

    pub(crate) fn record(&self, address: Address) -> AccountRecord {
        self.storage.account(address)
    }

    pub(crate) fn balance(&self, address: Address) -> u128 {
        *self.record(address).balance
    }

    pub(crate) fn nonce(&self, address: Address) -> u64 {
        *self.record(address).nonce
    }

    /// The config row of `address`, as the state holds it.
    pub(crate) fn config(&self, address: Address) -> Option<AccountConfig> {
        self.storage.account_config(address)
    }

    /// The config in force of `address` in a block stamped `now`. The account has a row.
    pub(crate) fn in_force(&self, address: Address, now: u64) -> ConfigInForce {
        self.config(address)
            .expect("the account has a config row")
            .in_force(now, &self.params.delay_params, |watchtower| {
                self.storage.account(watchtower)
            })
            .expect("a row the rules wrote")
    }

    /// Every row of the queue of delayed transfers, in key order.
    pub(crate) fn queue(&self) -> Vec<(DelayedTransferKey, DelayedTransfer)> {
        let mut rows = Vec::new();
        let mut from = Some(DelayedTransferKey {
            release_time: 0,
            sequence_number: 0,
        });
        while let Some((key, delayed_transfer)) =
            from.and_then(|from| self.storage.first_delayed_transfer(from))
        {
            rows.push((key, delayed_transfer));
            from = key.successor();
        }
        rows
    }

    /// The sum of every balance of the state.
    pub(crate) fn total_supply(&self) -> u128 {
        self.storage
            .state_rows()
            .into_iter()
            .map(|row| match row {
                StateRow::Account(_, record) => *record.balance,
                _ => 0,
            })
            .sum()
    }

    /// The outcomes of the release phase of a block stamped `now` on the tip, and the gas of
    /// each of `txs` executed in order after it, up to the first that fails: what the header
    /// of a block of them must commit to and sum. A phase that fails gives no outcome.
    pub(crate) fn outcomes_and_gas(
        &self,
        now: u64,
        base_price: u64,
        txs: &[Tx],
    ) -> (Vec<ReleaseOutcome>, Vec<u64>) {
        let mut state = BlockState::new(&self.executor, &self.storage);
        let releases = run_release_phase(&mut state, &self.params, now).unwrap_or_default();
        let pricing = Pricing::InBlock {
            base_price: u128::from(base_price),
        };
        let gas = txs
            .iter()
            .map_while(|tx| {
                let signed = tx.signed();
                execute_tx(
                    &mut state,
                    &self.params,
                    pricing,
                    now,
                    signed.body,
                    signed.signers,
                )
                .ok()
                .map(|outcome| outcome.gas)
            })
            .collect();
        (releases, gas)
    }

    /// The header of a block of `txs` stamped `now` at `base_price`, with the gas and the
    /// release commitment the state asks of it.
    pub(crate) fn header_of(&self, now: u64, base_price: u64, txs: &[Tx]) -> Applied {
        let (releases, gas) = self.outcomes_and_gas(now, base_price, txs);
        let header = BlockHeader {
            reward_address: PRODUCER,
            gas: gas.iter().sum(),
            base_price,
            timestamp: now,
            release_commitment: release_commitment(&releases),
            // Tells the blocks of a test apart, so that each has its own undo record.
            ..header(BlockHash::default(), self.num_blocks)
        };
        Applied {
            header,
            gas,
            releases,
        }
    }

    /// Applies a block of `txs` under `header` and writes it.
    pub(crate) fn apply_under(
        &mut self,
        header: &BlockHeader,
        txs: &[Tx],
    ) -> Result<(), StateFailure> {
        let signed: Vec<SignedBody<'_>> = txs.iter().map(Tx::signed).collect();
        let ops = self.executor.apply_kinds(
            &self.storage,
            &rules(),
            &self.params,
            BLOCK_GAS_LIMIT,
            header,
            &signed,
        )?;
        self.storage.write(ops);
        self.num_blocks += 1;
        Ok(())
    }

    /// Applies a block of `txs` stamped `now` at `base_price` and writes it.
    pub(crate) fn apply_at_price(
        &mut self,
        now: u64,
        base_price: u64,
        txs: &[Tx],
    ) -> Result<Applied, StateFailure> {
        let applied = self.header_of(now, base_price, txs);
        self.apply_under(&applied.header, txs)?;
        Ok(applied)
    }

    /// Applies a block of `txs` stamped `now` at the base price of 1 and writes it.
    pub(crate) fn apply(&mut self, now: u64, txs: &[Tx]) -> Result<Applied, StateFailure> {
        self.apply_at_price(now, 1, txs)
    }

    /// The failure of the one transaction `tx` in a block of its own stamped `now`, which
    /// leaves the state as it was.
    pub(crate) fn failure(&mut self, now: u64, tx: &Tx) -> TxFailure {
        let rows_before = self.storage.state_rows();
        let failure = match self.apply(now, core::slice::from_ref(tx)) {
            Err(StateFailure::Tx { index: 0, failure }) => failure,
            other => panic!("expected the transaction to fail, got {other:?}"),
        };
        assert_eq!(self.storage.state_rows(), rows_before);
        failure
    }

    /// Reverts the block `applied`, the tip, from its undo record.
    pub(crate) fn revert(&mut self, applied: &Applied) {
        let undo = self
            .storage
            .block_undo(applied.header.hash())
            .expect("the block was applied: it has an undo record");
        let ops = self.executor.revert(&applied.header, undo);
        self.storage.write(ops);
    }

    /// The transaction against the tip, as admission checks it for a block stamped `now`.
    pub(crate) fn outcome_at_tip(&self, now: u64, tx: &Tx) -> Result<TxOutcome, TxFailure> {
        self.executor
            .check_kind_at_tip(&self.storage, &self.params, now, tx.signed())
    }

    /// The gas of [`Self::outcome_at_tip`].
    pub(crate) fn check(&self, now: u64, tx: &Tx) -> Result<u64, TxFailure> {
        self.outcome_at_tip(now, tx).map(|outcome| outcome.gas)
    }
}

pub(crate) fn record(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    }
}

/// An address no account declares.
pub(crate) fn fresh(byte: u8) -> Address {
    Address(Digest([byte; 32]))
}

/// The fee of `gas` at the test prices and the base price of 1.
pub(crate) const fn fee(gas: u64) -> u128 {
    gas as u128 * PRICE
}
