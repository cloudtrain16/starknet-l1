use ledger_core::{
    AccountDeclaration, AccountDefinitionError, AccountDelays, AccountDelaysError, AlertDelays,
    DefinitionChange, DelayBounds, DelayedSlot, DelayedSlots, Digest, KIND_GAS_MAX,
    MAX_DELAY_BOUND_SECONDS, Salt, SignerSet, TransactionVersion,
};

use super::*;
use crate::block::BlockHeader;
use crate::block::test_support::header;
use crate::executor::{Executor, SignedBody, StateFailure};
use crate::hash::{Address, BlockHash, TxHash};
use crate::rules::test_support::rules;
use crate::storage::{
    AccountConfig, AccountRecord, AlertLevel, MemoryStorage, StateRow, Storage, WriteOp,
};
use crate::transaction::Transfer;

const NETWORK: NetworkId = NetworkId(9);
const HOUR: u64 = 60 * 60;
/// The alert delays of the requirements: 24 hours, 48 hours and 7 days.
const ALERT_DELAYS: [u64; 4] = [0, 24 * HOUR, 48 * HOUR, 168 * HOUR];
/// The timestamp of the first block of a test.
const START: u64 = 1_800_000_000;
/// What the test rules mint per block.
const REWARD: u128 = 1_000_000;
/// What a funded test account starts with.
const FUNDS: u128 = 1_000_000_000;
/// The prices of every test transaction: at the test rules' base price of 1 it pays 4 per
/// unit of gas, 1 burned and 3 to the producer.
const PRICE: u128 = 4;
const PRIORITY: u128 = 3;
/// Where the test blocks' reward goes.
const PRODUCER: Address = Address(Digest([0xee; 32]));

/// Two slots for delayed transfers, a shortest delay of a minute, the alert delays of the
/// requirements.
fn params() -> ExecutionParams {
    let alert_delays = AlertDelays::new(ALERT_DELAYS).expect("no alert is 0, in rising order");
    ExecutionParams {
        network: NETWORK,
        gas_max: KIND_GAS_MAX,
        delay_params: DelayParams::new(
            2,
            DelayBounds::new(
                60,
                7 * 24 * HOUR,
                MAX_DELAY_BOUND_SECONDS,
                MAX_DELAY_BOUND_SECONDS,
                60,
            )
            .expect("the bounds are in order, and the grid is within the shortest delay"),
            alert_delays,
        )
        .expect("within the bounds"),
    }
}

fn key_hash(seed: u8) -> KeyHash {
    KeyHash(Digest([seed; 32]))
}

/// A test account: its keys are named by their hashes alone, since execution reads no key.
#[derive(Clone, Debug)]
struct TestAccount {
    /// The hash of its one key, unless a test builds it with more.
    key_hash: KeyHash,
    declaration: AccountDeclaration,
    address: Address,
}

impl TestAccount {
    fn definition(&self) -> &AccountDefinition {
        &self.declaration.definition
    }
}

/// The account whose one key hashes to `key_hash(seed)`, with `delay_seconds`, the
/// watchtowers and the guardian given.
fn account(
    seed: u8,
    delay_seconds: u64,
    mut watchtowers: Vec<Address>,
    guardian: Option<Address>,
) -> TestAccount {
    watchtowers.sort();
    let definition = AccountDefinition::new(
        vec![key_hash(seed)],
        1,
        AccountDelays::without_recovery(delay_seconds).unwrap(),
        watchtowers,
        guardian,
    )
    .expect("one key of one, a delay within the longest, sorted watchtowers");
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

/// An account with no delay and no watchtowers or guardian.
fn plain(seed: u8) -> TestAccount {
    account(seed, 0, vec![], None)
}

/// A transaction as a test builds it: a body and the keys said to have signed it.
#[derive(Clone, Debug)]
struct Tx {
    body: TransactionBody,
    owner: Vec<KeyHash>,
    custodian: Vec<KeyHash>,
}

impl Tx {
    fn signed(&self) -> SignedBody<'_> {
        SignedBody {
            body: &self.body,
            signers: Signers {
                owner: &self.owner,
                custodian: &self.custodian,
            },
        }
    }

    fn tx_hash(&self) -> TxHash {
        self.body.tx_hash()
    }

    /// The same transaction, said to be signed by `custodian` too. The body is not changed:
    /// whether it says so is the test's to set.
    fn with_custodian_signers(mut self, custodian: &[KeyHash]) -> Self {
        self.custodian = custodian.to_vec();
        self
    }

    fn with_owner_signers(mut self, owner: &[KeyHash]) -> Self {
        self.owner = owner.to_vec();
        self
    }
}

fn transfers(list: &[(Address, u128)]) -> Transfers {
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

/// The body of a transfer of `sender` at `nonce`, at the test prices, with no declaration and
/// not signed with the custodian.
fn transfer_body(sender: &TestAccount, nonce: u64, list: &[(Address, u128)]) -> ActionBody {
    ActionBody {
        version: TransactionVersion::V1,
        network: NETWORK,
        sender: sender.address,
        nonce: Nonce(nonce),
        price: Amount(PRICE),
        priority: Amount(PRIORITY),
        signer_set: SignerSet::Owner,
        declaration: None,
        action: Action::Transfers(transfers(list)),
    }
}

/// `body` as a transaction signed by the key of `sender`.
fn action(sender: &TestAccount, body: ActionBody) -> Tx {
    Tx {
        body: TransactionBody::Action(Box::new(body)),
        owner: vec![sender.key_hash],
        custodian: Vec::new(),
    }
}

/// A transfer of `sender` at `nonce`, signed by its key.
fn transfer(sender: &TestAccount, nonce: u64, list: &[(Address, u128)]) -> Tx {
    action(sender, transfer_body(sender, nonce, list))
}

/// The same transfer, signed with the custodian `custodian` too.
fn co_signed_transfer(
    sender: &TestAccount,
    custodian: &TestAccount,
    nonce: u64,
    list: &[(Address, u128)],
) -> Tx {
    let body = ActionBody {
        signer_set: SignerSet::Both,
        ..transfer_body(sender, nonce, list)
    };
    action(sender, body).with_custodian_signers(&[custodian.key_hash])
}

/// The first action of `sender`: a transfer at nonce 0 that carries its declaration.
fn first_transfer(sender: &TestAccount, list: &[(Address, u128)]) -> Tx {
    let body = ActionBody {
        declaration: Some(sender.declaration.clone()),
        ..transfer_body(sender, 0, list)
    };
    action(sender, body)
}

/// A cancel of the request `pending` at the test prices, signed by the key of `owner`.
fn cancel(owner: &TestAccount, pending: TxHash) -> Tx {
    Tx {
        body: TransactionBody::Cancel(CancelBody {
            version: TransactionVersion::V1,
            network: NETWORK,
            pending,
            price: Amount(PRICE),
            priority: Amount(PRIORITY),
            signed_with_custodian: false,
        }),
        owner: vec![owner.key_hash],
        custodian: Vec::new(),
    }
}

/// A cancel of `pending` signed with the custodian: by the keys of `owner` and `custodian`.
fn co_signed_cancel(owner: &TestAccount, custodian: &TestAccount, pending: TxHash) -> Tx {
    let TransactionBody::Cancel(body) = cancel(owner, pending).body else {
        unreachable!("a cancel was built");
    };
    Tx {
        body: TransactionBody::Cancel(CancelBody {
            signed_with_custodian: true,
            ..body
        }),
        owner: vec![owner.key_hash],
        custodian: vec![custodian.key_hash],
    }
}

/// The execute that releases the request `pending`. Nobody signs it.
fn release(pending: TxHash) -> Tx {
    Tx {
        body: TransactionBody::Execute(ExecuteBody {
            version: TransactionVersion::V1,
            network: NETWORK,
            pending,
        }),
        owner: Vec::new(),
        custodian: Vec::new(),
    }
}

/// A block that was applied: its header, and the gas of each of its transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Applied {
    header: BlockHeader,
    gas: Vec<u64>,
}

impl Applied {
    fn gas_sum(&self) -> u128 {
        self.gas.iter().map(|gas| u128::from(*gas)).sum()
    }
}

/// A chain's state and its executor, with the blocks a test applies to it.
struct World {
    storage: MemoryStorage,
    executor: Executor,
    params: ExecutionParams,
    num_blocks: u64,
}

impl World {
    fn new() -> Self {
        Self {
            storage: MemoryStorage::new(),
            executor: Executor::new(1_024),
            params: params(),
            num_blocks: 0,
        }
    }

    /// Writes rows to the state, behind the executor's back: its cache is rebuilt.
    fn seed(&mut self, rows: Vec<StateRow>) {
        self.storage
            .write(rows.into_iter().map(WriteOp::PutStateRow).collect());
        self.executor = Executor::new(1_024);
    }

    /// Gives `address` a balance of [`FUNDS`], at nonce 0 and with no definition: an account
    /// that has not sent its first action.
    fn fund(&mut self, address: Address) {
        self.seed(vec![StateRow::Account(address, record(FUNDS, 0))]);
    }

    /// Makes `account` one that already sent its first action: [`FUNDS`], nonce 1, and its
    /// definition in the state.
    fn declare(&mut self, account: &TestAccount) {
        self.seed(vec![
            StateRow::Account(account.address, record(FUNDS, 1)),
            StateRow::AccountConfig(
                account.address,
                Some(AccountConfig::new(account.definition().clone())),
            ),
        ]);
    }

    /// Sets the alert level of `address`, as an alert would: none is built yet.
    fn set_alert_level(&mut self, address: Address, alert_level: AlertLevel) {
        let record = AccountRecord {
            alert_level,
            ..self.record(address)
        };
        self.seed(vec![StateRow::Account(address, record)]);
    }

    fn record(&self, address: Address) -> AccountRecord {
        self.storage.account(address)
    }

    fn balance(&self, address: Address) -> u128 {
        *self.record(address).balance
    }

    fn nonce(&self, address: Address) -> u64 {
        *self.record(address).nonce
    }

    fn definition(&self, address: Address) -> Option<AccountDefinition> {
        self.storage
            .account_config(address)
            .map(|config| config.definition)
    }

    fn delayed_action(&self, request_hash: TxHash) -> Option<DelayedAction> {
        self.storage.delayed_action(request_hash)
    }

    fn slots(&self, address: Address) -> DelayedSlots {
        self.storage.delayed_by_account(address)
    }

    /// The gas of each of `txs` executed in order from the tip in a block stamped `now`, up
    /// to the first that fails: what the header of a block of them must sum.
    fn gas_of(&self, now: u64, base_price: u64, txs: &[Tx]) -> Vec<u64> {
        let mut state = BlockState::new(&self.executor, &self.storage);
        let pricing = Pricing::InBlock {
            base_price: u128::from(base_price),
        };
        txs.iter()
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
            .collect()
    }

    /// The header of a block of `txs` stamped `now` at `base_price`, whose gas is theirs.
    fn header_of(&self, now: u64, base_price: u64, txs: &[Tx]) -> (BlockHeader, Vec<u64>) {
        let gas = self.gas_of(now, base_price, txs);
        let header = BlockHeader {
            reward_address: PRODUCER,
            gas: gas.iter().sum(),
            base_price,
            timestamp: now,
            // Tells the blocks of a test apart, so that each has its own undo record.
            ..header(BlockHash::default(), self.num_blocks)
        };
        (header, gas)
    }

    /// Applies a block of `txs` stamped `now` at `base_price` and writes it.
    fn apply_at_price(
        &mut self,
        now: u64,
        base_price: u64,
        txs: &[Tx],
    ) -> Result<Applied, StateFailure> {
        let (header, gas) = self.header_of(now, base_price, txs);
        let signed: Vec<SignedBody<'_>> = txs.iter().map(Tx::signed).collect();
        let ops = self.executor.apply_kinds(
            &self.storage,
            &rules(),
            &self.params,
            ledger_core::BLOCK_GAS_LIMIT,
            &header,
            &signed,
        )?;
        self.storage.write(ops);
        self.num_blocks += 1;
        Ok(Applied { header, gas })
    }

    /// Applies a block of `txs` stamped `now` at the base price of 1 and writes it.
    fn apply(&mut self, now: u64, txs: &[Tx]) -> Result<Applied, StateFailure> {
        self.apply_at_price(now, 1, txs)
    }

    /// The failure of the one transaction `tx` in a block of its own stamped `now`.
    fn failure(&mut self, now: u64, tx: &Tx) -> TxFailure {
        match self.apply(now, core::slice::from_ref(tx)) {
            Err(StateFailure::Tx { index: 0, failure }) => failure,
            other => panic!("expected the transaction to fail, got {other:?}"),
        }
    }

    /// Reverts the block `applied`, the tip, from its undo record.
    fn revert(&mut self, applied: &Applied) {
        let undo = self
            .storage
            .block_undo(applied.header.hash())
            .expect("the block was applied: it has an undo record");
        let ops = self.executor.revert(&applied.header, undo);
        self.storage.write(ops);
    }

    /// The transaction against the tip, as admission checks it for a block stamped `now`.
    fn outcome_at_tip(&self, now: u64, tx: &Tx) -> Result<TxOutcome, TxFailure> {
        self.executor
            .check_kind_at_tip(&self.storage, &self.params, now, tx.signed())
    }

    /// The gas of [`Self::outcome_at_tip`].
    fn check(&self, now: u64, tx: &Tx) -> Result<u64, TxFailure> {
        self.outcome_at_tip(now, tx).map(|outcome| outcome.gas)
    }
}

fn record(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
        alert_raised_at: 0,
    }
}

fn fresh(byte: u8) -> Address {
    Address(Digest([byte; 32]))
}

fn time(seconds: u64) -> NonZeroU64 {
    NonZeroU64::new(seconds).expect("the tests use times above zero")
}

/// The fee of `gas` at the test prices and the base price of 1.
const fn fee(gas: u64) -> u128 {
    gas as u128 * PRICE
}

// The gas of the test transactions, by the gas table: a signature is 50,000, a body byte 16,
// a balance change 500, a new record 20,000, a delayed row 20,000, a definition byte 64.

/// A transfer of one, of a declared account: one signature, a body of 136 bytes, the
/// sender's balance change.
const TRANSFER_BASE_GAS: u64 = 50_000 + 136 * 16 + 500;
/// A cancel: one signature, a body of 74 bytes, the account's balance change.
const CANCEL_GAS: u64 = 50_000 + 74 * 16 + 500;
/// An execute: a body of 41 bytes and the account's balance change.
const RELEASE_BASE_GAS: u64 = 41 * 16 + 500;

#[test]
fn a_first_action_declares_its_account_and_pays() {
    let alice = plain(1);
    let recipient = fresh(0x51);
    let mut world = World::new();
    world.fund(alice.address);

    let applied = world
        .apply(START, &[first_transfer(&alice, &[(recipient, 700)])])
        .unwrap();
    // One signature, a body of 136 bytes and the declaration's 91, the sender's balance
    // change, the declared definition's 59 bytes, one credit and one new record.
    let gas = 50_000 + 227 * 16 + 500 + 59 * 64 + 500 + 20_000;
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(gas, 78_408);
    assert_eq!(world.balance(alice.address), FUNDS - 700 - fee(gas));
    assert_eq!(world.nonce(alice.address), 1);
    assert_eq!(world.record(recipient), record(700, 0));
    assert_eq!(
        world.definition(alice.address),
        Some(alice.definition().clone())
    );
    // The base fee is burned, and the producer has the priority fee and the reward.
    assert_eq!(world.balance(PRODUCER), REWARD + u128::from(gas) * PRIORITY);
    assert_eq!(world.slots(alice.address), DelayedSlots::default());

    // Undone: no record of the recipient, no definition, and the first action is valid again.
    world.revert(&applied);
    assert_eq!(world.record(alice.address), record(FUNDS, 0));
    assert_eq!(world.record(recipient), AccountRecord::default());
    assert_eq!(world.record(PRODUCER), AccountRecord::default());
    assert_eq!(world.definition(alice.address), None);
    world
        .apply(START, &[first_transfer(&alice, &[(recipient, 700)])])
        .unwrap();

    // Its next transfer carries no declaration, and reads the definition from the state.
    let applied = world
        .apply(START + 1, &[transfer(&alice, 1, &[(recipient, 5)])])
        .unwrap();
    assert_eq!(applied.gas, vec![TRANSFER_BASE_GAS + 500]);
    assert_eq!(world.record(recipient), record(705, 0));
    assert_eq!(world.nonce(alice.address), 2);
}

#[test]
fn a_first_action_that_waits_still_writes_the_definition_it_declares() {
    let recipient = fresh(0x51);
    let newcomer = account(3, 100, vec![], None);
    let mut world = World::new();
    world.fund(newcomer.address);
    let first = first_transfer(&newcomer, &[(recipient, 700)]);
    let applied = world.apply(START, core::slice::from_ref(&first)).unwrap();
    // One signature, a body of 136 bytes and the declaration's 91, the sender's balance
    // change, the declared definition's 59 bytes, and the delayed row: the declared delay holds
    // it, under the definition the same action writes.
    let gas = 50_000 + 227 * 16 + 500 + 59 * 64 + 20_000;
    assert_eq!(gas, 77_908);
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(
        world.definition(newcomer.address),
        Some(newcomer.definition().clone())
    );
    assert_eq!(
        world.record(newcomer.address),
        record(FUNDS - 700 - fee(gas), 1)
    );
    assert_eq!(world.balance(recipient), 0);
    assert_eq!(
        world.slots(newcomer.address).list(ActionTag::Transfers),
        &[DelayedSlot::Waiting {
            requested_at: time(START),
            request_hash: first.tx_hash()
        }]
    );

    // Undone, the account has no definition, no action waits and no slot is taken: the same
    // first action is valid again.
    world.revert(&applied);
    assert_eq!(world.record(newcomer.address), record(FUNDS, 0));
    assert_eq!(world.definition(newcomer.address), None);
    assert_eq!(world.delayed_action(first.tx_hash()), None);
    assert_eq!(world.slots(newcomer.address), DelayedSlots::default());
    world.apply(START, core::slice::from_ref(&first)).unwrap();
    // Its release comes at the declared delay.
    assert_eq!(
        world.failure(START + 99, &release(first.tx_hash())),
        TxFailure::NotDue {
            release_point: START + 100
        }
    );
    world
        .apply(START + 100, &[release(first.tx_hash())])
        .unwrap();
    assert_eq!(world.balance(recipient), 700);
}

#[test]
fn a_body_that_breaks_its_own_rules_is_invalid_in_a_block() {
    let alice = plain(1);
    let mallory = plain(2);
    let mut world = World::new();
    world.fund(alice.address);
    world.fund(mallory.address);

    // Mallory declares its own keys for the address of Alice, which holds coins.
    let stolen = ActionBody {
        sender: alice.address,
        ..match first_transfer(&mallory, &[(mallory.address, FUNDS / 2)]).body {
            TransactionBody::Action(body) => *body,
            _ => unreachable!("an action was built"),
        }
    };
    assert_eq!(
        world.failure(START, &action(&mallory, stolen.clone())),
        TxFailure::Body(ActionBodyError::DeclarationNotSenders {
            declared: mallory.address
        })
    );
    // And in the pool: the same check, before anything is read.
    assert_eq!(
        world.check(START, &action(&mallory, stolen)),
        Err(TxFailure::Body(ActionBodyError::DeclarationNotSenders {
            declared: mallory.address
        }))
    );
    assert_eq!(world.definition(alice.address), None);

    // A first action with no declaration.
    assert_eq!(
        world.failure(START, &transfer(&alice, 0, &[(fresh(0x51), 1)])),
        TxFailure::Body(ActionBodyError::NoDeclarationAtNonceZero)
    );
    // A transfer of nothing.
    assert_eq!(
        world.failure(START, &first_transfer(&alice, &[(fresh(0x51), 0)])),
        TxFailure::Body(ActionBodyError::NonPositiveAmount)
    );
    // For another network.
    let mut elsewhere = first_transfer(&alice, &[(fresh(0x51), 1)]);
    if let TransactionBody::Action(body) = &mut elsewhere.body {
        body.network = NetworkId(10);
    }
    assert_eq!(
        world.failure(START, &elsewhere),
        TxFailure::WrongNetwork {
            network: NetworkId(10)
        }
    );
    // A declaration after the first action: had it reached the state it would replace the
    // definition, here with Mallory's keys for Bob's address. The nonce is checked before
    // whose the declaration is.
    let bob = plain(3);
    world.declare(&bob);
    let redeclared = ActionBody {
        declaration: Some(mallory.declaration.clone()),
        ..transfer_body(&bob, 1, &[(fresh(0x51), 1)])
    };
    assert_eq!(
        world.failure(START, &action(&bob, redeclared)),
        TxFailure::Body(ActionBodyError::DeclarationAfterNonceZero { nonce: Nonce(1) })
    );
    assert_eq!(
        world.definition(bob.address),
        Some(bob.definition().clone())
    );
    // An alert signed with the custodian, who has no part in an alert. The body's rules come
    // before the kind is looked at.
    let co_signed_alert = ActionBody {
        signer_set: SignerSet::Both,
        action: Action::Alert(AlertLevel::Low),
        ..transfer_body(&bob, 1, &[(fresh(0x51), 1)])
    };
    assert_eq!(
        world.failure(START, &action(&bob, co_signed_alert)),
        TxFailure::Body(ActionBodyError::AlertSignedWithCustodian)
    );
    for other_network in [
        cancel(&alice, TxHash(Digest([7; 32]))),
        release(TxHash(Digest([7; 32]))),
    ] {
        let mut tx = other_network;
        match &mut tx.body {
            TransactionBody::Cancel(body) => body.network = NetworkId(10),
            TransactionBody::Execute(body) => body.network = NetworkId(10),
            TransactionBody::Action(_) => unreachable!("a cancel and an execute were built"),
        }
        assert_eq!(
            world.failure(START, &tx),
            TxFailure::WrongNetwork {
                network: NetworkId(10)
            }
        );
    }
}

#[test]
fn the_nonce_is_the_senders_and_a_definition_must_be_one_the_network_allows() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    for nonce in [0, 2, u64::MAX] {
        let tx = if nonce == 0 {
            first_transfer(&alice, &[(fresh(0x51), 1)])
        } else {
            transfer(&alice, nonce, &[(fresh(0x51), 1)])
        };
        assert_eq!(
            world.failure(START, &tx),
            TxFailure::Nonce {
                expected: 1,
                found: nonce
            }
        );
    }
    // A declared definition against the network's bounds: with a guardian, a transfer delay
    // of the shortest at least, which is a minute here; with or without one, of the longest
    // at most, which is 7 days.
    let guardian = Some(fresh(0x52));
    let too_short = |transfer_delay_seconds| DefinitionDelayError::TransferDelayTooShort {
        transfer_delay_seconds,
        min_transfer_delay_seconds: 60,
    };
    let too_long = DefinitionDelayError::TransferDelayTooLong {
        transfer_delay_seconds: 7 * 24 * HOUR + 1,
        max_transfer_delay_seconds: 7 * 24 * HOUR,
    };
    for (seed, delay_seconds, guardian, refusal) in [
        (10, 0, guardian, Some(too_short(0))),
        (11, 59, guardian, Some(too_short(59))),
        (12, 60, guardian, None),
        (13, 7 * 24 * HOUR, guardian, None),
        (14, 7 * 24 * HOUR + 1, guardian, Some(too_long)),
        (15, 0, None, None),
        (16, 1, None, None),
        (17, 59, None, None),
        (18, 7 * 24 * HOUR, None, None),
        (19, 7 * 24 * HOUR + 1, None, Some(too_long)),
    ] {
        let newcomer = account(seed, delay_seconds, vec![], guardian);
        world.fund(newcomer.address);
        let first = first_transfer(&newcomer, &[(fresh(0x51), 1)]);
        match refusal {
            None => {
                world.apply(START, &[first]).unwrap();
            }
            Some(refusal) => {
                assert_eq!(
                    world.failure(START, &first),
                    TxFailure::DelayNotAllowed(refusal)
                );
                assert_eq!(world.definition(newcomer.address), None);
            }
        }
    }
    // An account past its first nonce with no definition in the state signs nothing.
    let undeclared = plain(3);
    world.seed(vec![StateRow::Account(
        undeclared.address,
        record(FUNDS, 1),
    )]);
    assert_eq!(
        world.failure(START, &transfer(&undeclared, 1, &[(fresh(0x51), 1)])),
        TxFailure::NoDefinition
    );
}

/// An account of two keys, of which `threshold` sign.
fn two_key_account(threshold: u8) -> TestAccount {
    let definition = AccountDefinition::new(
        vec![key_hash(1), key_hash(2)],
        threshold,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("two sorted keys");
    let declaration = AccountDeclaration {
        definition,
        salt: Salt([threshold; 32]),
    };
    TestAccount {
        key_hash: key_hash(1),
        address: declaration.address(),
        declaration,
    }
}

#[test]
fn the_signers_are_keys_of_the_definition_and_as_many_as_its_threshold() {
    let recipient = fresh(0x51);
    let mut world = World::new();
    let one_of_two = two_key_account(1);
    let two_of_two = two_key_account(2);
    world.declare(&one_of_two);
    world.declare(&two_of_two);

    // A key the definition does not hold, alone or beside one it holds.
    let pay = |account: &TestAccount| transfer(account, 1, &[(recipient, 1)]);
    for signers in [vec![key_hash(9)], vec![key_hash(1), key_hash(9)]] {
        assert_eq!(
            world.failure(START, &pay(&one_of_two).with_owner_signers(&signers)),
            TxFailure::NotAKey {
                role: SignerRole::Owner,
                key_hash: key_hash(9)
            }
        );
    }
    // One key twice does not make two signers.
    assert_eq!(
        world.failure(
            START,
            &pay(&two_of_two).with_owner_signers(&[key_hash(1), key_hash(1)])
        ),
        TxFailure::SignerTwice {
            role: SignerRole::Owner,
            key_hash: key_hash(1)
        }
    );
    // Fewer than the threshold: one of two needed, and none at all.
    assert_eq!(
        world.failure(START, &pay(&two_of_two)),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Owner,
            threshold: 2,
            num_signers: 1
        }
    );
    assert_eq!(
        world.failure(START, &pay(&one_of_two).with_owner_signers(&[])),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Owner,
            threshold: 1,
            num_signers: 0
        }
    );
    // Either key of one of two, both of one of two, and both of two of two. The gas counts
    // the signatures the definition asks for, not the ones that came. Each block is reverted,
    // so the recipient is new to each.
    for (account, signers, num_signatures) in [
        (&one_of_two, vec![key_hash(2)], 1),
        (&one_of_two, vec![key_hash(2), key_hash(1)], 1),
        (&two_of_two, vec![key_hash(1), key_hash(2)], 2),
    ] {
        let applied = world
            .apply(START, &[pay(account).with_owner_signers(&signers)])
            .unwrap();
        let gas = num_signatures * 50_000 + 136 * 16 + 500 + 500 + 20_000;
        assert_eq!(applied.gas, vec![gas]);
        assert_eq!(world.record(recipient), record(1, 0));
        world.revert(&applied);
        assert_eq!(world.record(recipient), AccountRecord::default());
    }
}

#[test]
fn a_custodian_signs_under_its_own_definition_and_only_where_the_body_says_so() {
    let recipient = fresh(0x51);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![], Some(custodian.address));
    let unguarded = account(2, 100, vec![], None);
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&unguarded);
    let pay = |nonce| co_signed_transfer(&custodial, &custodian, nonce, &[(recipient, 5)]);

    // The guardian set no definition yet: nothing says which keys sign for it.
    assert_eq!(
        world.failure(START, &pay(1)),
        TxFailure::CustodianHasNoDefinition
    );
    world.declare(&custodian);
    // Custodian signers on a body that is not signed with the custodian.
    assert_eq!(
        world.failure(
            START,
            &transfer(&custodial, 1, &[(recipient, 5)])
                .with_custodian_signers(&[custodian.key_hash])
        ),
        TxFailure::UnexpectedCustodianSigners
    );
    // A body signed with the custodian, of an account that names none.
    assert_eq!(
        world.failure(
            START,
            &co_signed_transfer(&unguarded, &custodian, 1, &[(recipient, 5)])
        ),
        TxFailure::NoGuardian
    );
    // The custodian's place taken by nobody, by a stranger, and by the account's own key.
    assert_eq!(
        world.failure(START, &pay(1).with_custodian_signers(&[])),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Custodian,
            threshold: 1,
            num_signers: 0
        }
    );
    for not_the_custodians in [key_hash(9), custodial.key_hash] {
        assert_eq!(
            world.failure(START, &pay(1).with_custodian_signers(&[not_the_custodians])),
            TxFailure::NotAKey {
                role: SignerRole::Custodian,
                key_hash: not_the_custodians
            }
        );
    }
    // The custodian's key in the owner's place: the custodian alone moves nothing.
    assert_eq!(
        world.failure(START, &pay(1).with_owner_signers(&[custodian.key_hash])),
        TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: custodian.key_hash
        }
    );

    // Signed by both, the transfer has no delay of its own, and pays for two signatures.
    let applied = world.apply(START, &[pay(1)]).unwrap();
    assert_eq!(
        applied.gas,
        vec![2 * 50_000 + 136 * 16 + 500 + 500 + 20_000]
    );
    assert_eq!(world.balance(recipient), 5);
    assert_eq!(world.slots(custodial.address), DelayedSlots::default());
}

/// A guardian of three keys, two of which must sign for it.
fn two_of_three_custodian() -> TestAccount {
    let definition = AccountDefinition::new(
        vec![key_hash(21), key_hash(22), key_hash(23)],
        2,
        AccountDelays::without_recovery(0).unwrap(),
        vec![],
        None,
    )
    .expect("three sorted keys");
    let declaration = AccountDeclaration {
        definition,
        salt: Salt([21; 32]),
    };
    TestAccount {
        key_hash: key_hash(21),
        address: declaration.address(),
        declaration,
    }
}

#[test]
fn a_custodian_meets_its_own_threshold_and_the_gas_counts_it() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = two_of_three_custodian();
    // An account of one key of one, whose custodian asks for two of its three keys.
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    let pay = |nonce, custodian_signers: &[KeyHash]| {
        co_signed_transfer(&custodial, &custodian, nonce, &[(recipient, 5)])
            .with_custodian_signers(custodian_signers)
    };

    // One of the custodian's keys would meet the account's threshold, not the custodian's.
    assert_eq!(
        world.failure(START, &pay(1, &[key_hash(22)])),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Custodian,
            threshold: 2,
            num_signers: 1
        }
    );
    // Nor does one key twice.
    assert_eq!(
        world.failure(START, &pay(1, &[key_hash(22), key_hash(22)])),
        TxFailure::SignerTwice {
            role: SignerRole::Custodian,
            key_hash: key_hash(22)
        }
    );
    // Two of them do, and so do all three. The gas counts three signatures either way: the
    // account's threshold of one and the custodian's of two.
    let at_once_gas = 3 * 50_000 + 136 * 16 + 500 + 500 + 20_000;
    let all_three = world
        .apply(
            START,
            &[pay(1, &[key_hash(21), key_hash(22), key_hash(23)])],
        )
        .unwrap();
    assert_eq!(all_three.gas, vec![at_once_gas]);
    world.revert(&all_three);
    let applied = world
        .apply(START, &[pay(1, &[key_hash(23), key_hash(21)])])
        .unwrap();
    assert_eq!(applied.gas, vec![at_once_gas]);
    assert_eq!(world.balance(recipient), 5);

    // Under an alert the co-signed transfer waits, and its cancel must meet the custodian's
    // threshold too.
    world.set_alert_level(watchtower.address, AlertLevel::Low);
    let request = pay(2, &[key_hash(21), key_hash(22)]);
    let applied = world
        .apply(START + 1, core::slice::from_ref(&request))
        .unwrap();
    assert_eq!(applied.gas, vec![3 * 50_000 + 136 * 16 + 500 + 20_000]);
    let cancel_signed_by = |custodian_signers: &[KeyHash]| {
        co_signed_cancel(&custodial, &custodian, request.tx_hash())
            .with_custodian_signers(custodian_signers)
    };
    assert_eq!(
        world.failure(START + 2, &cancel_signed_by(&[key_hash(21)])),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Custodian,
            threshold: 2,
            num_signers: 1
        }
    );
    let applied = world
        .apply(
            START + 2,
            &[cancel_signed_by(&[key_hash(22), key_hash(23)])],
        )
        .unwrap();
    assert_eq!(applied.gas, vec![CANCEL_GAS + 2 * 50_000]);
    assert_eq!(world.delayed_action(request.tx_hash()), None);
}

#[test]
fn a_custodian_declared_earlier_in_the_block_signs_for_the_transactions_after() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.fund(custodian.address);
    // Under an alert, so that a co-signed transfer waits and can be canceled.
    world.set_alert_level(watchtower.address, AlertLevel::Low);
    let request = co_signed_transfer(&custodial, &custodian, 1, &[(recipient, 5)]);
    // Before the custodian's first action, nothing says which keys sign for it.
    assert_eq!(
        world.failure(START, &request),
        TxFailure::CustodianHasNoDefinition
    );

    // In one block: the custodian's first action writes its definition, and the co-signed
    // request and its co-signed cancel after it are checked against that definition.
    let applied = world
        .apply(
            START,
            &[
                first_transfer(&custodian, &[(fresh(0x52), 1)]),
                request.clone(),
                co_signed_cancel(&custodial, &custodian, request.tx_hash()),
            ],
        )
        .unwrap();
    assert_eq!(
        applied.gas,
        vec![
            50_000 + 227 * 16 + 500 + 59 * 64 + 500 + 20_000,
            2 * 50_000 + 136 * 16 + 500 + 20_000,
            CANCEL_GAS + 50_000,
        ]
    );
    assert_eq!(
        world.definition(custodian.address),
        Some(custodian.definition().clone())
    );
    assert_eq!(world.delayed_action(request.tx_hash()), None);
    assert_eq!(
        world.slots(custodial.address).list(ActionTag::Transfers),
        &[DelayedSlot::Canceled {
            requested_at: time(START)
        }]
    );
    assert_eq!(world.balance(recipient), 0);
}

#[test]
fn one_body_executes_or_waits_by_the_state_of_the_block_that_includes_it() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    // No delay and no watchtower; a delay; no delay, and a watchtower.
    let plain_account = plain(1);
    let delayed = account(2, 100, vec![], None);
    let guarded = account(3, 0, vec![watchtower.address], None);

    let run = |sender: &TestAccount, watchtower_level: AlertLevel| {
        let mut world = World::new();
        world.declare(sender);
        world.set_alert_level(watchtower.address, watchtower_level);
        let tx = transfer(sender, 1, &[(recipient, 700)]);
        // Admission is told whether it would wait.
        let at_tip = world.outcome_at_tip(START, &tx);
        let applied = world.apply(START, core::slice::from_ref(&tx)).unwrap();
        (world, tx.tx_hash(), applied, at_tip)
    };

    // It executes: the recipient is paid in this block.
    for (sender, watchtower_level) in [
        (&plain_account, AlertLevel::None),
        // An alert of an account that is not this account's watchtower changes nothing.
        (&plain_account, AlertLevel::High),
        (&guarded, AlertLevel::None),
    ] {
        let (world, request_hash, applied, at_tip) = run(sender, watchtower_level);
        let gas = TRANSFER_BASE_GAS + 500 + 20_000;
        let outcome = TxOutcome {
            gas,
            priority_fee: 0,
            waits: false,
        };
        assert_eq!(at_tip, Ok(outcome));
        assert_eq!(applied.gas, vec![gas]);
        assert_eq!(world.balance(recipient), 700);
        assert_eq!(world.balance(sender.address), FUNDS - 700 - fee(gas));
        assert_eq!(world.delayed_action(request_hash), None);
        assert_eq!(world.slots(sender.address), DelayedSlots::default());
    }

    // It waits: the amount leaves the balance and sits in the delayed action.
    for (sender, watchtower_level) in [
        (&delayed, AlertLevel::None),
        (&guarded, AlertLevel::Low),
        (&guarded, AlertLevel::High),
    ] {
        let (world, request_hash, applied, at_tip) = run(sender, watchtower_level);
        let gas = TRANSFER_BASE_GAS + 20_000;
        let outcome = TxOutcome {
            gas,
            priority_fee: 0,
            waits: true,
        };
        assert_eq!(at_tip, Ok(outcome));
        assert_eq!(applied.gas, vec![gas]);
        assert_eq!(world.balance(recipient), 0);
        assert_eq!(world.balance(sender.address), FUNDS - 700 - fee(gas));
        assert_eq!(world.nonce(sender.address), 2);
        let expected = DelayedAction::new(
            sender.address,
            false,
            Amount(PRICE),
            Amount(PRIORITY),
            Action::Transfers(transfers(&[(recipient, 700)])),
        )
        .unwrap();
        assert_eq!(world.delayed_action(request_hash), Some(expected));
        // The leftmost transfer slot, with the block's time and the request's hash.
        let slots = world.slots(sender.address);
        assert_eq!(
            slots.list(ActionTag::Transfers),
            &[DelayedSlot::Waiting {
                requested_at: time(START),
                request_hash
            }]
        );
        assert!(slots.list(ActionTag::ChangeDefinition).is_empty());
        assert!(slots.list(ActionTag::Alert).is_empty());
        // The producer is paid for the request as for any transaction.
        assert_eq!(world.balance(PRODUCER), REWARD + u128::from(gas) * PRIORITY);

        // Undone, the request is gone and the amount is back.
        let mut world = world;
        world.revert(&applied);
        assert_eq!(world.record(sender.address), record(FUNDS, 1));
        assert_eq!(world.delayed_action(request_hash), None);
        assert_eq!(world.slots(sender.address), DelayedSlots::default());
    }
}

#[test]
fn a_co_signed_transfer_skips_the_accounts_delay_and_not_an_alert() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    for (watchtower_level, waits) in [(AlertLevel::None, false), (AlertLevel::Low, true)] {
        let mut world = World::new();
        world.declare(&custodial);
        world.declare(&custodian);
        world.set_alert_level(watchtower.address, watchtower_level);
        let tx = co_signed_transfer(&custodial, &custodian, 1, &[(recipient, 700)]);
        world.apply(START, core::slice::from_ref(&tx)).unwrap();
        if waits {
            assert_eq!(world.balance(recipient), 0);
            // The delayed action keeps that it was co-signed: its release and its cancel
            // read it.
            let delayed_action = world.delayed_action(tx.tx_hash()).unwrap();
            assert!(delayed_action.signed_with_custodian());
            // Level 1 holds it 24 hours, not the account's 100 seconds.
            let one_second_early = START + 24 * HOUR - 1;
            assert_eq!(
                world.failure(one_second_early, &release(tx.tx_hash())),
                TxFailure::NotDue {
                    release_point: START + 24 * HOUR
                }
            );
            world
                .apply(START + 24 * HOUR, &[release(tx.tx_hash())])
                .unwrap();
        }
        assert_eq!(world.balance(recipient), 700);
    }
}

#[test]
fn slots_limit_how_many_transfers_wait_and_a_canceled_slot_stays_taken_for_the_wait() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    // The network of the tests gives an account two slots.
    let request = |nonce| transfer(&delayed, nonce, &[(recipient, 10)]);
    let first = request(1);
    let second = request(2);
    world
        .apply(START, &[first.clone(), second.clone()])
        .unwrap();
    assert_eq!(
        world.failure(START + 1, &request(3)),
        TxFailure::Slot(TakeSlotError::NoFreeSlot)
    );
    assert_eq!(
        world.check(START + 1, &request(3)),
        Err(TxFailure::Slot(TakeSlotError::NoFreeSlot))
    );

    // Canceled, the first slot keeps the time of its request and stays taken until the
    // account's delay has passed since then: one second early it is taken, and at the
    // second it is free.
    world
        .apply(START + 10, &[cancel(&delayed, first.tx_hash())])
        .unwrap();
    assert_eq!(
        world.slots(delayed.address).list(ActionTag::Transfers),
        &[
            DelayedSlot::Canceled {
                requested_at: time(START)
            },
            DelayedSlot::Waiting {
                requested_at: time(START),
                request_hash: second.tx_hash()
            }
        ]
    );
    assert_eq!(
        world.failure(START + 99, &request(3)),
        TxFailure::Slot(TakeSlotError::NoFreeSlot)
    );
    let third = request(3);
    world
        .apply(START + 100, core::slice::from_ref(&third))
        .unwrap();
    // It took the canceled slot, the leftmost free one, and the second kept its position.
    assert_eq!(
        world.slots(delayed.address).list(ActionTag::Transfers),
        &[
            DelayedSlot::Waiting {
                requested_at: time(START + 100),
                request_hash: third.tx_hash()
            },
            DelayedSlot::Waiting {
                requested_at: time(START),
                request_hash: second.tx_hash()
            }
        ]
    );

    // Released, the second slot is empty, and free at once.
    world
        .apply(START + 100, &[release(second.tx_hash())])
        .unwrap();
    assert_eq!(
        world.slots(delayed.address).list(ActionTag::Transfers),
        &[DelayedSlot::Waiting {
            requested_at: time(START + 100),
            request_hash: third.tx_hash()
        }]
    );
    world.apply(START + 100, &[request(4)]).unwrap();
}

#[test]
fn a_co_signed_request_waits_as_long_as_any_for_a_canceled_slot() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = plain(7);
    // A delay of 48 hours, longer than level 1's 24.
    let custodial = account(
        1,
        48 * HOUR,
        vec![watchtower.address],
        Some(custodian.address),
    );
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    world.set_alert_level(watchtower.address, AlertLevel::Low);
    let first = transfer(&custodial, 1, &[(recipient, 10)]);
    let second = transfer(&custodial, 2, &[(recipient, 10)]);
    world
        .apply(START, &[first.clone(), second.clone()])
        .unwrap();
    world
        .apply(START + 1, &[cancel(&custodial, first.tx_hash())])
        .unwrap();

    // A co-signed request would wait only level 1's 24 hours. The canceled slot is still free
    // only at its request's time plus the longer of the account's delay and the alert's, as
    // for a request of the owner alone: 48 hours.
    let co_signed = |nonce| co_signed_transfer(&custodial, &custodian, nonce, &[(recipient, 20)]);
    for early in [START + 24 * HOUR, START + 48 * HOUR - 1] {
        assert_eq!(
            world.failure(early, &co_signed(3)),
            TxFailure::Slot(TakeSlotError::NoFreeSlot)
        );
    }
    let third = co_signed(3);
    world
        .apply(START + 48 * HOUR, core::slice::from_ref(&third))
        .unwrap();
    assert_eq!(
        world.slots(custodial.address).list(ActionTag::Transfers),
        &[
            DelayedSlot::Waiting {
                requested_at: time(START + 48 * HOUR),
                request_hash: third.tx_hash()
            },
            DelayedSlot::Waiting {
                requested_at: time(START),
                request_hash: second.tx_hash()
            }
        ]
    );
}

#[test]
fn a_request_cannot_wait_in_a_block_stamped_zero() {
    let delayed = account(1, 100, vec![], None);
    let plain_account = plain(2);
    let mut world = World::new();
    world.declare(&delayed);
    world.declare(&plain_account);
    assert_eq!(
        world.failure(0, &transfer(&delayed, 1, &[(fresh(0x51), 10)])),
        TxFailure::WaitsAtTimeZero
    );
    // A transfer that executes at once needs no time.
    world
        .apply(0, &[transfer(&plain_account, 1, &[(fresh(0x51), 10)])])
        .unwrap();
}

/// A world where the account `sender` has one transfer of 700 to `recipient` waiting since
/// [`START`], and the hash of its request.
fn world_with_a_waiting_transfer(sender: &TestAccount, recipient: Address) -> (World, TxHash) {
    let mut world = World::new();
    world.declare(sender);
    let request = transfer(sender, 1, &[(recipient, 700)]);
    world.apply(START, core::slice::from_ref(&request)).unwrap();
    (world, request.tx_hash())
}

/// The delayed action of a transfer of 700 to `recipient` that `sender` alone signed, at the
/// test prices.
fn waiting_transfer_of_700(sender: &TestAccount, recipient: Address) -> DelayedAction {
    DelayedAction::new(
        sender.address,
        false,
        Amount(PRICE),
        Amount(PRIORITY),
        Action::Transfers(transfers(&[(recipient, 700)])),
    )
    .expect("a transfer")
}

#[test]
fn a_release_pays_the_stored_amounts_from_its_release_point_on_and_only_once() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let (mut world, request_hash) = world_with_a_waiting_transfer(&delayed, recipient);
    let balance_after_request = world.balance(delayed.address);
    let producer_before = world.balance(PRODUCER);

    // One second before the release point, in the block and in the pool.
    assert_eq!(
        world.failure(START + 99, &release(request_hash)),
        TxFailure::NotDue {
            release_point: START + 100
        }
    );
    assert_eq!(
        world.check(START + 99, &release(request_hash)),
        Err(TxFailure::NotDue {
            release_point: START + 100
        })
    );
    // An unknown request.
    assert_eq!(
        world.failure(START + 100, &release(TxHash(Digest([7; 32])))),
        TxFailure::NoDelayedAction
    );

    // At the release point: the recipient's record is created and paid for, nobody signs,
    // and the account pays the fee at the prices its request left.
    assert_eq!(
        world.check(START + 100, &release(request_hash)),
        Ok(RELEASE_BASE_GAS + 500 + 20_000)
    );
    let applied = world.apply(START + 100, &[release(request_hash)]).unwrap();
    let gas = RELEASE_BASE_GAS + 500 + 20_000;
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(gas, 21_656);
    assert_eq!(world.record(recipient), record(700, 0));
    assert_eq!(
        world.balance(delayed.address),
        balance_after_request - fee(gas)
    );
    // A release has no nonce and uses none.
    assert_eq!(world.nonce(delayed.address), 2);
    assert_eq!(
        world.balance(PRODUCER),
        producer_before + REWARD + u128::from(gas) * PRIORITY
    );
    assert_eq!(world.delayed_action(request_hash), None);
    assert_eq!(world.slots(delayed.address), DelayedSlots::default());

    // A second release of the same request, and a cancel of it, find no action.
    assert_eq!(
        world.failure(START + 101, &release(request_hash)),
        TxFailure::NoDelayedAction
    );
    assert_eq!(
        world.failure(START + 101, &cancel(&delayed, request_hash)),
        TxFailure::NoDelayedAction
    );

    // Undone, the action waits again and the same release is valid again.
    world.revert(&applied);
    assert_eq!(world.record(recipient), AccountRecord::default());
    assert_eq!(world.balance(delayed.address), balance_after_request);
    assert_eq!(
        world.delayed_action(request_hash),
        Some(waiting_transfer_of_700(&delayed, recipient))
    );
    world.apply(START + 100, &[release(request_hash)]).unwrap();
}

#[test]
fn a_release_that_fails_on_the_price_or_the_balance_is_valid_again_later() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let (mut world, request_hash) = world_with_a_waiting_transfer(&delayed, recipient);
    let gas = RELEASE_BASE_GAS + 500 + 20_000;

    // The base price is above the price the request left, which is 4.
    let (header, _) = world.header_of(START + 100, 5, &[]);
    let dear_block = world.executor.apply_kinds(
        &world.storage,
        &rules(),
        &world.params,
        ledger_core::BLOCK_GAS_LIMIT,
        &BlockHeader { gas, ..header },
        &[release(request_hash).signed()],
    );
    assert_eq!(
        dear_block,
        Err(StateFailure::Tx {
            index: 0,
            failure: TxFailure::PriceBelowBase
        })
    );
    // At a base price of 4 it pays 4 per unit of gas, all of it burned.
    let producer_before = world.balance(PRODUCER);
    let applied = world
        .apply_at_price(START + 100, 4, &[release(request_hash)])
        .unwrap();
    assert_eq!(world.balance(PRODUCER), producer_before + REWARD);
    world.revert(&applied);

    // The account cannot pay the fee: the amounts it would pay out are not its balance.
    let poor = AccountRecord {
        balance: Amount(fee(gas) - 1),
        ..world.record(delayed.address)
    };
    world.seed(vec![StateRow::Account(delayed.address, poor.clone())]);
    assert_eq!(
        world.failure(START + 100, &release(request_hash)),
        TxFailure::Balance
    );
    assert_eq!(
        world.check(START + 100, &release(request_hash)),
        Err(TxFailure::Balance)
    );
    // The action stays, and the same release is valid once the account is funded: to the
    // last unit.
    assert_eq!(
        world.delayed_action(request_hash),
        Some(waiting_transfer_of_700(&delayed, recipient))
    );
    world.seed(vec![StateRow::Account(
        delayed.address,
        AccountRecord {
            balance: Amount(fee(gas)),
            ..poor
        },
    )]);
    world.apply(START + 100, &[release(request_hash)]).unwrap();
    assert_eq!(world.balance(delayed.address), 0);
    assert_eq!(world.balance(recipient), 700);
}

/// The six cases of the alert rule in the node storage layout design: an account with a delay
/// of 48 hours, a watchtower and a guardian, which requests a transfer at hour 0.
/// The watchtower's level is set between blocks, behind the rules' back, so that each case has
/// exactly the history it names.
struct AlertCase {
    world: World,
    watchtower: TestAccount,
    request: TxHash,
    recipient: Address,
}

impl AlertCase {
    /// The case where the watchtower is at `level_at_request` when the transfer is requested,
    /// co-signed or not.
    fn new(level_at_request: AlertLevel, co_signed: bool) -> Self {
        let recipient = fresh(0x51);
        let watchtower = plain(8);
        let custodian = plain(7);
        let delayed = account(
            1,
            48 * HOUR,
            vec![watchtower.address],
            Some(custodian.address),
        );
        let mut world = World::new();
        world.declare(&delayed);
        world.declare(&custodian);
        world.set_alert_level(watchtower.address, level_at_request);
        let request = if co_signed {
            co_signed_transfer(&delayed, &custodian, 1, &[(recipient, 700)])
        } else {
            transfer(&delayed, 1, &[(recipient, 700)])
        };
        world.apply(START, core::slice::from_ref(&request)).unwrap();
        Self {
            world,
            watchtower,
            request: request.tx_hash(),
            recipient,
        }
    }

    /// Sets the watchtower's level from the next block on.
    fn set_level(&mut self, level: AlertLevel) -> &mut Self {
        self.world.set_alert_level(self.watchtower.address, level);
        self
    }

    /// The release at `hour` is not due, and says its release point is `point_hour`.
    fn not_due_at(&mut self, hour: u64, point_hour: u64) -> &mut Self {
        assert_eq!(
            self.world
                .failure(START + hour * HOUR, &release(self.request)),
            TxFailure::NotDue {
                release_point: START + point_hour * HOUR
            }
        );
        self
    }

    /// The release one second before hour `point_hour` is not due, and at it the transfer is
    /// paid.
    fn released_at(&mut self, point_hour: u64) {
        let point = START + point_hour * HOUR;
        assert_eq!(
            self.world.failure(point - 1, &release(self.request)),
            TxFailure::NotDue {
                release_point: point
            }
        );
        self.world.apply(point, &[release(self.request)]).unwrap();
        assert_eq!(self.world.balance(self.recipient), 700);
    }
}

#[test]
fn the_six_alert_cases_have_their_release_points() {
    // 1. No alert at any time: the account's own 48 hours.
    AlertCase::new(AlertLevel::None, false).released_at(48);
    // 2. Level 1, 24 hours, is up from before the request: the account's delay is the longer.
    AlertCase::new(AlertLevel::Low, false).released_at(48);
    // 3. Level 3, 7 days, is up from before the request.
    AlertCase::new(AlertLevel::High, false).released_at(168);
    // 4. Level 3 is raised at hour 47, after the request and before its release point: the
    // point moves to hour 168, counted from the request and not from the raise.
    AlertCase::new(AlertLevel::None, false)
        .set_level(AlertLevel::High)
        .not_due_at(48, 168)
        .released_at(168);
    // 5. Level 3 is up at the request and lowered to 1 at hour 100: the point falls back to
    // hour 48, which has passed, so the release is due at once.
    let mut lowered = AlertCase::new(AlertLevel::High, false);
    lowered.not_due_at(99, 168).set_level(AlertLevel::Low);
    lowered
        .world
        .apply(START + 100 * HOUR, &[release(lowered.request)])
        .unwrap();
    assert_eq!(lowered.world.balance(lowered.recipient), 700);
    // 6. Co-signed: no delay of its own, so level 1's 24 hours alone.
    AlertCase::new(AlertLevel::Low, true).released_at(24);
    // And co-signed under no alert, the transfer executes at once and waits for nothing.
    let at_once = AlertCase::new(AlertLevel::None, true);
    assert_eq!(at_once.world.balance(at_once.recipient), 700);
    assert_eq!(at_once.world.delayed_action(at_once.request), None);
}

/// A request that waits is invalid when its latest release point, its block's timestamp plus
/// the longest it can wait whatever the alerts do meanwhile, does not fit a `u64`. The last
/// block in which it fits is valid, and the action is released at its own release point.
#[test]
fn a_request_whose_latest_release_point_does_not_fit_is_invalid() {
    let recipient = fresh(0x51);
    // A delay of 100 seconds: level 3's 168 hours is the longest it can wait.
    let delayed = account(1, 100, vec![], None);
    let last_request = u64::MAX - 168 * HOUR;
    let mut world = World::new();
    world.declare(&delayed);
    let request = transfer(&delayed, 1, &[(recipient, 700)]);
    assert_eq!(
        world.failure(last_request + 1, &request),
        TxFailure::RequestTooLate
    );
    assert_eq!(
        world.check(last_request + 1, &request),
        Err(TxFailure::RequestTooLate)
    );
    // A definition change takes its bound at its own request, and waits only 100 seconds too.
    assert_eq!(
        world.failure(last_request + 1, &change(&delayed, 1, delay_change(300))),
        TxFailure::RequestTooLate
    );
    world
        .apply(last_request, core::slice::from_ref(&request))
        .unwrap();
    world
        .apply(last_request + 100, &[release(request.tx_hash())])
        .unwrap();
    assert_eq!(world.balance(recipient), 700);
    // A transfer that executes at once places no release point, whatever the time.
    let plain_account = plain(2);
    world.declare(&plain_account);
    world
        .apply(u64::MAX, &[transfer(&plain_account, 1, &[(recipient, 10)])])
        .unwrap();
}

/// The bound is the longest wait of the request's own list: the account's delay when it is
/// longer than every alert, and for a lowering the highest alert, whatever level it lowers
/// from, since a raise after a cancel holds the canceled slot that long.
#[test]
fn the_latest_release_point_counts_the_longest_wait_of_the_request() {
    let slow = account(1, 200 * HOUR, vec![], None);
    let mut world = World::new();
    world.declare(&slow);
    let last_request = u64::MAX - 200 * HOUR;
    let request = transfer(&slow, 1, &[(fresh(0x51), 700)]);
    assert_eq!(
        world.failure(last_request + 1, &request),
        TxFailure::RequestTooLate
    );
    world
        .apply(last_request, core::slice::from_ref(&request))
        .unwrap();

    // A lowering from level 2 waits 48 hours, and is refused once the 168 hours of level 3
    // would not fit.
    let watchtower = plain(2);
    let mut world = World::new();
    world.declare(&watchtower);
    world.set_alert_level(watchtower.address, AlertLevel::Medium);
    let last_lowering = u64::MAX - 168 * HOUR;
    let lowering = alert(&watchtower, 1, AlertLevel::Low);
    assert_eq!(
        world.failure(last_lowering + 1, &lowering),
        TxFailure::RequestTooLate
    );
    world
        .apply(last_lowering, core::slice::from_ref(&lowering))
        .unwrap();
}

/// What the rule above keeps out of the state, seeded behind the executor's back: an action
/// requested so late that its release point does not fit, and the canceled slot it leaves,
/// free from a time past the last one. Each is reported as the broken state it is, not taken
/// for a time that never comes.
#[test]
fn a_time_of_the_state_past_the_last_one_is_a_broken_state() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let request_hash = TxHash(Digest([3; 32]));
    let late_slot = DelayedSlot::Waiting {
        requested_at: time(u64::MAX - 10),
        request_hash,
    };
    let mut world = World::new();
    world.declare(&delayed);
    world.seed(vec![
        StateRow::DelayedAction(
            request_hash,
            Some(waiting_transfer_of_700(&delayed, recipient)),
        ),
        StateRow::DelayedByAccount(
            delayed.address,
            DelayedSlots::new(vec![late_slot], Vec::new(), DelayedSlot::Empty).expect("one slot"),
        ),
    ]);
    assert_eq!(
        world.failure(u64::MAX, &release(request_hash)),
        TxFailure::ReleasePointOverflow
    );
    // A cancel asks nothing of the time. A request that meets the slot it leaves is refused,
    // though its own time fits.
    world
        .apply(u64::MAX, &[cancel(&delayed, request_hash)])
        .unwrap();
    assert_eq!(
        world.failure(START, &transfer(&delayed, 1, &[(recipient, 10)])),
        TxFailure::Slot(TakeSlotError::FreeTimeOverflow)
    );
}

#[test]
fn a_cancel_returns_the_amounts_and_keeps_the_slots_time() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let (mut world, request_hash) = world_with_a_waiting_transfer(&delayed, recipient);
    let balance_after_request = world.balance(delayed.address);

    // A cancel of an unknown request, and one signed by a key that is not the account's.
    assert_eq!(
        world.failure(START + 1, &cancel(&delayed, TxHash(Digest([7; 32])))),
        TxFailure::NoDelayedAction
    );
    assert_eq!(
        world.failure(START + 1, &cancel(&plain(9), request_hash)),
        TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: key_hash(9)
        }
    );

    let applied = world
        .apply(START + 1, &[cancel(&delayed, request_hash)])
        .unwrap();
    assert_eq!(applied.gas, vec![CANCEL_GAS]);
    assert_eq!(CANCEL_GAS, 51_684);
    // Exactly the amounts come back, less the cancel's fee. The fee of the request does not.
    assert_eq!(
        world.balance(delayed.address),
        balance_after_request + 700 - fee(CANCEL_GAS)
    );
    // A cancel has no nonce and uses none.
    assert_eq!(world.nonce(delayed.address), 2);
    assert_eq!(world.balance(recipient), 0);
    assert_eq!(world.delayed_action(request_hash), None);
    assert_eq!(
        world.slots(delayed.address).list(ActionTag::Transfers),
        &[DelayedSlot::Canceled {
            requested_at: time(START)
        }]
    );

    // A second cancel, and a release, find no action.
    assert_eq!(
        world.failure(START + 2, &cancel(&delayed, request_hash)),
        TxFailure::NoDelayedAction
    );
    assert_eq!(
        world.failure(START + 200, &release(request_hash)),
        TxFailure::NoDelayedAction
    );

    // Undone, the action waits again with its slot as it was.
    world.revert(&applied);
    assert_eq!(world.balance(delayed.address), balance_after_request);
    assert_eq!(
        world.delayed_action(request_hash),
        Some(waiting_transfer_of_700(&delayed, recipient))
    );
    assert_eq!(
        world.slots(delayed.address).list(ActionTag::Transfers),
        &[DelayedSlot::Waiting {
            requested_at: time(START),
            request_hash
        }]
    );
}

#[test]
fn a_cancel_is_paid_from_what_it_returns_and_valid_until_a_release() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let delayed = account(1, 100, vec![watchtower.address], None);
    let mut world = World::new();
    world.declare(&delayed);
    // The whole balance but the request's fee sits in the transfer.
    let request_gas = TRANSFER_BASE_GAS + 20_000;
    let whole = FUNDS - fee(request_gas);
    let request = transfer(&delayed, 1, &[(recipient, whole)]);
    world.apply(START, core::slice::from_ref(&request)).unwrap();
    assert_eq!(world.balance(delayed.address), 0);

    // An alert does not hold a cancel: under level 3 it is valid long before the release
    // point.
    world.set_alert_level(watchtower.address, AlertLevel::High);
    assert_eq!(
        world.check(START + 50, &cancel(&delayed, request.tx_hash())),
        Ok(CANCEL_GAS)
    );
    // Nor does the release point having passed. With the alert gone the point is START + 100,
    // and the release is due: it fails only because nothing was kept for its fee.
    world.set_alert_level(watchtower.address, AlertLevel::None);
    assert_eq!(
        world.check(START + 500, &release(request.tx_hash())),
        Err(TxFailure::Balance)
    );
    world
        .apply(START + 500, &[cancel(&delayed, request.tx_hash())])
        .unwrap();
    assert_eq!(world.balance(delayed.address), whole - fee(CANCEL_GAS));
}

#[test]
fn a_cancel_has_the_form_of_the_action_it_names() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    // Under an alert, so that a co-signed request waits too.
    world.set_alert_level(watchtower.address, AlertLevel::Low);
    let own = transfer(&custodial, 1, &[(recipient, 10)]);
    let co_signed = co_signed_transfer(&custodial, &custodian, 2, &[(recipient, 20)]);
    world
        .apply(START, &[own.clone(), co_signed.clone()])
        .unwrap();

    // The account's keys alone do not cancel what the custodian co-signed.
    assert_eq!(
        world.failure(START + 1, &cancel(&custodial, co_signed.tx_hash())),
        TxFailure::CancelFormMismatch {
            action_signed_with_custodian: true
        }
    );
    // And a cancel signed with the custodian does not cancel what they alone requested.
    assert_eq!(
        world.failure(
            START + 1,
            &co_signed_cancel(&custodial, &custodian, own.tx_hash())
        ),
        TxFailure::CancelFormMismatch {
            action_signed_with_custodian: false
        }
    );
    // A cancel in the wrong form and signed by a stranger fails on its form: within step 4
    // the form is checked before the keys.
    assert_eq!(
        world.failure(
            START + 1,
            &cancel(&custodial, co_signed.tx_hash()).with_owner_signers(&[key_hash(9)])
        ),
        TxFailure::CancelFormMismatch {
            action_signed_with_custodian: true
        }
    );
    // The custodian alone cancels nothing: in the owner's place its key is no key of the
    // account, and with nobody in the owner's place the threshold is not met.
    assert_eq!(
        world.failure(
            START + 1,
            &co_signed_cancel(&custodial, &custodian, co_signed.tx_hash())
                .with_owner_signers(&[custodian.key_hash])
        ),
        TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: custodian.key_hash
        }
    );
    assert_eq!(
        world.failure(
            START + 1,
            &co_signed_cancel(&custodial, &custodian, co_signed.tx_hash()).with_owner_signers(&[])
        ),
        TxFailure::ThresholdNotMet {
            role: SignerRole::Owner,
            threshold: 1,
            num_signers: 0
        }
    );
    // Each in its own form. The co-signed cancel pays for two signatures.
    let applied = world
        .apply(
            START + 1,
            &[
                cancel(&custodial, own.tx_hash()),
                co_signed_cancel(&custodial, &custodian, co_signed.tx_hash()),
            ],
        )
        .unwrap();
    assert_eq!(applied.gas, vec![CANCEL_GAS, CANCEL_GAS + 50_000]);
    assert_eq!(world.delayed_action(own.tx_hash()), None);
    assert_eq!(world.delayed_action(co_signed.tx_hash()), None);
}

#[test]
fn a_request_and_what_ends_it_can_share_a_block() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    let request = transfer(&delayed, 1, &[(recipient, 700)]);

    // A request and its cancel: the amounts leave and return, and the slot is canceled.
    let applied = world
        .apply(
            START,
            &[request.clone(), cancel(&delayed, request.tx_hash())],
        )
        .unwrap();
    assert_eq!(
        world.balance(delayed.address),
        FUNDS - fee(TRANSFER_BASE_GAS + 20_000) - fee(CANCEL_GAS)
    );
    assert_eq!(
        world.slots(delayed.address).list(ActionTag::Transfers),
        &[DelayedSlot::Canceled {
            requested_at: time(START)
        }]
    );
    world.revert(&applied);
    assert_eq!(world.record(delayed.address), record(FUNDS, 1));
    assert_eq!(world.slots(delayed.address), DelayedSlots::default());

    // A request and its release: invalid, since a request that waits is never due in the
    // block of its own request. The block fails at the release and writes nothing.
    assert_eq!(
        world.apply(START, &[request.clone(), release(request.tx_hash())]),
        Err(StateFailure::Tx {
            index: 1,
            failure: TxFailure::NotDue {
                release_point: START + 100
            }
        })
    );
    assert_eq!(world.record(delayed.address), record(FUNDS, 1));
    assert_eq!(world.delayed_action(request.tx_hash()), None);

    // A cancel and then a release of one action, and the two the other way round: the second
    // finds no action.
    world.apply(START, core::slice::from_ref(&request)).unwrap();
    for (first, second) in [
        (
            cancel(&delayed, request.tx_hash()),
            release(request.tx_hash()),
        ),
        (
            release(request.tx_hash()),
            cancel(&delayed, request.tx_hash()),
        ),
    ] {
        assert_eq!(
            world.apply(START + 100, &[first, second]),
            Err(StateFailure::Tx {
                index: 1,
                failure: TxFailure::NoDelayedAction
            })
        );
    }
    assert_eq!(
        world.delayed_action(request.tx_hash()),
        Some(waiting_transfer_of_700(&delayed, recipient))
    );
}

#[test]
fn a_transaction_that_fails_writes_nothing_and_the_ones_before_it_stand() {
    let alice = plain(1);
    let bob = plain(2);
    let delayed = account(3, 100, vec![], None);
    // An account whose balance one more unit would overflow.
    let full = fresh(0x53);
    let mut world = World::new();
    world.fund(alice.address);
    world.declare(&bob);
    world.declare(&delayed);
    world.seed(vec![StateRow::Account(full, record(u128::MAX, 0))]);
    let executor = Executor::new(16);
    let mut state = BlockState::new(&executor, &world.storage);
    let pricing = Pricing::InBlock { base_price: 1 };
    let run = |state: &mut BlockState<'_, MemoryStorage>, tx: &Tx| {
        let signed = tx.signed();
        execute_tx(
            state,
            &world.params,
            pricing,
            START,
            signed.body,
            signed.signers,
        )
    };

    // A transfer of Bob that executes, and a request that waits: rows of every table but
    // the definitions.
    run(&mut state, &transfer(&bob, 1, &[(fresh(0x51), 5)])).unwrap();
    let request = transfer(&delayed, 1, &[(fresh(0x51), 700)]);
    run(&mut state, &request).unwrap();
    // A first action of Alice signed by a stranger: its declaration was written before the
    // signers were checked, and is taken back.
    let forged = first_transfer(&alice, &[(fresh(0x52), 5)]).with_owner_signers(&[key_hash(9)]);
    assert_eq!(
        run(&mut state, &forged),
        Err(TxFailure::NotAKey {
            role: SignerRole::Owner,
            key_hash: key_hash(9)
        })
    );
    // A transfer of Bob that overflows its recipient's balance: Bob's record was written
    // before the credit failed, and is taken back to what the first transfer left.
    assert_eq!(
        run(&mut state, &transfer(&bob, 2, &[(full, 1)])),
        Err(TxFailure::Overflow)
    );
    let (mut rows, _) = state.into_rows();
    rows.sort_by_key(StateRow::key);
    let paid_gas = TRANSFER_BASE_GAS + 500 + 20_000;
    let request_gas = TRANSFER_BASE_GAS + 20_000;
    let slots = DelayedSlots::new(
        vec![DelayedSlot::Waiting {
            requested_at: time(START),
            request_hash: request.tx_hash(),
        }],
        Vec::new(),
        DelayedSlot::Empty,
    )
    .expect("one slot");
    let mut expected = vec![
        StateRow::Account(bob.address, record(FUNDS - 5 - fee(paid_gas), 2)),
        StateRow::Account(fresh(0x51), record(5, 0)),
        StateRow::Account(delayed.address, record(FUNDS - 700 - fee(request_gas), 2)),
        StateRow::DelayedAction(
            request.tx_hash(),
            Some(waiting_transfer_of_700(&delayed, fresh(0x51))),
        ),
        StateRow::DelayedByAccount(delayed.address, slots),
    ];
    expected.sort_by_key(StateRow::key);
    assert_eq!(rows, expected);
}

#[test]
fn a_delayed_action_that_breaks_the_states_rules_is_neither_canceled_nor_released() {
    // Rows that no transaction writes: a node whose state held them would refuse both the
    // cancel and the release, and write nothing.
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let request_hash = TxHash(Digest([3; 32]));
    let waiting = DelayedAction::new(
        delayed.address,
        false,
        Amount(PRICE),
        Amount(PRIORITY),
        Action::Transfers(transfers(&[(recipient, 700)])),
    )
    .expect("a transfer");
    let slot = DelayedSlot::Waiting {
        requested_at: time(START),
        request_hash,
    };
    let ends = [cancel(&delayed, request_hash), release(request_hash)];

    // A transfer that waits with no slot of its account.
    let mut world = World::new();
    world.declare(&delayed);
    world.seed(vec![StateRow::DelayedAction(
        request_hash,
        Some(waiting.clone()),
    )]);
    for end in &ends {
        assert_eq!(world.failure(START + 200, end), TxFailure::NoSlotOfAction);
    }

    // A transfer that waits, of an account with no definition.
    let mut world = World::new();
    world.seed(vec![
        StateRow::Account(delayed.address, record(FUNDS, 1)),
        StateRow::DelayedAction(request_hash, Some(waiting)),
        StateRow::DelayedByAccount(
            delayed.address,
            DelayedSlots::new(vec![slot], Vec::new(), DelayedSlot::Empty).expect("one slot"),
        ),
    ]);
    for end in &ends {
        assert_eq!(world.failure(START + 200, end), TxFailure::NoDefinition);
    }

    // A slot that names a request under which no action waits. A definition change that
    // takes effect drops every delayed action of its account, and a raise the lowering that
    // waits: both find the slot's action missing.
    let plain_account = plain(2);
    let mut world = World::new();
    world.declare(&plain_account);
    world.seed(vec![StateRow::DelayedByAccount(
        plain_account.address,
        DelayedSlots::new(vec![slot], Vec::new(), DelayedSlot::Empty).expect("one slot"),
    )]);
    assert_eq!(
        world.failure(START + 200, &change(&plain_account, 1, delay_change(200))),
        TxFailure::NoActionOfSlot
    );
    let mut world = World::new();
    world.declare(&plain_account);
    world.seed(vec![StateRow::DelayedByAccount(
        plain_account.address,
        DelayedSlots::new(Vec::new(), Vec::new(), slot).expect("one slot"),
    )]);
    assert_eq!(
        world.failure(START + 200, &alert(&plain_account, 1, AlertLevel::Low)),
        TxFailure::NoActionOfSlot
    );
}

/// A delayed transfer whose amounts do not sum to a `u128`, seeded behind the executor's back:
/// its request would have been refused. Its cancel, and a definition change that drops it, at
/// once or by its release, report the broken state; none takes it for an overflow of its own.
#[test]
fn a_delayed_transfer_whose_amounts_do_not_fit_is_a_broken_state() {
    let recipient = fresh(0x51);
    let transfer_hash = TxHash(Digest([3; 32]));
    let change_hash = TxHash(Digest([4; 32]));
    let delayed_action = |account: &TestAccount, action: Action| {
        DelayedAction::new(
            account.address,
            false,
            Amount(PRICE),
            Amount(PRIORITY),
            action,
        )
        .expect("not an alert")
    };
    let unfit = Action::Transfers(transfers(&[(recipient, u128::MAX), (recipient, 1)]));
    let waiting = |request_hash| DelayedSlot::Waiting {
        requested_at: time(START),
        request_hash,
    };

    // Of an account with a delay, beside a definition change that waits and is due.
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    world.seed(vec![
        StateRow::DelayedAction(transfer_hash, Some(delayed_action(&delayed, unfit.clone()))),
        StateRow::DelayedAction(
            change_hash,
            Some(delayed_action(
                &delayed,
                Action::ChangeDefinition(delay_change(200)),
            )),
        ),
        StateRow::DelayedByAccount(
            delayed.address,
            DelayedSlots::new(
                vec![waiting(transfer_hash)],
                vec![waiting(change_hash)],
                DelayedSlot::Empty,
            )
            .expect("two slots"),
        ),
    ]);
    for end in [cancel(&delayed, transfer_hash), release(change_hash)] {
        assert_eq!(
            world.failure(START + 200, &end),
            TxFailure::DelayedAmountsOverflow
        );
    }

    // Of an account with no delay, whose definition change takes effect at once.
    let plain_account = plain(2);
    let mut world = World::new();
    world.declare(&plain_account);
    world.seed(vec![
        StateRow::DelayedAction(transfer_hash, Some(delayed_action(&plain_account, unfit))),
        StateRow::DelayedByAccount(
            plain_account.address,
            DelayedSlots::new(vec![waiting(transfer_hash)], Vec::new(), DelayedSlot::Empty)
                .expect("one slot"),
        ),
    ]);
    assert_eq!(
        world.failure(START + 200, &change(&plain_account, 1, delay_change(200))),
        TxFailure::DelayedAmountsOverflow
    );
}

/// A definition change that waits, under a definition seeded behind the executor's back to one
/// it does not apply to: nothing else changes the definition while the change waits, since a
/// change that takes effect drops it. Its release reports the broken state, not the refusal
/// of a request.
#[test]
fn a_delayed_change_that_no_longer_applies_is_a_broken_state() {
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    // A rotation to one key, which applies to the definition of one key of one.
    let rotation = change(&delayed, 1, key_change(&[key_hash(9)]));
    world
        .apply(START, core::slice::from_ref(&rotation))
        .unwrap();
    // Two keys of which two sign: the one key the rotation leaves is under the threshold.
    let two_of_two = AccountDefinition::new(
        vec![key_hash(1), key_hash(2)],
        2,
        AccountDelays::without_recovery(100).unwrap(),
        vec![],
        None,
    )
    .expect("two sorted keys");
    world.seed(vec![StateRow::AccountConfig(
        delayed.address,
        Some(AccountConfig::new(two_of_two)),
    )]);
    assert_eq!(
        world.failure(START + 100, &release(rotation.tx_hash())),
        TxFailure::DelayedChangeInvalid(AccountDefinitionError::ThresholdOutOfRange {
            threshold: 2,
            num_keys: 1
        })
    );
}

#[test]
fn admission_holds_a_transaction_to_the_most_it_can_pay_and_writes_nothing() {
    let recipient = fresh(0x51);
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let gas = TRANSFER_BASE_GAS + 500 + 20_000;
    // A price of 10 with a priority of 3: in a block at base price 1 it pays 4 per unit of
    // gas, and it may pay 10.
    let dear = |amount: u128| {
        let body = ActionBody {
            price: Amount(10),
            ..transfer_body(&alice, 1, &[(recipient, amount)])
        };
        action(&alice, body)
    };
    let most = u128::from(gas) * 10;
    let covered_at_most = dear(FUNDS - most);
    let covered_in_a_block_only = dear(FUNDS - most + 1);
    assert_eq!(world.check(START, &covered_at_most), Ok(gas));
    assert_eq!(
        world.check(START, &covered_in_a_block_only),
        Err(TxFailure::Balance)
    );
    // A block takes what it pays there, so it includes the second too.
    world
        .apply(START, core::slice::from_ref(&covered_in_a_block_only))
        .unwrap();
    assert_eq!(world.balance(alice.address), most - 1 - u128::from(gas) * 4);

    // Admission wrote nothing: the first is checked again, and now its nonce is used.
    assert_eq!(
        world.check(START, &covered_at_most),
        Err(TxFailure::Nonce {
            expected: 2,
            found: 1
        })
    );
    // A gas above `gas_max` is refused in both.
    world.params.gas_max = gas - 1;
    let tx = transfer(&alice, 2, &[(fresh(0x52), 1)]);
    assert_eq!(world.check(START, &tx), Err(TxFailure::GasAboveMax { gas }));
    assert_eq!(world.failure(START, &tx), TxFailure::GasAboveMax { gas });
}

#[test]
fn amounts_and_fees_that_do_not_fit_are_invalid() {
    let alice = plain(1);
    let rich = fresh(0x51);
    let mut world = World::new();
    world.declare(&alice);
    // Two amounts whose sum does not fit.
    assert_eq!(
        world.failure(START, &transfer(&alice, 1, &[(rich, u128::MAX), (rich, 1)])),
        TxFailure::Overflow
    );
    // A fee that does not fit: the gas at the highest price.
    let body = ActionBody {
        price: Amount(u128::MAX),
        priority: Amount(u128::MAX),
        ..transfer_body(&alice, 1, &[(rich, 1)])
    };
    assert_eq!(
        world.failure(START, &action(&alice, body.clone())),
        TxFailure::Overflow
    );
    assert_eq!(
        world.check(START, &action(&alice, body)),
        Err(TxFailure::Overflow)
    );
    // A credit that would pass the top of a balance.
    world.seed(vec![StateRow::Account(rich, record(u128::MAX, 0))]);
    assert_eq!(
        world.failure(START, &transfer(&alice, 1, &[(rich, 1)])),
        TxFailure::Overflow
    );
    // The last nonce.
    world.seed(vec![StateRow::Account(
        alice.address,
        record(FUNDS, u64::MAX),
    )]);
    assert_eq!(
        world.failure(START, &transfer(&alice, u64::MAX, &[(fresh(0x52), 1)])),
        TxFailure::Overflow
    );
}

/// A cancel whose returned amounts take the balance past a `u128` is an overflow, not a
/// balance that does not cover it; a unit less, it is valid.
#[test]
fn a_cancel_whose_returned_amounts_do_not_fit_is_an_overflow() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    let held = 1_000_000;
    let request = transfer(&delayed, 1, &[(recipient, held)]);
    world.apply(START, core::slice::from_ref(&request)).unwrap();
    let ending = cancel(&delayed, request.tx_hash());
    let set_balance = |world: &mut World, balance: u128| {
        let record = AccountRecord {
            balance: Amount(balance),
            ..world.record(delayed.address)
        };
        world.seed(vec![StateRow::Account(delayed.address, record)]);
    };
    // The largest balance to which the returned amounts still add within a `u128`.
    let fullest = u128::MAX - held;

    set_balance(&mut world, fullest + 1);
    assert_eq!(world.failure(START + 1, &ending), TxFailure::Overflow);
    assert_eq!(world.check(START + 1, &ending), Err(TxFailure::Overflow));
    set_balance(&mut world, fullest);
    assert_eq!(world.check(START + 1, &ending), Ok(CANCEL_GAS));
    world.apply(START + 1, &[ending]).unwrap();
    assert_eq!(world.balance(delayed.address), u128::MAX - fee(CANCEL_GAS));
}

#[test]
fn a_block_of_the_kinds_keeps_the_gas_rule_and_fails_whole() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let good = transfer(&alice, 1, &[(fresh(0x51), 5)]);
    let bad = transfer(&alice, 3, &[(fresh(0x52), 5)]);
    // The second transaction fails: the first is not applied either.
    assert_eq!(
        world.apply(START, &[good.clone(), bad]),
        Err(StateFailure::Tx {
            index: 1,
            failure: TxFailure::Nonce {
                expected: 2,
                found: 3
            }
        })
    );
    assert_eq!(world.record(alice.address), record(FUNDS, 1));
    assert_eq!(world.record(fresh(0x51)), AccountRecord::default());

    // A header whose gas is not the sum of its transactions', and one above the limit.
    let (header, gas) = world.header_of(START, 1, core::slice::from_ref(&good));
    let apply = |world: &mut World, header: &BlockHeader, block_gas_limit: u64| {
        world.executor.apply_kinds(
            &world.storage,
            &rules(),
            &world.params,
            block_gas_limit,
            header,
            &[good.signed()],
        )
    };
    let off_by_one = BlockHeader {
        gas: header.gas + 1,
        ..header
    };
    assert_eq!(
        apply(&mut world, &off_by_one, ledger_core::BLOCK_GAS_LIMIT),
        Err(StateFailure::GasMismatch {
            header_gas: header.gas + 1,
            found: u128::from(gas[0])
        })
    );
    assert_eq!(
        apply(&mut world, &header, header.gas - 1),
        Err(StateFailure::GasAboveLimit)
    );
    assert!(apply(&mut world, &header, header.gas).is_ok());
}

#[test]
fn the_gas_of_a_transaction_reads_what_the_ones_before_it_wrote() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let txs = [
        transfer(&alice, 1, &[(fresh(0x51), 5)]),
        transfer(&alice, 2, &[(fresh(0x51), 5)]),
    ];
    // The second transfer finds the record the first created, and pays for no new one.
    let gas = vec![TRANSFER_BASE_GAS + 500 + 20_000, TRANSFER_BASE_GAS + 500];
    // So does the dry run of a block of them, which fails where the block would: here at a
    // base price above their price.
    let signed: Vec<SignedBody<'_>> = txs.iter().map(Tx::signed).collect();
    let block_gas = |base_price: u128| {
        world
            .executor
            .block_gas(&world.storage, &world.params, base_price, START, &signed)
    };
    assert_eq!(block_gas(1), Ok(gas.iter().sum()));
    assert_eq!(
        block_gas(PRICE + 1),
        Err(StateFailure::Tx {
            index: 0,
            failure: TxFailure::PriceBelowBase
        })
    );
    // It wrote nothing, and the block whose header has that gas applies.
    let applied = world.apply(START, &txs).unwrap();
    assert_eq!(applied.gas, gas);
}

#[test]
fn the_signers_of_a_transaction_are_the_key_hashes_it_carries() {
    let co_signed = SignerKeyHashes {
        owner: Some(key_hash(1)),
        custodian: Some(key_hash(2)),
    };
    assert_eq!(
        Signers::from(&co_signed),
        Signers {
            owner: &[key_hash(1)],
            custodian: &[key_hash(2)]
        }
    );
    assert_eq!(
        Signers::from(&SignerKeyHashes::default()),
        Signers::default()
    );
}

// ---------------------------------------------------------------------------------------------
// Definition changes and alerts.
// ---------------------------------------------------------------------------------------------

/// The gas of the gas table: `num_signatures` verifications, a body of `body_bytes`, the
/// payer's balance change, and `effect` for what the transaction does.
const fn table_gas(num_signatures: u64, body_bytes: u64, effect: u64) -> u64 {
    num_signatures * 50_000 + body_bytes * 16 + 500 + effect
}

/// The bytes of a definition of `num_keys` keys, `num_watchtowers` watchtowers and, when
/// `has_custodian`, a guardian, with no recovery delay: 27 and 32 for each.
const fn definition_bytes(num_keys: u64, num_watchtowers: u64, has_custodian: bool) -> u64 {
    27 + 32 * (num_keys + num_watchtowers + if has_custodian { 1 } else { 0 })
}

/// The body of an alert's action is 85 bytes, and of a change of the transfer delay and
/// the owner delay alone 107.
const ALERT_BODY_BYTES: u64 = 85;
const DELAY_CHANGE_BODY_BYTES: u64 = 107;

fn change_body(sender: &TestAccount, nonce: u64, change: DefinitionChange) -> ActionBody {
    ActionBody {
        action: Action::ChangeDefinition(change),
        ..transfer_body(sender, nonce, &[])
    }
}

/// A definition change of `sender` at `nonce`, signed by its key.
fn change(sender: &TestAccount, nonce: u64, change: DefinitionChange) -> Tx {
    action(sender, change_body(sender, nonce, change))
}

/// The same change, signed with the custodian `custodian` too.
fn co_signed_change(
    sender: &TestAccount,
    custodian: &TestAccount,
    nonce: u64,
    change: DefinitionChange,
) -> Tx {
    let body = ActionBody {
        signer_set: SignerSet::Both,
        ..change_body(sender, nonce, change)
    };
    action(sender, body).with_custodian_signers(&[custodian.key_hash])
}

/// An alert of `sender` at `nonce` to `level`, signed by its key.
fn alert(sender: &TestAccount, nonce: u64, level: AlertLevel) -> Tx {
    let body = ActionBody {
        action: Action::Alert(level),
        ..transfer_body(sender, nonce, &[])
    };
    action(sender, body)
}

/// A change of the delay alone.
fn delay_change(delay_seconds: u64) -> DefinitionChange {
    DefinitionChange {
        transfer_delay_seconds: Some(delay_seconds),
        owner_delay_seconds: Some(delay_seconds),
        ..DefinitionChange::default()
    }
}

/// A change of the keys alone, to `key_hashes` in the order a definition needs.
fn key_change(key_hashes: &[KeyHash]) -> DefinitionChange {
    let mut key_hashes = key_hashes.to_vec();
    key_hashes.sort();
    DefinitionChange {
        key_hashes: Some(ledger_core::BoundedVec::new(key_hashes).expect("at most eight")),
        ..DefinitionChange::default()
    }
}

/// `definition` with `change` applied, which the test knows to be valid.
fn changed(definition: &AccountDefinition, change: &DefinitionChange) -> AccountDefinition {
    definition
        .with_change(change)
        .expect("the test's change gives a definition")
}

#[test]
fn a_change_that_does_not_give_an_allowed_new_definition_is_invalid_at_its_request() {
    let custodian = plain(7);
    let two_of_two = two_key_account(2);
    // The same changes on an account whose change takes effect at once, and on one whose
    // change waits: each is refused at the request, and nothing is stored.
    let delayed = account(3, 100, vec![], Some(custodian.address));
    let mut world = World::new();
    world.declare(&two_of_two);
    world.declare(&delayed);
    world.declare(&custodian);

    // One key where two of two must sign, signed by both of the two.
    assert_eq!(
        world.failure(
            START,
            &change(&two_of_two, 1, key_change(&[key_hash(1)]))
                .with_owner_signers(&sender_keys(&two_of_two))
        ),
        TxFailure::ChangeInvalid(AccountDefinitionError::ThresholdOutOfRange {
            threshold: 2,
            num_keys: 1
        })
    );
    // A list out of order.
    let unsorted = DefinitionChange {
        key_hashes: Some(
            ledger_core::BoundedVec::new(vec![key_hash(5), key_hash(4)]).expect("two"),
        ),
        ..DefinitionChange::default()
    };
    for (sender, nonce) in [(&two_of_two, 1), (&delayed, 1)] {
        let tx = change(sender, nonce, unsorted.clone()).with_owner_signers(&sender_keys(sender));
        assert_eq!(
            world.failure(START, &tx),
            TxFailure::ChangeInvalid(AccountDefinitionError::KeysNotSorted)
        );
    }
    // A threshold of none.
    assert_eq!(
        world.failure(
            START,
            &change(
                &delayed,
                1,
                DefinitionChange {
                    threshold: Some(0),
                    ..DefinitionChange::default()
                }
            )
        ),
        TxFailure::ChangeInvalid(AccountDefinitionError::ThresholdOutOfRange {
            threshold: 0,
            num_keys: 1
        })
    );
    // A delay past the longest, and one under the network's shortest, which is a minute.
    assert_eq!(
        world.failure(
            START,
            &change(&delayed, 1, delay_change(MAX_DELAY_BOUND_SECONDS + 1))
        ),
        TxFailure::ChangeInvalid(AccountDefinitionError::Delays(
            AccountDelaysError::OwnerDelayTooLong {
                owner_delay_seconds: MAX_DELAY_BOUND_SECONDS + 1
            }
        ))
    );
    // A delay outside the network's bounds: one past the longest transfer delay, which is 7
    // days, and for this account, which has a guardian, one under the shortest, which is a
    // minute.
    assert_eq!(
        world.failure(START, &change(&delayed, 1, delay_change(7 * 24 * HOUR + 1))),
        TxFailure::DelayNotAllowed(DefinitionDelayError::TransferDelayTooLong {
            transfer_delay_seconds: 7 * 24 * HOUR + 1,
            max_transfer_delay_seconds: 7 * 24 * HOUR,
        })
    );
    for transfer_delay_seconds in [0, 1, 59] {
        assert_eq!(
            world.failure(
                START,
                &change(&delayed, 1, delay_change(transfer_delay_seconds))
            ),
            TxFailure::DelayNotAllowed(DefinitionDelayError::TransferDelayTooShort {
                transfer_delay_seconds,
                min_transfer_delay_seconds: 60,
            })
        );
    }
    // A change that changes nothing: the empty one, and one that names the delay there is.
    for nothing in [DefinitionChange::default(), delay_change(100)] {
        assert_eq!(
            world.failure(START, &change(&delayed, 1, nothing)),
            TxFailure::ChangesNothing
        );
    }
    // The account as its own guardian.
    let to_itself = DefinitionChange {
        guardian: Some(Some(delayed.address)),
        ..DefinitionChange::default()
    };
    assert_eq!(
        world.failure(START, &change(&delayed, 1, to_itself)),
        TxFailure::CustodianIsSelf
    );
    assert_eq!(
        world.definition(delayed.address),
        Some(delayed.definition().clone())
    );
    assert_eq!(world.slots(delayed.address), DelayedSlots::default());

    // A delay of the network's shortest, one between, and of its longest are all allowed.
    for (nonce, delay_seconds) in [(1, 60), (2, HOUR), (3, 7 * 24 * HOUR)] {
        world
            .apply(
                START,
                &[change(&delayed, nonce, delay_change(delay_seconds))],
            )
            .unwrap();
    }
    assert_eq!(
        world
            .slots(delayed.address)
            .list(ActionTag::ChangeDefinition)
            .len(),
        3
    );
}

/// The hashes of the keys of `account`'s definition, for a test whose signers are all of them.
fn sender_keys(account: &TestAccount) -> Vec<KeyHash> {
    account.definition().key_hashes().to_vec()
}

/// An account with a delay, a watchtower and a guardian, where every kind of delayed
/// action of its waits: two transfers, of which the first is canceled, a definition change,
/// and an alert lowering. Returns the world, the requests that wait, and the canceled one.
struct Loaded {
    world: World,
    custodial: TestAccount,
    custodian: TestAccount,
    recipient: Address,
    /// The second transfer, of 20, which waits.
    transfer: TxHash,
    /// The first transfer, of 10, which was canceled.
    canceled: TxHash,
    change: TxHash,
    lowering: TxHash,
}

fn loaded() -> Loaded {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    let first = transfer(&custodial, 1, &[(recipient, 10)]);
    let second = transfer(&custodial, 2, &[(recipient, 20)]);
    world
        .apply(START, &[first.clone(), second.clone()])
        .unwrap();
    world
        .apply(START + 1, &[cancel(&custodial, first.tx_hash())])
        .unwrap();
    let waiting_change = change(&custodial, 3, delay_change(200));
    world
        .apply(START + 2, core::slice::from_ref(&waiting_change))
        .unwrap();
    // It raises its own level, and lowers it again: the lowering waits.
    let lowering = alert(&custodial, 5, AlertLevel::Low);
    world
        .apply(
            START + 3,
            &[alert(&custodial, 4, AlertLevel::Medium), lowering.clone()],
        )
        .unwrap();
    let slots = world.slots(custodial.address);
    assert_eq!(slots.waiting().count(), 3);
    assert_eq!(
        slots.list(ActionTag::Transfers)[0],
        DelayedSlot::Canceled {
            requested_at: time(START)
        }
    );
    Loaded {
        world,
        custodial,
        custodian,
        recipient,
        transfer: second.tx_hash(),
        canceled: first.tx_hash(),
        change: waiting_change.tx_hash(),
        lowering: lowering.tx_hash(),
    }
}

#[test]
fn a_change_at_once_replaces_the_definition_and_drops_every_delayed_action() {
    let Loaded {
        mut world,
        custodial,
        custodian,
        recipient,
        transfer,
        canceled,
        change: waiting_change,
        lowering,
    } = loaded();
    let record_before = world.record(custodial.address);
    let slots_before = world.slots(custodial.address);
    let definition_before = world.definition(custodial.address);
    assert_eq!(record_before.alert_level, AlertLevel::Medium);

    // Signed with the custodian and under no alert, it has nothing to wait for.
    let rotation = key_change(&[key_hash(9)]);
    let applied = world
        .apply(
            START + 4,
            &[co_signed_change(
                &custodial,
                &custodian,
                6,
                rotation.clone(),
            )],
        )
        .unwrap();
    // Two signatures, a body of 84 and the change's 43 bytes, and the new definition's 123.
    let gas = table_gas(2, 84 + 43, definition_bytes(1, 1, true) * 64);
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(
        world.definition(custodial.address),
        Some(changed(custodial.definition(), &rotation))
    );
    // Every delayed action is gone, the waiting transfer's 20 is back, every slot is free,
    // the canceled one too, and the level the lowering would have set is not.
    for request_hash in [transfer, canceled, waiting_change, lowering] {
        assert_eq!(world.delayed_action(request_hash), None);
    }
    assert_eq!(world.slots(custodial.address), DelayedSlots::default());
    assert_eq!(
        world.record(custodial.address),
        AccountRecord {
            balance: Amount(*record_before.balance + 20 - fee(gas)),
            nonce: Nonce(7),
            alert_level: AlertLevel::Medium,
            alert_raised_at: 0,
        }
    );
    assert_eq!(world.balance(recipient), 0);

    // Undone: the old definition, the index row with its canceled slot, and every action.
    world.revert(&applied);
    assert_eq!(world.record(custodial.address), record_before);
    assert_eq!(world.slots(custodial.address), slots_before);
    assert_eq!(world.definition(custodial.address), definition_before);
    for request_hash in [transfer, waiting_change, lowering] {
        assert!(world.delayed_action(request_hash).is_some());
    }
}

#[test]
fn old_keys_sign_nothing_once_a_rotation_takes_effect() {
    let recipient = fresh(0x51);
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let rotation = change(&alice, 1, key_change(&[key_hash(9)]));
    // In the block of the rotation, after it: the old key is no key of the account.
    let by_old_key = transfer(&alice, 2, &[(recipient, 5)]);
    let by_new_key = by_old_key.clone().with_owner_signers(&[key_hash(9)]);
    assert_eq!(
        world.apply(START, &[rotation.clone(), by_old_key.clone()]),
        Err(StateFailure::Tx {
            index: 1,
            failure: TxFailure::NotAKey {
                role: SignerRole::Owner,
                key_hash: key_hash(1)
            }
        })
    );
    world.apply(START, &[rotation, by_new_key]).unwrap();
    assert_eq!(world.balance(recipient), 5);

    // A rotation that waits: before its release the old key signs, and after it the new one.
    let delayed = account(2, 100, vec![], None);
    world.declare(&delayed);
    let waiting = change(&delayed, 1, key_change(&[key_hash(9)]));
    world.apply(START, core::slice::from_ref(&waiting)).unwrap();
    let before = alert(&delayed, 2, AlertLevel::Low);
    let after_old = alert(&delayed, 3, AlertLevel::Medium);
    let after_new = after_old.clone().with_owner_signers(&[key_hash(9)]);
    assert_eq!(
        world.apply(
            START + 100,
            &[before.clone(), release(waiting.tx_hash()), after_old]
        ),
        Err(StateFailure::Tx {
            index: 2,
            failure: TxFailure::NotAKey {
                role: SignerRole::Owner,
                key_hash: key_hash(2)
            }
        })
    );
    world
        .apply(
            START + 100,
            &[before, release(waiting.tx_hash()), after_new],
        )
        .unwrap();
    assert_eq!(
        world.record(delayed.address).alert_level,
        AlertLevel::Medium
    );
}

#[test]
fn a_fifth_delayed_change_is_invalid_while_four_wait() {
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    let changes: Vec<Tx> = (1..=4)
        .map(|nonce| change(&delayed, nonce, delay_change(100 + nonce * 100)))
        .collect();
    world.apply(START, &changes).unwrap();
    assert_eq!(
        world.failure(START + 1, &change(&delayed, 5, delay_change(900))),
        TxFailure::Slot(TakeSlotError::NoFreeSlot)
    );
    // The network's transfer slots, two here, are no limit on changes, and the reverse.
    world
        .apply(
            START + 1,
            &[
                transfer(&delayed, 5, &[(fresh(0x51), 1)]),
                transfer(&delayed, 6, &[(fresh(0x51), 1)]),
            ],
        )
        .unwrap();
}

#[test]
fn a_co_signed_change_executes_with_no_alert_and_waits_under_one() {
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let new_delay = delay_change(300);
    for (watchtower_level, waits) in [(AlertLevel::None, false), (AlertLevel::Low, true)] {
        let mut world = World::new();
        world.declare(&custodial);
        world.declare(&custodian);
        world.set_alert_level(watchtower.address, watchtower_level);
        let tx = co_signed_change(&custodial, &custodian, 1, new_delay.clone());
        let applied = world.apply(START, core::slice::from_ref(&tx)).unwrap();
        if waits {
            assert_eq!(
                applied.gas,
                vec![table_gas(2, DELAY_CHANGE_BODY_BYTES, 20_000)]
            );
            assert_eq!(
                world.definition(custodial.address),
                Some(custodial.definition().clone())
            );
            // Level 1 holds it 24 hours, not the account's 100 seconds.
            assert_eq!(
                world.failure(START + 24 * HOUR - 1, &release(tx.tx_hash())),
                TxFailure::NotDue {
                    release_point: START + 24 * HOUR
                }
            );
            let released = world
                .apply(START + 24 * HOUR, &[release(tx.tx_hash())])
                .unwrap();
            // An execute's 41 bytes and the new definition's 123: no signature.
            assert_eq!(
                released.gas,
                vec![table_gas(0, 41, definition_bytes(1, 1, true) * 64)]
            );
        } else {
            assert_eq!(
                applied.gas,
                vec![table_gas(
                    2,
                    DELAY_CHANGE_BODY_BYTES,
                    definition_bytes(1, 1, true) * 64
                )]
            );
        }
        assert_eq!(
            world.definition(custodial.address),
            Some(changed(custodial.definition(), &new_delay))
        );
    }
}

#[test]
fn an_owner_alone_change_drops_a_co_signed_transfer_that_an_alert_still_holds() {
    // Accepted by decision: no delayed action outlives the definition it was requested under,
    // whoever signed it.
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    world.set_alert_level(watchtower.address, AlertLevel::Low);
    let held = co_signed_transfer(&custodial, &custodian, 1, &[(recipient, 700)]);
    let owner_change = change(&custodial, 2, delay_change(300));
    world
        .apply(START, &[held.clone(), owner_change.clone()])
        .unwrap();
    let balance_before = world.balance(custodial.address);
    // Both are due at hour 24. The change goes first, and takes the transfer with it.
    world
        .apply(START + 24 * HOUR, &[release(owner_change.tx_hash())])
        .unwrap();
    assert_eq!(world.delayed_action(held.tx_hash()), None);
    let release_gas = table_gas(0, 41, definition_bytes(1, 1, true) * 64);
    assert_eq!(
        world.balance(custodial.address),
        balance_before + 700 - fee(release_gas)
    );
    assert_eq!(
        world.failure(START + 24 * HOUR, &release(held.tx_hash())),
        TxFailure::NoDelayedAction
    );
    assert_eq!(world.balance(recipient), 0);
}

#[test]
fn a_change_is_paid_from_the_amounts_it_returns() {
    let recipient = fresh(0x51);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    // The whole balance but the request's fee sits in a transfer.
    let request_gas = table_gas(1, 136, 20_000);
    let whole = FUNDS - fee(request_gas);
    let held = transfer(&custodial, 1, &[(recipient, whole)]);
    world.apply(START, core::slice::from_ref(&held)).unwrap();
    assert_eq!(world.balance(custodial.address), 0);
    // A co-signed change takes effect at once and pays its fee from the transfer it drops.
    let tx = co_signed_change(&custodial, &custodian, 2, delay_change(300));
    let gas = table_gas(
        2,
        DELAY_CHANGE_BODY_BYTES,
        definition_bytes(1, 0, true) * 64,
    );
    assert_eq!(world.check(START + 1, &tx), Ok(gas));
    world.apply(START + 1, &[tx]).unwrap();
    assert_eq!(world.balance(custodial.address), whole - fee(gas));
    assert_eq!(world.delayed_action(held.tx_hash()), None);
}

#[test]
fn the_release_of_a_change_drops_every_other_action_and_pays_from_what_returns() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    let held = transfer(&delayed, 1, &[(recipient, 50_000)]);
    let rotation = change(&delayed, 2, key_change(&[key_hash(9)]));
    world.apply(START, core::slice::from_ref(&held)).unwrap();
    world
        .apply(START + 1, core::slice::from_ref(&rotation))
        .unwrap();
    // Nothing is left in the balance: the release pays from the transfer it drops.
    world.seed(vec![StateRow::Account(delayed.address, record(0, 3))]);
    assert_eq!(
        world.failure(START + 100, &release(rotation.tx_hash())),
        TxFailure::NotDue {
            release_point: START + 101
        }
    );
    let gas = table_gas(0, 41, definition_bytes(1, 0, false) * 64);
    assert_eq!(gas, 4_932);
    let applied = world
        .apply(START + 101, &[release(rotation.tx_hash())])
        .unwrap();
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(world.balance(delayed.address), 50_000 - fee(gas));
    assert_eq!(world.delayed_action(held.tx_hash()), None);
    assert_eq!(world.delayed_action(rotation.tx_hash()), None);
    assert_eq!(world.slots(delayed.address), DelayedSlots::default());
    assert_eq!(
        world.definition(delayed.address),
        Some(changed(delayed.definition(), &key_change(&[key_hash(9)])))
    );
    // The transfer it dropped is released by nobody, and canceled by nobody.
    assert_eq!(
        world.failure(START + 200, &release(held.tx_hash())),
        TxFailure::NoDelayedAction
    );

    // Undone: both wait again, and the balance is the empty one it was.
    world.revert(&applied);
    assert_eq!(world.record(delayed.address), record(0, 3));
    assert!(world.delayed_action(held.tx_hash()).is_some());
    assert!(world.delayed_action(rotation.tx_hash()).is_some());
}

#[test]
fn a_first_action_may_change_the_definition_it_declares() {
    let newcomer = plain(3);
    let mut world = World::new();
    world.fund(newcomer.address);
    let body = ActionBody {
        nonce: Nonce(0),
        declaration: Some(newcomer.declaration.clone()),
        ..change_body(&newcomer, 0, delay_change(60))
    };
    assert_eq!(body.encoded_len(), 198);
    let applied = world.apply(START, &[action(&newcomer, body)]).unwrap();
    // The declared definition and the changed one are both written, and paid for.
    let gas = table_gas(1, 198, 59 * 64 + 59 * 64);
    assert_eq!(gas, 61_220);
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(
        world.definition(newcomer.address),
        Some(changed(newcomer.definition(), &delay_change(60)))
    );
    // Undone, the account has no definition at all.
    world.revert(&applied);
    assert_eq!(world.definition(newcomer.address), None);
}

#[test]
fn a_cancel_of_what_holds_no_coins_is_paid_from_the_balance() {
    let delayed = account(1, 100, vec![], None);
    let alerting = plain(2);
    let mut world = World::new();
    world.declare(&delayed);
    world.declare(&alerting);
    let waiting_change = change(&delayed, 1, delay_change(300));
    let lowering = alert(&alerting, 2, AlertLevel::Low);
    world
        .apply(
            START,
            &[
                waiting_change.clone(),
                alert(&alerting, 1, AlertLevel::Medium),
                lowering.clone(),
            ],
        )
        .unwrap();
    for (owner, request_hash, nonce) in [
        (&delayed, waiting_change.tx_hash(), 2),
        (&alerting, lowering.tx_hash(), 3),
    ] {
        // Nothing returns, so a cancel on an account of no balance has nothing to pay with.
        world.seed(vec![StateRow::Account(
            owner.address,
            AccountRecord {
                balance: Amount(0),
                ..world.record(owner.address)
            },
        )]);
        assert_eq!(
            world.failure(START + 1, &cancel(owner, request_hash)),
            TxFailure::Balance
        );
        // With the fee and not a unit more, it is valid, and leaves nothing.
        world.seed(vec![StateRow::Account(
            owner.address,
            AccountRecord {
                balance: Amount(fee(CANCEL_GAS)),
                ..world.record(owner.address)
            },
        )]);
        world
            .apply(START + 1, &[cancel(owner, request_hash)])
            .unwrap();
        assert_eq!(world.balance(owner.address), 0);
        assert_eq!(world.nonce(owner.address), nonce);
        assert_eq!(world.delayed_action(request_hash), None);
    }
}

#[test]
fn a_raise_takes_effect_in_its_block_and_an_alert_at_the_current_level_is_invalid() {
    let watchtower = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    // Even an account with a delay and an alert of its own watchtower raises at once.
    world.set_alert_level(watchtower.address, AlertLevel::High);
    let applied = world
        .apply(START, &[alert(&custodial, 1, AlertLevel::Medium)])
        .unwrap();
    assert_eq!(applied.gas, vec![table_gas(1, ALERT_BODY_BYTES, 0)]);
    assert_eq!(table_gas(1, ALERT_BODY_BYTES, 0), 51_860);
    assert_eq!(
        world.record(custodial.address).alert_level,
        AlertLevel::Medium
    );
    assert_eq!(world.slots(custodial.address), DelayedSlots::default());
    assert_eq!(
        world.failure(START, &alert(&custodial, 2, AlertLevel::Medium)),
        TxFailure::AlertAtCurrentLevel {
            level: AlertLevel::Medium
        }
    );
    // The custodian has no part in an alert.
    let body = ActionBody {
        signer_set: SignerSet::Both,
        action: Action::Alert(AlertLevel::High),
        ..transfer_body(&custodial, 2, &[])
    };
    assert_eq!(
        world.failure(
            START,
            &action(&custodial, body).with_custodian_signers(&[custodian.key_hash])
        ),
        TxFailure::Body(ActionBodyError::AlertSignedWithCustodian)
    );
    // Undone, the level is the one before.
    world.revert(&applied);
    assert_eq!(
        world.record(custodial.address).alert_level,
        AlertLevel::None
    );
}

#[test]
fn a_lowering_waits_in_its_slot_for_the_delay_of_the_current_level_alone() {
    let watchtower = plain(8);
    let custodian = plain(7);
    // Its own delay, its guardian and its own watchtower's alert play no part.
    let custodial = account(1, 100, vec![watchtower.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    world.set_alert_level(watchtower.address, AlertLevel::High);
    world
        .apply(START, &[alert(&custodial, 1, AlertLevel::High)])
        .unwrap();
    let lowering = alert(&custodial, 2, AlertLevel::Low);
    let applied = world
        .apply(START, core::slice::from_ref(&lowering))
        .unwrap();
    assert_eq!(applied.gas, vec![table_gas(1, ALERT_BODY_BYTES, 20_000)]);
    // The level is still 3, and the lowering waits in the lowering slot.
    assert_eq!(
        world.record(custodial.address).alert_level,
        AlertLevel::High
    );
    assert_eq!(
        world.slots(custodial.address).list(ActionTag::Alert),
        &[DelayedSlot::Waiting {
            requested_at: time(START),
            request_hash: lowering.tx_hash()
        }]
    );
    let expected = DelayedAction::new(
        custodial.address,
        false,
        Amount(PRICE),
        Amount(PRIORITY),
        Action::Alert(AlertLevel::Low),
    )
    .unwrap();
    assert_eq!(world.delayed_action(lowering.tx_hash()), Some(expected));
    // A second lowering has no slot while it waits.
    assert_eq!(
        world.failure(START + 1, &alert(&custodial, 3, AlertLevel::None)),
        TxFailure::Slot(TakeSlotError::NoFreeSlot)
    );
    // Level 3's 7 days, to the second.
    assert_eq!(
        world.failure(START + 168 * HOUR - 1, &release(lowering.tx_hash())),
        TxFailure::NotDue {
            release_point: START + 168 * HOUR
        }
    );
    let released = world
        .apply(START + 168 * HOUR, &[release(lowering.tx_hash())])
        .unwrap();
    assert_eq!(released.gas, vec![table_gas(0, 41, 0)]);
    assert_eq!(world.record(custodial.address).alert_level, AlertLevel::Low);
    assert_eq!(world.slots(custodial.address), DelayedSlots::default());
    assert_eq!(world.delayed_action(lowering.tx_hash()), None);
}

#[test]
fn a_raise_drops_the_lowering_that_waits_and_leaves_a_canceled_one() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let lowering = alert(&alice, 2, AlertLevel::None);
    world
        .apply(
            START,
            &[alert(&alice, 1, AlertLevel::Medium), lowering.clone()],
        )
        .unwrap();
    let balance_before = world.balance(alice.address);
    let applied = world
        .apply(START + 1, &[alert(&alice, 3, AlertLevel::High)])
        .unwrap();
    // A raise pays the same whatever it drops.
    assert_eq!(applied.gas, vec![table_gas(1, ALERT_BODY_BYTES, 0)]);
    assert_eq!(world.record(alice.address).alert_level, AlertLevel::High);
    assert_eq!(world.delayed_action(lowering.tx_hash()), None);
    assert_eq!(world.slots(alice.address), DelayedSlots::default());
    assert_eq!(
        world.balance(alice.address),
        balance_before - fee(applied.gas[0])
    );
    assert_eq!(
        world.failure(START + 48 * HOUR, &release(lowering.tx_hash())),
        TxFailure::NoDelayedAction
    );
    // Undone, the lowering waits again.
    world.revert(&applied);
    assert!(world.delayed_action(lowering.tx_hash()).is_some());
    assert_eq!(world.record(alice.address).alert_level, AlertLevel::Medium);

    // A canceled lowering slot is no lowering: a raise leaves it as it is.
    let bob = plain(2);
    world.declare(&bob);
    let canceled = alert(&bob, 2, AlertLevel::Low);
    world
        .apply(
            START,
            &[alert(&bob, 1, AlertLevel::Medium), canceled.clone()],
        )
        .unwrap();
    world
        .apply(START + 1, &[cancel(&bob, canceled.tx_hash())])
        .unwrap();
    world
        .apply(START + 2, &[alert(&bob, 3, AlertLevel::High)])
        .unwrap();
    assert_eq!(
        world.slots(bob.address).list(ActionTag::Alert),
        &[DelayedSlot::Canceled {
            requested_at: time(START)
        }]
    );
}

#[test]
fn a_canceled_lowering_slot_is_taken_for_the_delay_of_the_current_level() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    let lowering = alert(&alice, 2, AlertLevel::Low);
    world
        .apply(
            START,
            &[alert(&alice, 1, AlertLevel::High), lowering.clone()],
        )
        .unwrap();
    world
        .apply(START + 1, &[cancel(&alice, lowering.tx_hash())])
        .unwrap();
    // At level 3 the slot is taken for 7 days from the request, and free at that second.
    let again = alert(&alice, 3, AlertLevel::Low);
    assert_eq!(
        world.failure(START + 168 * HOUR - 1, &again),
        TxFailure::Slot(TakeSlotError::NoFreeSlot)
    );
    world
        .apply(START + 168 * HOUR, core::slice::from_ref(&again))
        .unwrap();
    assert_eq!(
        world.slots(alice.address).list(ActionTag::Alert),
        &[DelayedSlot::Waiting {
            requested_at: time(START + 168 * HOUR),
            request_hash: again.tx_hash()
        }]
    );
}

#[test]
fn a_follower_waits_from_its_watchtowers_raise_on() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let follower = account(3, 0, vec![watchtower.address], None);
    let mut world = World::new();
    world.declare(&watchtower);
    world.declare(&follower);
    let before = transfer(&follower, 1, &[(recipient, 5)]);
    let after = transfer(&follower, 2, &[(recipient, 7)]);
    world
        .apply(
            START,
            &[
                before.clone(),
                alert(&watchtower, 1, AlertLevel::Low),
                after.clone(),
            ],
        )
        .unwrap();
    // The one before the raise was paid, and the one after waits 24 hours.
    assert_eq!(world.balance(recipient), 5);
    assert!(world.delayed_action(after.tx_hash()).is_some());
    assert_eq!(
        world.failure(START + 24 * HOUR - 1, &release(after.tx_hash())),
        TxFailure::NotDue {
            release_point: START + 24 * HOUR
        }
    );
}

#[test]
fn the_gas_of_an_alert_is_the_same_with_no_followers_and_with_many() {
    let watchtower = plain(8);
    let followers: Vec<TestAccount> = (1..=3)
        .map(|seed| account(seed, 100, vec![watchtower.address], None))
        .collect();
    let mut gas = Vec::new();
    for num_followers in [0, 3] {
        let mut world = World::new();
        world.declare(&watchtower);
        for follower in &followers[..num_followers] {
            world.declare(follower);
        }
        let applied = world
            .apply(START, &[alert(&watchtower, 1, AlertLevel::High)])
            .unwrap();
        gas.push(applied.gas.clone());
        // It writes the watchtower's record and the producer's, and no follower's row.
        let undo = world
            .storage
            .block_undo(applied.header.hash())
            .expect("the block was applied");
        let mut keys: Vec<_> = undo.rows_before.iter().map(StateRow::key).collect();
        keys.sort();
        let mut expected = vec![
            StateRow::Account(watchtower.address, AccountRecord::default()).key(),
            StateRow::Account(PRODUCER, AccountRecord::default()).key(),
        ];
        expected.sort();
        assert_eq!(keys, expected);
    }
    assert_eq!(gas[0], gas[1]);
    assert_eq!(gas[0], vec![table_gas(1, ALERT_BODY_BYTES, 0)]);
}

#[test]
fn the_release_of_a_lowering_frees_what_the_alert_held() {
    let recipient = fresh(0x51);
    let watchtower = plain(8);
    let follower = account(3, 0, vec![watchtower.address], None);
    let mut world = World::new();
    world.declare(&watchtower);
    world.declare(&follower);
    // The watchtower is at level 3, and lowers to none: 7 days.
    let lowering = alert(&watchtower, 2, AlertLevel::None);
    world
        .apply(
            START,
            &[alert(&watchtower, 1, AlertLevel::High), lowering.clone()],
        )
        .unwrap();
    // Six days later the follower's transfer waits too, 7 days from then at level 3.
    let held = transfer(&follower, 1, &[(recipient, 5)]);
    world
        .apply(START + 144 * HOUR, core::slice::from_ref(&held))
        .unwrap();
    // On the seventh day the transfer is not due, until the lowering is released before it
    // in the same block: the follower has no delay of its own.
    let day_seven = START + 168 * HOUR;
    assert_eq!(
        world.failure(day_seven, &release(held.tx_hash())),
        TxFailure::NotDue {
            release_point: START + 312 * HOUR
        }
    );
    world
        .apply(
            day_seven,
            &[release(lowering.tx_hash()), release(held.tx_hash())],
        )
        .unwrap();
    assert_eq!(
        world.record(watchtower.address).alert_level,
        AlertLevel::None
    );
    assert_eq!(world.balance(recipient), 5);
}

// ---------------------------------------------------------------------------------------------
// Generated blocks, against a second implementation of the rules.
//
// `Model` is the rules built so far written a second time, from the tables of the design: plain
// maps, no cache, no working state, no undo, and none of the rule functions the executor
// calls. It shares with the executor only the encodings and the hashes. The executor and the
// model get the same generated blocks and must agree on every verdict, on every unit of gas
// and on every row of the state.
// ---------------------------------------------------------------------------------------------

mod model {
    use std::collections::BTreeMap;

    use ledger_core::Encode;

    use super::*;

    /// The alert delays of [`params`], by level number.
    const ALERT_DELAYS: [u128; 4] = [0, 86_400, 172_800, 604_800];
    /// The slots of an account under [`params`]: two for transfers, four for definition
    /// changes, one for an alert lowering.
    const MAX_TRANSFER_SLOTS: usize = 2;
    const MAX_CHANGE_SLOTS: usize = 4;
    /// The shortest transfer delay of an account with a guardian under [`params`], and the
    /// longest of any account.
    const MIN_TRANSFER_DELAY: u64 = 60;
    const MAX_TRANSFER_DELAY: u64 = 7 * 24 * HOUR;
    /// The gas costs, as the gas table has them.
    const SIGNATURE: u64 = 50_000;
    const BODY_BYTE: u64 = 16;
    const BALANCE_CHANGE: u64 = 500;
    const NEW_RECORD: u64 = 20_000;
    const DELAYED_ROW: u64 = 20_000;
    const DEFINITION_BYTE: u64 = 64;
    /// The bytes of an execute's body, and of a cancel's.
    const EXECUTE_BYTES: u64 = 41;
    const CANCEL_BYTES: u64 = 74;

    /// What a delayed action does when it is released.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Effect {
        Transfers(Vec<(Address, u128)>),
        Change(DefinitionChange),
        /// A lowering to this level number.
        Lowering(u8),
    }

    /// An action that waits.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Waiting {
        pub account: Address,
        pub co_signed: bool,
        pub price: u128,
        pub priority: u128,
        pub effect: Effect,
    }

    impl Waiting {
        /// The coins the action holds.
        pub fn held(&self) -> u128 {
            match &self.effect {
                Effect::Transfers(transfers) => transfers.iter().map(|(_, amount)| amount).sum(),
                Effect::Change(_) | Effect::Lowering(_) => 0,
            }
        }
    }

    /// One slot of an account.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Slot {
        Empty,
        /// Taken at this time by this request.
        Waiting(u64, TxHash),
        /// Its request, of this time, was canceled.
        Canceled(u64),
    }

    /// The three lists of slots of an account: transfers, definition changes, and the lowering.
    pub type Lists = [Vec<Slot>; 3];
    pub const TRANSFERS: usize = 0;
    pub const CHANGES: usize = 1;
    pub const LOWERING: usize = 2;

    /// The whole state, as plain maps. An address that is in no map has nothing.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Model {
        /// Balance, nonce and alert level number.
        pub accounts: BTreeMap<Address, (u128, u64, u8)>,
        pub definitions: BTreeMap<Address, AccountDefinition>,
        pub waiting: BTreeMap<TxHash, Waiting>,
        pub slots: BTreeMap<Address, Lists>,
        /// The most gas one transaction may have.
        pub gas_max: u64,
    }

    impl Model {
        pub fn account(&self, address: Address) -> (u128, u64, u8) {
            self.accounts.get(&address).copied().unwrap_or((0, 0, 0))
        }

        fn set_account(&mut self, address: Address, account: (u128, u64, u8)) {
            self.accounts.insert(address, account);
        }

        fn has_record(&self, address: Address) -> bool {
            self.account(address) != (0, 0, 0)
        }

        /// The delay of the highest alert level among the watchtowers of `definition`.
        fn alert_delay(&self, definition: &AccountDefinition) -> u128 {
            definition
                .watchtowers()
                .iter()
                .map(|watchtower| ALERT_DELAYS[usize::from(self.account(*watchtower).2)])
                .max()
                .unwrap_or(0)
        }

        fn sign_for(keys: &[KeyHash], definition: &AccountDefinition) -> bool {
            let all_are_its_keys = keys.iter().all(|key| definition.key_hashes().contains(key));
            let mut distinct = keys.to_vec();
            distinct.sort();
            distinct.dedup();
            all_are_its_keys
                && distinct.len() == keys.len()
                && keys.len() >= usize::from(definition.threshold())
        }

        /// The signatures the state asks of `tx` for the account with `definition`; `None`
        /// when the keys that signed are not the ones it asks for.
        fn num_signatures(
            &self,
            definition: &AccountDefinition,
            co_signed: bool,
            tx: &Tx,
        ) -> Option<u64> {
            if !Self::sign_for(&tx.owner, definition) {
                return None;
            }
            let own = u64::from(definition.threshold());
            if !co_signed {
                return tx.custodian.is_empty().then_some(own);
            }
            let custodian = self.definitions.get(&definition.guardian()?)?;
            Self::sign_for(&tx.custodian, custodian)
                .then_some(own + u64::from(custodian.threshold()))
        }

        /// The fee of `gas`, and the producer's part of it: in a block at `base_price`, or
        /// before any block for `None`, where it is the most the transaction can pay and no
        /// producer's part is known.
        fn fee(
            &self,
            gas: u64,
            price: u128,
            priority: u128,
            base_price: Option<u128>,
        ) -> Option<(u128, u128)> {
            if gas > self.gas_max {
                return None;
            }
            let Some(base_price) = base_price else {
                return Some((u128::from(gas).checked_mul(price)?, 0));
            };
            let to_producer_per_gas = price.checked_sub(base_price)?.min(priority);
            let fee = u128::from(gas).checked_mul(base_price.checked_add(to_producer_per_gas)?)?;
            Some((fee, u128::from(gas) * to_producer_per_gas))
        }

        /// The distinct recipients of `transfers` that have no record.
        fn num_new_records(&self, transfers: &[(Address, u128)]) -> u64 {
            let mut recipients: Vec<Address> = transfers
                .iter()
                .map(|(recipient, _)| *recipient)
                .filter(|recipient| !self.has_record(*recipient))
                .collect();
            recipients.sort();
            recipients.dedup();
            recipients.len() as u64
        }

        fn pay(&mut self, transfers: &[(Address, u128)]) -> Option<()> {
            for (recipient, amount) in transfers {
                let (balance, nonce, level) = self.account(*recipient);
                self.set_account(*recipient, (balance.checked_add(*amount)?, nonce, level));
            }
            Some(())
        }

        /// Takes the leftmost slot of the list `list` of `address`, of at most `limit` slots,
        /// that is empty or whose canceled request is `canceled_wait` old at `now`.
        /// Takes the leftmost free slot of `list` for a request at `now`, refused when `now`
        /// plus `longest_wait`, the longest the request or its canceled slot can wait, is past
        /// the last time.
        #[expect(
            clippy::too_many_arguments,
            reason = "the model spells every input out"
        )]
        fn take_slot(
            &mut self,
            address: Address,
            list: usize,
            limit: usize,
            now: u64,
            canceled_wait: u128,
            longest_wait: u128,
            request_hash: TxHash,
        ) -> Option<()> {
            if now == 0 || u128::from(now) + longest_wait > u128::from(u64::MAX) {
                return None;
            }
            let slots = &mut self.slots.entry(address).or_default()[list];
            let free = slots.iter().take(limit).position(|slot| match slot {
                Slot::Empty => true,
                Slot::Canceled(at) => u128::from(now) >= u128::from(*at) + canceled_wait,
                Slot::Waiting(..) => false,
            });
            let taken = Slot::Waiting(now, request_hash);
            match free {
                Some(position) => slots[position] = taken,
                None if slots.len() < limit => slots.push(taken),
                None => return None,
            }
            Some(())
        }

        /// Where the request `request_hash` waits: its account's list and the position in it.
        fn slot_of(&self, address: Address, request_hash: TxHash) -> Option<(usize, usize)> {
            let lists = self.slots.get(&address)?;
            (0..3).find_map(|list| {
                lists[list]
                    .iter()
                    .position(
                        |slot| matches!(slot, Slot::Waiting(_, hash) if *hash == request_hash),
                    )
                    .map(|position| (list, position))
            })
        }

        /// Empties a slot, and the list loses the empty slots it then ends in.
        fn empty_slot(&mut self, address: Address, list: usize, position: usize) {
            let lists = self.slots.get_mut(&address).expect("the slot is there");
            lists[list][position] = Slot::Empty;
            while lists[list].last() == Some(&Slot::Empty) {
                lists[list].pop();
            }
            if lists.iter().all(Vec::is_empty) {
                self.slots.remove(&address);
            }
        }

        /// Every delayed action of `address` is dropped and every slot freed. Returns the coins
        /// they held. Found by the account the actions name, not by its slots.
        fn drop_all(&mut self, address: Address) -> u128 {
            let dropped: Vec<TxHash> = self
                .waiting
                .iter()
                .filter(|(_, waiting)| waiting.account == address)
                .map(|(request_hash, _)| *request_hash)
                .collect();
            let mut held = 0;
            for request_hash in dropped {
                held += self.waiting.remove(&request_hash).expect("listed").held();
            }
            self.slots.remove(&address);
            held
        }

        /// The definition `change` gives `address` with `definition`, if it is one this
        /// network allows that changes something and does not name the account its own
        /// custodian.
        fn changed(
            definition: &AccountDefinition,
            change: &DefinitionChange,
            address: Address,
        ) -> Option<AccountDefinition> {
            let changed = definition.with_change(change).ok()?;
            (Self::within_bounds(&changed)
                && changed != *definition
                && changed.guardian() != Some(address))
            .then_some(changed)
        }

        /// Whether the delays of `definition` are within the network's bounds. The owner
        /// delay and the recovery delay of the definitions a run makes are the transfer delay
        /// and "never", so the transfer delay's bounds are the ones a run can break.
        fn within_bounds(definition: &AccountDefinition) -> bool {
            let delay = definition.transfer_delay_seconds();
            (definition.guardian().is_none() || delay >= MIN_TRANSFER_DELAY)
                && delay <= MAX_TRANSFER_DELAY
        }

        /// Applies `tx` in a block stamped `now` at `base_price`. `Some` with its gas and the
        /// producer's part of its fee when it is valid; `None`, and no change, when it is not.
        pub fn apply(&mut self, now: u64, base_price: u128, tx: &Tx) -> Option<(u64, u128)> {
            let mut next = self.clone();
            let taken = next.try_apply(now, Some(base_price), tx)?;
            *self = next;
            Some(taken)
        }

        /// The gas of `tx` against this state, held to the most it can pay, for a block that
        /// would be stamped `now`, and whether it would wait: what admission asks. `None` when
        /// it is invalid. Nothing changes.
        pub fn check_at_most(&self, now: u64, tx: &Tx) -> Option<(u64, bool)> {
            let mut after = self.clone();
            let (gas, _) = after.try_apply(now, None, tx)?;
            Some((gas, after.waiting.contains_key(&tx.tx_hash())))
        }

        fn try_apply(
            &mut self,
            now: u64,
            base_price: Option<u128>,
            tx: &Tx,
        ) -> Option<(u64, u128)> {
            match &tx.body {
                TransactionBody::Action(body) => self.act(now, base_price, body, tx),
                TransactionBody::Cancel(body) => self.cancel(base_price, body, tx),
                TransactionBody::Execute(body) => {
                    self.release(now, base_price, body.pending, body.network)
                }
            }
        }

        #[expect(clippy::too_many_lines)]
        fn act(
            &mut self,
            now: u64,
            base_price: Option<u128>,
            body: &ActionBody,
            tx: &Tx,
        ) -> Option<(u64, u128)> {
            if body.network != NETWORK || (body.nonce.0 == 0) != body.declaration.is_some() {
                return None;
            }
            if let Action::Transfers(list) = &body.action
                && list.as_slice().iter().any(|transfer| *transfer.amount == 0)
            {
                return None;
            }
            if matches!(body.action, Action::Alert(_)) && body.signed_with_custodian() {
                return None;
            }
            let (balance, nonce, level) = self.account(body.sender);
            if body.nonce.0 != nonce {
                return None;
            }
            let mut num_declared_bytes = 0;
            if let Some(declaration) = &body.declaration {
                if declaration.address() != body.sender
                    || !Self::within_bounds(&declaration.definition)
                {
                    return None;
                }
                num_declared_bytes = declaration.definition.encode().len() as u64;
                self.definitions
                    .insert(body.sender, declaration.definition.clone());
            }
            let definition = self.definitions.get(&body.sender)?.clone();
            let num_signatures =
                self.num_signatures(&definition, body.signed_with_custodian(), tx)?;
            let alert_delay = self.alert_delay(&definition);
            let account_delay = u128::from(definition.transfer_delay_seconds());
            let own_delay = if body.signed_with_custodian() {
                0
            } else {
                account_delay
            };
            let waits = own_delay.max(alert_delay) > 0;
            let every_transaction = num_signatures * SIGNATURE
                + body.encode().len() as u64 * BODY_BYTE
                + BALANCE_CHANGE
                + num_declared_bytes * DEFINITION_BYTE;
            let next_nonce = nonce.checked_add(1)?;
            let (price, priority) = (*body.price, *body.priority);
            let request_hash = body.action_hash();
            let request = |effect| Waiting {
                account: body.sender,
                co_signed: body.signed_with_custodian(),
                price,
                priority,
                effect,
            };

            match &body.action {
                Action::Transfers(list) => {
                    let transfers: Vec<(Address, u128)> = list
                        .as_slice()
                        .iter()
                        .map(|transfer| (transfer.recipient, *transfer.amount))
                        .collect();
                    let total = transfers
                        .iter()
                        .try_fold(0u128, |sum, (_, amount)| sum.checked_add(*amount))?;
                    if !waits {
                        let gas = every_transaction
                            + transfers.len() as u64 * BALANCE_CHANGE
                            + self.num_new_records(&transfers) * NEW_RECORD;
                        let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                        let left = balance.checked_sub(total.checked_add(fee)?)?;
                        self.set_account(body.sender, (left, next_nonce, level));
                        self.pay(&transfers)?;
                        return Some((gas, to_producer));
                    }
                    let canceled_wait = account_delay.max(alert_delay);
                    self.take_slot(
                        body.sender,
                        TRANSFERS,
                        MAX_TRANSFER_SLOTS,
                        now,
                        canceled_wait,
                        account_delay.max(ALERT_DELAYS[3]),
                        request_hash,
                    )?;
                    let gas = every_transaction + DELAYED_ROW;
                    let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                    let left = balance.checked_sub(total.checked_add(fee)?)?;
                    self.set_account(body.sender, (left, next_nonce, level));
                    self.waiting
                        .insert(request_hash, request(Effect::Transfers(transfers)));
                    Some((gas, to_producer))
                }
                Action::ChangeDefinition(change) => {
                    let changed = Self::changed(&definition, change, body.sender)?;
                    if !waits {
                        let gas =
                            every_transaction + changed.encode().len() as u64 * DEFINITION_BYTE;
                        let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                        let returned = self.drop_all(body.sender);
                        let left = balance.checked_add(returned)?.checked_sub(fee)?;
                        self.set_account(body.sender, (left, next_nonce, level));
                        self.definitions.insert(body.sender, changed);
                        return Some((gas, to_producer));
                    }
                    let canceled_wait = account_delay.max(alert_delay);
                    self.take_slot(
                        body.sender,
                        CHANGES,
                        MAX_CHANGE_SLOTS,
                        now,
                        canceled_wait,
                        account_delay.max(ALERT_DELAYS[3]),
                        request_hash,
                    )?;
                    let gas = every_transaction + DELAYED_ROW;
                    let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                    let left = balance.checked_sub(fee)?;
                    self.set_account(body.sender, (left, next_nonce, level));
                    self.waiting
                        .insert(request_hash, request(Effect::Change(change.clone())));
                    Some((gas, to_producer))
                }
                Action::Alert(new_level) => {
                    let new_level = new_level.number();
                    if new_level == level {
                        return None;
                    }
                    if new_level > level {
                        let gas = every_transaction;
                        let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                        let left = balance.checked_sub(fee)?;
                        // A raise drops the lowering that waits, and not a canceled one.
                        if let Some(lists) = self.slots.get(&body.sender)
                            && let Some(Slot::Waiting(_, lowering)) = lists[LOWERING].first()
                        {
                            let lowering = *lowering;
                            self.waiting.remove(&lowering)?;
                            self.empty_slot(body.sender, LOWERING, 0);
                        }
                        self.set_account(body.sender, (left, next_nonce, new_level));
                        return Some((gas, to_producer));
                    }
                    let lowering_wait = ALERT_DELAYS[usize::from(level)];
                    self.take_slot(
                        body.sender,
                        LOWERING,
                        1,
                        now,
                        lowering_wait,
                        ALERT_DELAYS[3],
                        request_hash,
                    )?;
                    let gas = every_transaction + DELAYED_ROW;
                    let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                    let left = balance.checked_sub(fee)?;
                    self.set_account(body.sender, (left, next_nonce, level));
                    self.waiting
                        .insert(request_hash, request(Effect::Lowering(new_level)));
                    Some((gas, to_producer))
                }
            }
        }

        fn cancel(
            &mut self,
            base_price: Option<u128>,
            body: &CancelBody,
            tx: &Tx,
        ) -> Option<(u64, u128)> {
            if body.network != NETWORK {
                return None;
            }
            let waiting = self.waiting.get(&body.pending)?.clone();
            let definition = self.definitions.get(&waiting.account)?.clone();
            if body.signed_with_custodian != waiting.co_signed {
                return None;
            }
            let num_signatures =
                self.num_signatures(&definition, body.signed_with_custodian, tx)?;
            let gas = num_signatures * SIGNATURE + CANCEL_BYTES * BODY_BYTE + BALANCE_CHANGE;
            let (fee, to_producer) = self.fee(gas, *body.price, *body.priority, base_price)?;
            let (balance, nonce, level) = self.account(waiting.account);
            let left = balance.checked_add(waiting.held())?.checked_sub(fee)?;
            self.set_account(waiting.account, (left, nonce, level));
            let (list, position) = self.slot_of(waiting.account, body.pending)?;
            let Slot::Waiting(requested_at, _) = self.slots[&waiting.account][list][position]
            else {
                return None;
            };
            self.slots.get_mut(&waiting.account)?[list][position] = Slot::Canceled(requested_at);
            self.waiting.remove(&body.pending);
            Some((gas, to_producer))
        }

        fn release(
            &mut self,
            now: u64,
            base_price: Option<u128>,
            pending: TxHash,
            network: NetworkId,
        ) -> Option<(u64, u128)> {
            if network != NETWORK {
                return None;
            }
            let waiting = self.waiting.get(&pending)?.clone();
            let definition = self.definitions.get(&waiting.account)?.clone();
            let (balance, nonce, level) = self.account(waiting.account);
            let wait = match waiting.effect {
                Effect::Lowering(_) => ALERT_DELAYS[usize::from(level)],
                Effect::Transfers(_) | Effect::Change(_) => {
                    let own_delay = if waiting.co_signed {
                        0
                    } else {
                        u128::from(definition.transfer_delay_seconds())
                    };
                    own_delay.max(self.alert_delay(&definition))
                }
            };
            let (list, position) = self.slot_of(waiting.account, pending)?;
            let Slot::Waiting(requested_at, _) = self.slots[&waiting.account][list][position]
            else {
                return None;
            };
            if u128::from(now) < u128::from(requested_at) + wait {
                return None;
            }
            let every_release = EXECUTE_BYTES * BODY_BYTE + BALANCE_CHANGE;
            let (price, priority) = (waiting.price, waiting.priority);
            match &waiting.effect {
                Effect::Transfers(transfers) => {
                    let gas = every_release
                        + transfers.len() as u64 * BALANCE_CHANGE
                        + self.num_new_records(transfers) * NEW_RECORD;
                    let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                    self.set_account(waiting.account, (balance.checked_sub(fee)?, nonce, level));
                    self.pay(transfers)?;
                    self.empty_slot(waiting.account, list, position);
                    self.waiting.remove(&pending);
                    Some((gas, to_producer))
                }
                Effect::Change(change) => {
                    let changed = definition.with_change(change).ok()?;
                    let gas = every_release + changed.encode().len() as u64 * DEFINITION_BYTE;
                    let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                    let returned = self.drop_all(waiting.account);
                    let left = balance.checked_add(returned)?.checked_sub(fee)?;
                    self.set_account(waiting.account, (left, nonce, level));
                    self.definitions.insert(waiting.account, changed);
                    Some((gas, to_producer))
                }
                Effect::Lowering(new_level) => {
                    let gas = every_release;
                    let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                    let left = balance.checked_sub(fee)?;
                    self.set_account(waiting.account, (left, nonce, *new_level));
                    self.empty_slot(waiting.account, list, position);
                    self.waiting.remove(&pending);
                    Some((gas, to_producer))
                }
            }
        }

        /// What the block's producer gets after its transactions.
        pub fn pay_producer(&mut self, income: u128) {
            let (balance, nonce, level) = self.account(PRODUCER);
            self.set_account(PRODUCER, (balance + income, nonce, level));
        }
    }
}

mod generated {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;
    use proptest::sample::Index;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{TestCaseError, TestRunner};

    use super::model::{CHANGES, Effect, LOWERING, Model, Slot, TRANSFERS};
    use super::*;

    /// The accounts of a generated run: one of each shape the rules tell apart.
    struct Cast {
        accounts: Vec<TestAccount>,
        watchtower: Address,
        custodian: TestAccount,
        /// Where transfers go: the accounts, and three addresses with no record.
        recipients: Vec<Address>,
    }

    /// The position of the watchtower in [`Cast::accounts`].
    const WATCHTOWER: usize = 5;

    fn cast() -> Cast {
        let watchtower = plain(20);
        // Two of its three keys sign for it: so that what the custodian co-signs is checked,
        // and paid for, under its own threshold and not the account's.
        let custodian = two_of_three_custodian();
        let accounts = vec![
            // No delay, no watchtower.
            plain(1),
            // A delay.
            account(2, 100, vec![], None),
            // No delay, and a watchtower.
            account(3, 0, vec![watchtower.address], None),
            // A delay, a watchtower and a guardian.
            account(4, 100, vec![watchtower.address], Some(custodian.address)),
            // The shortest delay an account with a guardian may set, and a guardian.
            account(5, 60, vec![], Some(custodian.address)),
            watchtower.clone(),
            custodian.clone(),
            // A delay and a guardian, and no watchtower: what it co-signs takes effect
            // at once, while what its keys alone send waits.
            account(6, 100, vec![], Some(custodian.address)),
            // A delay longer than level 1's alert, a watchtower and a guardian: what
            // it co-signs under the alert waits the alert's delay alone, and a slot its cancel
            // left is still free only after the longer delay, the account's.
            account(
                7,
                48 * HOUR,
                vec![watchtower.address],
                Some(custodian.address),
            ),
        ];
        let mut recipients: Vec<Address> = accounts.iter().map(|account| account.address).collect();
        recipients.extend([fresh(0x51), fresh(0x52), fresh(0x53)]);
        Cast {
            accounts,
            watchtower: watchtower.address,
            custodian,
            recipients,
        }
    }

    /// The senders an action is drawn from, each as often as it appears: the accounts with a
    /// delay or a watchtower more often, so that their slots fill.
    const SENDERS: [usize; 18] = [0, 1, 1, 2, 2, 3, 3, 3, 4, 5, 6, 7, 7, 7, 7, 8, 8, 8];
    /// The senders of a definition change: the accounts with a guardian most often,
    /// whose co-signed changes take effect at once and drop what waits.
    const CHANGE_SENDERS: [usize; 9] = [0, 1, 3, 4, 6, 7, 7, 7, 8];
    /// The senders of an alert: the watchtower most often, since its level is what others wait
    /// on.
    const ALERT_SENDERS: [usize; 6] = [WATCHTOWER, WATCHTOWER, WATCHTOWER, WATCHTOWER, 0, 3];

    /// Who is said to have signed, where the body says who should.
    #[derive(Clone, Copy, Debug)]
    enum Signing {
        /// The keys the state asks for: those of the sender's definition now, and of its
        /// custodian's.
        AsTheStateAsks,
        /// The key the account was declared with, which a rotation may have replaced.
        Original,
        /// A key that is nobody's in the owner's place.
        Stranger,
        /// The custodian's signers where the body names none, or none where it names them.
        CustodianMismatch,
        /// One key fewer than the custodian's threshold, where the custodian signs.
        CustodianShort,
    }

    /// Which request a cancel or a release names.
    #[derive(Clone, Copy, Debug)]
    enum Target {
        /// One that waits at its point in the run.
        Waiting(Index),
        /// A definition change that waits, if one does; one that never waited otherwise.
        WaitingChange(Index),
        /// An alert lowering that waits, if one does; one that never waited otherwise.
        WaitingLowering(Index),
        /// Any the run has seen wait, which may be gone.
        Seen(Index),
        /// One that never waited.
        Unknown,
    }

    /// What a generated definition change asks for.
    #[derive(Clone, Copy, Debug)]
    enum ChangeSpec {
        /// New keys: one or two of a small pool, at a threshold of one.
        Keys(Index, bool),
        /// A threshold of two: valid only with two keys.
        ThresholdTwo,
        Delay(u64),
        /// The watchtowers become none, or the run's watchtower.
        Watchtowers(bool),
        /// The guardian is cleared, or set to the run's custodian.
        Custodian(bool),
        /// The account becomes its own guardian.
        CustodianSelf,
        /// The empty change.
        Nothing,
    }

    /// A transaction to build against the state of its point in the run.
    #[derive(Clone, Debug)]
    enum TxSpec {
        Transfer {
            sender: Index,
            /// Added to the sender's nonce: 0 for the right one.
            nonce_offset: u64,
            recipients: Vec<(Index, u128)>,
            /// Whether the body says it is signed with the custodian, where the sender has one;
            /// a sender with none is said to be so only when its signers are mismatched too.
            co_signed: bool,
            price: u128,
            priority: u128,
            signing: Signing,
        },
        Change {
            sender: Index,
            change: ChangeSpec,
            co_signed: bool,
            signing: Signing,
        },
        Alert {
            sender: Index,
            level: AlertLevel,
            signing: Signing,
        },
        Cancel {
            target: Target,
            /// Whether the cancel takes the other form than the action it names.
            other_form: bool,
            signing: Signing,
        },
        Release {
            target: Target,
        },
    }

    fn any_signing() -> impl Strategy<Value = Signing> {
        prop_oneof![
            24 => Just(Signing::AsTheStateAsks),
            2 => Just(Signing::Original),
            1 => Just(Signing::Stranger),
            1 => Just(Signing::CustodianMismatch),
            1 => Just(Signing::CustodianShort),
        ]
    }

    fn any_target() -> impl Strategy<Value = Target> {
        prop_oneof![
            12 => any::<Index>().prop_map(Target::Waiting),
            3 => any::<Index>().prop_map(Target::WaitingChange),
            3 => any::<Index>().prop_map(Target::WaitingLowering),
            2 => any::<Index>().prop_map(Target::Seen),
            1 => Just(Target::Unknown),
        ]
    }

    fn any_amount() -> impl Strategy<Value = u128> {
        prop_oneof![
            40 => 1u128..5_000,
            1 => Just(0u128),
            1 => Just(FUNDS),
            1 => Just(u128::MAX),
        ]
    }

    fn any_change_spec() -> impl Strategy<Value = ChangeSpec> {
        prop_oneof![
            4 => (any::<Index>(), any::<bool>()).prop_map(|(keys, two)| ChangeSpec::Keys(keys, two)),
            1 => Just(ChangeSpec::ThresholdTwo),
            4 => prop::sample::select(vec![
                0u64,
                1,
                60,
                100,
                200,
                7 * 24 * HOUR + 1,
                MAX_DELAY_BOUND_SECONDS + 1,
            ])
            .prop_map(ChangeSpec::Delay),
            2 => any::<bool>().prop_map(ChangeSpec::Watchtowers),
            2 => any::<bool>().prop_map(ChangeSpec::Custodian),
            1 => Just(ChangeSpec::CustodianSelf),
            1 => Just(ChangeSpec::Nothing),
        ]
    }

    fn any_tx_spec() -> impl Strategy<Value = TxSpec> {
        let transfer = (
            any::<Index>(),
            prop_oneof![20 => Just(0u64), 1 => Just(1u64)],
            prop::collection::vec((any::<Index>(), any_amount()), 0..4),
            any::<bool>(),
            prop_oneof![10 => 3u128..6, 1 => 1u128..3],
            0u128..6,
            any_signing(),
        )
            .prop_map(
                |(sender, nonce_offset, recipients, co_signed, price, priority, signing)| {
                    TxSpec::Transfer {
                        sender,
                        nonce_offset,
                        recipients,
                        co_signed,
                        price,
                        priority,
                        signing,
                    }
                },
            );
        let change = (
            any::<Index>(),
            any_change_spec(),
            prop::bool::weighted(0.7),
            any_signing(),
        )
            .prop_map(|(sender, change, co_signed, signing)| TxSpec::Change {
                sender,
                change,
                co_signed,
                signing,
            });
        let alert = (
            any::<Index>(),
            prop::sample::select(AlertLevel::ALL.to_vec()),
            any_signing(),
        )
            .prop_map(|(sender, level, signing)| TxSpec::Alert {
                sender,
                level,
                signing,
            });
        let cancel = (any_target(), prop::bool::weighted(0.1), any_signing()).prop_map(
            |(target, other_form, signing)| TxSpec::Cancel {
                target,
                other_form,
                signing,
            },
        );
        let release = any_target().prop_map(|target| TxSpec::Release { target });
        prop_oneof![6 => transfer, 2 => change, 2 => alert, 2 => cancel, 3 => release]
    }

    /// One block of a run: how long after the block before it, its base price, and its
    /// transactions.
    #[derive(Clone, Debug)]
    struct BlockSpec {
        seconds_after: u64,
        base_price: u64,
        txs: Vec<TxSpec>,
    }

    fn any_block_spec() -> impl Strategy<Value = BlockSpec> {
        (
            // Around the delays of the cast and of the alert levels.
            prop::sample::select(vec![
                0u64,
                1,
                50,
                99,
                100,
                100,
                101,
                200,
                24 * HOUR - 1,
                24 * HOUR,
                24 * HOUR,
                48 * HOUR,
                48 * HOUR,
                168 * HOUR,
                168 * HOUR,
                192 * HOUR,
                192 * HOUR,
            ]),
            1u64..4,
            prop::collection::vec(any_tx_spec(), 1..7),
        )
            .prop_map(|(seconds_after, base_price, txs)| BlockSpec {
                seconds_after,
                base_price,
                txs,
            })
    }

    /// The inputs of one run: the watchtower's level at the start, which accounts have sent
    /// their first action already, and the blocks.
    type RunInputs = (AlertLevel, Vec<bool>, Vec<BlockSpec>);

    /// The position of the custodian in [`Cast::accounts`].
    const CUSTODIAN: usize = 6;

    fn any_run_inputs() -> impl Strategy<Value = RunInputs> {
        (
            prop::sample::select(AlertLevel::ALL.to_vec()),
            prop::collection::vec(prop::bool::weighted(0.7), 9),
            // The custodian has a definition in most runs: without one nobody co-signs.
            prop::bool::weighted(0.9),
            prop::collection::vec(any_block_spec(), 1..12),
        )
            .prop_map(
                |(watchtower_level, mut declared, custodian_declared, blocks)| {
                    declared[CUSTODIAN] = custodian_declared;
                    (watchtower_level, declared, blocks)
                },
            )
    }

    /// The keys a definition asks to sign: the first of them, as many as its threshold.
    fn keys_of(definition: &AccountDefinition) -> Vec<KeyHash> {
        definition.key_hashes()[..usize::from(definition.threshold())].to_vec()
    }

    /// The definition of `account` at the point of `model`: the one in the state, or the one
    /// it declares in its first action.
    fn definition_now(model: &Model, account: &TestAccount) -> AccountDefinition {
        model
            .definitions
            .get(&account.address)
            .cloned()
            .unwrap_or_else(|| account.definition().clone())
    }

    /// `tx`, signed for `owner` and its custodian as `signing` says, where the body says it is
    /// signed with the custodian exactly when `co_signed`.
    fn sign(
        cast: &Cast,
        model: &Model,
        owner: &TestAccount,
        co_signed: bool,
        signing: Signing,
        tx: Tx,
    ) -> Tx {
        let definition = definition_now(model, owner);
        let owner_keys = match signing {
            Signing::AsTheStateAsks | Signing::CustodianMismatch | Signing::CustodianShort => {
                keys_of(&definition)
            }
            Signing::Original => vec![owner.key_hash],
            Signing::Stranger => vec![key_hash(0x99)],
        };
        let mut custodian_keys = keys_of(&definition_now(model, &cast.custodian));
        if matches!(signing, Signing::CustodianShort) {
            custodian_keys.remove(0);
        }
        let custodian_signs = co_signed != matches!(signing, Signing::CustodianMismatch);
        let tx = tx.with_owner_signers(&owner_keys);
        if custodian_signs {
            tx.with_custodian_signers(&custodian_keys)
        } else {
            tx.with_custodian_signers(&[])
        }
    }

    /// The definition change of `spec` for `sender`.
    fn change_of(cast: &Cast, sender: &TestAccount, spec: ChangeSpec) -> DefinitionChange {
        // A small pool of keys, so that rotations come back to keys used before.
        const KEY_POOL: [u8; 4] = [30, 31, 32, 33];
        match spec {
            ChangeSpec::Keys(first, two) => {
                let first = KEY_POOL[first.index(KEY_POOL.len())];
                let mut keys = vec![key_hash(first)];
                if two {
                    keys.push(key_hash(if first == 33 { 30 } else { first + 1 }));
                }
                DefinitionChange {
                    threshold: Some(1),
                    ..key_change(&keys)
                }
            }
            ChangeSpec::ThresholdTwo => DefinitionChange {
                threshold: Some(2),
                ..DefinitionChange::default()
            },
            ChangeSpec::Delay(delay_seconds) => delay_change(delay_seconds),
            ChangeSpec::Watchtowers(some) => DefinitionChange {
                watchtowers: Some(
                    ledger_core::BoundedVec::new(if some { vec![cast.watchtower] } else { vec![] })
                        .expect("at most one"),
                ),
                ..DefinitionChange::default()
            },
            ChangeSpec::Custodian(some) => DefinitionChange {
                guardian: Some(some.then_some(cast.custodian.address)),
                ..DefinitionChange::default()
            },
            ChangeSpec::CustodianSelf => DefinitionChange {
                guardian: Some(Some(sender.address)),
                ..DefinitionChange::default()
            },
            ChangeSpec::Nothing => DefinitionChange::default(),
        }
    }

    /// The transaction of `spec` at the point where the state is `model`, where `seen` are the
    /// hashes of every request the run has seen wait.
    #[expect(clippy::too_many_lines)]
    fn build(cast: &Cast, model: &Model, seen: &[TxHash], spec: &TxSpec) -> Tx {
        let unknown = TxHash(Digest([7; 32]));
        // A request that waits and whose effect `keep` keeps, if one does.
        let waiting_where = |index: &Index, keep: fn(&Effect) -> bool| {
            let waiting: Vec<TxHash> = model
                .waiting
                .iter()
                .filter(|(_, waiting)| keep(&waiting.effect))
                .map(|(request_hash, _)| *request_hash)
                .collect();
            if waiting.is_empty() {
                unknown
            } else {
                waiting[index.index(waiting.len())]
            }
        };
        let pick = |target: &Target| match target {
            Target::Waiting(index) => waiting_where(index, |_| true),
            Target::WaitingChange(index) => {
                waiting_where(index, |effect| matches!(effect, Effect::Change(_)))
            }
            Target::WaitingLowering(index) => {
                waiting_where(index, |effect| matches!(effect, Effect::Lowering(_)))
            }
            Target::Seen(index) if !seen.is_empty() => seen[index.index(seen.len())],
            Target::Seen(_) | Target::Unknown => unknown,
        };
        // A sender whose definition names no guardian is said to be co-signed only
        // when its signers are mismatched as well, which is rare.
        let co_signed_for = |sender: &TestAccount, co_signed: bool, signing: Signing| {
            let has_custodian = definition_now(model, sender).guardian().is_some();
            co_signed && (has_custodian || matches!(signing, Signing::CustodianMismatch))
        };
        // The body of an action of `sender` at its nonce, with its declaration at nonce 0.
        let action_body =
            |sender: &TestAccount, nonce: u64, action: Action, co_signed: bool| ActionBody {
                signer_set: if co_signed {
                    SignerSet::Both
                } else {
                    SignerSet::Owner
                },
                declaration: (nonce == 0).then(|| sender.declaration.clone()),
                action,
                ..transfer_body(sender, nonce, &[])
            };
        match spec {
            TxSpec::Transfer {
                sender,
                nonce_offset,
                recipients,
                co_signed,
                price,
                priority,
                signing,
            } => {
                let sender = &cast.accounts[SENDERS[sender.index(SENDERS.len())]];
                let nonce = model
                    .account(sender.address)
                    .1
                    .saturating_add(*nonce_offset);
                let list: Vec<(Address, u128)> = recipients
                    .iter()
                    .map(|(recipient, amount)| {
                        (
                            cast.recipients[recipient.index(cast.recipients.len())],
                            *amount,
                        )
                    })
                    .collect();
                let co_signed = co_signed_for(sender, *co_signed, *signing);
                let body = ActionBody {
                    price: Amount(*price),
                    priority: Amount(*priority),
                    ..action_body(
                        sender,
                        nonce,
                        Action::Transfers(transfers(&list)),
                        co_signed,
                    )
                };
                sign(
                    cast,
                    model,
                    sender,
                    co_signed,
                    *signing,
                    action(sender, body),
                )
            }
            TxSpec::Change {
                sender,
                change,
                co_signed,
                signing,
            } => {
                let sender = &cast.accounts[CHANGE_SENDERS[sender.index(CHANGE_SENDERS.len())]];
                let nonce = model.account(sender.address).1;
                let co_signed = co_signed_for(sender, *co_signed, *signing);
                let change = change_of(cast, sender, *change);
                let body = action_body(sender, nonce, Action::ChangeDefinition(change), co_signed);
                sign(
                    cast,
                    model,
                    sender,
                    co_signed,
                    *signing,
                    action(sender, body),
                )
            }
            TxSpec::Alert {
                sender,
                level,
                signing,
            } => {
                let sender = &cast.accounts[ALERT_SENDERS[sender.index(ALERT_SENDERS.len())]];
                let nonce = model.account(sender.address).1;
                let co_signed = matches!(signing, Signing::CustodianMismatch)
                    && definition_now(model, sender).guardian().is_some();
                let body = action_body(sender, nonce, Action::Alert(*level), co_signed);
                sign(
                    cast,
                    model,
                    sender,
                    co_signed,
                    *signing,
                    action(sender, body),
                )
            }
            TxSpec::Cancel {
                target,
                other_form,
                signing,
            } => {
                let pending = pick(target);
                let waiting = model.waiting.get(&pending);
                // Signed for the account of the action it names, where it waits, in that
                // action's form unless the spec says otherwise.
                let owner = waiting
                    .and_then(|waiting| {
                        cast.accounts
                            .iter()
                            .find(|account| account.address == waiting.account)
                    })
                    .unwrap_or(&cast.accounts[0]);
                let action_co_signed = waiting.is_some_and(|waiting| waiting.co_signed);
                let co_signed = action_co_signed != *other_form;
                let tx = if co_signed {
                    co_signed_cancel(owner, &cast.custodian, pending)
                } else {
                    cancel(owner, pending)
                };
                sign(cast, model, owner, co_signed, *signing, tx)
            }
            TxSpec::Release { target } => release(pick(target)),
        }
    }

    /// Every row of the state as the model has it, in key order and without the rows that
    /// read as absent: what the storage holds when the two agree.
    fn model_state_rows(model: &Model) -> Vec<StateRow> {
        let slot = |slot: &Slot| match *slot {
            Slot::Empty => DelayedSlot::Empty,
            Slot::Waiting(requested_at, request_hash) => DelayedSlot::Waiting {
                requested_at: time(requested_at),
                request_hash,
            },
            Slot::Canceled(requested_at) => DelayedSlot::Canceled {
                requested_at: time(requested_at),
            },
        };
        let mut rows = Vec::new();
        for (address, (balance, nonce, level)) in &model.accounts {
            rows.push(StateRow::Account(
                *address,
                AccountRecord {
                    balance: Amount(*balance),
                    nonce: Nonce(*nonce),
                    alert_level: AlertLevel::from_number(*level).expect("a level of the table"),
                    alert_raised_at: 0,
                },
            ));
        }
        for (address, definition) in &model.definitions {
            rows.push(StateRow::AccountConfig(
                *address,
                Some(AccountConfig::new(definition.clone())),
            ));
        }
        for (address, lists) in &model.slots {
            rows.push(StateRow::DelayedByAccount(
                *address,
                DelayedSlots::new(
                    lists[TRANSFERS].iter().map(slot).collect(),
                    lists[CHANGES].iter().map(slot).collect(),
                    lists[LOWERING].first().map_or(DelayedSlot::Empty, slot),
                )
                .expect("the model keeps the rules of an account's slots"),
            ));
        }
        for (request_hash, waiting) in &model.waiting {
            let action = match &waiting.effect {
                Effect::Transfers(list) => Action::Transfers(transfers(list)),
                Effect::Change(change) => Action::ChangeDefinition(change.clone()),
                Effect::Lowering(level) => {
                    Action::Alert(AlertLevel::from_number(*level).expect("a level of the table"))
                }
            };
            let delayed_action = DelayedAction::new(
                waiting.account,
                waiting.co_signed,
                Amount(waiting.price),
                Amount(waiting.priority),
                action,
            )
            .expect("the model never co-signs an alert");
            rows.push(StateRow::DelayedAction(*request_hash, Some(delayed_action)));
        }
        rows.retain(|row| !row.is_absent());
        rows.sort_by_key(StateRow::key);
        rows
    }

    /// The coins of the run: every balance, and every amount that waits in a delayed transfer.
    fn supply(world: &World, addresses: &[Address], requests: &[TxHash]) -> u128 {
        let balances: u128 = addresses
            .iter()
            .map(|address| world.balance(*address))
            .sum();
        let waiting: u128 = requests
            .iter()
            .filter_map(|request_hash| world.delayed_action(*request_hash))
            .map(|delayed_action| match delayed_action.action() {
                Action::Transfers(transfers) => transfers
                    .as_slice()
                    .iter()
                    .map(|transfer| *transfer.amount)
                    .sum::<u128>(),
                Action::ChangeDefinition(_) | Action::Alert(_) => 0,
            })
            .sum();
        balances + waiting
    }

    /// The name of a failure's rule, for counting what a run reached.
    const fn failure_name(failure: &TxFailure) -> &'static str {
        match failure {
            TxFailure::WrongNetwork { .. } => "WrongNetwork",
            TxFailure::Body(_) => "Body",
            TxFailure::NoDelayedAction => "NoDelayedAction",
            TxFailure::Nonce { .. } => "Nonce",
            TxFailure::DelayNotAllowed(_) => "DelayNotAllowed",
            TxFailure::NoDefinition => "NoDefinition",
            TxFailure::NotAKey { .. } => "NotAKey",
            TxFailure::SignerTwice { .. } => "SignerTwice",
            TxFailure::ThresholdNotMet { .. } => "ThresholdNotMet",
            TxFailure::UnexpectedCustodianSigners => "UnexpectedCustodianSigners",
            TxFailure::NoGuardian => "NoGuardian",
            TxFailure::CustodianHasNoDefinition => "CustodianHasNoDefinition",
            TxFailure::ChangeInvalid(_) => "ChangeInvalid",
            TxFailure::ChangesNothing => "ChangesNothing",
            TxFailure::CustodianIsSelf => "CustodianIsSelf",
            TxFailure::AlertAtCurrentLevel { .. } => "AlertAtCurrentLevel",
            TxFailure::Slot(_) => "Slot",
            TxFailure::WaitsAtTimeZero => "WaitsAtTimeZero",
            TxFailure::RequestTooLate => "RequestTooLate",
            TxFailure::CancelFormMismatch { .. } => "CancelFormMismatch",
            TxFailure::NoSlotOfAction => "NoSlotOfAction",
            TxFailure::NoActionOfSlot => "NoActionOfSlot",
            TxFailure::DelayedAmountsOverflow => "DelayedAmountsOverflow",
            TxFailure::DelayedChangeInvalid(_) => "DelayedChangeInvalid",
            TxFailure::ReleasePointOverflow => "ReleasePointOverflow",
            TxFailure::NotDue { .. } => "NotDue",
            TxFailure::PriceBelowBase => "PriceBelowBase",
            TxFailure::GasAboveMax { .. } => "GasAboveMax",
            TxFailure::Balance => "Balance",
            TxFailure::Overflow => "Overflow",
        }
    }

    /// What a run reached: the valid transactions by what they did, and the invalid ones by
    /// the rule they broke.
    #[derive(Debug, Default)]
    struct Coverage {
        outcomes: BTreeMap<&'static str, usize>,
        refused: BTreeMap<&'static str, usize>,
    }

    impl Coverage {
        fn add(&mut self, other: Self) {
            for (name, count) in other.outcomes {
                *self.outcomes.entry(name).or_default() += count;
            }
            for (name, count) in other.refused {
                *self.refused.entry(name).or_default() += count;
            }
        }
    }

    /// What `tx` did, judged from the model before and after it, which found it valid.
    fn outcome(before: &Model, after: &Model, tx: &Tx) -> &'static str {
        let kind_of = |waiting: &model::Waiting| match waiting.effect {
            Effect::Transfers(_) => "transfer",
            Effect::Change(_) => "change",
            Effect::Lowering(_) => "lowering",
        };
        match &tx.body {
            TransactionBody::Action(body) => {
                let waits = after.waiting.contains_key(&tx.tx_hash());
                match (&body.action, waits) {
                    (Action::Transfers(_), false) => "transfer paid at once",
                    (Action::Transfers(_), true) => "transfer waits",
                    (Action::ChangeDefinition(_), false)
                        if before
                            .waiting
                            .values()
                            .any(|waiting| waiting.account == body.sender) =>
                    {
                        "change at once drops actions"
                    }
                    (Action::ChangeDefinition(_), false) => "change at once",
                    (Action::ChangeDefinition(_), true) => "change waits",
                    (Action::Alert(_), false) => "raise",
                    (Action::Alert(_), true) => "lowering waits",
                }
            }
            TransactionBody::Cancel(body) => match before.waiting.get(&body.pending).map(kind_of) {
                Some("transfer") => "cancel of a transfer",
                Some("change") => "cancel of a change",
                _ => "cancel of a lowering",
            },
            TransactionBody::Execute(body) => {
                match before.waiting.get(&body.pending).map(kind_of) {
                    Some("transfer") => "release of a transfer",
                    Some("change") => "release of a change",
                    _ => "release of a lowering",
                }
            }
        }
    }

    /// One run: the blocks of `inputs` applied by the executor and by the model, which must
    /// agree at every step. Returns what the run reached.
    #[expect(clippy::too_many_lines)]
    fn run(inputs: &RunInputs) -> Result<Coverage, TestCaseError> {
        let (watchtower_level, declared, blocks) = inputs;
        let cast = cast();
        let mut world = World::new();
        let mut model = Model {
            gas_max: KIND_GAS_MAX,
            ..Model::default()
        };
        let mut coverage = Coverage::default();
        // Every account is funded. Some have sent their first action already, and the others
        // declare themselves in the run.
        for (account, is_declared) in cast.accounts.iter().zip(declared) {
            let level = if account.address == cast.watchtower {
                *watchtower_level
            } else {
                AlertLevel::None
            };
            let nonce = u64::from(*is_declared);
            world.seed(vec![StateRow::Account(
                account.address,
                AccountRecord {
                    alert_level: level,
                    ..record(FUNDS, nonce)
                },
            )]);
            model
                .accounts
                .insert(account.address, (FUNDS, nonce, level.number()));
            if *is_declared {
                world.seed(vec![StateRow::AccountConfig(
                    account.address,
                    Some(AccountConfig::new(account.definition().clone())),
                )]);
                model
                    .definitions
                    .insert(account.address, account.definition().clone());
            }
        }
        let mut addresses = cast.recipients.clone();
        addresses.push(PRODUCER);
        let mut requests: Vec<TxHash> = Vec::new();
        let mut now = START;
        let mut expected_supply = supply(&world, &addresses, &requests);
        let mut nonces: Vec<u64> = addresses
            .iter()
            .map(|address| world.nonce(*address))
            .collect();

        for block in blocks {
            now += block.seconds_after;
            let base_price = u128::from(block.base_price);
            // The block is the transactions the model finds valid, each at its point. One it
            // finds invalid is kept aside, with the number of valid ones before it.
            let mut after = model.clone();
            let mut valid: Vec<Tx> = Vec::new();
            let mut gas: Vec<u64> = Vec::new();
            let mut to_producer = 0u128;
            let mut refused: Vec<(usize, Tx)> = Vec::new();
            for spec in &block.txs {
                let tx = build(&cast, &after, &requests, spec);
                // Admission against the tip, before the block: the executor and the model
                // agree on the verdict, the gas, held to the most the transaction can pay, and
                // whether it waits.
                prop_assert_eq!(
                    world
                        .outcome_at_tip(now, &tx)
                        .ok()
                        .map(|outcome| (outcome.gas, outcome.waits)),
                    model.check_at_most(now, &tx),
                    "admission of {:?}",
                    tx
                );
                let before = after.clone();
                match after.apply(now, base_price, &tx) {
                    Some((tx_gas, tx_to_producer)) => {
                        *coverage
                            .outcomes
                            .entry(outcome(&before, &after, &tx))
                            .or_default() += 1;
                        // Counted apart as well: its definition is written by an action that
                        // waits under it.
                        if let TransactionBody::Action(body) = &tx.body
                            && body.nonce == Nonce(0)
                            && after.waiting.contains_key(&tx.tx_hash())
                        {
                            *coverage.outcomes.entry("first action waits").or_default() += 1;
                        }
                        if after.waiting.contains_key(&tx.tx_hash()) {
                            requests.push(tx.tx_hash());
                        }
                        gas.push(tx_gas);
                        to_producer += tx_to_producer;
                        valid.push(tx);
                    }
                    None => refused.push((valid.len(), tx)),
                }
            }

            // What the model refuses, the executor refuses at the same point of the block, and
            // the block writes nothing. Every row of the storage is compared, so that a write
            // to a row the run does not look at shows too.
            let rows_before = world.storage.state_rows();
            for (num_before, tx) in &refused {
                let mut txs = valid[..*num_before].to_vec();
                txs.push(tx.clone());
                let result = world.apply_at_price(now, block.base_price, &txs);
                match &result {
                    Err(StateFailure::Tx { index, failure }) if index == num_before => {
                        *coverage.refused.entry(failure_name(failure)).or_default() += 1;
                    }
                    _ => prop_assert!(
                        false,
                        "the model refuses {:?} after {} transactions, and the executor says {:?}",
                        tx,
                        num_before,
                        result
                    ),
                }
                prop_assert_eq!(&world.storage.state_rows(), &rows_before);
            }

            // What the model accepts, the executor applies, with the same gas and the same
            // state after.
            let applied = world.apply_at_price(now, block.base_price, &valid);
            prop_assert!(
                applied.is_ok(),
                "the model accepts {:?}: {:?}",
                valid,
                applied
            );
            let applied = applied.expect("checked just above");
            prop_assert_eq!(&applied.gas, &gas);
            after.pay_producer(REWARD + to_producer);
            let rows_after = world.storage.state_rows();
            prop_assert_eq!(&rows_after, &model_state_rows(&after));

            // Undone, every state table is as it was, and applied again it is as the model has
            // it.
            world.revert(&applied);
            prop_assert_eq!(&world.storage.state_rows(), &rows_before);
            let again = world.apply_at_price(now, block.base_price, &valid);
            prop_assert_eq!(again.as_ref().map(|applied| &applied.gas), Ok(&gas));
            prop_assert_eq!(&world.storage.state_rows(), &rows_after);
            model = after;

            // The supply changes by the reward less the burned base fees.
            let burned = applied.gas_sum() * base_price;
            expected_supply = expected_supply + REWARD - burned;
            prop_assert_eq!(supply(&world, &addresses, &requests), expected_supply);
            // No nonce goes down.
            for (address, nonce) in addresses.iter().zip(&mut nonces) {
                prop_assert!(world.nonce(*address) >= *nonce);
                *nonce = world.nonce(*address);
            }
            // Every delayed action has exactly one slot, in the row of its account, and every
            // waiting slot names a delayed action of the account of its row.
            let mut in_slots: BTreeSet<TxHash> = BTreeSet::new();
            for address in &addresses {
                let slots = world.slots(*address);
                for (request_hash, slot) in slots.waiting() {
                    let delayed_action = world.delayed_action(request_hash);
                    prop_assert_eq!(
                        delayed_action
                            .as_ref()
                            .map(|delayed_action| (delayed_action.account(), delayed_action.tag())),
                        Some((*address, slot.tag))
                    );
                    prop_assert!(in_slots.insert(request_hash));
                }
                prop_assert!(
                    slots.list(ActionTag::Transfers).len()
                        <= world.params.delay_params.max_pending_transfers()
                );
            }
            let waiting: BTreeSet<TxHash> = requests
                .iter()
                .filter(|request_hash| world.delayed_action(**request_hash).is_some())
                .copied()
                .collect();
            prop_assert_eq!(in_slots, waiting);
        }
        Ok(coverage)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn the_executor_and_the_model_agree_on_generated_blocks(inputs in any_run_inputs()) {
            run(&inputs)?;
        }
    }

    /// The generated runs reach every outcome and every rule a run of the cast can reach, on
    /// a fixed seed: so that a change to the generator cannot leave the property above
    /// checking only refusals, or only some kinds of transaction.
    #[test]
    fn the_generated_runs_reach_every_outcome_and_rule() {
        let mut runner = TestRunner::deterministic();
        let strategy = any_run_inputs();
        let mut coverage = Coverage::default();
        for _ in 0..128 {
            let inputs = strategy
                .new_tree(&mut runner)
                .expect("the strategies never reject")
                .current();
            coverage.add(run(&inputs).expect("the executor and the model agree"));
        }
        for (outcome, at_least) in OUTCOMES_AT_LEAST {
            let count = coverage.outcomes.get(outcome).copied().unwrap_or(0);
            assert!(
                count >= at_least,
                "{outcome}: {count}, under {at_least}, in {coverage:?}"
            );
        }
        // The rules the cast can break. The rest need what the cast does not have: another
        // network, an account past nonce 0 with no definition, a key twice, a request at time
        // zero or near the last time, a state that breaks its own rules, a gas above
        // `gas_max`.
        for rule in [
            "Body",
            "NoDelayedAction",
            "Nonce",
            "DelayNotAllowed",
            "NotAKey",
            "ThresholdNotMet",
            "UnexpectedCustodianSigners",
            "NoGuardian",
            "CustodianHasNoDefinition",
            "ChangeInvalid",
            "ChangesNothing",
            "CustodianIsSelf",
            "AlertAtCurrentLevel",
            "Slot",
            "CancelFormMismatch",
            "NotDue",
            "PriceBelowBase",
            "Balance",
            "Overflow",
        ] {
            assert!(
                coverage.refused.get(rule).copied().unwrap_or(0) >= 1,
                "{rule} is never broken: {coverage:?}"
            );
        }
    }

    /// The outcomes the fixed seed must reach, and how often at least: about two fifths of
    /// what it reaches today or more, so that a change to the generator that loses most of an
    /// outcome fails the test above.
    const OUTCOMES_AT_LEAST: [(&str, usize); 14] = [
        ("transfer paid at once", 130),
        ("transfer waits", 197),
        ("first action waits", 37),
        ("change at once", 30),
        ("change at once drops actions", 4),
        ("change waits", 30),
        ("raise", 56),
        ("lowering waits", 35),
        ("cancel of a transfer", 41),
        ("cancel of a change", 8),
        ("cancel of a lowering", 14),
        ("release of a transfer", 38),
        ("release of a change", 8),
        ("release of a lowering", 6),
    ];
}
