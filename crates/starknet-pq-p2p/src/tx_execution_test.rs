use ledger_core::{
    AccountDeclaration, AlertDelays, DelayedSlot, DelayedSlots, Digest, KIND_GAS_MAX, Salt,
    TransactionVersion,
};

use super::*;
use crate::block::BlockHeader;
use crate::block::test_support::header;
use crate::executor::{Executor, SignedBody, StateFailure};
use crate::hash::{Address, BlockHash, TxHash};
use crate::rules::test_support::rules;
use crate::storage::{AccountRecord, AlertLevel, MemoryStorage, StateRow, Storage, WriteOp};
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
        delay_params: DelayParams::new(2, 60, alert_delays).expect("within the bounds"),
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

/// The account whose one key hashes to `key_hash(seed)`, with `delay_seconds`, the AI
/// guardians and the custody guardian given.
fn account(
    seed: u8,
    delay_seconds: u64,
    mut ai_guardians: Vec<Address>,
    custody_guardian: Option<Address>,
) -> TestAccount {
    ai_guardians.sort();
    let definition = AccountDefinition::new(
        vec![key_hash(seed)],
        1,
        delay_seconds,
        ai_guardians,
        custody_guardian,
    )
    .expect("one key of one, a delay within the longest, sorted guardians");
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

/// An account with no delay and no guardians.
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
        version: TransactionVersion::V0,
        network: NETWORK,
        sender: sender.address,
        nonce: Nonce(nonce),
        price: Amount(PRICE),
        priority: Amount(PRIORITY),
        signed_with_custodian: false,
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
        signed_with_custodian: true,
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
            version: TransactionVersion::V0,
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
            version: TransactionVersion::V0,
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
            StateRow::AccountConfig(account.address, Some(account.definition().clone())),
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
        self.storage.account_config(address)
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
    fn check(&self, now: u64, tx: &Tx) -> Result<u64, TxFailure> {
        self.executor
            .check_kind_at_tip(&self.storage, &self.params, now, tx.signed())
    }
}

fn record(balance: u128, nonce: u64) -> AccountRecord {
    AccountRecord {
        balance: Amount(balance),
        nonce: Nonce(nonce),
        alert_level: AlertLevel::None,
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
    // One signature, a body of 136 bytes and the declaration's 82, the sender's balance
    // change, the declared definition's 50 bytes, one credit and one new record.
    let gas = 50_000 + 218 * 16 + 500 + 50 * 64 + 500 + 20_000;
    assert_eq!(applied.gas, vec![gas]);
    assert_eq!(gas, 77_688);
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
    // One signature, a body of 136 bytes and the declaration's 82, the sender's balance
    // change, the declared definition's 50 bytes, and the delayed row: the declared delay holds
    // it, under the definition the same action writes.
    let gas = 50_000 + 218 * 16 + 500 + 50 * 64 + 20_000;
    assert_eq!(gas, 77_188);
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
            release_point: Some(START + 100)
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
        signed_with_custodian: true,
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
    // A declared delay under the network's shortest, which is a minute here.
    for (delay_seconds, allowed) in [(1, false), (59, false), (60, true), (0, true)] {
        let seed = 10 + u8::try_from(delay_seconds).expect("small");
        let newcomer = account(seed, delay_seconds, vec![], None);
        world.fund(newcomer.address);
        let first = first_transfer(&newcomer, &[(fresh(0x51), 1)]);
        if allowed {
            world.apply(START, &[first]).unwrap();
        } else {
            assert_eq!(
                world.failure(START, &first),
                TxFailure::DelayNotAllowed { delay_seconds }
            );
            assert_eq!(world.definition(newcomer.address), None);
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
    let definition =
        AccountDefinition::new(vec![key_hash(1), key_hash(2)], threshold, 0, vec![], None)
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

    // The custody guardian set no definition yet: nothing says which keys sign for it.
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
        TxFailure::NoCustodyGuardian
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

/// A custody guardian of three keys, two of which must sign for it.
fn two_of_three_custodian() -> TestAccount {
    let definition = AccountDefinition::new(
        vec![key_hash(21), key_hash(22), key_hash(23)],
        2,
        0,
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
    let guardian = plain(8);
    let custodian = two_of_three_custodian();
    // An account of one key of one, whose custodian asks for two of its three keys.
    let custodial = account(1, 100, vec![guardian.address], Some(custodian.address));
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
    world.set_alert_level(guardian.address, AlertLevel::Low);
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
    let guardian = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![guardian.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.fund(custodian.address);
    // Under an alert, so that a co-signed transfer waits and can be canceled.
    world.set_alert_level(guardian.address, AlertLevel::Low);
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
            50_000 + 218 * 16 + 500 + 50 * 64 + 500 + 20_000,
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
    let guardian = plain(8);
    // No delay and no guardian; a delay; no delay, and a guardian.
    let plain_account = plain(1);
    let delayed = account(2, 100, vec![], None);
    let guarded = account(3, 0, vec![guardian.address], None);

    let run = |sender: &TestAccount, guardian_level: AlertLevel| {
        let mut world = World::new();
        world.declare(sender);
        world.set_alert_level(guardian.address, guardian_level);
        let tx = transfer(sender, 1, &[(recipient, 700)]);
        let applied = world.apply(START, core::slice::from_ref(&tx)).unwrap();
        (world, tx.tx_hash(), applied)
    };

    // It executes: the recipient is paid in this block.
    for (sender, guardian_level) in [
        (&plain_account, AlertLevel::None),
        // An alert of an account that is not this account's guardian changes nothing.
        (&plain_account, AlertLevel::High),
        (&guarded, AlertLevel::None),
    ] {
        let (world, request_hash, applied) = run(sender, guardian_level);
        let gas = TRANSFER_BASE_GAS + 500 + 20_000;
        assert_eq!(applied.gas, vec![gas]);
        assert_eq!(world.balance(recipient), 700);
        assert_eq!(world.balance(sender.address), FUNDS - 700 - fee(gas));
        assert_eq!(world.delayed_action(request_hash), None);
        assert_eq!(world.slots(sender.address), DelayedSlots::default());
    }

    // It waits: the amount leaves the balance and sits in the delayed action.
    for (sender, guardian_level) in [
        (&delayed, AlertLevel::None),
        (&guarded, AlertLevel::Low),
        (&guarded, AlertLevel::High),
    ] {
        let (world, request_hash, applied) = run(sender, guardian_level);
        let gas = TRANSFER_BASE_GAS + 20_000;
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
    let guardian = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![guardian.address], Some(custodian.address));
    for (guardian_level, waits) in [(AlertLevel::None, false), (AlertLevel::Low, true)] {
        let mut world = World::new();
        world.declare(&custodial);
        world.declare(&custodian);
        world.set_alert_level(guardian.address, guardian_level);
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
                    release_point: Some(START + 24 * HOUR)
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
    let guardian = plain(8);
    let custodian = plain(7);
    // A delay of 48 hours, longer than level 1's 24.
    let custodial = account(
        1,
        48 * HOUR,
        vec![guardian.address],
        Some(custodian.address),
    );
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    world.set_alert_level(guardian.address, AlertLevel::Low);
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
            release_point: Some(START + 100)
        }
    );
    assert_eq!(
        world.check(START + 99, &release(request_hash)),
        Err(TxFailure::NotDue {
            release_point: Some(START + 100)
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
/// of 48 hours, an AI guardian and a custody guardian, which requests a transfer at hour 0.
/// The guardian's level, which no alert of this change can set yet, is set between blocks.
struct AlertCase {
    world: World,
    guardian: TestAccount,
    request: TxHash,
    recipient: Address,
}

impl AlertCase {
    /// The case where the guardian is at `level_at_request` when the transfer is requested,
    /// co-signed or not.
    fn new(level_at_request: AlertLevel, co_signed: bool) -> Self {
        let recipient = fresh(0x51);
        let guardian = plain(8);
        let custodian = plain(7);
        let delayed = account(
            1,
            48 * HOUR,
            vec![guardian.address],
            Some(custodian.address),
        );
        let mut world = World::new();
        world.declare(&delayed);
        world.declare(&custodian);
        world.set_alert_level(guardian.address, level_at_request);
        let request = if co_signed {
            co_signed_transfer(&delayed, &custodian, 1, &[(recipient, 700)])
        } else {
            transfer(&delayed, 1, &[(recipient, 700)])
        };
        world.apply(START, core::slice::from_ref(&request)).unwrap();
        Self {
            world,
            guardian,
            request: request.tx_hash(),
            recipient,
        }
    }

    /// Sets the guardian's level from the next block on.
    fn set_level(&mut self, level: AlertLevel) -> &mut Self {
        self.world.set_alert_level(self.guardian.address, level);
        self
    }

    /// The release at `hour` is not due, and says its release point is `point_hour`.
    fn not_due_at(&mut self, hour: u64, point_hour: u64) -> &mut Self {
        assert_eq!(
            self.world
                .failure(START + hour * HOUR, &release(self.request)),
            TxFailure::NotDue {
                release_point: Some(START + point_hour * HOUR)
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
                release_point: Some(point)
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

#[test]
fn a_release_point_that_overflows_never_comes() {
    let recipient = fresh(0x51);
    let delayed = account(1, 100, vec![], None);
    let mut world = World::new();
    world.declare(&delayed);
    let request = transfer(&delayed, 1, &[(recipient, 700)]);
    world
        .apply(u64::MAX - 50, core::slice::from_ref(&request))
        .unwrap();
    assert_eq!(
        world.failure(u64::MAX, &release(request.tx_hash())),
        TxFailure::NotDue {
            release_point: None
        }
    );
    // It can still be canceled.
    world
        .apply(u64::MAX, &[cancel(&delayed, request.tx_hash())])
        .unwrap();
    assert_eq!(world.delayed_action(request.tx_hash()), None);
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
    let guardian = plain(8);
    let delayed = account(1, 100, vec![guardian.address], None);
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
    world.set_alert_level(guardian.address, AlertLevel::High);
    assert_eq!(
        world.check(START + 50, &cancel(&delayed, request.tx_hash())),
        Ok(CANCEL_GAS)
    );
    // Nor does the release point having passed. With the alert gone the point is START + 100,
    // and the release is due: it fails only because nothing was kept for its fee.
    world.set_alert_level(guardian.address, AlertLevel::None);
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
    let guardian = plain(8);
    let custodian = plain(7);
    let custodial = account(1, 100, vec![guardian.address], Some(custodian.address));
    let mut world = World::new();
    world.declare(&custodial);
    world.declare(&custodian);
    // Under an alert, so that a co-signed request waits too.
    world.set_alert_level(guardian.address, AlertLevel::Low);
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
                release_point: Some(START + 100)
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

    // A definition change that waits, whose rules are not built yet.
    let change = DelayedAction::new(
        delayed.address,
        false,
        Amount(PRICE),
        Amount(PRIORITY),
        Action::ChangeDefinition(ledger_core::DefinitionChange {
            delay_seconds: Some(200),
            ..ledger_core::DefinitionChange::default()
        }),
    )
    .expect("a definition change");
    let mut world = World::new();
    world.declare(&delayed);
    world.seed(vec![
        StateRow::DelayedAction(request_hash, Some(change)),
        StateRow::DelayedByAccount(
            delayed.address,
            DelayedSlots::new(Vec::new(), vec![slot], DelayedSlot::Empty).expect("one slot"),
        ),
    ]);
    for end in &ends {
        assert_eq!(world.failure(START + 200, end), TxFailure::KindNotBuilt);
    }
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

#[test]
fn the_kinds_that_are_not_built_are_refused() {
    let alice = plain(1);
    let mut world = World::new();
    world.declare(&alice);
    for not_built in [
        Action::Alert(AlertLevel::Low),
        Action::ChangeDefinition(ledger_core::DefinitionChange::default()),
    ] {
        let body = ActionBody {
            action: not_built,
            ..transfer_body(&alice, 1, &[])
        };
        assert_eq!(
            world.failure(START, &action(&alice, body)),
            TxFailure::KindNotBuilt
        );
    }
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
    let applied = world
        .apply(
            START,
            &[
                transfer(&alice, 1, &[(fresh(0x51), 5)]),
                transfer(&alice, 2, &[(fresh(0x51), 5)]),
            ],
        )
        .unwrap();
    // The second transfer finds the record the first created, and pays for no new one.
    assert_eq!(
        applied.gas,
        vec![TRANSFER_BASE_GAS + 500 + 20_000, TRANSFER_BASE_GAS + 500]
    );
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
    /// The transfer slots of an account under [`params`].
    const MAX_SLOTS: usize = 2;
    /// The shortest delay under [`params`].
    const MIN_DELAY: u64 = 60;
    /// The gas costs, as the gas table has them.
    const SIGNATURE: u64 = 50_000;
    const BODY_BYTE: u64 = 16;
    const BALANCE_CHANGE: u64 = 500;
    const NEW_RECORD: u64 = 20_000;
    const DELAYED_ROW: u64 = 20_000;
    const DEFINITION_BYTE: u64 = 64;

    /// A transfer that waits.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Waiting {
        pub account: Address,
        pub co_signed: bool,
        pub price: u128,
        pub priority: u128,
        pub transfers: Vec<(Address, u128)>,
    }

    /// One transfer slot of an account.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Slot {
        Empty,
        /// Taken at this time by this request.
        Waiting(u64, TxHash),
        /// Its request, of this time, was canceled.
        Canceled(u64),
    }

    /// The whole state, as plain maps. An address that is in no map has nothing.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Model {
        /// Balance, nonce and alert level number.
        pub accounts: BTreeMap<Address, (u128, u64, u8)>,
        pub definitions: BTreeMap<Address, AccountDefinition>,
        pub waiting: BTreeMap<TxHash, Waiting>,
        pub slots: BTreeMap<Address, Vec<Slot>>,
        /// The most gas one transaction may have.
        pub gas_max: u64,
    }

    impl Model {
        pub fn account(&self, address: Address) -> (u128, u64, u8) {
            self.accounts.get(&address).copied().unwrap_or((0, 0, 0))
        }

        fn has_record(&self, address: Address) -> bool {
            self.account(address) != (0, 0, 0)
        }

        /// The delay of the highest alert level among the AI guardians of `definition`.
        fn alert_delay(&self, definition: &AccountDefinition) -> u128 {
            definition
                .ai_guardians()
                .iter()
                .map(|guardian| ALERT_DELAYS[usize::from(self.account(*guardian).2)])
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
            let custodian = self.definitions.get(&definition.custody_guardian()?)?;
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
                self.accounts
                    .insert(*recipient, (balance.checked_add(*amount)?, nonce, level));
            }
            Some(())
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
        /// would be stamped `now`: what admission asks. `None` when it is invalid. Nothing
        /// changes.
        pub fn check_at_most(&self, now: u64, tx: &Tx) -> Option<u64> {
            self.clone().try_apply(now, None, tx).map(|(gas, _)| gas)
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

        fn act(
            &mut self,
            now: u64,
            base_price: Option<u128>,
            body: &ActionBody,
            tx: &Tx,
        ) -> Option<(u64, u128)> {
            let Action::Transfers(list) = &body.action else {
                return None;
            };
            if body.network != NETWORK || (body.nonce.0 == 0) != body.declaration.is_some() {
                return None;
            }
            let transfers: Vec<(Address, u128)> = list
                .as_slice()
                .iter()
                .map(|transfer| (transfer.recipient, *transfer.amount))
                .collect();
            if transfers.iter().any(|(_, amount)| *amount == 0) {
                return None;
            }
            let (balance, nonce, level) = self.account(body.sender);
            if body.nonce.0 != nonce {
                return None;
            }
            let mut num_declared_bytes = 0;
            if let Some(declaration) = &body.declaration {
                let delay = declaration.definition.delay_seconds();
                if declaration.address() != body.sender || (delay != 0 && delay < MIN_DELAY) {
                    return None;
                }
                num_declared_bytes = declaration.definition.encode().len() as u64;
                self.definitions
                    .insert(body.sender, declaration.definition.clone());
            }
            let definition = self.definitions.get(&body.sender)?.clone();
            let num_signatures =
                self.num_signatures(&definition, body.signed_with_custodian, tx)?;
            let alert_delay = self.alert_delay(&definition);
            let account_delay = u128::from(definition.delay_seconds());
            let own_delay = if body.signed_with_custodian {
                0
            } else {
                account_delay
            };
            let total = transfers
                .iter()
                .try_fold(0u128, |sum, (_, amount)| sum.checked_add(*amount))?;
            let every_transaction = num_signatures * SIGNATURE
                + body.encode().len() as u64 * BODY_BYTE
                + BALANCE_CHANGE
                + num_declared_bytes * DEFINITION_BYTE;
            let next_nonce = nonce.checked_add(1)?;
            let (price, priority) = (*body.price, *body.priority);

            if own_delay.max(alert_delay) == 0 {
                let gas = every_transaction
                    + transfers.len() as u64 * BALANCE_CHANGE
                    + self.num_new_records(&transfers) * NEW_RECORD;
                let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
                let left = balance.checked_sub(total.checked_add(fee)?)?;
                self.accounts.insert(body.sender, (left, next_nonce, level));
                self.pay(&transfers)?;
                return Some((gas, to_producer));
            }

            // It waits, in the leftmost slot that is empty or whose canceled request is old
            // enough: as old as the wait of a request of the account's keys alone.
            if now == 0 {
                return None;
            }
            let request_hash = body.action_hash();
            let canceled_wait = account_delay.max(alert_delay);
            let slots = self.slots.entry(body.sender).or_default();
            let free = slots.iter().take(MAX_SLOTS).position(|slot| match slot {
                Slot::Empty => true,
                Slot::Canceled(at) => u128::from(now) >= u128::from(*at) + canceled_wait,
                Slot::Waiting(..) => false,
            });
            let taken = Slot::Waiting(now, request_hash);
            match free {
                Some(position) => slots[position] = taken,
                None if slots.len() < MAX_SLOTS => slots.push(taken),
                None => return None,
            }
            let gas = every_transaction + DELAYED_ROW;
            let (fee, to_producer) = self.fee(gas, price, priority, base_price)?;
            let left = balance.checked_sub(total.checked_add(fee)?)?;
            self.accounts.insert(body.sender, (left, next_nonce, level));
            self.waiting.insert(
                request_hash,
                Waiting {
                    account: body.sender,
                    co_signed: body.signed_with_custodian,
                    price,
                    priority,
                    transfers,
                },
            );
            Some((gas, to_producer))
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
            let gas = num_signatures * SIGNATURE + 74 * BODY_BYTE + BALANCE_CHANGE;
            let (fee, to_producer) = self.fee(gas, *body.price, *body.priority, base_price)?;
            let returned: u128 = waiting.transfers.iter().map(|(_, amount)| *amount).sum();
            let (balance, nonce, level) = self.account(waiting.account);
            let left = balance.checked_add(returned)?.checked_sub(fee)?;
            self.accounts.insert(waiting.account, (left, nonce, level));
            let slot = self
                .slots
                .get_mut(&waiting.account)?
                .iter_mut()
                .find(|slot| matches!(slot, Slot::Waiting(_, hash) if *hash == body.pending))?;
            let Slot::Waiting(requested_at, _) = *slot else {
                return None;
            };
            *slot = Slot::Canceled(requested_at);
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
            let own_delay = if waiting.co_signed {
                0
            } else {
                u128::from(definition.delay_seconds())
            };
            let wait = own_delay.max(self.alert_delay(&definition));
            let position = self
                .slots
                .get(&waiting.account)?
                .iter()
                .position(|slot| matches!(slot, Slot::Waiting(_, hash) if *hash == pending))?;
            let Slot::Waiting(requested_at, _) = self.slots[&waiting.account][position] else {
                return None;
            };
            if u128::from(now) < u128::from(requested_at) + wait {
                return None;
            }
            let gas = 41 * BODY_BYTE
                + BALANCE_CHANGE
                + waiting.transfers.len() as u64 * BALANCE_CHANGE
                + self.num_new_records(&waiting.transfers) * NEW_RECORD;
            let (fee, to_producer) = self.fee(gas, waiting.price, waiting.priority, base_price)?;
            let (balance, nonce, level) = self.account(waiting.account);
            self.accounts
                .insert(waiting.account, (balance.checked_sub(fee)?, nonce, level));
            self.pay(&waiting.transfers)?;
            let slots = self.slots.get_mut(&waiting.account)?;
            slots[position] = Slot::Empty;
            while slots.last() == Some(&Slot::Empty) {
                slots.pop();
            }
            self.waiting.remove(&pending);
            Some((gas, to_producer))
        }

        /// What the block's producer gets after its transactions.
        pub fn pay_producer(&mut self, income: u128) {
            let (balance, nonce, level) = self.account(PRODUCER);
            self.accounts
                .insert(PRODUCER, (balance + income, nonce, level));
        }
    }
}

mod generated {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;
    use proptest::sample::Index;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{TestCaseError, TestRunner};

    use super::model::{Model, Slot};
    use super::*;

    /// The accounts of a generated run: one of each shape the rules built so far tell apart.
    struct Cast {
        accounts: Vec<TestAccount>,
        guardian: Address,
        custodian: TestAccount,
        /// Where transfers go: the accounts, and three addresses with no record.
        recipients: Vec<Address>,
    }

    fn cast() -> Cast {
        let guardian = plain(20);
        let custodian = plain(21);
        let accounts = vec![
            // No delay, no guardian.
            plain(1),
            // A delay.
            account(2, 100, vec![], None),
            // No delay, and an AI guardian.
            account(3, 0, vec![guardian.address], None),
            // A delay, an AI guardian and a custody guardian.
            account(4, 100, vec![guardian.address], Some(custodian.address)),
            // No delay, and a custody guardian.
            account(5, 0, vec![], Some(custodian.address)),
            guardian.clone(),
            custodian.clone(),
        ];
        let mut recipients: Vec<Address> = accounts.iter().map(|account| account.address).collect();
        recipients.extend([fresh(0x51), fresh(0x52), fresh(0x53)]);
        Cast {
            accounts,
            guardian: guardian.address,
            custodian,
            recipients,
        }
    }

    /// The senders a transfer is drawn from, each as often as it appears: the accounts with a
    /// delay or a guardian more often, so that their slots fill.
    const SENDERS: [usize; 10] = [0, 1, 1, 2, 2, 3, 3, 3, 4, 5];

    /// Who is said to have signed, where the body says who should.
    #[derive(Clone, Copy, Debug)]
    enum Signing {
        /// The keys the body calls for.
        AsTheBodySays,
        /// A key that is nobody's in the owner's place.
        Stranger,
        /// The custodian's signers where the body names none, or none where it names them.
        CustodianMismatch,
    }

    /// Which request a cancel or a release names.
    #[derive(Clone, Copy, Debug)]
    enum Target {
        /// One that waits at its point in the run.
        Waiting(Index),
        /// Any the run has seen wait, which may be gone.
        Seen(Index),
        /// One that never waited.
        Unknown,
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
            /// a sender with none is said to be so far more rarely.
            co_signed: bool,
            price: u128,
            priority: u128,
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
            16 => Just(Signing::AsTheBodySays),
            1 => Just(Signing::Stranger),
            1 => Just(Signing::CustodianMismatch),
        ]
    }

    fn any_target() -> impl Strategy<Value = Target> {
        prop_oneof![
            16 => any::<Index>().prop_map(Target::Waiting),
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
        let cancel = (any_target(), prop::bool::weighted(0.1), any_signing()).prop_map(
            |(target, other_form, signing)| TxSpec::Cancel {
                target,
                other_form,
                signing,
            },
        );
        let release = any_target().prop_map(|target| TxSpec::Release { target });
        prop_oneof![6 => transfer, 2 => cancel, 3 => release]
    }

    /// One block of a run: the guardian's alert level from it on, how long after the block
    /// before it, its base price, and its transactions.
    #[derive(Clone, Debug)]
    struct BlockSpec {
        /// The level the guardian is set to before the block, as an alert would set it: none
        /// is built yet. `None` leaves it as it is.
        guardian_level: Option<AlertLevel>,
        seconds_after: u64,
        base_price: u64,
        txs: Vec<TxSpec>,
    }

    fn any_block_spec() -> impl Strategy<Value = BlockSpec> {
        (
            prop_oneof![
                4 => Just(None),
                1 => prop::sample::select(AlertLevel::ALL.to_vec()).prop_map(Some),
            ],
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
                48 * HOUR,
                168 * HOUR,
            ]),
            1u64..4,
            prop::collection::vec(any_tx_spec(), 1..7),
        )
            .prop_map(
                |(guardian_level, seconds_after, base_price, txs)| BlockSpec {
                    guardian_level,
                    seconds_after,
                    base_price,
                    txs,
                },
            )
    }

    /// The inputs of one run: the guardian's level at the start, which accounts have sent
    /// their first action already, and the blocks.
    type RunInputs = (AlertLevel, Vec<bool>, Vec<BlockSpec>);

    fn any_run_inputs() -> impl Strategy<Value = RunInputs> {
        (
            prop::sample::select(AlertLevel::ALL.to_vec()),
            prop::collection::vec(prop::bool::weighted(0.7), 7),
            prop::collection::vec(any_block_spec(), 1..12),
        )
    }

    /// The transaction of `spec` at the point where the state is `model`, where `seen` are the
    /// hashes of every request the run has seen wait.
    fn build(cast: &Cast, model: &Model, seen: &[TxHash], spec: &TxSpec) -> Tx {
        let stranger = key_hash(0x99);
        let unknown = TxHash(Digest([7; 32]));
        let pick = |target: &Target| match target {
            Target::Waiting(index) => {
                let waiting: Vec<TxHash> = model.waiting.keys().copied().collect();
                if waiting.is_empty() {
                    unknown
                } else {
                    waiting[index.index(waiting.len())]
                }
            }
            Target::Seen(index) if !seen.is_empty() => seen[index.index(seen.len())],
            Target::Seen(_) | Target::Unknown => unknown,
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
                // A sender with no custody guardian is said to be signed with one only when
                // its signers are mismatched as well, which is rare.
                let has_custodian = sender.definition().custody_guardian().is_some();
                let co_signed =
                    *co_signed && (has_custodian || matches!(signing, Signing::CustodianMismatch));
                let body = ActionBody {
                    price: Amount(*price),
                    priority: Amount(*priority),
                    signed_with_custodian: co_signed,
                    declaration: (nonce == 0).then(|| sender.declaration.clone()),
                    ..transfer_body(sender, nonce, &list)
                };
                let tx = action(sender, body);
                let custodian_signs = match signing {
                    Signing::CustodianMismatch => !co_signed,
                    Signing::AsTheBodySays | Signing::Stranger => co_signed,
                };
                let tx = if custodian_signs {
                    tx.with_custodian_signers(&[cast.custodian.key_hash])
                } else {
                    tx
                };
                match signing {
                    Signing::Stranger => tx.with_owner_signers(&[stranger]),
                    Signing::AsTheBodySays | Signing::CustodianMismatch => tx,
                }
            }
            TxSpec::Cancel {
                target,
                other_form,
                signing,
            } => {
                let pending = pick(target);
                let waiting = model.waiting.get(&pending);
                // Signed by the account of the action it names, where it waits, in that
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
                match signing {
                    Signing::AsTheBodySays => tx,
                    Signing::Stranger => tx.with_owner_signers(&[stranger]),
                    Signing::CustodianMismatch if co_signed => tx.with_custodian_signers(&[]),
                    Signing::CustodianMismatch => {
                        tx.with_custodian_signers(&[cast.custodian.key_hash])
                    }
                }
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
                },
            ));
        }
        for (address, definition) in &model.definitions {
            rows.push(StateRow::AccountConfig(*address, Some(definition.clone())));
        }
        for (address, slots) in &model.slots {
            rows.push(StateRow::DelayedByAccount(
                *address,
                DelayedSlots::new(
                    slots.iter().map(slot).collect(),
                    Vec::new(),
                    DelayedSlot::Empty,
                )
                .expect("the model keeps the rules of an account's slots"),
            ));
        }
        for (request_hash, waiting) in &model.waiting {
            let delayed_action = DelayedAction::new(
                waiting.account,
                waiting.co_signed,
                Amount(waiting.price),
                Amount(waiting.priority),
                Action::Transfers(transfers(&waiting.transfers)),
            )
            .expect("a transfer");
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
            TxFailure::DelayNotAllowed { .. } => "DelayNotAllowed",
            TxFailure::NoDefinition => "NoDefinition",
            TxFailure::NotAKey { .. } => "NotAKey",
            TxFailure::SignerTwice { .. } => "SignerTwice",
            TxFailure::ThresholdNotMet { .. } => "ThresholdNotMet",
            TxFailure::UnexpectedCustodianSigners => "UnexpectedCustodianSigners",
            TxFailure::NoCustodyGuardian => "NoCustodyGuardian",
            TxFailure::CustodianHasNoDefinition => "CustodianHasNoDefinition",
            TxFailure::KindNotBuilt => "KindNotBuilt",
            TxFailure::Slot(_) => "Slot",
            TxFailure::WaitsAtTimeZero => "WaitsAtTimeZero",
            TxFailure::CancelFormMismatch { .. } => "CancelFormMismatch",
            TxFailure::NoSlotOfAction => "NoSlotOfAction",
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
        paid_at_once: usize,
        waited: usize,
        canceled: usize,
        released: usize,
        refused: BTreeMap<&'static str, usize>,
    }

    impl Coverage {
        fn add(&mut self, other: Self) {
            self.paid_at_once += other.paid_at_once;
            self.waited += other.waited;
            self.canceled += other.canceled;
            self.released += other.released;
            for (name, count) in other.refused {
                *self.refused.entry(name).or_default() += count;
            }
        }
    }

    /// One run: the blocks of `inputs` applied by the executor and by the model, which must
    /// agree at every step. Returns what the run reached.
    fn run(inputs: &RunInputs) -> Result<Coverage, TestCaseError> {
        let (guardian_level, declared, blocks) = inputs;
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
            let level = if account.address == cast.guardian {
                *guardian_level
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
                    Some(account.definition().clone()),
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
            if let Some(level) = block.guardian_level {
                world.set_alert_level(cast.guardian, level);
                let (balance, nonce, _) = model.account(cast.guardian);
                model
                    .accounts
                    .insert(cast.guardian, (balance, nonce, level.number()));
            }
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
                // agree on the verdict and the gas, held to the most the transaction can pay.
                prop_assert_eq!(
                    world.check(now, &tx).ok(),
                    model.check_at_most(now, &tx),
                    "admission of {:?}",
                    tx
                );
                let waiting_before = after.waiting.len();
                match after.apply(now, base_price, &tx) {
                    Some((tx_gas, tx_to_producer)) => {
                        match &tx.body {
                            TransactionBody::Action(_) if after.waiting.len() > waiting_before => {
                                requests.push(tx.tx_hash());
                                coverage.waited += 1;
                            }
                            TransactionBody::Action(_) => coverage.paid_at_once += 1,
                            TransactionBody::Cancel(_) => coverage.canceled += 1,
                            TransactionBody::Execute(_) => coverage.released += 1,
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
                for (request_hash, _) in world.slots(*address).waiting() {
                    let delayed_action = world.delayed_action(request_hash);
                    prop_assert_eq!(
                        delayed_action.map(|delayed_action| delayed_action.account()),
                        Some(*address)
                    );
                    prop_assert!(in_slots.insert(request_hash));
                }
                prop_assert!(
                    world.slots(*address).list(ActionTag::Transfers).len()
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
    /// checking only refusals, or only one kind of transaction.
    #[test]
    fn the_generated_runs_reach_every_outcome_and_rule() {
        let mut runner = TestRunner::deterministic();
        let strategy = any_run_inputs();
        let mut coverage = Coverage::default();
        for _ in 0..64 {
            let inputs = strategy
                .new_tree(&mut runner)
                .expect("the strategies never reject")
                .current();
            coverage.add(run(&inputs).expect("the executor and the model agree"));
        }
        // About two fifths of what the seed gives today (173, 226, 99 and 49), so that a
        // change to the generator that loses most of an outcome fails here.
        for (outcome, count, at_least) in [
            ("paid at once", coverage.paid_at_once, 70),
            ("waited", coverage.waited, 90),
            ("canceled", coverage.canceled, 40),
            ("released", coverage.released, 20),
        ] {
            assert!(
                count >= at_least,
                "{outcome}: {count}, under {at_least}, in {coverage:?}"
            );
        }
        // The rules the cast can break. The rest need what the cast does not have: another
        // network, a declared delay the network does not allow, an account past nonce 0 with
        // no definition, a key twice, a kind that is not built, a request at time zero, a
        // delayed action with no slot, a gas above `gas_max`.
        for rule in [
            "Body",
            "NoDelayedAction",
            "Nonce",
            "NotAKey",
            "ThresholdNotMet",
            "UnexpectedCustodianSigners",
            "NoCustodyGuardian",
            "CustodianHasNoDefinition",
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
}
