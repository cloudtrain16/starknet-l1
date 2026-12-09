# Starknet L1 — P2P design (the agents' working document)

**A working document of the coding agents, not a specification.** They keep it in step with
the code: it records the protocol as the code implements it today. It is
not an official Starknet document, nothing in it is final, and it changes without notice.

Principle: standard plumbing (discovery, transport) is reused from established chains; our effort
goes into the protocol's new parts (transaction relay, transaction pool, block relay, state validation, PoW).

**Basis.** The decisions this document builds on. Later items are numbered on from them.

1. No batches. A block holds a list of transactions; the header commits to it with a simple Merkle tree (hash
   function to be decided).
2. Each transaction comes with its sender's signature, which every node verifies itself.
3. Every transaction in a block is valid: the correct nonce and a sufficient balance. An invalid transaction is not
   included; a block holding one is invalid.
4. The block executor is part of the node and holds the state in a cache. The state is also kept in storage: a
   restart loads it, it does not rebuild it. An account's record is a balance, a nonce, an alert level and the
   time that alert was raised, with no definition (item 29).
5. No state root anywhere in the protocol.
6. A block is reverted from its undo record (item 15).
7. The state (as item 29 has it) is validated only for blocks of the most-work chain. A fork is validated when
   the node moves to it.

To keep it simple:

8. An account has a single live transaction: the one with its next nonce. A transaction with a later nonce is
   refused; the wallet sends it once the previous one is included.
9. One transaction per account is a rule of the pool only, not of block validity (item 13).
10. An incoming transaction is validated against the state. A verified transaction that is not valid on the state now,
    but may be in another block or on another branch, is kept in a cache and is never put in the block we build.
11. A transaction pays for its gas at two prices: the block's base price, which is burned, and its own
    priority fee, which goes to the block's producer (the fields: item 14).
    The block reward is constant.
12. The chain starts from a fixed genesis block and an empty state; the first rewards are its first balances (6.6).

Nonce, balance, fees, gas and authorization:

13. Nonce and balance each have two rules, one for the pool and one for a block. Pool: one
    transaction per account, the one with its next nonce, and a balance that covers the most the transaction can
    cost. Block: every nonce matches when the transactions run in order, and every balance covers the actual
    debit. One transaction per account is not a rule of block validity.
14. The fee fields are `price`, the most the transaction pays per unit of gas, and `priority`, the
    most of it that goes to the producer.
15. Gas is a function of the body and of the state the transaction executes against: a transfer that creates a
    record costs more than one that updates it. A block is undone from an undo record the node keeps
    for it: the records the block overwrote and the addresses of the records it created (the layout
    of the record is item 27's). The amount of a transfer is positive (4.1).
16. Gas charges for verifying the authorization: one signature verification under the default definition.
17. An authorization is checked against the sender's definition, so it is a state rule. It is verified once, when
    the transaction arrives, and not again: an account has one live transaction. What a reorg changes is open
    (4.9).
18. Admission checks the nonce, then the balance, then the authorization, and a ban for an invalid authorization
    is the node's policy, not a protocol rule.

For the base-price update in integers:

19. **The base-price update.** A block's base price follows its parent's gas `g` and its parent's base
    price: `base_price = max(base_price_min, base_price_parent · (1 + δ))`, where `base_price_min` is the
    network's least base price, a positive parameter, and
    `δ = c↑ · (g − gas_target) / (block_gas_limit − gas_target)` when `g ≥ gas_target` and
    `δ = −c↓ · (gas_target − g) / gas_target` below it. `c↑ ≥ c↓` are the largest steps per block, each a
    share of the price: a full block raises the price by `c↑` and an empty one lowers it by `c↓`. A network
    sets a step as a whole number of thousandths, `step` below, so `c = step / 1000` and a quarter is 250.
    Only the down-step is held to the whole price (`c↓ ≤ 1`); an up-step may be more, and one of 2,000
    thousandths triples the price on a full block.
    Gas above the limit counts as the limit. A result above `u64::MAX` is `u64::MAX`. At the two ends of the
    target one branch never applies: where `gas_target` equals `block_gas_limit` no gas is above the target and
    the price never rises, and where `gas_target` is zero no gas is below it and the price never falls.
    A base price is a whole number of the smallest unit, and the formula is over the reals. The
    change is rounded down, and is at least one unit whenever the parent's gas is off the target and the step on
    that side is not zero. Without that unit a price below `1000 / step` would never move: at a price of 1 with
    an up-step of a quarter, full blocks would leave it at 1 forever. So at such prices one block moves the price
    by more than the step. The rule refuses some parameters: a target above the
    limit, a down-step above the whole price, an up-step below the down-step (`c↑ ≥ c↓`), and a minimum of
    zero. It also refuses steps and gas so large that the update could
    not be computed exactly, that is, where the largest price times `step` times the most gas on that side of the
    target (the room above the target going up, the target itself going down) does not fit 128 bits. With a
    quarter step that is a room above the target, or a target, above about 2^56.

For authorization proofs (section 8):

20. **Authorization proofs.** A proof attests which keys
    signed each transaction of a list. It carries no state root and proves no execution: the Nonce, Balance and
    Gas rules are still checked by executing the blocks. Its output is a
    digest of entries, one per signature, which are never sent: a node derives them from the blocks and its own
    state (8.1, 8.3).
21. Item 2 stands in the code: a node verifies the signature of every transaction it accepts (4.4). In the
    design of section 8 (8.5), a node that syncs checks the Authorization rule of the blocks of a
    checkpoint interval by a proof for the transactions the proof covers, in place of their signatures, and by
    the signatures of the rest, which it fetches whole (8.2, 8.3, 8.5). Block validity does not change: a
    block is valid by the rules of 4.1 alone, and a proof is only another way for a node to check the
    Authorization rule of blocks on its chain. A block commits to `tx_id`s, not to authorization bytes
    (2.0), so the rule asks that a valid authorization exist; a proof shows that one does.
22. **Proving is not a protocol role.** Anyone may prove; nodes trust no prover. In the design of
    section 8 every node has a verifier (8.8), and keeps and serves the checkpoints (8.4, 8.7). Of that, a node
    with a verifier asks its peers for proven ranges over the blocks it holds, verifies, stores and serves them
    (8.5), and one that is behind, with its proven chain ending at its tip, syncs a checkpoint interval from
    them; one whose proven chain ends below its tip syncs by signatures (8.11).

To mine with Bitcoin's hash rate:

23. Proof of work is merge-mined with Bitcoin. A block is sealed by a Bitcoin-format block header carrying
    SHA-256d work, whose coinbase transaction commits, in the standard merged-mining (AuxPoW) slot of the chain's
    ID, to the block hash (6.1), as merge-mined chains since Namecoin do. So the header has no nonce, and the
    proof of work is not the hash `H`. The block hash does not cover the
    seal: a block is the same block under any seal, and a seal that fails is held against the peer that sent it,
    never against the block. A seal names nobody: whoever does the work is paid only by being the producer, whose
    reward address the header carries (6.4). So the hash a pool is given to mine on is the block hash itself.
24. A producer does no proof of work: a **miner** seals its blocks. A producer sends the header of each template, a
    **block candidate**, to the miners among its peers, and has a block once one of them sends back a seal
    (2.0, 6.5). A miner says it is one in its `Handshake`. A candidate carries no work, so it is sent only to
    directly connected miners and never relayed; a seal goes back only to the peer the candidate came from,
    which is the only one that holds the block's transactions. The miner follows the chain like any node and
    checks of a candidate what a header shows without its seal and its transactions: that it extends the
    miner's tip, with the target and the base price the rules give. Among the candidates on its tip it seals
    one drawn uniformly at random, and draws again when they change and at every job refresh. The protocol pays
    a miner nothing: the reward goes to the producer's address. A pool that wants the reward runs a producer
    of its own (6.8); the miner peer is how the devnets get their work.

For the memory a node holds for pending blocks:

25. A pending block is forgotten a few block intervals after it was first received (4.5 step 8). It can go
    sooner: the transactions held for pending blocks alone are kept in memory, under a cap
    (`max_held_bytes`), and past it pending blocks are forgotten, the deepest first, then the oldest (4.5 step 8,
    4.9), a header sync's too (3.5 step 4). Without the cap a peer could make the node hold the pending caps'
    worth of full blocks in memory.

For bodies without authorizations (section 8.7):

26. **Bodies without authorizations.** A `txs` row may hold a transaction's body alone, with no
    authorization, and any node serves the body of every transaction it holds, with `GetBodies` (8.7). A node
    that syncs an interval from proofs asks for the bodies of the covered transactions it holds in no form, and
    writes such a row for each one it holds no signed copy of (8.5).

For the undo record (sections 4.2 and 5.1):

27. **The undo record is a list of state rows.** The undo record of a block is the earlier value of every state row the block
    wrote: one entry per row, however many times the block wrote it, in key order, where a row that did not exist
    before the block is marked absent. Reverting writes each earlier value back, which deletes the rows that were
    absent. The layout takes rows of any state table without a change to `revert`. The tables are two groups: the **execution state**, which is
    what the rules read when a block is applied (`accounts`, the queue of delayed transfers and the other tables of item 29, and `account_configs` of
    item 31), and **node storage**, which is every other
    table. The undo record is node storage: no rule reads it, and the executor, which reads the execution state
    alone, is handed it by the node.

For the account design (`docs/agents/ACCOUNT_TX_DESIGN.md`; the types are `ledger_core::transaction_kinds`
and `ledger_core::account_definition`, and the node does not use them yet: it still applies blocks of the
original transaction):

28. **Accounts with configs, delayed transfers and alerts.** The original transaction is one
    immediate tuple; the account design replaces it. An account is declared by its first transaction, which
    carries its config (the hashes of its keys, item 31; a threshold; three delays; watchtowers; at most
    one guardian) with a salt, and the hash of that declaration is the account's address. The code calls a
    config an account definition (`AccountDefinition`) and a guardian's signers the custodian's. A
    transaction is an **action**: transfers, a partial change of the config, or an alert that raises the
    sender's own alert; the account's first action, at nonce 0, also carries the declaration. Item 30 has
    the rules. An action is the one kind of transaction: its encoding starts with the kind byte 0, and no
    other kind byte decodes. Unlike item 8, an account may have several transfers waiting.
    An action is authorized by the account's keys at its threshold and, when its body names the signer
    set `both`, by its guardian's keys at the guardian's threshold (the signed body names the set, so the
    guardian's signature can be neither stripped nor added). One signature per authorization
    is what the code carries until the k-of-n authorization lands (item 17 then changes with it).

For the state of the account design (sections 4.2 and 5.1; the node storage layout design):

29. **The state holds an alert, a config row and the queue of delayed transfers.** The account record is a
    balance, a nonce, the level of the account's last alert and the time that alert was first raised
    (item 30); an account that never raised one has no alert and the time 0. The
    config is not part of the record: it is in a table of its own (item 31). Two state tables hold the
    transfers that wait: `delayed_transfers`, the **queue**, has one row per transfer under the key
    `(release time, sequence number)`, and `delayed_meta` has the next sequence number. A row holds the ID
    of the transaction that requested the transfer, its sender, the timestamp of the request, the sender's
    cancel count at the request, the number of recipient records the request paid to create, and the
    transfers. The release time in a key is the time the row is next examined, not a promise: the release
    phase (item 30) computes the release point again when it examines the row. Nothing is reserved: the
    amounts stay in the sender's balance until a block releases the row. The change that moved
    the time of an alert into the row of `accounts` raised the storage format version to 6, and the queue
    raised it to 7.

For the rules of the account design, which the state of item 29 is laid out for
(`docs/agents/ACCOUNT_TX_DESIGN.md` has the reasons and the cases; the node storage layout design). The
executor holds them (`starknet-pq-p2p::tx_execution` and `release_phase`), and the node calls none of them
yet, since it does not use the transaction kinds of item 28:

30. **Who signs, what waits, and what a block does with the queue.**
    - **Signer sets.** An action's body names its signer set (`ACCOUNT_TX_DESIGN.md`, part 1): `owner`, the
      account's keys alone, `both`, those and the guardian's, or `guardian`, the guardian's alone. The set
      is part of the hash every signer signs, and an action that carries a custody authorization under
      `owner`, or none under `both`, does not decode. On an account with a guardian a transfer is signed by
      `both`, a config change by `owner` or by `both`, and an alert by `owner`; on an account with no
      guardian everything is signed by `owner`. Any other set is invalid. The guardian never acts alone
      yet: `guardian` has its byte in the encoding and its place in the rules of the config in force
      (item 31), and a body that names it is invalid on its own until recovery is built. A body's
      version is 1. Version 0 was the format whose action body had a flag where this one names its signer
      set: a body of version 0 does not decode, as one of any version this code does not know.
    - **Time is on a grid.** Every time a rule computes from a request is `due(t, d)`: `t` itself when
      `d` is 0, and otherwise `t + d` rounded up to the network's time grid (`ledger_core::TimeGrid`), so
      that a block's timestamp, which its producer picks within a window, moves no due time across a grid
      cell boundary it was not already on.
    - **A transfer waits** the longer of its account's transfer delay and the longest step among the
      alerts active at its block of the watchtowers its account names, never their sum
      (`ledger_core::action_wait`). With a wait of zero it pays in its block. With a longer one it
      becomes a row of the queue under `due(now, wait)`: its balance must cover its fee and its amounts,
      the fee alone is taken, and nothing is reserved. A transfer is invalid while its account has a
      pending config change that is not due. A request in a block so late that the due time of its
      longest possible wait (the longer of the transfer delay and the network's longest alert step) does
      not fit a `u64` is invalid, so no release point of a row of the queue overflows.
    - **A config change** goes to the one slot of its account's config row and waits there: the transfer
      delay when `both` signed it, the owner delay when `owner` did. There is no special case for a delay
      of zero or for a change that changes nothing. It is checked at its request: applied to the config
      in force it must give a config (a list in order with no entry twice, a threshold within the number
      of key hashes, delays in order) that the network allows: delays within the bounds, every watchtower
      on the whitelist, and its own account neither its guardian nor one of its watchtowers. While a
      change is pending and not due, a new one of a weaker signer set is invalid, one of a stronger set
      replaces it at once, and one of the same set replaces it only from the end of the **spacing**,
      `due(requested at, MIN_TRANSFER_DELAY)` of the pending one. A request writes the row: the stored
      config becomes the config in force (which folds in a change that was due), the cancel count rises
      by one, and the slot holds the new change with its signer set and the block's timestamp. Raising
      the count **cancels every delayed transfer of the account**: a row of the queue carries the count
      it was requested under and is dead once the two differ. A request whose due time, or whose
      spacing end, does not fit a `u64` is invalid. The body's `priority` is at most
      `MAX_CONFIG_CHANGE_TIP`.
    - **Alerts.** An alert is an action of a watchtower on its own account: its sender is on the
      network's whitelist, and its level names a step of the network's table of alert steps
      (`ledger_core::alert_delays`: at most three steps, each at least a second and longer than the one
      below; three is what the alert level's encoding, levels 1 to 3, can name). It writes the level and the time it was raised to the sender's record. It is active from
      its block and expires at `due(raised at, step)`: active in a block stamped before that time and in
      none after (`ledger_core::active_alert`). An alert only rises: while the sender's alert is active
      a new one must name a longer step, and it keeps the time the alert was first raised. Nothing
      lowers an alert. The body's `priority` is at most `MAX_ALERT_TIP`. An account's config names
      watchtowers; an active alert of one of them lengthens the wait of the account's transfers, at the
      request and at each examination of a row, and holds a pending change it was raised before the due
      time of (item 31).
    - **The release phase.** A block starts, before its first transaction, by examining the queue
      (`starknet-pq-p2p::release_phase`). The phase is a function of the state the parent left and the
      block's timestamp; nothing in the block's body is for it. With a budget of
      `block_release_gas_limit` it reads the head of the queue until there is none, the head's release
      time is above the timestamp, or the head's weight is above what is left of the budget: it stops at
      the first row that does not fit and looks for no lighter one behind it. Every row it examines
      counts its whole weight and gets one outcome: **dropped as canceled** when its cancel count is not
      its sender's; **rescheduled** when its release point, `due(requested at, wait)` with the wait
      under the sender's config in force and the alerts active at this block, is above the timestamp
      (the row is written again under that point); **dropped for insufficient funds** when the sender's
      balance is below the sum of its amounts, and then nothing is paid, not a part; **released**
      otherwise: the sender is debited and each recipient credited. The phase charges nothing. The
      header's `release_commitment` is the Merkle root of the outcomes in order (6.1), and a block whose
      field is not what the node's own phase gives is invalid. A state that breaks its own rules under
      the phase (a row whose sender has no config row, amounts or a release point that do not fit), or a
      credit that overflows a recipient's balance, makes the block invalid with a typed failure; no
      substitute is used.
    - **Gas.** A block's header commits to the sum of its transactions' gas, so each case has one formula,
      computed from the body and from the state at the transaction's point in the block, never from the
      signatures that were relayed. Every action pays for `S` signature verifications, the bytes of
      its encoded body and one balance change, that of its sender. `S` is the number of
      signatures the state asks for: the account's threshold, plus the guardian's own threshold
      when the signer set is `both`, both under the configs in force. To that:
      - a transfer that pays in its block adds a balance change per transfer and a record creation per
        record it creates;
      - a transfer that waits adds the **weight** of its row: a delayed row, a balance change per
        transfer and a record creation per recipient that has no record at the request. The same weight
        is what the row counts against the release limit of the block that examines it, so the request
        pays for its release, whatever becomes of the row;
      - a config change adds the encoded bytes of the config it gives, at the cost of a definition byte;
      - a declaration adds its config's bytes likewise, whatever its action does;
      - an alert adds nothing.

      The formulas and every value are placeholders (`ledger_core::gas`: `action_gas`, the weight
      `delayed_transfer_weight`, and `KIND_GAS_MAX`, the most an action can have, which takes the place
      of `gas_max` when the node has these kinds). Gas charges the signatures the state asks for at one
      cost each, which is exact only while a network has one signature scheme and an authorization
      carries no more signatures than the threshold; both are open.

      Unlike the original transaction's, a pending transaction's gas, and whether it is valid at all, can
      change along one chain without a transaction of its account, which the bound checked at admission
      rests on (see *Pool rules and block rules*): a watchtower's alert turns a transfer that pays now
      into one that waits, an alert's expiry turns it back, and a pending change becomes due with the
      passing of time alone and can change the threshold. The guardian's own config changes `S` of what
      it co-signs.

    An action's body is held to five rules on its own (`ActionBody::check`), before any state is read or any
    signature verified: a declaration is present exactly at nonce 0; the declaration hashes to the sender;
    the signer set is not the guardian alone; an alert is not signed with the custodian; and every transfer
    moves a positive amount (the Amount rule of section 4.1). The second is not left to verifying the authorization: a
    declaration is the first config the state holds for its account, so without it anyone could declare
    their own keys for an address that holds coins, and a node that takes a transaction on a proof (fast sync,
    section 8) verifies no authorization. A transaction whose body breaks one of the five is authorized by nobody.

    The fee and the Balance rule are `ledger_core::fee`'s: what a transaction pays in a block and the
    most it can pay in any, from its two prices, and the balance it leaves its sender.

    The values of these rules that are the network's to set, the same on every node
    (`ledger_core::DelayParams`, in the node's configuration as `delay_params`): the bounds on the delays
    an account may set (`ledger_core::DelayBounds`): the shortest and the longest transfer delay, the
    longest owner delay, the longest recovery delay, and the time grid, checked together as `1 ≤ grid ≤
    shortest transfer ≤ longest transfer ≤ longest owner ≤ longest recovery ≤ 365 days`; the table of
    alert steps, whose longest is at most the longest transfer delay; the whitelist of watchtowers, at
    most 64 addresses; the two tip caps; and `block_release_gas_limit`, at least the weight of the
    heaviest delayed transfer, so that no row stays first in the queue for good.
    A config's type keeps every other bound, the order of the three delays and the 365 days included,
    and a config is held to the network's bounds where it enters the state, in a declaration and
    in the result of a config change: its transfer delay is at most the longest, and with a guardian
    at least the shortest (an account with no guardian may set any, none included); its owner delay is at
    most the longest; and its recovery delay is "never" or at most the longest. The first bound broken,
    in that order, is the refusal's reason. A devnet has a
    shortest transfer delay of 2 seconds, a longest of 7 days, 365 days for the owner delay and the
    recovery delay, a grid of 1 second, alert
    steps of 4, 6 and 8 seconds, where the requirements have 24 hours, 48 hours and 7 days, so that a flow
    on a running network can wait them out, no watchtower on its whitelist yet, tip caps of 1,000 base
    units per unit of gas, and a release limit equal to the block gas limit; the last three are
    placeholders. Those steps are below `F` (section 6.3), so a devnet's producer
    can skip one by stamping its block ahead; a network with something to protect sets them well above `F`.
    The node's rules do not read the parameters yet, and a
    devnet's data directory is not bound to them yet: they join what it is bound to when the node moves to
    these transaction kinds.

    The executor's entry points are `Executor::apply_kinds` for a block, `Executor::check_kind_at_tip` for
    admission, which holds a transaction to the most it can pay, `Executor::block_fields` for the gas and
    the release commitment a header of a block must carry, and `Executor::release_outcomes`. A block is the
    release phase, then its transactions in order, then the producer's income. Each
    transaction is checked in one order, and the first check it fails makes the block invalid and leaves the
    state as it was:
    1. on the body alone: that it is an action, the node's network, the five rules above, and that a
       transfer names a recipient;
    2. the nonce;
    3. the sender's config in force at the block's timestamp: the config its first action declares, which
       is held to what the network allows and written whatever the action then does, or the one its row
       gives. An account past its first action with no row is invalid;
    4. the signers: the signer set is one the action may have on this account; each owner signer is a key
       of the config in force, none twice, at least its threshold of them; for `both`, the guardian's
       signers likewise under the guardian's own config in force, which must be in the state; under
       `owner` no custody signer comes with it;
    5. what the kind asks, as above;
    6. the gas, at most `gas_max`, and the price, at least the block's base price;
    7. the balance.

    Who signed is an input of the executor: the hashes of the keys whose signatures were verified, or a
    proof stood for. Execution compares them with the configs in force at the transaction's point
    in the block. How the node learns them for a transaction it holds is not decided yet.

For the config in the state (sections 4.2 and 5.1; the node storage layout design):

31. **A config holds key hashes, and the state keeps it in a row of its own, with one pending change.** A
    config holds each key as its **key
    hash**, everywhere: in the declaration an account's first transaction carries, in a config change,
    and in the state. A key hash is the hash an address is under the default definition,
    `H(address tag, scheme, public key)`, so the address of a default account is the hash of its one key. It
    is 32 bytes whatever the scheme's key size, which is 32 bytes for the SLH schemes and over a thousand
    for a lattice scheme, so a config is 27 bytes, 8 more when it has a recovery delay, and 32 for each key hash,
    watchtower and guardian: 579 at most.
    It holds three delays, in seconds of block time: the **transfer delay**, the **owner delay**, which is
    at least the transfer delay and at most 365 days, and the **recovery delay**, which is "never" or at
    least the owner delay and at most 365 days, and is "never" for an account with no guardian. The
    transfer delay is how long a transfer waits and how long a config change signed by both waits; the
    owner delay is how long a change signed by the owner alone waits; the recovery delay is for a change
    signed by the guardian alone, which no transaction carries yet (item 30). The bounds a network sets on the
    three delays (`ledger_core::DelayBounds`, item 30) are enforced where a config enters the state.
    The keys themselves are carried by the authorizations they sign: an authorization is valid under a
    config when its key hashes to one of the config's key hashes and its signature verifies under
    the key. The state table `account_configs` has one row per account that declared a config. The row
    holds the **stored config**, as a transaction carries it, then a **cancel count** and one slot for a
    **pending config change**: the change as its transaction carries it, the signer set that signed it and
    the timestamp of its request. The stored config is under the bounds of item 28 (1 to 8 key hashes, a
    threshold of 1 to their number, the three delays in order and at most 365 days, at most 8 watchtowers, each
    list sorted with no entry twice); a row that breaks one does not decode. The network's bounds on the
    delays are its parameters (item 30) and are not bounds of the row. The table is apart from
    `accounts` because a transaction reads its sender's config and no recipient's, and only a declaration
    and a config change write it.

    No rule reads the stored config. Every rule reads the **config in force** at the block's timestamp
    (`AccountConfig::in_force`), a function of the row, the records of the watchtowers the stored config
    names, and the timestamp: the stored config when the slot is empty or its change is not due, and the
    stored config with the change applied when the change is due. A change is due at a timestamp that
    has reached its own due time, `due(requested at, delay)` on the network's time grid with the delay
    its signer set has in the stored config, unless an alert holds it: an alert of a watchtower the stored
    config names that is active at the timestamp and was raised in a block stamped before the change's
    own due time. An alert raised at or after that time holds nothing, so the watchtower records are read
    only from the own due time to less than the longest alert step plus the grid after it. Nothing is
    written when a change becomes due: the row changes only when the account's next change request
    folds the due change into the stored config. A change that is due counts as an empty slot. A row
    whose pending change gives no config in force (it does not apply, a time does not fit a `u64`, a
    watchtower's record holds an alert no action writes) is the state breaking its own rule, reported
    with a typed error (`ConfigRowError`). Which accounts have a row is decided only provisionally:
    every account declares a config at nonce 0 (the transactions design, question 9), and an account
    that declared none has no row.

Two more rules, numbered after the account design's: one of consensus and one of the encoding.

32. **Timestamp rules** (6.3). The difficulty adjustment reads header timestamps, so they
    need rules. A header's timestamp is greater than its parent's, where Bitcoin
    asks for more than the median of the previous 11, and a node does not accept a block stamped more than `F`
    ahead of its clock, 60 seconds as a placeholder where Bitcoin has two hours.
33. **Bounds on a transaction** (the original transaction, which the node runs today; an action has the
    same 16 transfers at most, and its own bounds `KIND_GAS_MAX`, `MAX_ACCOUNT_AUTHORIZATION_BYTES` and
    `MAX_ACCOUNT_DEFINITION_BYTES`, item 30).
    Besides the Gas rule of block validity, the encoding bounds a transaction's
    size, its definition's and its authorization's: a body holds at most 16 transfers and a definition of at most
    16,384 bytes, and an authorization is one key and one signature of a scheme the code supports, whose
    lengths the scheme fixes (the longest is `MAX_AUTHORIZATION_BYTES`). Anything longer does not decode and can
    be in no block. And a transaction's gas is at most `gas_max`, a network parameter no greater than
    `block_gas_limit` (4.1, Gas rule). The values are placeholders. The encoding's bounds give every length read
    from a peer a cap before anything is allocated for it.

For the implementation: storage is behind a general `Storage` trait, with an in-memory implementation
and one on disk; the hash function is a placeholder (BLAKE2s-256); transactions, signatures, account records
and gas are the ledger crate's (`ledger_core`), in its encoding; a network has one signature scheme, a config
value, and each key and signature names its scheme by a tag, so a later scheme is a new tag; every
constant is a field of a config struct, with provisional values.

What follows from these, and is assumed throughout: no aggregators on the network; no anchor, so a transaction expires
only when its nonce is used (a node still drops what it holds after a TTL); no Lag, Anchor or Uniqueness rules; no
skipped transactions and no record of charges; the base price is computed from the parent's gas, since every included
transaction executes.

**First version (demo):** accounts use the default definition only, a single key with `address = H(public key)`. Transactions that change an account's definition are not supported.

*Implementation status:* the crates (`starknet-pq-p2p`, `-net`, `-producer`, `-miner`, `-devnet`) implement this design, with
real signatures, on storage in memory or on disk (`starknet-pq-storage`: a redb database file; a production network
may want another engine, for example RocksDB). A wallet (`starknet-pq-wallet`) is a non-pool peer that runs its own
node for the state and announces its transaction again until a block includes it. A wallet that runs no node
asks one over a JSON-RPC API outside the peer protocol (`starknet-pq-api`, on `spq-devnet` with `--api-listen`):
an account's record at the tip and its pool transaction, the tip, a block, where the node holds a transaction,
and the submission of a transaction as its canonical bytes, each reason for a refusal under a code of its own.
Its reads take a turn of the node's service loop, and it verifies a submitted signature before the loop sees the
transaction; the methods for the transaction kinds of item 30, the stream of blocks and the lookups they need
are not built. Not implemented yet: a slot
class for wallet connections (1.2); TLS and session authentication, and discovery wiring (section 1), so a
node's peers are a configured list of addresses or names; a miner on real Bitcoin mining software: the miner
(`starknet-pq-miner`, item 24) works on a simulated Bitcoin mining job that commits to this chain alone, and a
seal as merged-mining software makes it is checked only against one recorded Dogecoin block; any limit on the
candidates a producer may send a miner; a difficulty adjustment in the protocol crates (it is the devnet's:
6.3); a network configuration file; account
definitions other than the default one. Of items 13 to 18,
as implemented: the gas costs are placeholders (a signature verification is 50,000); every undo
record of the current chain is kept, none is pruned; the wallet, which is not told which recipients have a
record, budgets for all of them being new; a database file of a format version other than this build's, which
is 9, is refused. Of fast sync (section 8, items 20 to 22 and 26), the opening of section 8 says what is not
built. The protocol version is 9, the only one a node
speaks: a peer of an earlier one is refused at the handshake. The proof and its prover are in
`prover/crates/circuit_proofs`, on the nightly toolchain, and its verifier in
`crates/starknet-pq-proof-verifier`, on stable. The state table of item 31
(`account_configs`) is not part of the format version: a file without
it gains it empty. The layout of a row of `accounts` is part of it: format version 6 put the time an
alert was raised at the end of the row and of its copies in the undo records, and a file of version 5, whose
rows end with the alert level, is refused. Format version 7 added the queue of delayed
transfers: the tables `delayed_transfers` and `delayed_meta`, and their rows in the undo records. Format
version 8 and protocol version 9 are the header's `release_commitment` (6.1), which changes every stored
header and every header a peer sends. Format version 9 removed the tables `delayed_actions` and
`delayed_by_account` of the rules the account design replaced, and numbers the state tables of an undo
record without them.

Contents:
1. Discovery
2. RPC and message handling
3. Header sync and gap filling
4. Node work per message
5. Transaction pool and storage
6. Block production
7. Open: reorgs, sync without a state root, chain proofs, block interval
8. Fast sync

---

## 1. Discovery

### 1.1 Based on Ethereum's Rust code

- **Crate:** [`discv5`](https://github.com/sigp/discv5) (Sigma Prime). Version 0.12.0, Apache-2.0,
  maintained. It implements Ethereum's Discovery v5, used by every Ethereum consensus client.
- **No libp2p.** libp2p is only an optional feature of the crate (`libp2p`), which we leave off.
- **How it works:**
  - Each node publishes a signed **Node Record (ENR)**: public key, IP, ports and extra key-values.
  - Nodes find each other via a Kademlia routing table over UDP.
  - New nodes start from a few hardcoded **bootnode** ENRs.
- **What we get ready-made:**
  - Peer finding and a routing table.
  - Subnet limits: max 2 nodes per /24 per bucket and 10 per table.
  - A rate limiter and per-IP limits.
  - A ban list with ban durations.
  - External-IP detection behind NAT.
- **Reference for the connection manager:** reth's peer manager (`reth-network`, `PeersConfig`: slot refill,
  backoff, bans, persisted peers, reputation). MIT/Apache, but tied to reth types, so we copy the design
  rather than depend on it.
- **Optional later:** EIP-1459 DNS node lists (`reth-dns-discovery`), a signed node list published in DNS TXT records.
  No crawler to run.

### 1.2 What we change or add

| Item | Change |
|---|---|
| Protocol ID | Replace `"discv5"` with our own `ProtocolIdentity`, so our network can't mix with Ethereum's |
| Node record (ENR) | Add our network ID, our transport (TCP) port, and `H(pq_pubkey)` (32 B) |
| Table filter | `table_filter`: accept only records with our network ID |
| Bootnodes | 2–3 ENRs of our own testnet nodes (in place of DNS seeders) |
| Connection manager (ours, small) | Take discovered nodes and keep ~8 outbound connections + an inbound cap; backoff and bans after reth's design |
| Session authentication (ours) | After the TLS handshake: hybrid signature (ML-DSA or SLH-DSA + a classical signature) over the TLS session exporter. Check the classical key against the peer's ENR (secp256k1: discv5 sessions support no other key) and the PQ key against `H(pq_pubkey)` |
| Bans | The node's policy, not a protocol rule (4.8): only for an invalid signature on a transaction, for a **configurable duration** (`ban_duration`); never for relaying a block that turns out invalid |

There is no DNS seeder of our own, no address book of our own, and no `RequestAddresses`/`Addresses` messages.

Open:

- Transport: **decided: one TCP connection per peer**, its messages written whole in the order queued, with a
  limit on what a node queues to a peer (1.4).
- Post-quantum scope of the network (1.3), including session authentication: its design, and ML-DSA
  (lattices) or SLH-DSA (hash-only, like the rest of Starknet L1) for its signature.
- Inbound cap.
- **Wallet connections.** A wallet is a full peer today: TLS, session authentication, a `Handshake` with tip and
  work. Each takes an inbound slot, so many wallets (or one party posing as many) can fill the slots that producers
  need: a DoS risk, and an eclipse risk against the inbound cap. To decide: a separate slot class for peers with
  `relay_txs` not set (its own cap, evicted first, no header sync served beyond what they ask), or a separate
  submission endpoint outside the peer protocol. The second exists: the JSON-RPC API (`starknet-pq-api`),
  whose clients are not peers and take no slot. Still open: whether the peers without a pool that remain
  (explorers, observers, a wallet that runs its own node) get a slot class of their own.
- **What a ban is keyed by.** Bans are by IP (4.8): that hits everyone behind a carrier-grade NAT, and is cheap to
  dodge with many addresses. The alternative is banning by node ID or by the hash of the PQ key, which costs a new
  identity to dodge; or both.
- Bootnodes (keep simple): a few fixed ENRs in the network config; who runs them on testnet.

### 1.3 Disclaimer: post-quantum networking

- **It is outside the post-quantum scope so far.** That scope is proofs, consensus, signatures, accounts and the
  hash function, not the network layer.
- **Safety doesn't depend on the network.** Everything relayed is checked by the receiver: block headers by PoW, transactions by their signatures, nonces and balances by the node's own execution.
  A peer can't make a node accept anything false, and all relayed data is public.
- **What we do make post-quantum:**
  - key exchange: hybrid `X25519MLKEM768` (rustls with aws-lc-rs);
  - peer session authentication: our own hybrid PQ signature step (rustls doesn't implement ML-DSA yet).
- **What stays classical:** discovery node records. ENRs are capped at 300 bytes and signed with secp256k1 (the
  ENR format also allows Ed25519, but discv5 sessions need secp256k1, so nodes use only that). An ML-DSA key
  (1,312 B) doesn't fit, so only its hash goes in. This is a cost of reusing
  discv5; no production chain has a post-quantum network layer.
- **Worst case for a quantum attacker:** forge node records and try to surround a node (eclipse), i.e. a
  **liveness** attack: delay or hide blocks. **Not** forging blocks or transactions, or stealing funds.
- **Status:** accepted for testnet. Before mainnet, decide whether the P2P layer stays out of the
  post-quantum scope, and whether classical discovery records are acceptable.

### 1.4 Transport: one connection per peer

**On the wire.**

- The dialer opens one TCP connection and sends the preamble: the magic `SPQ2` and its network ID, 12 bytes. The
  acceptor reads it within `preamble_timeout` (5 s). Another network, another protocol, or silence closes the
  connection without a reply.
- Everything after the preamble is messages, in both directions, each in a frame: a `u32` little-endian length and
  the message's encoding. A frame is written whole, so messages arrive in the order they were queued. A length over
  `MAX_MESSAGE_BYTES` (64 MiB) ends the connection before any of the frame is read, and so does a message that does
  not decode. The reader's buffer grows as a frame's bytes arrive, so a peer does not make a node hold more than it
  has sent.
- The class of a message is `Message::channel()`: *bulk* for the replies that carry transactions, ID lists and
  proofs, *control* for the rest. It is not on the wire and not a priority: it says how the receiver treats the
  message ("Reading").

**Writing.** One writer task per peer writes one queue, first in, first out. A message therefore waits for the bytes
queued before it, so the node bounds them: while 1 MiB or more (`SEND_QUEUE_BUSY_BYTES`), or 64 messages or more, are
queued to a peer and not yet written, the peer's send queue is *busy*, and the node does not handle that peer's next
request ("Reading"). The requests a peer sent wait as requests, which are small, and not as replies. A megabyte is
80 ms at 100 Mbit/s and 0.8 s at 10 Mbit/s; Bitcoin Core stops at the same size. Three things the limit does not do:

- It is a threshold, not a size limit. A reply of any size is queued when the queue is under it, and then nothing
  more is answered until the peer has read the queue down. So a message can wait for 1 MiB and one whole reply, and
  a reply can be large: up to `MAX_MESSAGE_BYTES` at the protocol's worst. Nothing interrupts a message once begun.
- It holds back the peer's requests, not the node's own messages. Announcements, candidates, seals and the node's
  requests are queued whatever the load, and the queue takes 256 messages in all; a peer whose queue is full is
  dropped as stalled.
- It bounds memory too: without it a peer that asks for much and reads slowly makes the node hold every reply.

**The kernel's send queue.** The kernel's socket buffer is a second queue ahead of a message, first in, first out, and
Linux lets it grow to megabytes on a busy connection. Both ends therefore set `TCP_NOTSENT_LOWAT` to 16 KiB
(`SEND_QUEUE_LOW_WATER`), which limits the data the kernel holds *unsent*; it does not limit the data in flight, so
throughput is not affected. With it, the node's limit is the one that counts. On a system without the option (the
code sets it on Linux only) a message can wait behind a socket buffer of data as well.

**Reading.** A reader task per peer reads the messages. A bulk message is a reply, and goes straight to the service
loop. A control message goes to the peer's *gate* task, which passes the peer's control messages to the service loop
in order and one at a time: the next goes once the loop has handled the one before and queued what the node sends
in answer, and the peer's send queue is not busy (2.0, "Replies wait for the peer to read"). One at a time is what
makes the limit hold: the reply to a request is counted before the next request is looked at. The reader never
waits for the send queue. That matters because the connection is shared: our reader must keep reading the peer's
replies to us while our own send queue to it is busy, or two nodes that each waited for the other's replies would
stop. What waits for the gate is bounded: at most 4,096 control messages or 8 MiB on the wire (a single message may
exceed the bytes when it is alone), and a peer further ahead than that is disconnected. An honest peer's requests
are a few hundred of about a kilobyte each (`max_sync_txs_per_pass` at 32 IDs a request).

**The end of a connection.** A connection ends when its reader meets the end of the stream or an error, or its writer
fails a write. Either tells the gate, and the gate reports the end to the service loop after the control messages
read before it, so a peer that sends a message and closes has the message handled. Two limits keep a peer that is
gone from being served:

- Once the connection has ended, the gate does not wait for a busy send queue, which a peer that is gone does not
  read down: it reports the end in place of the message that would wait, and the messages behind it are dropped.
- After a failed write, what was queued is not written and no longer counts; what the node queues to that peer from
  then on is counted and dropped. So the node answers at most a queue's worth of the requests it had already read,
  1 MiB or 64 messages, before the end is reported. A message queued to a peer whose writer has ended is not a
  stalled queue.

**Accepting.** The connection manager decides when the connection is accepted, before a byte is read from it: not an
IP that is banned, at most `max_inbound` (32) connections in all, at most `max_inbound_per_ip` (4) from one IP, and no
limit per IP for a loopback address, so a development network on one machine is not held to it. An accepted connection
holds its place from then until it closes, whether or not it completes its preamble, so the tasks that wait on strangers
are at most the cap. A connection that fails its preamble or its session authentication frees the place at once; it is
not a ban, which stays for an invalid authorization (4.8).

**Open: priority between messages.** A message waits for everything queued to the peer before it; no kind goes ahead
of another. Bitcoin Core and the execution layer of Ethereum do the same on their one connection. The alternative is
to cut messages into small frames in two classes and write the control frames first, which needs
`TCP_NOTSENT_LOWAT` to have any effect. Measured on a model of a bottleneck link kept full of 1 MiB replies to the
same peer (real TCP sockets, 10 ms one way, a 256 KiB first-in first-out queue, no packet loss), the median delay of
a block announcement was 33.5 ms at 100 Mbit/s and 239 ms at 10 Mbit/s with 16 KiB frames and priority, against
194 ms and 1,803 ms with whole messages, no priority and default kernel buffers, and 12.8 ms with no load. What is
built, whole messages with the kernel limit and the 1 MiB limit, is not measured; by the arithmetic above an
announcement waits for up to about a megabyte. The wait is a metric, `spq_message_send_wait_seconds`
(`docs/DEVNET.md`): if it shows `BlockAnnounce`, `Candidate` or `CandidateSeal` waiting on a stressed network, add
the priority.

---

## 2. RPC and message handling

What a node **sends** when it receives each message. The local work in between (signature verification, pool,
validation, execution) is section 4.

### 2.0 RPC

**Discovery side**, handled by the `discv5` crate over UDP. Nothing for us to define:

- `PING` → `PONG`: liveness, and learning our external IP.
- `FINDNODE(distances)` → `NODES(List[ENR])`: discv5's equivalent of `GetAddresses → List[address]`. An ENR holds IP,
  ports, public key and our network ID.

**Connection side**, ours, on our transport (one TCP connection, 1.4), once per peer:

- `Handshake(version, network, relay_txs, seals_candidates, tip, work)`, followed by session authentication (1.2).
  - `version`: protocol version. Both sides use the highest version both support (versioned flow registry).
    The code speaks one version, 8, and refuses a peer of an earlier one.
  - `network`: network ID (testnet, mainnet…). A mismatch → disconnect.
  - `relay_txs`: whether the node wants transaction announcements, as the `relay` flag of Bitcoin's `version`
    message. It is not a permission: **any peer may send transactions to any node**, whatever its own flag.
    - Set (a **pool peer**): the node keeps a transaction pool: producers and relays. We send it `TxAnnounce`, and
      blocks right after the cheap header checks, since it holds most of a block's transactions already.
    - Not set (a **non-pool peer**): wallets, explorers, observers. We send it no transaction announcements, and
      blocks only after we validated them.
    - Whether a node *produces blocks* doesn't matter to its peers, so it isn't in the handshake.
  - `seals_candidates`: whether the node is a **miner** (item 24). A producer sends its block candidates to the
    peers that set it (a **miner peer**) and to no other. Independent of `relay_txs`: a miner needs no pool.
  - `tip`: hash of the peer's best block.
  - `work`: the peer's **total accumulated proof of work** up to its tip, i.e. the sum over its chain of the expected
    number of hash attempts per block (from each block's difficulty target).
    - Fork choice is by most work, not by height. A long chain of low-difficulty blocks has more height but
      less work, so height can be faked cheaply and work can't.
    - It tells us whether this peer has a better chain than ours, and so whether to sync from it. The claim is
      unverified until we download and check the headers.

**Producing side**, ours:

| RPC | Response | Use |
|---|---|---|
| `TxAnnounce(List[tx_id])` | (none) | transaction relay; any peer may send it, and it is sent only to pool peers |
| `GetTxs(List[tx_id])` | `Txs(List[tx])` + `NotFound(List[tx_id])` for the ones not held | fetching announced transactions, and the transactions of a block |
| `GetBodies(List[tx_id])` | `Bodies(List[body])` + `NotFound(List[tx_id])` for the ones not held | the bodies of transactions, without their authorizations: any node serves them, and a node asks for them when it syncs an interval from proofs (8.5, 8.7) |
| `GetProvenRanges(after)` | `ProvenRanges`: the ranges of the replier's proven chain that start after `after`, up to its next checkpoint or its latest chain proof, each with its last block and its records, and that proof; or nothing | fast sync (8.5): every node serves it; a node with a verifier sends it once it is synced, and one that is behind, with its proven chain ending at its tip, sends it when a peer's handshake claims more work |
| `BlockAnnounce(header, seal, List[tx_id])` | (none) | a block is relayed as its header, its seal (6.1) and its transaction IDs, not the full block |
| `GetHeaders(locator, stop_hash?)` | `Headers(List[(header, seal)])` | unknown parent, sync (section 3) |
| `GetBlockTxIds(List[block_hash])` | `BlockTxIds(List[(block_hash, List[tx_id])])` + `NotFound(List[block_hash])` | the transaction list of a block known only by its header (section 3) |
| `Candidate(header)` | `CandidateSeal(block_hash, seal)`, if the miner finds a seal while it holds the candidate | a producer's block candidate, to its miner peers only; the seal goes back to that producer only (6.5) |

- `tx` = body + authorization, the authorization being a public key and a signature over the body's hash under
  it. The authorization is checked against the **sender's definition**, which is part of the state (Authorization
  rule, 4.1): under the default definition, the key hashes to the sender's address and the signature is valid
  under it. It is verified once, on arrival, and not again (4.4).
- The body: sender, nonce, `price` (the most it pays per unit of gas), `priority` (the most of `price` that goes
  to the producer), the transfers, and `definition` (a new definition for the account; empty in the first
  version). A transfer is `(address, amount)`, with a positive amount (4.1).
- What a transaction pays per unit of gas in a block with base price `base_price`: the base price, which is
  burned, and `priority_fee = min(priority, price − base_price)`, which goes to the producer. Never more than
  `price`.
- `tx_id` = hash of the body, **without the signature** (hash function to be decided). A block commits to which
  transactions it holds, not to which signature bytes were relayed.
- The header commits to the ordered `tx_id` list by a simple Merkle root (6.1).
- `locator` = Bitcoin's block locator; see section 3.
- **Anyone can send a transaction.** A wallet connects like any other peer (with `relay_txs` not set) and sends
  `TxAnnounce`; the node fetches the transaction with `GetTxs` as from any peer. There is no separate submission
  protocol and no list of who may send. This is how Bitcoin works: any peer may send `inv` / `tx`, and a node
  accepts a transaction on its own checks, not on who sent it. What limits abuse is the check against the state,
  made before the authorization is verified, and the node's policy: rate limits, and a ban for an invalid
  authorization (2.2).
- **One message for many IDs.** The rules below announce and request transactions one `tx_id` at a time. IDs
  that one event announces to a peer, or asks of it, one after the other go in one `TxAnnounce` or `GetTxs`, up to
  1,024 and 32 IDs a message. A control message of another kind to the peer in between starts a new
  one, so the messages keep the order the rules give them. A node sends a peer's
  messages through a queue of bounded length and drops a peer whose queue is full, so one message per transaction
  drops peers whenever an event touches many transactions: a reply that brings a block's transactions into the pool
  (2.2 step 4), as every reply does for a node that catches up, or a peer that goes away with many requests in flight
  (2.2 step 7).
- **Replies wait for the peer to read.** The bulk messages a node sends a peer are all replies to requests the peer
  sent, one reply a request. A node handles a peer's control messages one at a time, and the next only while less
  than 1 MiB and fewer than 64 messages are queued to that peer and not yet written (1.4, "Writing"), whatever the
  message. So a peer that asks for more than that, as a sync's pass does (3.5), is served as fast as it reads and
  never dropped for it: its requests wait in order in a bounded backlog (1.4, "Reading"), and while the queue is
  busy the peer's other control messages wait behind them too. The peer's bulk messages, its replies to us, are
  passed on without such a wait, and the connection's reader never waits for the send queue, since two nodes that
  each waited for the other's replies would stop. A peer whose backlog passes its limit is disconnected. The node's
  own messages to a peer are queued whatever the load, up to 256 messages in the queue; a peer whose queue is full
  is dropped.
- Open: short transaction IDs in `BlockAnnounce` (Bitcoin's BIP 152).

### 2.1 Received `Handshake`

1. Wrong `network`, or no common `version` → disconnect.
2. Otherwise reply with our own `Handshake` and run session authentication. Remember the peer's `relay_txs` and
   `seals_candidates`.
3. Peer's `work` > ours → `GetHeaders(locator)` to it (sync, section 3).
4. A producer with a template sends a miner peer `Candidate(header)` of it (6.5).

### 2.2 Received `TxAnnounce(List[tx_id])` (from any peer)

Per `tx_id`:

1. We already hold the transaction (its signature verified) → ignore, unless we hold
   it only with a reverted or pending block: then it is offered to the pool from the data we hold, with no fetch
   (5.3 E10). A `txs` row that holds the body alone (8.7) has nothing to offer: while a pending block lists it
   or a block of the current chain includes it, it is left as it is; once none does, it does not count as held,
   and the announced copy is fetched (step 3). An earlier invalid signature of the same `tx_id` does not
   count: the ID excludes the signature, so another signature of the same body may be valid (section 5).
2. We already requested it from another peer → remember this announcer as a fallback, and wait.
3. Otherwise → `GetTxs` to the announcer (one request for all the IDs of the announcement that reach this step).
   An **outbound** announcer (we dialed it) is asked at once. An **inbound** one (it dialed us) is asked only
   `inbound_tx_request_delay` after it announced, 0.3 seconds as **a placeholder** (Bitcoin waits 2 seconds);
   an outbound peer that announces the transaction meanwhile is asked at once, and the inbound announcers
   become its fallbacks when their delay ends. Any address can connect inbound and announce every transaction
   first: asked at once and silent, it would hold each one back by `request_timeout`, having sent nothing
   invalid. The cost is that a transaction only inbound peers announce, a wallet's among them, is fetched
   that much later at every hop.
4. The returned transaction is checked in this order: its nonce is the account's nonce, the
   balance covers the most it can cost, and only then its authorization. All three pass → it is **valid on our
   tip's state** and enters the pool → `TxAnnounce` to **all pool peers except those that announced it to us**.
   Not to non-pool peers.
5. Invalid authorization → *policy:* **ban** the announcer for `ban_duration` → `GetTxs` to the next fallback
   announcer.
6. Not valid on our state → don't forward. **No penalty**: the peer may be on another tip.
   - Its nonce is already used on our chain, its nonce is ahead of the account's, or the account does not have
     enough balance → drop it, with its authorization not verified.
   - It has the same nonce as our pool transaction and would not replace it (both `price` and `priority` higher
     by the margin) → drop it, with its authorization not verified (4.4 step 4). If another producer
     puts it in a block, the node fetches it with that block (2.5 step 5).
7. `NotFound` or timeout → `GetTxs` to the next fallback announcer.

### 2.3 Received `GetTxs(List[tx_id])`

1. Reply `Txs` with every requested transaction we hold whose signature we verified: in the pool, in a block, in
   `held_for_pending` (5.2), or in `waiting`. We never serve a transaction whose signature we haven't verified, so a
   `txs` row that holds the body alone is not served: we hold no authorization of it. Its body is served by
   `GetBodies` (8.7).
2. Add `NotFound(List[tx_id])` for the rest. A pool peer forwards blocks before holding all their transactions,
   so this happens.

### 2.4 Received `GetBlockTxIds(List[block_hash])`

1. Reply `BlockTxIds` with the transaction-ID list of every requested block we store or hold as pending (the receiver
   checks each list against the header's commitment).
2. Add `NotFound(List[block_hash])` for the rest.

### 2.5 Received `BlockAnnounce(header, List[tx_id])`

1. Block already known → ignore. One exception: if it is still pending here, the announcer is another source of
   the transactions it lacks (step 5; 4.5 step 1).
2. Parent unknown → don't store, don't forward → `GetHeaders(locator)` to the announcer. The gap is filled as in
   section 3.
3. Invalid proof of work (the seal does not seal this header with the target's work, 6.1), or the
   transaction-ID list doesn't match the header's commitment → drop, disconnect (no ban). A failed seal says
   nothing about the block: the block is not marked invalid, and is accepted when it comes with a good seal.
4. A stateless rule we can already check with the transactions we hold fails (gas, base price) → drop, don't forward.
5. Transactions missing → **send** `GetTxs(missing)` to the announcer, and **don't wait** for the reply before
   step 6.
   - `NotFound` for some → `GetTxs` to another peer that announced the same block. With no other announcer yet,
     the request is dropped, and the next peer to announce the block, or to list its header in a sync, is asked
     (4.5 step 1): at once for an announced block, and within the sync's window for a listed one (3.5 step 4).
     Until then the node asks the block's announcers again by itself, every `request_timeout` (4.5 step 5): a
     peer that forwarded the block before it held the transactions (step 6) holds them once it has validated
     the block, and tells nobody.
   - Invalid signature → ban that peer (policy). The block stays pending until a valid signature arrives.
6. First block we received at this height, and our current chain has no block at that height (4.5 step 6) →
   `BlockAnnounce` to **all pool peers except the peer it came from**, right now, in parallel with step 5 and
   before validation, so the fetch delay doesn't compound across hops. Otherwise → don't forward now.
7. The block is validated, **state included**, and joins our current chain (it extends the tip, or we switch to its
   branch; 4.5 step 10, 4.6):
   - we forwarded it in step 6 → `BlockAnnounce` to **all non-pool peers**;
   - we did **not** forward it in step 6 (it was not the first at its height, or our chain already had a block
     there) → `BlockAnnounce` to **all peers**,
     pool and non-pool. This holds for any block that becomes part of our chain, a plain extension of the tip
     included: if the first block at a height turns out invalid, the valid competitor must still reach pool peers.
8. Invalid → drop. **No ban**: the peer may have relayed it honestly before validating. A block of a side
   branch is stored without state validation and is not forwarded.

### 2.6 Received `GetHeaders` / `Headers`

See section 3 (header sync and gap filling).

### 2.7 Own block found: received `CandidateSeal(block_hash, seal)`

1. `block_hash` is not a candidate we announced on the current tip and still remember → ignore, no penalty: the
   tip moved, or the seal is late (6.5).
2. The seal fails (6.1) → disconnect. The candidate stays: another seal may complete it.
3. `BlockAnnounce(header, seal, List[tx_id])` to **all peers**, pool and non-pool: we validated it ourselves.
4. Serve the `GetTxs` that follow (2.3).

**Received `Candidate(header)`, on a miner:**

1. Not a miner, or syncing → ignore.
2. Its parent is not our tip → ignore, no penalty: a block is on its way to one of us.
3. Its target or base price is not what the rules give on that parent → disconnect, as for a block's header.
4. It replaces the candidate we held from this peer: one per peer. A tip change drops them all.
5. When the sealing loop finds a seal for a candidate still held: `CandidateSeal(block_hash, seal)` to the peer it
   came from, and to nobody else.

### 2.8 End-to-end examples

Who sends what to whom in common situations. Notation:

- `P1…P4` = producers (pool peers).
- `N` = a non-pool peer.
- `W` = a wallet.
- `New` = a node syncing from genesis.
- `[...]` = local work.

#### Connection setup

```
P1 ── Handshake(version, network, relay_txs, tip, work) ──▶ P2
P2 ── Handshake(version, network, relay_txs, tip, work) ──▶ P1
P1 ⇄ P2  session authentication (hybrid PQ signature, 1.2)
[both: agree version → register that version's flows]
[if P2's total work > ours → start sync, section 3]
```

`relay_txs` decides how blocks are forwarded to this peer: a pool peer gets them after the cheap header checks, a
non-pool peer only after validation.

#### A transaction enters the network

```
W  ── Handshake(relay_txs = false) ⇄ P1      (a wallet is a peer like any other)
W  ── TxAnnounce(t) ──▶ P1
P1 ── GetTxs(t) ──────▶ W
W  ── Txs(t) ─────────▶ P1               [valid on the tip's state; verify signature → pool]
P1 ── TxAnnounce(t) ──▶ P2, P3           (not to W)
P2 ── GetTxs(t) ──────▶ P1
P1 ── Txs(t) ─────────▶ P2               [verify signature → pool]
P2 ── TxAnnounce(t) ──▶ P3, P4           (not to P1: it announced t to P2)
P3 [already fetching t from P1 → ignores P2's announce, keeps P2 as a fallback source]
```

Each node downloads the signature **once** and forwards only **after** verifying it and admitting the transaction to its
pool, which means it is valid on the node's own tip.

#### A producer finds a block, peers already hold its transactions (the common case)

```
P1 ── Candidate(header of B) ──▶ M     (M = a miner peer of P1; it holds candidates of P2, P3 too)
M  [draws B among its candidates, finds a seal]
M  ── CandidateSeal(B, seal) ──▶ P1     (to P1 alone)
P1 [seal ok → block B]
P1 ── BlockAnnounce(B) ──▶ P2, P3, N, M     (P1 validated B, so it goes to all its peers)
P2 [PoW ok, holds all transactions]
P2 ── BlockAnnounce(B) ──▶ its pool peers     (right after the cheap checks)
P2 [B extends the tip → apply to the state: nonces and balances ok]
P2 ── BlockAnnounce(B) ──▶ its non-pool peers     (only after validation)
```

No transaction traffic at all: a block is a header plus IDs.

#### A block arrives with a missing transaction

```
P2 ── BlockAnnounce(B: t1, t2, t7) ──▶ P3
P3 [PoW ok; holds t1, t2; t7 missing → B is pending]
P3 ── BlockAnnounce(B) ──▶ its pool peers     (forwarded before validation)
P3 ── GetTxs(t7) ──▶ P2                           (from the announcer)
P2 ── Txs(t7) ─────▶ P3                           [verify t7's signature → validate B → apply B]
P3 ── BlockAnnounce(B) ──▶ its non-pool peers
```

#### The announcer doesn't hold the transaction either *(policy)*

A pool peer forwards a block before validating it, so it may not hold all its transactions yet:

```
P2 ── BlockAnnounce(B) ──▶ P3        (P2 itself is still fetching t7)
P3 ── GetTxs(t7) ────────▶ P2
P2 ── NotFound(t7) ──────▶ P3
P3 ── GetTxs(t7) ────────▶ P4        (P4 also announced B to P3)
P4 ── Txs(t7) ───────────▶ P3
```

With no other announcer, P3 asks P2 again after `request_timeout` (4.5 step 5). Nothing else would tell it
that P2 holds `t7` by then: P2 announces a transaction when it pools it, and `t7` joined P2's chain with B.

```
P2 ── BlockAnnounce(B) ──▶ P3        (P2 itself is still fetching t7; P3's only peer)
P3 ── GetTxs(t7) ────────▶ P2
P2 ── NotFound(t7) ──────▶ P3
P2 [t7 arrives → validate B → apply B]           (t7 is in B: not pooled, not announced)
P3 ── GetTxs(t7) ────────▶ P2        (`request_timeout` after the first request)
P2 ── Txs(t7) ───────────▶ P3        [verify t7's signature → validate B → apply B]
```

#### A node without a pool

```
P1 [validated B]
P1 ── BlockAnnounce(B: t1..t200) ──▶ N
N  ── GetTxs(t1..t200) ───────────▶ P1     (N holds no transactions)
P1 ── Txs(t1..t200) ──────────────▶ N      (P1 holds all: it validated B before announcing)
N  [validate, apply] ── BlockAnnounce(B) ──▶ its peers (after validation)
```

#### Unknown parent

```
P2 ── BlockAnnounce(B102) ──▶ P3            (P3 doesn't know B101)
P3 [don't store, don't forward]
P3 ── GetHeaders(locator) ──▶ P2
P2 ── Headers(B101, B102) ──▶ P3            [check links + headers]
P3 ── GetBlockTxIds(B101, B102) ──▶ P2
P2 ── BlockTxIds ─────────────────▶ P3      [check each list against its header's commitment]
P3 ── GetTxs(B101's missing) ──▶ P2         (block by block)
P3 ── GetTxs(B102's missing) ──▶ P2
```

Each block received this way is then handled like a `BlockAnnounce` (forwarding included).

#### New node sync from genesis (testnet: no snapshots)

```
New ── Handshake ──▶ P1                      (learns P1's tip + total work)
New ── GetHeaders(genesis) ──▶ P1
P1  ── Headers(1..k) ────────▶ New           (repeat until P1's tip)
New ── GetBlockTxIds(1..j) ──▶ P1
New ── GetTxs(block 1) ──────▶ P1            (block by block)
P1  ── Txs ──────────────────▶ New           [verify signatures, validate, apply block 1 to the state]
...  until the tip
New [synced] → handles BlockAnnounce / TxAnnounce like any node; starts mining (if a producer)
```

#### Two blocks at the same height

```
P1 ── BlockAnnounce(A, height 100) ──▶ P3     first at 100 → forward; extends the tip → apply
P2 ── BlockAnnounce(A', height 100) ─▶ P3     second → stateless checks, store, do NOT forward;
                                              its nonces and balances are NOT checked
...
P4 ── BlockAnnounce(C, height 101, parent A') ──▶ P3
P3 [A' chain now has more work → switch: revert A, apply A' then C, checking nonces and balances]
P3 ── BlockAnnounce(A') ──▶ peers             (forwarded now that P3 switched to it)
P3 ── BlockAnnounce(C) ───▶ peers
```

Peers that never got A' and receive C fall into 2.5 step 2 (unknown parent → `GetHeaders`).

#### Reorg

```
P3 switches from chain …A to chain …A'–C
P3 ── GetTxs(only transactions A'/C hold that P3 lacks) ──▶ announcer   (before the switch: a block
                                                                         with a missing transaction is pending)
P3 [revert A: from its undo record]
P3 [apply A', then C: every nonce and balance checked]
```

Transactions of the abandoned block A go back to P3's pool if they are still valid on the new chain and not included
in it. Nothing is sent for this.

#### A fork that fails state validation

```
P3 on chain …A–B.  Stored side branch A'–C'–D' gets more work.
P3 [revert B, A; apply A' ok; apply C' → a transaction has a wrong nonce]
P3 [mark C' and D' invalid; A' alone has less work than A–B → revert A', apply A, B again]
```

No message is sent and nobody is penalized: the peers that relayed C' forwarded it before, or without, validating its
state. The PoW on C' and D' is the cost of this to whoever made them.

#### Invalid signature

```
X  ── Txs(t, invalid signature) ──▶ P1
P1 [verify fails] → ban X for ban_duration, disconnect
P1 ── GetTxs(t) ──▶ next announcer of t (if any)
```

If a pending block needs `t`, it stays pending until a **valid** signature arrives from one of its announcers, or until
it is forgotten.

#### Invalid block relayed

```
P2 ── BlockAnnounce(B) ──▶ P3       (B passes PoW, fails a later rule, e.g. a sender's balance is too low)
P3 [validation fails] → drop B; do NOT forward to non-pool peers; NO ban of P2
```

P3 may already have forwarded B to its pool peers. Each of them rejects it the same way.

---

## 3. Header sync and gap filling

Copied from Bitcoin's **headers-first sync** (Bitcoin Core since 0.10, 2015). One mechanism covers three situations:

| Situation | Trigger |
|---|---|
| A block arrives whose parent we lack (gap of 1 block or of thousands) | `BlockAnnounce` with an unknown parent (2.5 step 2) |
| A peer has a better chain | Its `work` in the `Handshake` is higher than ours (2.1 step 3) |
| A new node joins | It knows only genesis (testnet: no snapshots, replay from genesis) |

### 3.1 Messages

- `GetHeaders(locator, stop_hash?)` → `Headers(List[(header, seal)])`
- then `GetBlockTxIds(List[block_hash])` → `BlockTxIds` + `NotFound` (2.4)
- then `GetTxs(List[tx_id])` → `Txs` + `NotFound` (2.3)

`Headers` carries each header with its seal, and no transactions. A block's transaction-ID list can be long, so it
is fetched separately, after the header chain's links and each header's target, proof of work and base price were
checked (3.5 step 1). A seal is at most 18,460 bytes (a coinbase transaction of up to 16,384 bytes and two
Merkle branches), so a reply of 2,000 headers is at most about 37 MB; a seal from a miner that works on this
chain alone is under 250 bytes.

### 3.2 The block locator: how to walk back without knowing the missing hashes

We don't send the hashes we're missing; we send hashes we **have**. The peer holds the full chain and finds where
ours and its own meet.

The locator lists blocks **from our best chain**, from the tip backwards:

- the **10 most recent**, one by one;
- then with a **doubling step** (2, 4, 8, 16, … blocks apart);
- **always ending with genesis**.

```
locator = []
step = 1
h = tip_height
while h > 0:
    locator.append(hash_at(h))
    if len(locator) >= 10:
        step *= 2
    h -= step
locator.append(genesis_hash)
```

Size is about log₂(height) + 10 hashes: ~30 hashes (~1 KB) for a million blocks.

- The dense first 10 entries find a **recent** fork exactly. Recent forks are by far the most common.
- The doubling steps find an **old** fork in a few dozen hashes, at the cost of a few headers sent twice.
- Genesis guarantees a match on the same network.

### 3.3 Serving `GetHeaders` (the peer's side)

1. Go through the locator in order. The first hash on our best chain is the **fork point**. Nothing matches (not
   even genesis) → a different network → disconnect.
2. Reply `Headers` with our headers after the fork point, up to a maximum count (Bitcoin: 2,000) or up to
   `stop_hash`.

### 3.4 Examples

Our chain ends at block 100. A peer announces block 105, whose parent (104) we lack.

```
Our locator (heights): 100 99 98 97 96 95 94 93 92 91 | 89 85 77 61 29 | 0
                        └──────── 10 one by one ─────┘   └─ doubling ─┘  genesis
```

| Case | First locator entry on the peer's chain | Peer replies |
|---|---|---|
| A. Same chain, we're just behind | 100 | `Headers(101 … 105)`: all the middle blocks, in one round trip |
| B. We forked at 95 (our 96–100 are a side chain) | 95 | `Headers(96′ … 105)`: its branch from the fork point |
| C. We forked long ago, at 70 | 61 | `Headers(62 … )`: a few blocks before the real fork; we skip the ones we have |

### 3.5 Receiving `Headers`

1. The first header must link to a block we know (the fork point), and each next header to the previous one. Each
   must pass the header checks of a relayed block (4.5 step 3): the target its ancestors prescribe, its seal as
   that target's worth of work (6.1), the base price its parent prescribes, and a timestamp after its parent's
   (6.3). Otherwise → drop, disconnect.
   The seal is kept with the queued header and becomes the block's.
2. Store the headers. We now know the peer's chain and its total work, before downloading any transaction.
3. The reply was full (= maximum count) → `GetHeaders` again, with a locator built from the **last header received**,
   so the peer continues from there. Repeat until a reply is shorter than the maximum: we've reached the peer's tip.
   A header stamped more than `F` ahead of the local clock (6.3) ends the listing where it stands, full reply or
   not: it and the headers after it are not taken, no further page is asked for, the peer is not penalized, and
   the work-claim check of 3.8 does not hold it to the work it claimed. The peer's next announcement of a block we cannot link
   lists them again.
4. **Download the blocks' transactions block by block**, in chain order, from the same peer: `GetBlockTxIds` for
   the transaction-ID lists (several blocks per request), then `GetTxs(the IDs we lack)`. Each block then goes
   through stateless validation and is stored (section 4). Its nonces and balances are checked when it joins the
   current chain: at once if it extends the tip, otherwise when the new chain has more work and the node switches
   to it (4.6).
   - **A block that is already pending.** A header of the sync may be of a block the node holds as pending,
     from an announcement or from another peer's sync. The peer is then another source of it, and the block joins
     this sync's window like the others: what it lacks is asked for within the window's blocks in flight, not all
     at once. A peer's headers can cover every pending block; asking for all they lack in one go would queue more
     requests than a peer's send queue holds (2, "One message for many IDs"), which drops the peer at every
     redial. One pass asks for at most 4,096 transactions for the same reason (`max_sync_txs_per_pass`), or for
     one block's if that block alone lacks more; the rest of the window follows as its blocks are stored. A block
     that is in the window with every request for it given up (`NotFound`, a timeout) is asked for again when
     the peer lists it again: it goes back to the head of the sync's queue, so within the same caps.
   - **When a sync's block goes.** A sync's pending block can be forgotten, by age or past the held-bytes cap
     (4.5 step 8). A queued header whose parent is gone by the time its ID list arrives (the headers linked in
     step 1, so this node forgot that parent) then ends the sync there, with no fault of the peer's: its queued
     headers are dropped, and the peer's next announcement of a heavier chain starts another sync, as on any
     chain the node falls behind. A page already asked for continues from the old position and may not link: if
     it does not, it is dropped when it arrives, again with no fault of the peer's.
     A page can also link and still hang from forgotten headers: the last header the peer sent is kept as the
     place a paused sync resumes from, and the headers under it are not. The Work rule (4.1) reads ancestor
     headers, so the target such a page must carry is then unknown. A header whose target cannot be computed is
     not judged by it: the sync ends there in the same way, and the peer is not disconnected for a wrong
     target. Its seal, checked against the target it carries, and its base price need no ancestor but the
     parent, so a header that fails either still disconnects the peer. The same holds for a block whose parent the node holds while an ancestor the rule reads is gone: it is handled
     as a block with an unknown parent (4.5 step 2).

*Later optimization* (Bitcoin): download blocks from **several peers in parallel**. Bitcoin uses a moving window of
1,024 blocks with at most 16 in flight per peer.

### 3.6 Small gaps vs big gaps

- **Small gap** (we missed a few blocks): one `GetHeaders` round trip, one `GetBlockTxIds`, then `GetTxs` only for
  transactions we lack. These are usually few, since transaction relay already gave us most of them.
- **Big gap** (offline for days, or a new node): many `GetHeaders` rounds, then nearly every transaction is missing,
  so it's
  a bulk download. This is where parallel download pays off.
- **Forwarding during sync** *(policy)*: don't announce the historical blocks we fetch; peers already have them.
  Announce only our new tip once caught up. A block that arrived as a normal `BlockAnnounce` with a short gap is
  forwarded by the normal rules (2.5) once its gap is filled.

### 3.7 When is a node synced? *(policy)*

- Synced = the last `Headers` reply was shorter than the maximum, **and** every block up to that tip is validated
  and applied to the state. A listing that ended at a header stamped more than `F` ahead of the local clock (3.5
  step 3) counts as ended too, at the last header taken: the node does not accept the rest yet, so it is synced,
  and mines, on what it took.
- Bitcoin additionally treats a node as still syncing while its tip's timestamp is more than 24 h old.
- **Before synced: don't mine.** Mining is only on a fully validated chain. The node still serves what it has.
- **A sync request has a deadline.** The node waits for a peer's `Headers` and `BlockTxIds` replies
  before it mines again, and any peer can start a sync at no cost: by claiming more work in its `Handshake`, or by
  announcing a block with an unknown parent, which is asked about before any proof of work is checked. A peer
  that has not answered a `GetHeaders` or a `GetBlockTxIds` within `request_timeout` of the request is
  disconnected, and the node mines again if no other peer is mid-sync. Each request has its own deadline, counted
  from when it was sent. A sync can also wait with no request in flight: for the headers and pending blocks held
  from the peer to fall under their cap (3.8). That count includes the pending blocks the peer announced, which
  end without an event of the sync. So every tick looks at each sync again: the wait lasts at most until those
  blocks are forgotten (4.5 step 8), and what the sync asks for next has a deadline.

### 3.8 DoS: fake low-work header chains

- An attacker can fork from far back (even genesis), where difficulty was low, and send a long chain of cheap but valid
  headers to fill our memory.
- **Bitcoin's defenses:**
  - a built-in **minimum chain work** constant: a header chain isn't accepted until its total work exceeds it;
  - since v24 (2022), **headers presync**: download the peer's headers keeping only a compact commitment, check that
    their total work beats our chain, and only then download them again and store them.
- **How we handle it is open** (3.9). Candidates:
  - testnet: cap the headers we hold from a peer beyond our best chain until their total work exceeds ours, and
    disconnect a peer whose header chain ends with less work than it claimed in its `Handshake`;
  - mainnet: Bitcoin's presync.

### 3.9 Open questions

- Maximum headers per reply (Bitcoin's 2,000?), and blocks per `GetBlockTxIds`.
- Parallel transaction download across peers: testnet or later?
- A `GetBlockBodies` message returning a block's transactions directly, to save the ID round trip when a node
  holds none of them (sync from genesis).
- The exact "synced" definition (tip age?).
- **Fake low-work header chains (3.8): how to handle them**, on testnet and on mainnet (cap per peer + work-claim
  check, a minimum-chain-work constant, or Bitcoin's presync).
- Sync from a snapshot (a node's own choice, outside the protocol) and a chain proof: section 7. Fast sync, by
  proofs of the signatures: section 8.

---

## 4. Node work per message

Section 2 lists what a node **sends** for each message. This section is the **local work** in between: the checks, the
state they read and change, and which storage event of section 5 (E1–E10) applies. Header sync (`GetHeaders` /
`Headers`) is section 3; block production is section 6. Choices that are the node's own and not rules of the protocol
are marked *policy*. Discovery traffic is handled by `discv5` (section 1).

### 4.0 State and where it lives

| State | Lives in (section 5) |
|---|---|
| Authorized transactions: body + authorization | table `txs` (5.1): in the pool or in a stored block; map `held_for_pending` (5.2, memory only): listed by a pending block and in neither. A `txs` row may also hold a body alone, with no signature verified: a sync of an interval from proofs writes one for a covered transaction the node holds no signed copy of (8.5, 8.7) |
| Transaction pool: transactions valid on the tip's state, one per sender | maps `pool`, `by_sender`, `by_priority_fee` (5.2); membership persisted in table `pool_members` |
| Waiting transactions: verified, not in the pool, may be valid in another block or on another branch | map `waiting` (5.2), memory only, bounded, short TTL |
| Verdicts on authorizations | **authorized** = present in `txs`, with its authorization or as a body alone (8.7), or in `held_for_pending`; **invalid signature** = map `invalid_signatures`, keyed by `(tx_id, H(authorization bytes))` |
| Stored blocks (all forks; stateless validation passed) and their total work | tables `headers`, `block_txs`, `tx_blocks` |
| Current chain and tip | tables `main_chain`, `chain_meta` |
| **Account state at the tip: balance, nonce, alert level and the time the alert was raised, per address** | table `accounts` (5.1), with the executor's cache in front of it (4.2) |
| Config rows of the accounts that declared a config: the stored config with key hashes, a cancel count and a pending change (read and written by the executor's rules for the transaction kinds, which the node does not call yet) | table `account_configs` (5.1), read from the storage and not cached (4.2) |
| The queue of delayed transfers and its next sequence number (read and written by the executor's rules for the transaction kinds, which the node does not call yet) | tables `delayed_transfers` and `delayed_meta` (5.1), read from the storage and not cached (4.2) |
| Undo records of the current chain's blocks | table `block_undo` (5.1) |
| Pending blocks and the transactions only they need | maps `pending_blocks`, `waiting_on_tx`, `waiting_on_parent`, `listed_by_pending`, `held_for_pending` (memory only) |
| First block received per height | map `first_seen_at_height`, read together with the current chain (4.5 step 6) |
| Invalid blocks | `status` in table `headers` (stored blocks that failed state validation), map `invalid_blocks` (the rest) |
| Requests in flight, what each peer has | maps `in_flight`, `known_inventory` |
| Bans | table `bans` |

### 4.1 Two levels of validation

A block is valid when every rule below holds. The rules split by what they read:

| Rule | Reads | Level |
|---|---|---|
| **Work**: the target is the one the difficulty adjustment prescribes, and the header meets it | ancestor headers | stateless |
| **Commitment**: the Merkle root of the transaction-ID list equals the header's `tx_list_commitment`; no ID twice | header + IDs | stateless |
| **Amount**: every transfer has a positive amount | the block's transactions | stateless |
| **Price**: `base_price` is the value computed from the parent header's base price and gas; every transaction has `price ≥ base_price` | parent header, the block's transactions | stateless |
| **Timestamp**: `timestamp` is greater than the parent header's. A timestamp more than `F` ahead of the local clock is not a rule of the block but of when a node accepts it (6.3) | parent header | stateless |
| **Authorization**: the sender's definition accepts the body and the authorization. Under the default definition: the public key hashes to the sender's address, and the signature on the body's hash verifies under it, in the network's signature scheme | account state, the transaction | **state**; verified once, on arrival (4.4) |
| **Nonce**: each transaction's nonce equals its sender's nonce at that point of the block | account state | **state** |
| **Balance**: each sender's balance at that point covers the transaction's debit: amounts sent + `gas × (base_price + priority_fee)` | account state | **state** |
| **Gas**: the header's `gas` equals the sum of its transactions' gas, each computed in the state the transaction executes against and `≤ gas_max`; the total is `≤ block_gas_limit` | account state, the block's transactions | **state** |

- **Stateless validation** needs the block, its transactions and its ancestors' headers. It runs once for every
  block, on every branch, before the block is stored (4.5 step 9).
- **State validation** is the executor applying the block to `accounts` (4.2). It runs **only when the block joins
  the current chain**: when it extends the tip, or when the node switches to its branch (4.6). A block of a side
  branch is stored with its state unchecked.
- **The Authorization rule is a state rule**: the definition it is checked under is the sender's, the default
  one in the first version, which is implicit in the address (item 29). It
  is verified **once**, when the transaction arrives, under the sender's definition at the tip, and the verdict is
  kept. An account has one live transaction, and along one chain a definition changes only by a transaction of the
  account, which uses the nonce, so the verdict holds for as long as the transaction is live there. Across a reorg
  it may not: *open* (4.9). Under the transaction kinds of item 30 a definition can also change without the
  account's nonce (*Pool rules and block rules* below). In the first version every definition is the default one, so the check is
  `sender = H(public key)` and a valid signature, and it gives the same answer on every branch.
- **Pool rules and block rules.** The pool is stricter than a block:

  | | Pool (admission, 4.4) | Block (this table) |
  |---|---|---|
  | Nonce | the account's nonce at the tip, and one transaction per account | the sender's nonce at that point of the block; an account may have several transactions in a block, with consecutive nonces |
  | Balance | covers the most the transaction can cost: amounts + `gas × price`, with the gas at the tip's state | covers the debit at the block's base price: amounts + `gas × (base_price + priority_fee)`, with the gas at that point of the block |

  The bound checked at admission still holds at inclusion: `base_price + priority_fee ≤ price` in
  every block that may include the transaction, and along one chain its gas cannot rise, since a record is never
  removed and the sender's definition changes only by a transaction of the account, which uses the nonce. A
  revert can raise it: the pool is checked again (E6).

  The transaction kinds of item 30 lose this. Along one chain a transaction's gas, and whether it is valid at
  all, can change through another account (a watchtower whose alert turns a transfer that pays now into one
  that waits, or a guardian whose config changes) and through time alone: an alert expires, and the
  account's own pending config change becomes due, without any transaction. How
  the pool and the template follow such changes, once the node runs these kinds, is *open* (4.9).
- **Gas is stateful**: a function of the body and of the state the transaction
  executes against, under the cost schedule in force, computed before the transaction executes. Its parts are
  the authorization (one signature verification under the default definition), a fixed
  cost per balance change, the size of the body, and the growth of the state. Two things are read from the
  state: the sender's definition, and whether each recipient has a record, since a transfer that creates one
  pays for it. So the Gas rule is a state rule: it is checked when the block is applied, not when it is stored,
  and a side-branch block is stored with its `gas` unchecked.
- **The amount of a transfer is positive** (Amount rule). The reason: an account exists as
  soon as its address receives a transfer or a reward, and whether it exists decides the gas of the
  transfers that pay it. With positive amounts and a positive reward, a record that was created holds a balance,
  and one that spent everything has a nonce above zero, so **a record exists exactly when its balance or its
  nonce is not zero**. The `accounts` table then needs no marker for an account that exists and is empty: no row
  means no record. A zero amount would move nothing and create such an empty record.
- There are no skipped transactions: one transaction failing a state rule makes the whole block invalid.
- An empty block is valid.
- A transaction cannot appear twice on one chain: its nonce is used up the first time. No separate rule is needed.

### 4.2 The executor

The executor is a component of the node, not a separate role. It owns the account state:

- Table `accounts` (5.1): address → `(balance, nonce, alert level, time the alert was raised)`, the state
  **after the current tip**. An address with no row has balance 0, nonce 0 and no alert. The config is not in
  the record (item 29): it is in `account_configs`, and since the node does not run the rules that read that
  table yet, every transaction it applies is checked under the default definition, which is implicit in the
  address. No rule the node runs writes the alert yet; below, a record is written `(balance, nonce)`.
- Table `account_configs` (5.1): address → the account's config row: the stored config, as a
  transaction carries it, with each key as its hash, a cancel count and one pending config change
  (item 31). An address with no row declared no config. The node's rules do not read or write
  it yet; the executor's rules for the transaction kinds do (item 30), and they read it only as the config
  in force at a block's timestamp.
- Tables `delayed_transfers` and `delayed_meta` (5.1): the **queue of delayed transfers**, one row per
  transfer that waits, under the key `(release time, sequence number)`, and the next sequence number to give
  out. The storage reads the queue in key order: the first row at or after a key. The executor's rules for
  the transaction kinds write a row when a transfer comes to wait, and the release phase of a block reads,
  deletes and rewrites rows (item 30); the node calls neither yet, so the queue is empty and
  the counter is 0 everywhere.
- A **cache** of account records in memory, in front of the table. Reads go through it. A block's changes are made in
  it and written to the table when the block is connected or disconnected, in the same write batch that moves the tip
  (E4, E5). So the table always matches `chain_meta.tip`, and a restart loads the state instead of rebuilding it
  (E9).
- Table `block_undo` (5.1): for each block of the current chain, its **undo record**: every state row the block
  wrote, as it was before the block. A state row is a row of `accounts`, `account_configs`,
  `delayed_transfers` or `delayed_meta`, key and value together. The record holds one
  entry per row, however many times the block wrote it, in key order: by table in that order, then by key. A
  row that did not exist before the block is held as absent, which for `accounts` is the empty record, for
  `account_configs` no definition, for `delayed_transfers` no transfer and for `delayed_meta` the counter
  at 0.
- Nothing else: no history, no per-block snapshots, no state root.

`accounts`, `account_configs`, `delayed_transfers` and `delayed_meta` are the **execution state**: what the rules read when a
block is applied. The executor reads them and no other table. Its cache holds account records alone. While a block is applied, the rows it has read and written are held in front of the tip's state, table by table for all four, each row with its value at the tip for the undo record; a transaction that fails takes back what it wrote. The queue is also read in key order there: the first row at or after a key is the lower of the first the block wrote and the first the storage holds that the block has not written, so a row the block deleted is stepped past. A row put in the queue takes the counter's value as its sequence number and moves the counter past it; the counter is the number after the last one given out, so the greatest sequence number a row takes is 2^64 - 2, and a row after it is refused with nothing written. The rules of item 30 call these operations. `block_undo` is node storage, like the blocks and the transactions: the executor writes a block's
record and does not read it. The node reads the record of a block it disconnects and hands it to `revert` (E5).

Operations:

- **`apply(block)`**, for the block after the tip. The header's `release_commitment` must be the root of the
  empty list (6.1): a block of the original transaction releases nothing. For each transaction, in block order: compute its gas in the
  state at that point (4.1); check the Nonce and Balance rules, that the gas is `≤ gas_max`, and that it is
  authorized: its signature was verified on arrival (4.4), or its row holds the body alone (8.7); then raise the
  sender's nonce
  by one, debit the sender (amounts + `gas × (base_price + priority_fee)`, with the block's base price), and
  credit the recipients, creating the record of one that has none. The base fee (`gas × base_price`) is
  **burned**: nobody is
  credited. After the last transaction, check the Gas rule on the sum, and credit `addr_reward` with the block
  reward and the priority fees of the
  block's transactions (6.4). The changes stay in the cache until the whole block passed; E4 then writes them,
  with the block's undo record: the earlier value of every state row the block wrote, in key order. If a
  transaction fails its check, the block's changes are discarded and the block is reported invalid: the state is
  unchanged.
- **`apply_kinds(block, signers)`**, for a block of the account design after the tip, which the node does not
  call yet (item 30). First the **release phase** on the state the parent left, at the block's timestamp; the
  commitment to its outcomes must be the header's `release_commitment` (6.1). Then each transaction in block
  order under the rules of item 30, with the keys that signed it, then the Gas rule on the sum and the
  producer's income, as for `apply`. A phase or a transaction that fails leaves the state unchanged.
  `block_fields` gives what a header of such a block must carry, its `gas` and its `release_commitment`,
  and `release_outcomes` the outcomes themselves; both write nothing.
- **`revert(block, undo record)`**, for the tip block only, with the record the node read from `block_undo`.
  Write back the earlier value of every row in the record; a row whose earlier value is absent is deleted. It
  reads no transaction and no state. The state is then the one after the parent; E5 writes it and deletes the
  undo record.
- **`view(address)`** → the account's record at the tip. Incoming transactions are validated against it (4.4).

What this relies on:

- **A block can be reverted only while its undo record is kept.** The transactions alone are not enough: a
  config change does not hold the row it replaces, and nothing in a block lists what its release phase did. How many blocks back the
  records are kept, and so how deep a reorg the node can follow, is *open* (4.9). On testnet: all of
  them.
- Two nodes hold the same state because they applied the same blocks. Nothing in the protocol lets them compare it;
  a bug in one executor shows up as a disagreement on a block's validity.
- The reward is minted **after** the block's transactions, so a producer cannot spend it in
  the same block.

### 4.3 `TxAnnounce(List[tx_id])`

An announcement carries transaction IDs and nothing else. The node decides which ones to fetch; nothing about
a transaction is validated here. Its data is validated when it arrives (4.4). One exception needs no fetch: a
transaction the node holds only with a reverted block (in `txs`) or for a pending block (in `held_for_pending`)
was validated when it was first held, and is placed from that data (step 1, E10).

Per `tx_id`:

1. Held, in `txs` or `held_for_pending` (authorized) or in `waiting` (verified) → ignore, unless it is not in
   `waiting` and is either in `held_for_pending` or in `txs` and in neither the pool nor a block of the current
   chain (held with a reverted block): then place it from the data held, as E1 from step 3, with no fetch and no
   second verification of a signature that verified (E10). One also in `waiting` lost to the pool's transaction
   already; placing it again would change nothing. A `txs` row that holds the body alone is not placed, and
   once no pending block lists it and no block of the current chain includes it, it counts as not held (8.7).
2. In `in_flight` → add this peer as a fallback announcer. Otherwise, from an outbound peer, send `GetTxs` to
   this peer and add an `in_flight` entry (E10).
3. Otherwise, from an inbound peer (2.2 step 3): in `delayed_requests` → add this peer to its announcers.
   If not, add an entry there. The new entries of one announcement form a batch, and the node emits
   `DelayTxRequests(batch, inbound_tx_request_delay_millis)`: its clock counts whole seconds, so the transport
   keeps the time and calls the node back when the delay ended. The node then removes the batch's entries and
   handles each transaction, by steps 1 and 2, as if its announcers that are still connected announced it
   then, in the order they did, each as an outbound peer: the first is asked unless the transaction arrived
   or was requested meanwhile, and the others are its fallbacks. An entry is not renewed, so a peer that
   repeats its announcement does not put the request off. With `inbound_tx_request_delay_millis` zero an
   inbound peer is handled as an outbound one.

The node asks what is in memory first: the pool, `held_for_pending`, `waiting` and `in_flight`. A transaction
any of them has is settled with no storage read (one held for a pending block may have a copy in `waiting`
too). Only then is `txs` read: once to learn
whether the transaction is stored, once more for the blocks that include it if it is, and a third time for its
data if no block of the current chain does.

### 4.4 `Txs(List[tx])` (response to `GetTxs`)

Per transaction (body + authorization):

1. Malformed or over the size limit → protocol violation (4.8).
2. **Never includable** → don't admit or forward; protocol violation (4.8), since an honest node never forwards such a
   transaction: a signature scheme other than the network's, a new account definition (not supported in the
   first version), an amount that is not positive (Amount rule, 4.1), or gas `> gas_max` even if every recipient has a
   record, which is the least its gas can be.
3. **A pending block lists it** (`listed_by_pending`) → the block needs the transaction whatever the tip's state
   says of it, so its authorization is verified now, as in step 5. Valid → it is **held for validation**
   whatever happens next, since a competing branch may need it (4.6): in `held_for_pending`, in memory like the
   block, unless `txs` has it already. Invalid → E2; it is never
   held: the `tx_id` covers the body alone, so it would stand in for the real transaction in every block that
   lists the `tx_id`.
4. **State checks**, against the executor's `view` at the tip. They read a few records and cost little, so they
   come before the authorization, which is not worth verifying on a transaction that cannot execute.
   In this order:
   - **Nonce.** Below the account's nonce: expired (5.4) → refuse. Above it → refuse: an account has a single live
     transaction; the wallet sends the next one once this nonce is used.
   - **Gas.** Computed at the tip: it reads whether each recipient has a record (4.1). Above `gas_max` → refuse.
   - **Balance.** Below the most the transaction can cost, amounts + `gas × price` → refuse. It is not kept: the
     wallet sends it again once the account is funded.
   - **Replacement margin**, when the pool holds a transaction of this sender: both `price` and `priority` of
     the new one must be higher by at least `replace_bump` (*policy*), else → refuse. The margin is checked
     here, with the nonce and before the authorization.

   A refused transaction's authorization is not verified (unless step 3 did), and nothing is cached about it.
5. **Authorization, then the pool → E1** (section 5.3). Unless step 3 verified it already:
   `(tx_id, H(authorization bytes))` in `invalid_signatures` → the same failed pair again: invalid without
   verifying. Otherwise verify it under the sender's definition at the tip: the public key hashes to the sender's
   address, and the signature on the body's hash verifies under it.
   - **Invalid → E2:** cache the pair in `invalid_signatures`, ask the next fallback announcer, and, as the node's
     *policy*, **ban** the peer that sent it (4.8).
   - **Valid →** the verdict is kept and the authorization is not verified again (4.1; a reorg: *open*, 4.9).

   The transaction is now valid on the tip's state → **pool**. The pool holds **one transaction per account: the
   one with the account's next free nonce**. If it already holds one for this sender, the new one met the
   margin in step 4 and replaces it. The replaced one goes to **`waiting`**: it is verified and valid on the
   current state too, so another producer may put it in a block, and then the node already holds it. A
   transaction that skipped step 4 because a pending block lists it (step 3) and does not replace the pool's
   goes to `waiting` as well.
   Pool full, and the transaction does not replace one of the same sender → it enters only if its priority fee in
   the next block (5.2) is above the lowest in the pool and not below `last_evicted_priority_fee`; that
   lowest-paying transaction is then evicted (E7). Otherwise refuse. An evicted transaction is **dropped**, not
   moved to `waiting`: keeping it would hold in memory what was evicted to free memory.

   `price` is not compared with the base price here: the base price changes with every block. A pool transaction
   with `price` below the next block's base price is not eligible for it (6.2) and stays in the pool.
6. **Pending blocks waiting for it** (after step 3): look up `waiting_on_tx[tx_id]`. For each pending block there,
   remove the transaction from its missing set; a block with nothing missing left goes to step 9 of 4.5. This
   runs whatever the pool would say, and **before** the state checks of step 4: if one of those blocks joins the
   current chain, the transaction is included, and is neither pooled nor announced on its own.
7. **Forward:** `TxAnnounce` to pool peers not known to have it (`known_inventory`). Only a transaction
   admitted to the pool (now, or later from `waiting`, E6): one held only for validation reaches peers through the
   block that lists it (2.5).
8. **Producer:** the pool changed → template rebuild per 6.5.

A refusal in step 4 or by the pool in step 5 is never a violation: the peer may be on another tip.

### 4.5 `BlockAnnounce(header, tx_ids)`

Steps in the agreed order (2.5), with the local work.

1. **Known:** in `headers`, `pending_blocks` or `invalid_blocks` → ignore. If the block is pending, the peer is
   another source of its transactions: it is asked for those still missing with no request in flight, and is a
   fallback for those with one. So a block whose first request was given up does not wait to be forgotten.
2. **Unknown parent** (neither in `headers` nor in `pending_blocks`) → don't store, don't forward; fill the gap with
   `GetHeaders` to this peer (section 3). The PoW can't be checked without the ancestors.
3. **Parent marked invalid** → the block is invalid too: Ignore, no penalty (the peer may not know).
   **Cheap header checks**, no transaction needed. A failure of any of these → protocol violation (4.8), since an
   honest relayer makes the same checks before forwarding:
   - **size**: `len(tx_ids)` is at most what `block_gas_limit` allows at the minimum gas of a transaction;
   - **Work** rule: the target its ancestors prescribe, and the seal as that target's worth of work on this
     header (6.1). A block is never marked invalid for its seal: the hash does not cover it (item 23);
   - **base price**: equals the value computed from the parent header (Price rule, first half);
   - **timestamp**: greater than the parent header's (6.3);
   - **Commitment** rule, including no ID twice. It is the last of these: it hashes the whole ID list, and none
     of the checks before it reads the IDs (the size check takes only their count), so a peer pays for the proof of
     work before the node hashes its list.

   A block that passes them all and is stamped more than `F` ahead of the local clock is dropped here, with no
   penalty and no invalid mark (6.3): being ahead of the clock excuses none of the checks above.
4. **Checks with the transactions the node already holds** (all, some, or none of them): each has
   `price ≥ base_price` and positive amounts. Their gas is not checked here: it depends on the state (4.1). Any failure →
   the block is **invalid**: add to `invalid_blocks`, don't forward, **no penalty** (the relayer may not have held
   that transaction).
5. **Missing transactions** (in none of `txs`, `held_for_pending` and `waiting`; one in `waiting` is verified and
   counts as held)
   → send `GetTxs(missing)` to the announcer and don't wait. `NotFound` → ask another
   peer that announced the same block. An invalid authorization in the reply → E2; the block stays pending
   until a valid authorization of that transaction arrives.
   - **Asking again** (*policy*). While an announced block lacks transactions, the node asks
     its announcers for them again each time `request_timeout_secs` have passed since the block arrived or
     since it last asked this way: the earliest announcer still connected, with the later ones as fallbacks.
     A transaction with a request in flight is not asked for twice: the announcers become its fallbacks.
     This goes on until the block validates or is forgotten (step 8). A peer's later announcement of the
     block (step 1) does not restart the count: a peer that repeats its announcement would otherwise keep
     the others from being asked.
   - Why: a peer forwards a block before it holds the transactions (step 6) and answers `NotFound` until it has
     fetched them. It never says when it has: it announces a transaction when it pools it, and the one that
     completes the block there joins the chain with it instead. A node whose other peers announce the block
     asks them (step 1). A node with one peer, or whose peers all forwarded early, would have nobody left to
     ask: the block and every block on it would stay pending until forgotten, and a header sync would then
     bring them. A node whose only peer keeps no pool, and so holds none of a block's transactions when it
     forwards it, would follow the chain in steps of six block intervals.
   - A block that came by a header sync is not asked for this way: its sync asks for it, within its window
     (3.5 step 4).
   - One tick asks again for at most `max_sync_txs_per_pass` transactions, the lowest block first and the first
     block whole, so that a chain of pending blocks does not fill the peer's send queue (2, "One message for
     many IDs"); the blocks left are asked for at the next tick.
   - What this adds to what peers can make the node send: for each announced pending block, one round of
     requests per `request_timeout_secs`, to that block's announcers only. A peer is the first announcer of at
     most `max_pending_blocks_per_peer` pending blocks, and each of them carries a proof of work. The round
     is not a bound on a peer's own doing: a peer that announces a pending block again is asked at once,
     every time, for the missing transactions that have no request in flight, and becomes a fallback for the
     rest (step 1). That is before any check of the header and whoever announced the block first.
6. **Forward to pool peers now** (except the peer it came from and peers known to have it), **only if** it is the first
   block received at its height: `first_seen_at_height[height]` is empty and the current chain has no block at that
   height → set it and forward. Not first → don't forward now; forward later only when it joins
   the current chain (2.5 step 7). The current chain is asked as well because the map is memory only and is filled by announcements: after
   a restart, or for a block that came by header sync, it has no entry though the node holds a block at that height.
7. **Pending** when stateless validation can't finish yet: a transaction is missing, or the parent is pending. Put it
   in `pending_blocks` (header, transaction IDs, missing set, announcers, `first_received`, and when its
   transactions were last asked for, step 5), and register it in
   `waiting_on_tx` (per missing transaction), `waiting_on_parent` (if the parent is pending) and `listed_by_pending`
   (every transaction it lists). A pending block is **never rejected**. Transactions fetched for it are held
   for its validation and enter the pool only if the pool rules admit them. A transaction it lists that the node holds only in `waiting` is copied to
   `held_for_pending` now, so that it outlives `waiting_ttl` while the block
   is pending. Nothing is written: such a transaction is kept with the block, and the block is in
   memory (the principle opening 5.1).
8. **Forgetting a pending block**: on each new
   tip and on a timer, drop every `pending_blocks` entry whose `first_received` is more than `N` block intervals ago
   (`N` *open*, 4.9), and unregister it from the `waiting_on_*` maps and `listed_by_pending`. A transaction it alone
   held (in `held_for_pending`, listed by no other pending block) leaves that map and is offered to the pool once
   (E1 from step 3); refused, it is dropped. The block was never on disk, and that transaction is no longer: it
   was either only ever in memory, or it left `txs` when it left the pool (E6, E7). Nothing is penalized. If the
   block comes back, it is handled as new.
   *Policy:* when `held_for_pending` holds more than `max_held_bytes` (4.9), pending blocks are forgotten the
   same way, with their descendants, until it fits: the deepest first, a block's depth being how many pending
   blocks lie between it and a stored block; among blocks as deep, the one first received earliest; then the
   lowest hash. Only blocks that list a held transaction are forgotten, alone or shared with others, which a
   block's own list shows at the cost of its length. That can be sooner than `N` block intervals (item 25); it bounds the memory peers can make the node use.
   - Why this order: a block whose parent is stored validates as soon as its transactions arrive, and one deeper
     waits on every pending block below it. Near the tip, every candidate's parent is stored, so a block that has
     waited longest, likely stale, goes before a new tip candidate.
   - Why only blocks that list held bytes: one that holds nothing would go without bringing the map down.
     Shared bytes count for every block that lists them, so a peer that makes its blocks share their bytes
     gains no shelter by it.
   - A header sync's blocks are forgotten like any other: the cap is a bound with no exception. A sync that
     loses one ends when an ID list it asked for finds the parent gone (3.5 step 4), and the peer's next
     announcement starts another. Syncs fetch up to `max_blocks_in_flight_per_peer` blocks each at once, so the
     cap should fit what the expected number of syncing peers fetch, or their syncs lose their far ends.
   - It always ends within the cap: every held transaction is listed by a pending block the sweep may forget.
     Placing what a forgotten block released can evict a pool transaction that another pending block lists into
     `held_for_pending`, after the order was read: the sweep reads the order again until the map fits.
   - The node checks once it has handled each message, tick, local submission and own block (the steps that can
     hold more), so between checks the map can pass the cap by what one of those brings.
9. **Stateless validation completes**, once nothing is missing: all transactions held, in `txs`,
   `held_for_pending` or `waiting` (so every one was authorized on arrival; none
   is verified again), parent stored. Check the Amount
   rule and the second half of the Price rule over the whole block. The Gas rule waits for state validation.
   - **Passed → E3:** the block is written to disk with its total work, and with its transactions in
     `held_for_pending`; remove it from `pending_blocks` and `listed_by_pending`, and those transactions from
     `held_for_pending` (they are kept by `tx_blocks` from here on); release
     `waiting_on_parent[block_hash]` (its children try this step in turn); go to step 10.
   - **Failed →** `invalid_blocks`; drop it and its pending descendants, releasing their held transactions as in
     step 8; **no penalty** for the relayer.
10. **Fork choice and state validation**. The node follows the chain with the **most total work** among the
    stored chains that hold no block marked invalid: the sum, over its blocks, of the work each block's target
    represents, not the block count. Ties: stay on the current chain (after a switch that failed part of the way,
    the chain the node was on before it, 4.6 step 4). The tip is the best stored block whenever fork choice ends,
    so the block just stored is the only one that can beat it, and the two are compared without a search of the
    stored blocks. If a block of its branch then fails during the switch, the answer of 4.6 step 4 is known
    without a search as well: the chain the node was on. Nothing else stored had more work, the failed block
    takes the block just stored with it, and a tie goes to the chain the node was on. The stored blocks are
    searched only in the first fork choice after a start, where the tip is not yet known to be the best: a stop
    between storing a block and connecting it leaves a better one behind. For
    the block just stored:
    - **It extends the tip** → state validation: `apply` (4.2). Valid → E4; forward it (2.5 step 7: to non-pool
      peers, and to pool peers too if it was not forwarded in step 6). Invalid →
      E8: mark it invalid; the tip does not move.
    - **Its branch now has more work than the current chain** → switch to it (4.6).
    - **Otherwise** → it stays a stored side-branch block. Its nonces and balances are **not checked** now, and it is
      not forwarded to non-pool peers.
11. **New tip** → E6 (pool) and a template rebuild (6.5). Mine only on the tip, which is always fully
    validated.

**What is checked before forwarding:**

| Requirement | Before forwarding to pool peers | Before forwarding to non-pool peers |
|---|---|---|
| Parent known | yes (stored or pending) | yes (on the current chain) |
| Work and Commitment rules, size, base price | yes | yes |
| First block received at its height, with no block of the current chain there (else only when it joins the current chain, 2.5 step 7) | yes | yes |
| Price and Amount rules on the transactions already held | yes | (part of stateless validation) |
| All transactions held, each authorized (its signature verified, or a row that holds the body alone, 8.7) | **no** | yes |
| Price and Amount rules over the whole block | **no** | yes |
| Nonce, Balance and Gas rules (the block was applied to the state) | **no** | yes |

### 4.6 Switching to a fork

A stored side branch reaches more total work than the current chain (4.5 step 10). Its blocks passed stateless
validation; their nonces and balances have not been looked at. With `F` the last common block:

1. Stop mining.
2. **Revert** the current chain's blocks from the tip down to the one after `F`, newest first: `revert` (4.2) and E5
   for each. `accounts` is now the state after `F`.
3. **Apply** the branch's blocks from the one after `F` up to its tip, oldest first: `apply` and E4 for each. This is
   their state validation.
4. **A block `X` fails** `apply` → E8: mark `X` and every stored descendant invalid. `accounts` is the state after
   `X`'s parent. **Run fork choice again over all stored chains** that hold no invalid block: the best one may be
   the applied part of the branch (stay there), the old chain, or a third branch. A tie goes to the old chain, not
   to where the failed switch left the node: the node stood on the old chain first, and only strictly more work
   moves it. If it is not where the node
   stands, move to it with this same procedure, from step 2 (revert to the common block, apply the rest; the old
   chain's blocks were valid on this state before, so they are valid again). A failure there repeats this step.
   It ends: every round marks at least one block invalid. In practice the answer is the old chain, known without
   looking at the stored chains, whenever the tip was the best stored block before the switch (4.5 step 10); the
   other outcomes can arise only in the first fork choice after a start.
5. E6 once for the whole switch (returning transactions, pool revalidation, template). Announce the new tip's blocks
   as in 2.5 step 7: to all peers if not forwarded before, otherwise to non-pool peers.

Notes:

- The cost is one `revert` or `apply` per block on the two sides of the fork. No signature is verified:
  every stored block's transactions were authorized when they arrived, and the verdict is kept.
- A branch that fails state validation costs the node one round of reverts and applies, once (the mark keeps it from
  being tried again), and costs its author more proof of work than the honest chain has since `F`.
- This is the order Bitcoin Core's `ActivateBestChain` uses: disconnect to the fork point, connect the new branch,
  and on a failure mark the block invalid and pick the best remaining chain.

### 4.7 Serving `GetTxs`, `GetBlockTxIds`, `GetHeaders`

`GetTxs`: every transaction the node holds with its signature verified, from table `txs`, from
`held_for_pending` or from `waiting`; anything else, a `txs` row that holds the body alone included, →
`NotFound` (2.3). `GetBlockTxIds`: from `block_txs` and `pending_blocks` (2.4). `GetHeaders` / `Headers`: section 3.
`GetBodies`: 8.7. Own block found: section 6.5.

### 4.8 Protocol violations and penalties

The actions:

- **Ignore:** drop the message; nothing else.
- **Disconnect:** close the TCP connection to the peer and free its slot. Don't dial it again for a
  `reconnect_backoff` (*policy*); it may connect in again later, within the inbound cap. No record is kept beyond that.
- **Ban** (only for an invalid authorization; the **peer** that sent it, not the transaction's sender). It is the
  node's policy, not a protocol rule: once definitions can change, a peer on
  another fork may have verified the transaction under another definition of the account. Write
  `bans[IP] = now` (the ban time) and ban the IP in discv5,
  disconnect, refuse its inbound connections and don't dial it until `ban time + ban_duration` (from the config).

| Event | Action | Source |
|---|---|---|
| Invalid authorization, on a transaction that passed the state checks or that a pending block lists | **Ban** | *policy* |
| Header failing PoW or its target, or carrying the wrong base price; a block candidate on our tip with the wrong target or base price; a `CandidateSeal` that fails for a candidate we remember | Disconnect | *policy* (open: or a misbehavior counter) |
| `Candidate` on another parent than our tip; `CandidateSeal` for a candidate we do not remember | Ignore: no penalty | a race with a tip change |
| Transaction-ID list not matching the commitment, repeating an ID, or over the size bound | Disconnect | *policy* |
| Malformed or oversized message; wrong network or no common version | Disconnect | *policy* |
| No `Headers` or `BlockTxIds` reply within `request_timeout` of the request | Disconnect | *policy* (3.7) |
| Transaction with an amount that is not positive, or with gas over `gas_max` whatever the state | Disconnect | *policy* |
| Transaction not valid on our state (expired, a nonce ahead, balance not covered, gas over `gas_max` on our state), not replacing, or pool full | Ignore: no penalty | the peer may be on another tip |
| Block failing the Price or Amount rule on its transactions, or a state rule (Gas included) | Ignore: no penalty | the peer may have relayed it before validating (4.5) |
| Block with an unknown parent | Ignore, and `GetHeaders` | section 3 |
| Timestamp more than `F` ahead of the local clock | Ignore, never penalize | 6.3 |
| A body in `Bodies` not asked for | Ignore | 8.7 |
| `ProvenRanges` not asked for | Ignore | 8.5 |

### 4.9 Open questions from this section

- `N`: how many block intervals before a pending block is forgotten; a cap on pending blocks per peer.
- **The `waiting` cache.** The value of `waiting_ttl` (short: a few block intervals) and its size limit. It is
  memory only, so a transaction dropped from it is simply sent again by its wallet.
- **Spam.** A transaction enters the pool only if its sender can pay for it on the current state, as in Bitcoin
  (inputs must exist), and a sender has one pool transaction at a time. A second one with the same nonce that
  misses the replacement margin is refused before its authorization (4.4 step 4). What is left is the `waiting`
  cache, which is bounded, and the cost of verifying signatures of transactions that are then refused (an
  invalid authorization, a full pool): per-peer rate limits.
- **Undo depth**. How many blocks back the node keeps undo records (`block_undo`, 4.2), and so how
  deep a reorg it can follow; and what it does on a reorg deeper than that. On testnet every record is kept.
- **A transaction that changes the account's definition** (not supported in the first version). Reverting it
  needs nothing new: the undo record holds every state row the block wrote as it was before, whichever table holds the
  definition an account wrote (4.2, items 27 and 29). Two things do
  change with definitions: the Authorization rule becomes a check at the
  transaction's point in the block (4.1), and a payload held for a pending block was verified under the
  definition at the tip, which may not be the definition at that block (4.4 step 3).
- **A pending transaction under the transaction kinds of item 30** (for the switch to them). Along one chain its
  gas, and whether it is valid at all, can change without a transaction of its account (4.1, *Pool rules and
  block rules*). How the pool and the template follow that is open. Recommended:
  - E6 places again the transactions of every account whose record or definition a block wrote, found from the
    rows the block wrote rather than from its transactions' fields, since the release phase writes records
    of accounts no transaction of the block names. It also
    places again those of every account that names, as a watchtower or as its guardian, an account
    whose alert level or definition a block changed. Finding them needs an index from an account to the
    accounts that name it, kept beside `account_configs`, or a scan of that table.
  - Placing a transaction again checks its signers against its account's definition and its
    guardian's as they are then, as execution does. No signature is verified again: the keys that signed are
    the same, and only whether the definitions accept them can change.
  - A template is filled at each transaction's point in the block, not at the tip (6.2). It keeps the running
    gas, leaves out a transaction that fails at its point or would take the gas past `block_gas_limit`, and
    goes on with the next.
- **An authorization across a reorg** (ignored for now). The authorization is verified once,
  under the sender's definition at the tip, and the verdict is kept. If the node switches to a branch on which
  the account has another definition, the verdict may be wrong both ways: a held transaction may no longer be
  authorized, and a pair cached in `invalid_signatures`, or a refused transaction, may now be authorized. The
  first version has no rotation, so it cannot happen yet. One way: keep, with each
  transaction, the hash of the definition it was verified under, and verify again only where the sender's
  definition differs: when the tip changes, when the transaction is included, and when a block holding it is
  validated.
- **The signature scheme** (to change later). The scheme is a config value of
  the network: SLH-BLAKE2s-128s, which the authorization proofs verify and the devnet runs by default, or
  SLH-DSA-SHA2-128s. Both rest on a hash function alone. Their tags in the encoding are 2 and 1. Tag 0 is
  no scheme's, and bytes that carry it do not decode. Which of the two the network keeps is open. So is
  what session authentication (1.2) signs with, a separate question whose candidates include a lattice
  scheme.
- `replace_bump`, and whether replacement is wanted at all.
- `reconnect_backoff` after a disconnect; disconnect vs a misbehavior counter for the *policy* rows of 4.8.
- Transactions held for validation are memory a peer can make the node use: at most the pending cap per peer × the
  transactions of a full block, for `N` block intervals, and at most `max_held_bytes` over all peers once each step
  is handled (*policy*, 4.5 step 8). Each pending block passed its PoW check before its transactions were
  requested, so the space costs the peer work. Reaching `max_held_bytes` forgets the deepest
  pending blocks first, then the oldest, a header sync's too (4.5 step 8, 3.5 step 4); the devnet's value is
  256 MiB, room for three peers syncing at once 16 full blocks of about 4.5 MB each, and the announced pending
  blocks besides. Bounding what syncs fetch by a share of the cap, so that the cap never needs to forget their
  blocks, is left to a later change. Chains of pending
  blocks a peer stacks on its own go first. Among blocks on stored parents the oldest goes first, and that a peer
  can game: a forgotten block is not marked invalid, so a peer can announce its own blocks again to keep them
  newer, and time the crossing of the cap with one `Txs` reply, so older honest blocks go first. Such blocks
  rarely hold memory: an honest tip candidate's transactions are almost always in the pool already. And the
  sweep does not charge held bytes to the peer that brought them: a peer that fills the cap within its pending
  limits, with blocks listing fresh transactions it alone has, can make the sweep forget other peers' pending
  blocks, a sync's included. What bounds that peer is the per-peer pending cap and the work each block
  costs. Charging the held bytes to the first announcer and forgetting the blocks of
  the peer holding the most is the stronger rule; *open*. Pending blocks keep living `N` block intervals,
  not one round trip followed by a request for the whole block as in Bitcoin Core; to revisit if the cap binds in
  practice.

---

## 5. Transaction pool and storage

How a node stores transactions and blocks, what it keeps in memory, and how each event updates both.

Principles:

- **Disk is authoritative, memory is a cache.** Blocks, transactions and the account state at the tip are on disk.
  Every in-memory map is a cache of a table, is rebuilt from the tables, or is short-lived, so losing it costs time,
  not correctness.
- **The pool holds the transactions that are valid on the tip's state**: verified, nonce equal to the account's
  nonce, balance covered; at most one per sender. They are the only candidates for the block the node builds.
  A transaction leaves the pool when a block including it joins the current chain, and is offered back if that
  block leaves it.
- **A verified transaction that is not the pool's choice is cached, not pooled** (`waiting`): the one a
  replacement pushed out of the pool, and one the node verified for another reason (a pending block lists it, or
  it came back from a reverted block) that does not replace the pool's. Another producer may include it.
  Such transactions are never put
  in the node's own block, are checked again when the tip changes, and live for a short time (`waiting_ttl`). A
  transaction whose nonce is ahead or whose balance is not covered is not kept at all, and neither is one that
  arrives with the nonce of the pool's transaction and misses the replacement margin: it is refused before its
  authorization (4.4 step 4).
- **A transaction listed by a stored or pending block is kept, whatever the pool thinks of it.** Pool rules judge
  the current chain's state and decide what the node mines, never what it can validate: a competing branch spends
  the same nonces differently, and the node must still be able to switch to it.

### 5.1 DB tables (on disk)

A key-value store with one table (column family) per row below. Writes of one event go in a single atomic write batch.

**Principle: no data of a pending block is written to disk.** Neither the block nor a
transaction that only pending blocks need reaches a table; both live in memory (`pending_blocks`,
`held_for_pending`, 5.2) and reach the disk only when the block passes stateless validation (E3) or the
transaction enters the pool (E1). A restart forgets every pending block, so anything written for one would
outlive its reason and need a scan of the table to find again. So every row on disk has a reason that survives
a restart: a `txs` row is in `pool_members` or in `tx_blocks`. A change that writes for a pending block breaks
this and needs a new decision.

| Table | Key → value | Contents | Written on |
|---|---|---|---|
| `txs` | `tx_id` → body + authorization, or the body alone (8.7) | Every **authorized** transaction that is in the pool or included in a stored block. One that only pending blocks need is held in memory instead (`held_for_pending`, 5.2), so a restart has nothing to clean up. A row may instead hold the body alone, with no authorization and no signature verified, marked with a block hash: a sync of an interval from proofs writes one for a covered transaction the node holds no signed copy of (8.5, 8.7). On disk the rows without an authorization are a table of their own, `tx_bodies`. Presence with an authorization means "a valid signature of this body is known". | E1, E3 (added; E1 also puts a verified copy in place of a row that holds the body alone), E4, E6, E7, E9 (deleted) |
| `pool_members` | `tx_id` → `first_seen` | The pool's transactions, to rebuild the pool after a restart. | E1, E4, E6, E7 |
| `headers` | `block_hash` → `(header, height, total_work, status)` | Every block that passed stateless validation, current chain and side chains. `status`: stored, or failed state validation. | E3, E8 |
| `seals` | `block_hash` → `seal` | The seal each stored block arrived with (6.1), for relaying the block and serving its header. Genesis has none. | E3 |
| `block_txs` | `block_hash` → `List[tx_id]` | The ordered transaction list of each stored block (the block body, minus the payloads in `txs`). | E3 |
| `tx_blocks` | `(tx_id, block_hash)` → `()` | Reverse index of `block_txs`: the stored blocks that include a transaction. | E3 |
| `main_chain` | `height` → `block_hash` | The current chain. | E4, E5 |
| `chain_meta` | key → value | `tip` (hash, height, total work). `latest_chain_proof`: the node's latest chain proof (8.4). | E4, E5; the chain proof when the proven chain changes (8.4 to 8.6) |
| `accounts` | address → `(balance, nonce, alert level, time the alert was raised)` | The account state after `chain_meta.tip`. Changed only together with the tip, in the same write batch. No row = no record: balance 0, nonce 0, no alert (4.1). On disk: 33 bytes, the balance, the nonce, the level as one byte and the time as a `u64`, which is 0 in every row until a rule writes it. | E4, E5 |
| `account_configs` | address → `((List[key hash], threshold, transfer delay, owner delay, recovery delay or never, List[watchtower], guardian or none), cancel count, pending change or none)` | The config row of an account that set a definition (4.2, item 31). First the definition, as a transaction carries it, with each key as its hash: 1 to 8 key hashes, the number of them that sign (1 to their number), the three delays in seconds (the transfer delay at most the owner delay, the owner delay at most 365 days, the recovery delay never or from the owner delay to 365 days, and never when there is no guardian; the network's bounds on the three delays, item 30, are parameters and no bound of the row: the shortest transfer delay, which holds only an account with a guardian, and the longest transfer, owner and recovery delays), at most 8 watchtower addresses and at most one guardian address. On disk: a `u32` count and the key hashes, the threshold as one byte, the transfer delay and the owner delay as a `u64` each, the recovery delay as one byte that is 0 for never or 1 followed by a `u64`, a `u32` count and the watchtowers, then one byte that is 0 for no guardian or 1 followed by its address: 27 bytes, 8 more with a recovery delay, and 32 per key hash or address, so 155 for two of three keys with one watchtower, and at most 579. Each list is sorted with no entry twice, and a row that breaks a bound or the order does not decode. Then the cancel count as a `u64`, and one byte that is 0 for no pending change or 1 followed by it: the change as a transaction carries it, the signer set as one byte (0 the owner, 1 the owner and the guardian, 2 the guardian) and the time of the request as a `u64`. The executor's rules for the transaction kinds write them (item 30) and read the row only as the config in force at a block's timestamp (item 31). No node writes a row yet, so the row gained them, and the definition its three delays in place of one, without a new format version. No row = the account declared no config. State after `chain_meta.tip`, changed only together with the tip. A file written before the table gains it empty. | none yet |
| `delayed_transfers` | `(release time, sequence number)` → `(tx ID, sender, requested at, cancel count, records paid for, List[transfer])` | The queue of delayed transfers (4.2), written when a transfer comes to wait and read, deleted and rewritten by the release phase of a block (item 30), neither of which the node calls yet. The key is 16 bytes, the release time then the sequence number, each a big-endian `u64`, so the order of the table is the order of the queue: by release time, then by the order the transfers were queued in. The row: the ID of the transaction that requested the transfer, its sender, the timestamp of the block that included the request and the sender's cancel count at the request as `u64`s, the number of recipient records the request paid to create in one byte, then the transfers as a transaction carries them (133 bytes for one recipient). More records paid for than transfers does not decode. Read in key order: the first row at or after a key. State after `chain_meta.tip`, changed only together with the tip. | none yet |
| `delayed_meta` | `"next_sequence_number"` → `u64` | The sequence number the next queued transfer takes (4.2), the one row of the table. No row = 0, where the counter starts. State after `chain_meta.tip`, changed only together with the tip. | none yet |
| `block_undo` | `block_hash` → `List[(state table, key, value before the block or absent)]`, in key order, one entry per row | The undo record of each block of the current chain (4.2): the state rows the block wrote, each as it was before the block. The state tables are `accounts`, `account_configs`, `delayed_transfers` and `delayed_meta`, so a key is an address, the 16 bytes of a queued transfer's key, or nothing for the one row of `delayed_meta`. On disk: a `u32` count, then per entry the table's tag byte (0 for `accounts`, 1 for `account_configs`, 2 for `delayed_transfers`, 3 for `delayed_meta`), the key, and a byte that is 0 for a row that was absent or 1 followed by the length-prefixed row, which for `delayed_meta` is the counter as 8 little-endian bytes. An unknown tag, entries out of key order, a repeated entry and an entry marked as a row that existed whose value is the one an absent row reads as (the empty record, or the counter at 0; no definition and no queued transfer have no value to carry) do not decode. Written when the block is connected, deleted when it is disconnected; a side-chain block has none. How far back they are kept: *open* (4.9). | E4, E5 |
| `bans` | IP → `banned_at` | Bans for invalid signatures. The ban ends at `banned_at + ban_duration`, with `ban_duration` from the config, so a config change applies to existing bans too. | E2 |
| `proven_ranges` | `after` (block hash) → `(last, last_height, num_entries, digest or none)` | Fast sync (8.4): each range of the proven chain, keyed by the block before it. Ranges chain from genesis. | when the proven chain changes (8.4 to 8.6) |
| `block_records` | `block_hash` → `List[record]`, in block order | Fast sync (8.2): which keys signed each transaction of a block of a proven range. | when the proven chain changes (8.4 to 8.6) |
| `checkpoints` | `last_height` → `(format, last, output, proof bytes)` | Fast sync (8.4): every chain proof that is kept, by the height it ends at. They end on the current chain, so a height names one. | when the proven chain changes (8.4 to 8.6) |

What `tx_blocks` is used for: answering "which stored blocks include this transaction?" without scanning blocks.

- **Deleting a transaction's data** (E4, E6, E7, E9): `txs[tx_id]` is deleted when it leaves the pool and no stored
  block references it (`tx_blocks`). If a pending block lists it (`listed_by_pending`), it moves to
  `held_for_pending` in the same step. So every row of `txs` is in `pool_members` or in `tx_blocks`, after a crash
  as well.
- **A reorg** (E6): a transaction from a block that left the chain is offered to the pool only if no block of the new
  current chain includes it.

The discv5 node table is kept by the discovery crate (section 1).

Full history on testnet: a transaction included in a block of the current chain is never deleted. Side-chain
retention is *open*: when side-chain blocks are deleted, transactions only they reference are deleted with them.

### 5.2 In-memory maps (caches)

**The state** (the executor, 4.2):

| Map | Key → value | Rebuilt from | Bound |
|---|---|---|---|
| account cache | address → the account's record at the current tip | table `accounts`, on demand | *policy:* the whole state while it fits, else an LRU |

**Managing the data** (transactions, blocks, peers):

| Map | Key → value | Rebuilt from | Bound |
|---|---|---|---|
| `pool` | `tx_id` → `PoolEntry` (below) | `pool_members` + `txs` | pool limits (bytes, count, per sender: *policy*) |
| `by_sender` | sender → its pool transaction (one) | `pool` | same as `pool` |
| `by_priority_fee` | `(priority fee in the next block, tx_id)` (ordered set): read highest first for selection, lowest first for eviction. The fee is `min(priority, price − base_price)` at the next block's base price; a transaction with `price` below it is not eligible, would pay nothing and is last. Built again when the tip changes (E6) | `pool` | same as `pool` |
| `last_evicted_priority_fee` | the priority fee, in the next block, of the transaction most recently evicted for lack of room. The node keeps that transaction's `price` and `priority`, so the fee follows the base price as the fees in `by_priority_fee` do | none: empty on restart | — |
| `returning` | `{tx_id}` of blocks disconnected during a reorg, waiting for the reorg to finish | nothing | one reorg |
| `touched` | `{address}`: accounts a just-applied or just-reverted block changed (senders, recipients, reward address), waiting for E6 | nothing | one tip change |
| `waiting` | sender → nonce → **set** of its verified transactions that are valid on the current state but not in the pool: same-nonce transactions that are not the pool's (several may share a nonce: one replaced in the pool, and one verified for a pending block or returned by a reorg that did not replace it) (4.4 step 5) | nothing (memory only; lost on restart) | `waiting_ttl` (short), and a size limit: values *open* (4.9) |
| `invalid_signatures` | `(tx_id, H(authorization bytes))` → `()` | nothing (pure cache) | LRU, size *policy* |
| `pending_blocks` | `block_hash` → (header, transaction IDs, missing transactions, announcers, `first_received`) | nothing (memory only) | forgotten after `N` block intervals; cap per peer (4.9) |
| `waiting_on_tx` | `tx_id` → {pending `block_hash`} | `pending_blocks` | with `pending_blocks` |
| `waiting_on_parent` | pending parent `block_hash` → {child `block_hash`} | `pending_blocks` | with `pending_blocks` |
| `listed_by_pending` | `tx_id` → {pending `block_hash`}: every transaction a pending block lists, missing or held | `pending_blocks` | with `pending_blocks` |
| `held_for_pending` | `tx_id` → body + authorization: the authorized transactions a pending block lists that are in neither the pool nor a stored block (4.4 step 3, 4.5 step 7) | nothing (memory only; lost on restart with the blocks) | until the pool or a stored block takes it (E1, E3), or no pending block lists it (4.5 step 8); at most `max_held_bytes` once each step is handled (4.5 step 8, 4.9) |
| `invalid_blocks` | `block_hash` → `()`: blocks that failed stateless validation (never stored) | nothing (pure cache) | LRU, size *policy* |
| `first_seen_at_height` | height → first block hash received there by announcement, or mined here; a height the current chain has reached counts as taken without an entry (4.5 step 6) | nothing | heights near the tip |
| `in_flight` | `tx_id` → (asked peer, fallback announcers, deadline) | nothing | request timeout |
| `delayed_requests` | `tx_id` → inbound announcers not asked yet, first announcer first, by batch (4.3 step 3) | nothing | `inbound_tx_request_delay_millis` after the first of them announced |
| `known_inventory` | peer → recent transaction/block hashes it has or was sent | nothing | small LRU per peer |

**Producing the next block** (section 6):

| Map | Key → value | Rebuilt from | Bound |
|---|---|---|---|
| `template` | the next block: an ordered `List[tx_id]` chosen from `pool` (6.2; this order is what the Merkle root commits to, 6.1), plus the header fields | `pool`, tip | replaced on every rebuild (6.5) |

The invalid verdict is keyed by the **pair** `(tx_id, H(authorization bytes))`. The ID excludes the signature, so
keying by the ID alone would block a later valid signature of the same body; the pair blocks only the exact
combination that failed.

**`last_evicted_priority_fee`.** When the pool is full, the node evicts the last transaction of
`by_priority_fee`, the one that would pay a producer least in the next block (E7). Its priority fee is kept, and
while the pool is full, a new transaction that would pay less is refused. *Policy:* cleared when the pool drops below its limit again, and on restart.

`PoolEntry`:

| Field | Value |
|---|---|
| `sender`, `nonce` | from the body |
| `gas` | at the tip's state, ≤ `gas_max`, under the cost schedule in force; computed again when the transaction is placed again (E6) |
| `price` | from the body; the transaction fits a block iff `base_price ≤ price` |
| `priority` | from the body; with `price` and the next block's base price it gives the pool's order |
| `size_bytes` | body + authorization |
| `first_seen` | local time |
| `announced_by` | set of peers |

**Why any set of pool transactions makes a valid block.** Each pool transaction is valid on the tip's state by
itself, and the pool has one per sender. Inside a block, an account's balance goes down only through its own
transaction; everything else (receipts, the reward) only adds, and its nonce is moved by nobody else. Its gas
inside the block is at most its gas at the tip: a record that exists at the tip still exists at every point of
the block, since executing never removes one. So whichever pool transactions the producer picks, in whatever
order, each still passes Nonce and Balance, and their gas at the tip bounds the block's. The header's `gas`
itself must be exact, and two transactions that pay the same new address do not both create it, so the producer
executes the selection in order to get it (6.2). A block of another producer may hold several
transactions of one account (4.1); the node's own never does.

### 5.3 Events and updates

**E1. A transaction arrives and its signature verifies** (4.4). A transaction already held gets here when it is offered
to the pool again (4.5 step 8, E6, a local submission, or an announcement of one held only with a reverted or
pending block, E10): it starts at step 3, with no signature verified again.

1. `in_flight`: remove the entry.
2. **Held for validation:** `listed_by_pending[tx_id]` non-empty and not in `txs` → the transaction goes into
   `held_for_pending` whatever step 3 decides (memory only). Pending blocks in
   `waiting_on_tx[tx_id]` → remove the transaction from their missing sets;
   those with nothing missing go to 4.5 step 9. If one of them joins the current chain, the transaction is
   included and the steps below are skipped.
3. A transaction the node holds as a `txs` row of the body alone (8.7) gets here only as a copy whose signature
   verified, fetched or submitted locally: that copy replaces the row. Then check the transaction against the
   state at the tip (4.4 steps 4 and 5): **pool**, **`waiting`**, or **refused**.
4. Pool: replacing the sender's pool transaction → the replaced one moves to `waiting` (its `pool_members` row is
   deleted; its `txs` row too, unless a stored block references it; a pending block that lists it keeps it in
   `held_for_pending`). Pool full and no replacement → refuse
   the transaction unless its priority fee in the next block is above the pool's lowest and not below
   `last_evicted_priority_fee`; then E7. Memory:
   insert into `pool`, `by_sender`, `by_priority_fee`; remove from `held_for_pending`. DB, one write batch:
   `txs[tx_id] = (body, authorization)`, `pool_members[tx_id] = first_seen`.
5. `waiting`: insert into `waiting` (memory only; nothing is written).
6. Pool only. Producing: recompute `template`; restart the search for a seal if it changed (6.5).
7. Pool only. Network: `TxAnnounce` to pool peers not in `known_inventory` for it (2.2).

**E2. A transaction arrives and its signature does not verify** (4.4).

1. `invalid_signatures`: insert `(tx_id, H(authorization bytes))`.
2. *Policy* (4.8): DB: `bans[peer IP] = now` (`banned_at`); disconnect.
3. `in_flight`: ask the next fallback announcer, if any.
4. A pending block needing this transaction stays pending until a valid signature arrives.

**E3. A block passes stateless validation** (4.5 step 9; any branch). Pending blocks are memory-only; a block reaches
the disk only here. Its state is not validated yet.

1. DB, one write batch: `txs[tx_id]` for each of its transactions in `held_for_pending`, which leave that map;
   `headers[block_hash]`
   (status: stored); `block_txs[block_hash]`;
   `tx_blocks[(tx_id, block_hash)]` for each of its transactions.
2. Neither the pool nor `accounts` changes: a block affects them only when it joins the current chain (E4).

**E4. A block is connected to the current chain at height `h`** (it extends the tip; during a switch, once per block
of the new branch, oldest first).

1. Executor: `apply(block)` (4.2). Invalid → E8 instead; nothing below happens.
2. DB, one write batch: `main_chain[h] = block_hash`; `chain_meta.tip`; the state rows the block changed (rows of `accounts` today, 4.2); `block_undo[block_hash]`; delete
   `pool_members[tx_id]` for each of its
   transactions that is in `pool`.
3. Memory: remove those transactions from `pool`, `by_sender`, `by_priority_fee`. Their data stays in `txs`: the block
   references it.
4. `touched`: add the block's senders, recipients and reward address.

**E5. A block is disconnected from the current chain at height `h`** (a switch, once per block of the old branch,
newest first).

1. Executor: `revert(block, block_undo[block_hash])` (4.2).
2. DB, one write batch: delete `main_chain[h]`; `chain_meta.tip`; the state rows the revert changed, of every state table; delete `block_undo[block_hash]`. The block
   stays in `headers` / `block_txs` /
   `tx_blocks` as a side-chain block.
3. `returning`: add its transactions. `touched`: add its senders, recipients and reward address.

**E6. The tip changed** (after one E4, or after a whole switch of E5s and E4s, 4.6).

1. **Place again the transactions of every changed account**, against the new state. The accounts: those in
   `touched`, and the senders of the transactions in `returning`. For each such account, take all its
   transactions the node holds outside the current chain: its pool transaction, its `waiting` transactions, and
   its `returning` transactions that no block of the new current chain includes (`tx_blocks` ∩ `main_chain`).
   Remove them from the pool and `waiting`, and check them one by one as new ones (4.4 steps 4 and 5, E1 from
   step 3, no authorization verified), lowest nonce first and, within a nonce, the pool transaction first and
   then highest `priority` first: pool, `waiting`, or dropped. The pool transaction goes first because a tip
   change is no new offer: while it still passes the checks it keeps its slot, and another of the sender's
   takes it only by the replacement margin, as on arrival. A `txs` row that holds the
   body alone (8.7) is not placed, since the node puts in its blocks only transactions it can serve (2.3):
   its data stays with its block, and it enters the pool only when a copy whose signature verifies arrives
   (E1 step 3). After a revert, check every other pool and
   `waiting` transaction again as well: a revert can remove a recipient's record, which raises the gas of a transaction that pays it, and
   the sender's balance may no longer cover it.
   After a revert, the one with the account's nonce is live again; one with a later nonce is ahead and is
   dropped.
   - A transaction that enters the pool is announced if this node never announced it. A returning transaction is
     **not announced again** (propagation is one-shot).
   - Dropped (expired, 5.4; a nonce ahead; or a balance no longer covered): DB: delete `pool_members[tx_id]`, and delete
     `txs[tx_id]` if no stored block references it (moving it to `held_for_pending` if a pending block lists it). A returning transaction's data stays on disk
     in any case, as part of the side-chain block.
2. Clear `touched` and `returning`.
3. **Age:** drop `waiting` entries older than `waiting_ttl` (short: a few block intervals), and pool transactions
   whose `first_seen` is older than `pool_tx_ttl`. A TTL is the node's own housekeeping, not expiry: in the
   protocol a transaction expires only by its nonce (5.4), so one this node dropped is still valid if another
   producer includes it in a block, and is then fetched like any missing transaction.
4. Pool below its limit again → clear `last_evicted_priority_fee` (*policy*).
5. Producing: recompute the next block's base price (from the tip header's base price and gas), build
   `by_priority_fee` again at that price, and recompute the `template`; restart the search for a seal (6.5).

**E7. The pool is over its limit.**

1. Pop the last entry of `by_priority_fee`.
2. `last_evicted_priority_fee` = its priority fee in the next block.
3. Remove it from `pool`, `by_sender`, `by_priority_fee`; DB: delete `pool_members[tx_id]`, and delete `txs[tx_id]` if no
   stored block references it (moving it to `held_for_pending` if a pending block lists it).

**E8. A block fails state validation** (`apply` reported it invalid: 4.5 step 10 or 4.6 step 4).

1. DB: set `status` = failed state validation in `headers` for the block and for every stored descendant. The verdict
   is permanent: it depends only on the block and its ancestors.
2. Drop its pending descendants (4.5 step 8).
3. Fork choice ignores marked blocks from now on. No peer is penalized.

**E9. Restart.**

1. Read `chain_meta.tip`.
2. **State:** nothing to rebuild. Table `accounts` is the state after the tip, since E4 and E5 write both in one
   batch; a crash in the middle of a fork switch leaves the tip and the state at the same intermediate block, and
   fork choice continues from there. The account cache starts empty and fills on demand.
3. For each `pool_members` entry: load the body from `txs` and check it against the state again (E1 from step 3).
   No signature is verified again: a pool transaction's row holds its authorization, since a row that holds
   the body alone is never pooled (8.7). One not placed back in the pool (refused, or in `waiting`) loses its `txs` row too, unless a stored
   block includes it.
4. Load `bans`; a ban is active while `banned_at + ban_duration > now`. The connection manager is given the active
   bans before it dials or accepts anyone, so that a banned address is not dialed after a restart either (4.8).
5. Run E6 (age, template).
6. Every other map in 5.2 starts empty. `txs` needs no cleanup: the transactions held only for pending blocks were
   in `held_for_pending`, and went with the blocks.

**E10. Announcements and requests** (section 2).

- `TxAnnounce` received: add the peer to `known_inventory`; already held → ignore, unless it is not in `waiting`
  and is held only with a reverted block (in `txs`, in neither the pool nor a block of the current chain) or for a
  pending block (in `held_for_pending`): then it is placed from the data held, with no fetch and no second
  verification (a `txs` row that holds the body alone is not placed; once no pending block lists it and no
  block of the current chain includes it, it counts as not held, 8.7), and announced like a new one if it
  enters the pool; in `in_flight` → add the
  peer as a fallback announcer; otherwise add to `in_flight` and send `GetTxs`, to an inbound peer only once
  its delay ended (4.3 step 3).
- A request times out or returns `NotFound`: move to the next fallback announcer; none left → drop the `in_flight`
  entry. If an announced pending block lacks the transaction, the block's announcers are asked for it again
  every `request_timeout_secs` (4.5 step 5).
- A peer announces a block that is pending here, or lists its header in a sync: it is asked for the block's
  missing transactions that have no `in_flight` entry, and becomes a fallback for those that have one.

### 5.4 Expired transactions and reorgs

A transaction is **expired** on a chain once that chain includes a transaction of its sender with the same nonce:
itself or another one. There is no other expiry. Expiry is therefore per chain, and a reorg can expire a live
transaction or revive an expired one. Take `T` = (sender `A`, nonce `n`):

| Before the switch | On the new chain | What the node does |
|---|---|---|
| `T` in the pool | a block includes another transaction of `A` with nonce `n` | `T` expires: dropped in E6 step 1 (`A` is in `touched`) |
| `T` in the pool | a block includes `T` | `T` leaves the pool (E4); its data stays with the block |
| `T` in a reverted block | nonce `n` of `A` is free | `T` is live again: checked from disk (E6 step 1), no signature verified (a row that holds the body alone is not placed, 8.7). Pool if `n` is `A`'s nonce and the balance covers it, else `waiting` |
| `T` in a reverted block | a block includes another transaction of `A` with nonce `n` | `T` is expired here: refused in E6 step 1. Its data stays with the reverted block, which is now a side-chain block; a switch back applies that block as it is |
| `T` in a reverted block, and earlier transactions of `A` in other reverted blocks | none of them included | the one with `A`'s nonce returns to the pool. `T` and the others are ahead of `A`'s nonce: not kept as live, though their data stays with the reverted blocks. The wallet sends them again in turn: a node that still holds the data places such a transaction from its announcement alone (E10) |
| `T` was dropped from the pool as expired, because a block included `T'` = (`A`, `n`); that block is reverted | nonce `n` of `A` is free | `T` is gone from this node. `T'` returns and takes the nonce, so the slot is not left empty |
| `T` in the pool or in a reverted block; the transfer that funded `A` was in a reverted block | the funding is not included (yet) | `T` is not expired, but `A` cannot pay for it now: dropped by the Balance check (E6). It comes back when it is submitted or announced again: fetched like a new one if it was only in the pool, whose data was deleted, and placed from the stored data if a reverted block still holds it (E10) |

- **Nothing here affects validity.** Whether a block is valid never depends on the pool; these rows only decide what
  this node can put in its next block.
- **Revival is free**: the transactions of reverted blocks are on disk and authorized (the blocks stay as
  side-chain blocks), so nothing is fetched and no signature is checked. A row that holds the body alone
  is the exception: it is placed only when a copy whose signature verifies arrives (E1 step 3).
- **The one loss is the sixth row.** *Policy, proposed:* accept it, and delete a transaction when it expires (unless
  a stored block lists it; one a pending block lists stays in `held_for_pending`). `A` signed both `T` and `T'` for the same nonce, so either one being included
  is what `A` asked for, and the reorg itself brings `T'` back. The alternative, keeping expired pool transactions
  for `K` blocks in case a reorg frees their nonce, stores transactions that almost never return.
- **Returned transactions are not announced again** (propagation is one-shot). A node that never
  held one learns it through a block, or from the wallet submitting it again.
- **Expiry is only as final as the block that used the nonce.** A wallet replaces or cancels `T` by getting another
  transaction with nonce `n` included; until that block is buried, a competing branch may still include `T`.
- An announced or fetched transaction that is already expired on our chain is refused by the pool with no penalty
  (4.4 step 4): the peer may be on another tip.

### 5.5 Open questions

- Pool limits: total bytes and count; `pool_tx_ttl`.
- **Should the pool be persistent?** As written, and as implemented on disk, it is: a pool transaction is written
  to `txs` when it enters the pool, `pool_members` records the membership, and a restart reloads the pool and
  checks it against the state (E9). The alternative is a pool in memory only, where a transaction
  reaches the disk only as part of a stored block. That removes `pool_members`, the disk writes and deletes on every
  pool entry, replacement, expiry and eviction, and the pool steps of E9. Its cost: the pool is empty after a restart,
  and since announcements are one-shot the node learns the old transactions again only through blocks, so a restarted
  producer builds emptier blocks until new transactions arrive; other producers still hold them. A middle way is
  Bitcoin's: the pool in memory, dumped to a file on a clean shutdown and loaded at start.
- Side-chain retention: how long to keep side-chain blocks and the transactions only they include.
- Sizes of the `invalid_signatures`, `invalid_blocks` and `known_inventory` caches; the request timeout.
- A local hash of `accounts` in the logs, per block, so that two operators can compare states when debugging. Not
  part of the protocol.
- The maturity rule for templates.
- The size of a signature. It sets the cost of everything here that moves or stores transactions: relay, the
  pool's byte limit, and full history (one signature per transaction).
- *Implementation:* the in-memory chain index (`ChainIndex` in `starknet-pq-p2p`) holds every stored header, about
  300 bytes per block, and a restart reads the whole `headers` table to rebuild it. Options: keep only
  `(parent, height, total_work)` per block and read headers from the store, or window the index near the tip.

---

## 6. Block production

What gets sealed with proof of work, how a producer fills each field, and when it starts over.

### 6.1 The header and its seal

PoW is over the **block header**, through its hash. The transactions enter only through a commitment to their IDs,
and an ID covers the transaction body, not its signature: the PoW binds which transactions a block holds, not which
signature bytes were relayed.

The work itself is done on a Bitcoin-format block header (item 23). A **seal** is what proves it:

| Seal field | What it is |
|---|---|
| `bitcoin_header` | the 80-byte header the work was done on |
| `coinbase_tx` | the Bitcoin block's coinbase transaction, without witness; at most 16,384 bytes |
| `coinbase_branch` | the sibling hashes from the coinbase, leaf 0, up to the header's Merkle root; at most 32 |
| `aux_branch` | the sibling hashes from this chain's slot up to the aux Merkle root; at most 30, none for a miner that works on this chain alone |

A seal seals a header when all of these hold, checked in this order:

1. `SHA-256d(bitcoin_header)`, read as a number the way Bitcoin reads it, meets the header's `difficulty_target`:
   its high 128 bits are at most the target. The Bitcoin header's own target is not read.
2. `coinbase_tx` is exactly one Bitcoin transaction with a single input that spends nothing, and is longer than
   64 bytes, so that it cannot be an inner node of the transaction tree.
3. Its transaction ID, hashed up `coinbase_branch` as leaf 0, is the Merkle root in `bitcoin_header`.
4. Its input script holds the magic bytes `fa be 6d 6d` exactly once, followed by the aux root, the tree size
   and a slot nonce. The tree size is two to the power of the length of `aux_branch`.
5. The block hash, hashed up `aux_branch` from the slot that the slot nonce, the chain ID and the tree size fix,
   is the aux root.

Steps 3 to 5 leave one unit of work one block to commit to. Nothing else of the Bitcoin block is checked: not its
previous block, its time or its other transactions, so it need not be a Bitcoin block at all. Byte orders and the
slot formula are those of Namecoin's `CAuxPow::check`, so that existing merged-mining software produces a valid
seal; magic bytes are required, where Namecoin still accepts a coinbase without them. The chain ID is a network
parameter (`0x5350` on the devnets).

| Field | Source |
|---|---|
| `parent_hash` | the current tip (always fully validated), never a pending or side-branch block |
| `tx_list_commitment` | **simple Merkle root** of the ordered list of transaction IDs in the template (6.2). Hash function to be decided; leaf/node domain separation, the odd-node rule and the value for an empty list are fixed with it. Lets a light client be shown that one transaction is in a block |
| `release_commitment` | Merkle root of the outcomes of the block's release phase, in the order the phase examined the rows (item 30): per row the ID of the transaction that requested the transfer, one byte for what became of it (0 released, 1 rescheduled, 2 dropped as canceled, 3 dropped for insufficient funds), and for a reschedule the new release time as a `u64`. Leaf, node and empty-list hashes have domain tags of their own (`SNPQ/RELEASE-LIST/...`). The body carries none of it: every node derives the outcomes from the parent's state and the timestamp. A block of the original transaction has the root of the empty list, which `apply` checks (4.2) until the node applies blocks of the account design |
| `gas` | sum of the gas of the block's transactions, each in the state it executes against (6.2) and ≤ `gas_max`; ≤ `block_gas_limit` |
| `base_price` | from the parent header: its base price and its `gas` (EIP-1559 style). Every included transaction executes, so the parent's `gas` is its paid gas; no lagged field is needed. Rounded down, and by at least one unit when the gas is off the target (item 19) |
| `addr_reward` | the producer's reward account, from the config (6.4) |
| `timestamp` | the local clock, or one second after the parent's timestamp if that is later (6.3) |
| `difficulty_target` | the difficulty adjustment over the ancestors |

No state root and no lagged field. The header says one thing about the state: `release_commitment`, so that
two nodes whose release phases disagree reject each other's blocks instead of diverging silently. An encoded
header is 168 bytes.

### 6.2 Choosing the transactions

A block with one invalid transaction is invalid, and its proof of work is lost. So the producer takes transactions
only from the pool: each is valid on the tip's state, and there is one per sender (5.2). Transactions in `waiting`
are never candidates.

Template = pool transactions that are **mature** and **eligible**: `price ≥` the next block's base price (this is
where it is checked). They fill `block_gas_limit` as fully as possible, in the order of `by_priority_fee`: highest
priority fee in the next block first, since the priority fees are what a block earns its producer beyond the
constant reward. *Policy:* ties by earliest `first_seen`. The order inside the block is the selection order.

The block is valid by construction: any set of pool transactions passes Nonce and Balance (5.2). The producer
executes the selected transactions in order, each against the state after the previous one, to get the header's
`gas`; the selection itself fills the limit by their gas at the tip, which is never less. Neither
holds for the transaction kinds of item 30: how their template is filled is *open* (4.9).

A consequence of a single live transaction per account in the pool: through the pools, an account's transactions
confirm at least one block apart. The wallet sends the next one after the block with the previous one, and it can
go in the block after. This is a rule of the pool, not of a block (4.1).

Maturity: a transaction first seen at least `maturity_delay` ago, so that most peers already hold it and the
block validates without a fetch. Value *open*.

### 6.3 Timestamp rules

A header's timestamp is its producer's claim: no node can check it against the time the block was made. Two rules
bound it. They matter because the difficulty adjustment reads header timestamps, and because a delay counted in
block timestamps is only as long as those timestamps are honest.

- **Validity:** `timestamp >` the parent header's. A failure is a protocol violation, as a wrong target is. The
  chain's time never goes back, so a period of the difficulty adjustment never measures a negative time, and
  Bitcoin's "time-warp" (old timestamps after a period's last block) is not possible. Bitcoin's own rule, above the
  median of the previous 11 blocks, is not taken: it lets one producer stamp a block several
  intervals in the past.
- **Local acceptance, not validity:** a node does not accept a block stamped more than `F` seconds ahead of its own
  clock (`max_future_timestamp_secs`). The answer depends on when it is asked, so the block is not marked invalid
  and its sender is not penalized: an announced block is dropped, and a header sync stops at such a header without
  holding the peer to the work it claimed. The node learns the block again from the next announcement it cannot
  link. The chain's time is thus at most `F` ahead of real time, as long as honest nodes hold the bound.
- `F` is 60 seconds on the devnet, **a placeholder**: Ethereum's proof-of-work chain used 15, Bitcoin uses two
  hours. It must cover the disagreement between honest clocks, and every delay measured in block timestamps must be
  well above it, since one producer can shorten such a delay by up to `F`.
- The producer stamps `max(now, parent timestamp + 1)`: after a parent stamped ahead of its clock, its blocks carry
  the parent's time plus a second until the clock catches up. It builds no block stamped past `F` ahead of its own
  clock, which no node would accept yet, and waits for the clock instead.
- A chain therefore shows at most one block a second: blocks that come faster are stamped a second apart, run the
  chain's time ahead of the clock, and stop at `F`. The difficulty adjustment cannot see an interval under a second,
  so a network's block interval must be well above one.
- Clocks are not synchronized by the protocol: a node uses its system clock, which its operator keeps right (NTP).
  A producer whose clock runs more than `F` ahead has its blocks ignored until their time comes.
- Not checked: a block candidate a producer sends a miner is held to the validity rule and not to `F`.
- *Implemented on the devnet, as its own rule and not a decision of this design:* the difficulty
  adjustment, as in Bitcoin. The target is set again once per period of 60 blocks (Bitcoin's 2016 are two
  weeks of its blocks), to the period's target times the time the period took over the time
  it should have taken at the network's block interval, by at most a factor of 4 either way. A period is timed from the
  last block of the period before it to its own last block; the first period from its first block, since the genesis
  timestamp is a constant. Bitcoin times one interval less than it expects; the devnet does not. A producer that
  lies about the time of a period's last block, within the rules above, stamps it at most `F` ahead or as far back
  as a second after its parent, and the next period, timed from the same block, moves the other way. The rule is `DifficultyAdjustment` in `starknet-pq-devnet`; the protocol crates
  only ask the rules they are given for the next target.

### 6.4 The reward

The header names the producer's account, `addr_reward`, as a coinbase output does in Bitcoin. The reward is
minted into that account's balance when the block is applied (4.2) and removed when the block is reverted. The
producer configures the address once; nothing per block is managed.

The reward is a constant, `R₀`, a config value. It does not depend on what the block holds.

What a transaction pays, per unit of its gas (the fields are item 14's):

- the block's **base price**, which is **burned**: it leaves the supply. The transaction names the most it pays
  per unit of gas in all (`price`), and a block may include it only if `price ≥ base_price`;
- its **priority fee**, which goes to the block's producer: what `price` leaves above the base price, up to
  `priority`. `priority_fee = min(priority, price − base_price)`.

So applying a block credits `addr_reward` with `R₀ + Σ gas × priority_fee` over its transactions, after the transactions
(4.2), and reverting it removes the same amount: both are functions of the header and the block's transactions.
The supply changes by `R₀ − Σ gas × base_price` per block.

**No waiting period for spending a reward.** It can be spent from the next block. Bitcoin
makes a reward wait 100 blocks so that a reorg cannot invalidate transactions that spent it; here such a
transaction is simply not valid on the new branch, and moves to `waiting` (5.4).

### 6.5 When the template is rebuilt, and who seals it

A producer builds templates and seals none (item 24). Each template it emits is a **block candidate**: its
header goes as `Candidate(header)` to every miner peer, and to a miner peer that connects later. A candidate's
timestamp is fixed when it is sent, so every rebuild below makes a new candidate with a new block hash. The
producer remembers the candidates it sent on the current tip, the last 16 of them (*policy*), with their
transaction lists: a seal may come back for any of them, not only the newest. A tip change, or a sync that
stops block production, forgets them all.

A miner holds at most one candidate per peer, the newest that extends its tip, and seals one at a time, drawn
uniformly at random among them. It draws again whenever the set changes and at every job refresh (*policy*, 5 s
on the devnets), so that no producer is favoured while a tip stands. After it found a seal it waits for the set
to change or for the refresh: a second candidate sealed on the same tip would only make a fork. It never draws
a candidate it sealed again.

The search is memoryless, so restarting costs nothing. Events refer to section 5.3.

| Event | Changes | Rebuild |
|---|---|---|
| New tip: own or another's block (E6) | parent, base price, target, state, pool | always |
| Switch to a fork (4.6) | same; transactions of abandoned blocks are in the pool again | always, after the switch completes |
| A transaction enters the pool and is mature (E1, or its maturity time passes) | transaction list, gas | *policy:* if it fits; rebuild at most once per second |
| A transaction in the template is evicted or replaced (E7, 4.4 step 5) | transaction list, gas | yes |
| Clock tick | `timestamp` | *policy:* with the rebuilds above, at least every few seconds. The block's gas and the root of its ID list depend on the tip and the ordered transactions alone, so a rebuild that leaves both as they were reads no transaction from storage and hashes nothing; the same holds when mining resumes after a peer's sync |
| A pending block arrives | nothing | no: never build on a pending block |
| A competing block at the same height | nothing, unless fork choice switches | only on a switch |

**Own block found** (a `CandidateSeal` for a remembered candidate, 2.7): the seal is checked like any other
(6.1); the rest of stateless validation holds by construction; store it (E3), apply it (E4, E6), announce it to
all peers (2.7), and start the next template on top of it. Its transactions were in the pool when the candidate
was built, but one may have left it since (replaced, or aged out) and lost its `txs` row: it is written again with
the block, from `held_for_pending` or `waiting`. If one is held nowhere any more, the block cannot be stored and
the seal is dropped; the next candidate takes its place. Keep building on it until a chain with more work
appears.

### 6.6 Genesis and the first blocks

**The genesis block** is part of the network configuration. It is not mined and not validated: it is valid by
definition, as in Bitcoin. It has no parent, no transactions and no reward. Its header carries what the rules need
to start from: the initial difficulty target, the initial base price and a timestamp. Its hash identifies the
network (every block locator ends with it, section 3). It is never reverted: it is the deepest possible fork point.

**The state after genesis** is a config value, `genesis_accounts`: a list of (address, balance). It is **empty** on
a real network: every account has balance 0 and nonce 0. A development network may fill it, to have funded
accounts from the first block.

**Block 1** is valid by the ordinary rules:

- its parent is the genesis hash, and its seal carries the work of the initial target (genesis itself has no
  seal);
- its transaction list is empty. With an empty state it has to be: no account can pay, so any transaction fails
  the Balance rule. An empty block is valid (4.1);
- its `gas` is 0, and its base price is computed from the genesis header like that of any other block;
- applying it mints `R₀` into its producer's `addr_reward`. That is the first balance on the chain.

So the rewards create the chain's supply. Blocks stay empty until a producer that was paid sends a transaction;
its transaction is valid on the state from the block after its reward, enters the pool (4.4) and can be included.
No rule is special for the first blocks.

### 6.7 Open questions

- The value of `R₀`.
- The gas costs: the cost of a signature verification, of a balance change, of a byte of the body and of a new
  record (4.1). Gas charges for the authorization by the signatures the definition requires, one under the
  default definition, and not by its size, which the scheme fixes. The cost of a
  verification must be high enough that verifying a full block's signatures fits well inside a block interval.
- Template rebuild interval: a default (suggest 1 s). `maturity_delay`.
- The pool interface (6.8): the fields and byte orders of `createauxblock` and `submitauxblock` are Namecoin's
  (6.8, step 2), to be checked against the pool software they are tested with and confirmed with miners before
  they are frozen (requirement 3); whether the producer tells the pool that a new candidate is ready, where the two calls leave the pool to
  ask again; how long a producer keeps a candidate a pool may still submit a proof for.
- Miners (item 24): how a producer finds miners, which
  are configured peers today; a bound on the candidates a peer may send a miner, which keeps one per peer but
  takes any number in a row; whether a miner should prefer some candidates (a tip, a producer it trusts to
  publish) over a uniform draw.
- The value of `F`, the bound on a timestamp ahead of the local clock (6.3).

---

### 6.8 Mining pools: the plan (not implemented)

This subsection says where merge mining is going, so that changes to what is in the code go the same way. What
it plans is not in the code: the two calls, and the change of the stored and relayed format. Where it describes the seal and its check as they are today, it says so.

**What is asked.** The requirements behind the implementation design ask that a Bitcoin pool mines this chain
with what it already runs for other merge-mined chains: no change to ASICs, firmware or Stratum, one commitment
in its coinbase, and a node of this chain beside it (requirements 2 and 3). The reward goes to the miner's
address (requirement 8).

**What is decided.** A pool builds its own blocks: it runs a producer of this chain as a daemon
beside its own software, talks to it by RPC, and is paid as a producer. The whole block reward goes to the
header's `addr_reward` (6.4), which is the address the pool names. No rule pays whoever did the work apart
from that, and a seal names nobody (6.1). This answers the requirements' open question of whether miners build
blocks themselves or commit to another party's.

A producer that serves these calls takes `addr_reward` from the call, not from its config. That departs from
6.4, where the producer configures the address once, and it is what pool software expects: the pool, not the
daemon's operator, says where each candidate pays. Consensus is the same either way, since a block pays the
address its header names whatever chose it. A producer that mines through its miner peers keeps the configured
address until the last step of the order of work below.

**How a pool and its producer talk.** Through the two calls merge-mined chains since Namecoin offer, as JSON-RPC
on the producer:

1. The pool calls `createauxblock(address)`, with the address it wants the reward at.
2. The producer builds a candidate whose `addr_reward` is that address, and answers with the candidate's
   block hash, the chain ID and the target. The answer has the seven fields of Namecoin's: `hash`, `chainid`,
   `previousblockhash`, `coinbasevalue`, `bits`, `height`, and the full target, named `target` or `_target`.
   A hash is written as Namecoin writes one, the hex of its bytes in reversed order; the full target as the
   hex of its bytes, least significant first; `bits` as the eight hex digits of the compact target. The
   miner's reader of the answer (`aux_block` in `starknet-pq-miner`) refuses any other form.
3. The pool mines Bitcoin as it always does, with that hash in its coinbase's aux Merkle tree.
4. When a Bitcoin header meets this chain's target, the pool calls `submitauxblock(hash, auxpow)` with the proof.
5. The producer checks the proof against the candidate of that hash (6.1), stores the block and relays it. The
   reward is the candidate's, so it goes to the address of step 1.

**What that needs of this chain.**

| | Need | State |
|---|---|---|
| 1 | The hash the pool is handed is exactly what the proof commits to, since pool software puts it in its tree as it is | done: the leaf is the block hash (6.1) |
| 2 | The proof is checked by the rules pool software builds it for | done for a proof with the magic bytes: 6.1 takes Namecoin's `CAuxPow::check` for the leaf, the byte orders and the slot formula, and is tested on a recorded Dogecoin block. It is stricter in three ways: the magic bytes are required, the coinbase is parsed in full, and it must be longer than a Merkle node. A proof Namecoin accepts without the magic bytes is refused here; step 2 of the order of work shows whether pool software sends any such proof |
| 3 | The producer reads the proof in the bytes a pool sends | done: `aux_pow::seal_from_aux_pow` reads Namecoin's `CAuxPow` serialization, with or without the coinbase's witness, into a seal, and is tested on the recorded Dogecoin block. It refuses a proof whose coinbase index is not 0, and drops the parent block's hash and the chain index, which the check does not read |
| 4 | The producer offers the two calls | not built |

**One format, the pools'.** A seal today, which a miner peer sends (6.5), holds what an AuxPoW holds in this
repository's own encoding: it leaves out three fields of Namecoin's `CAuxPow` that the check does not read (the
parent block's hash, the coinbase's index and the chain index), frames its lists with 4-byte lengths where Bitcoin uses CompactSize, and takes the
coinbase without its witness only. The aim is one format: what a node decodes, stores and relays is the AuxPoW as
pools serialize it, and the seal's own encoding goes. That change waits for the calls to have run against pool
software, since only that shows which bytes pools send.

**Order of work.**

1. The two calls on the producer, which hand the proof, through the reader of the standard AuxPoW bytes
   (built), to the check of 6.1.
2. A run against existing pool software on a local network: the pool fetches a candidate, mines it, submits the
   proof, and a second node accepts the block and sees the reward at the pool's address.
3. The stored and relayed format becomes the one that run used.
4. The devnets' miner becomes a client of the same two calls, so that a devnet runs what a pool runs. The miner
   peer and its two messages (6.5) then have no use and are removed.

**Network identity (requirement 7).** A proof commits to a block hash, and a block hash commits to its chain
down to genesis. Two networks differ in their genesis block, so a proof for a block of one is a proof for no
block of the other. A fork shares its blocks up to the fork point, and a proof for one of those is a proof for
the same block on both sides. The chain ID separates this chain from the other chains in one pool's tree; it is
not what separates this chain's networks.

**In the code: the candidates of the calls.** The node's side of `createauxblock` is built
(`Node::candidate_for`); the calls that serve it and the submit side are not. A producer keeps what the
candidates of its template share, and the candidate of a reward address is that with the address and a
timestamp: one header hash, with no transaction chosen or executed again. The answer holds the block hash, the
header, the height and what the block credits the address, the block reward and the priority fees of the
template's transactions (6.4). While a tip stands, an address is answered with the candidate it was answered
with before, unless the refresh time passed since that candidate was made (*policy*, 60 s by default whatever
the block interval, from 1 s to an hour) and the template's transactions are no longer the candidate's, or a transaction of the
candidate left the pool, evicted or replaced, whose block might then not be stored (6.5): the template is
rebuilt at that call if it still holds the transaction, and the address gets a new candidate without waiting
for the refresh time. In both cases the earlier candidates stay remembered. The clock alone makes none. A tip change, or a sync that stops block
production, forgets them all, as for the candidates of 6.5. The node refuses the call while it is syncing or
has no template, and where the block reward and the priority fees pass the largest amount together, which
makes the block invalid (4.2). Candidates are remembered by block hash, up to a cap (*policy*, 1,000 by default, at most
10,000): at the cap the oldest is forgotten and the answer says so, for the caller to log a warning. The
candidates sent to miner peers (6.5) are remembered apart, and a seal from a miner peer is taken for those
alone.

## 7. Open: reorgs, sync without a state root, chain proofs, block interval

Decisions so far are marked; the rest is open.

### 7.1 Requirement: frequent reorgs

Reorgs are expected to be frequent, and the design must fit them rather than treat them as rare.

- Already in the design: a reorg is `revert` and `apply` over stored blocks (4.6), from undo records and with no signature
  verified; side-chain blocks are stored, so a switch back needs no refetch; transactions of abandoned blocks are
  offered back to the pool and nothing is resent (E5, E6); pending blocks keep parent links; the first-seen rule and
  announce-on-switch.
- Cost: proportional to the transactions on both sides of the fork. State validation of side branches is deferred to
  the switch, so a branch the node never adopts costs it no execution at all.
- Open: keeping the first-seen block on a tie rests on ties being rare and therefore deliberate. With frequent
  accidental ties that argument weakens; whether first-seen alone is enough follows from the block interval (7.4).
- Asked of the testnet: stale-block rate, propagation time and reorg depth distribution as first-class metrics.

### 7.2 Sync and retention without a state root

Testnet: full history; a new node replays from genesis (section 3), applying every block and verifying every
signature. Fast sync (section 8) verifies proofs in place of the signatures of the transactions they cover
(8.5).

The protocol has no state root and no snapshot: no header says anything about the state, and no
message carries state. Inside the protocol this means:

- **A light client cannot be shown a balance**, only that a transaction is in a block (the Merkle root of 6.1).
- **A pruned node** must keep the undo records it may need to `revert` (the deepest reorg it wants to survive), and
  cannot serve syncing nodes.

**Sync without replay is a node's own choice, outside the system.** It is not the fast sync of section 8, which
replays. Instead of replaying, a node may:

1. sync the headers (section 3), so it knows block `B` is on the most-work chain;
2. obtain and verify a proof that the state after block `B` has state root `SR`;
3. download that state from wherever it is made available (data availability), and check it against `SR`;
4. load it into `accounts` and continue from `B` with the normal protocol.

Who produces such proofs, how `SR` is defined and who serves the state are not part of this design. Block validity
and the peer protocol do not depend on them, and a node that replays from genesis never sees them.

### 7.3 Chain proof (open; **not for now**)

A recursive STARK "there is a valid chain from genesis to this header with total work `W`".

- Decided: we start without it. Keep the header and the difficulty adjustment STARK-friendly (fixed-size fields,
  integer arithmetic over a short window, a simple timestamp rule) so that it stays possible.
- Decided: when it comes, it must cover **validity**, not work alone. With no state root, that proof has to carry a
  state commitment of its own between steps (the Nonce and Balance rules read the state), and to verify every
  signature inside the proof.
- What it would buy: bridges, light clients, and sync without replay (7.2). For the producer network it changes
  nothing: relay stays header-based.
- The chain proof of fast sync (8.4) is a narrower thing: which keys signed the chain's
  transactions, with no state and no work. It spares a syncing node the signatures, not the replay.

### 7.4 Block interval (open)

The interval `T` matters relative to the propagation delay `Δ`: a producer that hasn't seen the latest block mines
on the previous one, and the stale fraction is about `1 − e^(−Δ/T)`. Bitcoin: `T` = 600 s, under 1% stale. Ethereum
PoW: `T` ≈ 13 s, ~7% stale, paid for as uncles. Kaspa: 1–10 blocks/s only by using a DAG (GHOSTDAG).

- At `T` = 1 s with `Δ` ≈ 300 ms (about the best a global network does for a header plus IDs) roughly a quarter of
  blocks collide; if a recipient must first fetch transactions it lacks, each with its signature, `Δ` is larger and more
  do. The maturity delay (6.2) is what keeps fetches off the relay path.
- A high stale rate wastes honest work: colliding honest blocks are orphaned while a private attacker chain loses
  nothing, so the attacker outpaces the honest chain below half the hash power (about 46% at `Δ/T` = 0.3, 38% at
  `Δ/T` = 1). It also makes reorgs of depth 2–3 routine (each one a revert and apply, 7.1), makes first-seen ties
  ordinary, and puts timestamps at the granularity of clock skew. It buys user latency, not throughput.
- Recommendation: on a longest-chain PoW, `T` around 10 s, which keeps the stale rate in the low percent with this
  relay design. If 1-s blocks are a requirement, that is a consensus change (a DAG; reference: rusty-kaspa), not a
  parameter. Decide together with the maturity delay.

---

## 8. Fast sync

A node that joins late reaches the tip by verifying proofs in place of the signatures of the transactions
they cover; a transaction no proof covers it fetches whole and verifies by its signatures (8.2). Everything
else it does unchanged: headers, stateless validation, execution. A block is valid by 4.1 alone; a proof is
one more way for a node to check the Authorization rule of blocks it already has. A node that verified blocks
by their signatures may replace those signatures with records once a chain proof covers them (8.7).

A prover proves which keys signed each transaction and folds everything into one **chain proof**, kept at
regular **checkpoints**. A node fetches transactions without signatures, and a few bits per transaction that
say which of the account's keys signed. It executes one checkpoint interval in memory, derives from its own
state what the proof must say, and commits the interval only if the checkpoint verifies.

**Not built yet**, beside what a part below says is not: the authorization check (8.3) is not fed from
records, a node does not execute transactions of the account design, and the prover (8.9) reports no
metrics.

### 8.1 The proof

For every **entry**, the proof states that a key with that hash signed that transaction. The key hash is the one
the state stores in an account's definition (4.2).

```
entry         tx_id (32 bytes), key_hash (32 bytes); one per signature
leaf output   H("SNPQ/AUTHORIZATION-LIST/v0", SIGNATURES_PER_LEAF entries)
fold output   BLAKE2s(circuit_hash_left ‖ output_left ‖ circuit_hash_right ‖ output_right)
```

- **A leaf** verifies `SIGNATURES_PER_LEAF` signatures; **a fold** verifies two proofs. Both have one layout, so
  any two proofs fold, and the result has the size of one. A list is cut, in order, into leaves; the last leaf is
  filled by repeating the last entry; leaves fold two by two, left to right, layer by layer, and a last node
  without a partner moves up a layer. A single leaf folds with itself.
- **Keys and signatures stay with the prover.** The one public output is the root's digest. A signature signs
  the body's hash, which is `tx_id`, so the proof never sees a body.
- **Entries are never sent.** A node derives them: the transaction ID from the block, the key hashes from its
  state (8.3).
- **Not a proof of execution.** This one proves which keys signed, and names no header and no state.
- **Format.** A one-byte tag fixes the circuit and its parameters, and a node accepts only its network's. Tag 0
  is the standard format (`AuthorizationProofConfig::STANDARD`: 3 signatures per leaf, a 2^23-row trace, FRI at
  blowup 2 with 153 queries and 27 bits of grinding: 103.5 bits in the query phase in the Johnson radius regime,
  0.5 bit a query; the commit phase is to gain 24 bits of grinding once the proving dependency offers it). It proves SLH-BLAKE2s-128s
  signatures, the scheme of the circuit. Tag 255 (`crates/starknet-pq-proof-verifier`) is an insecure test format (one
  signature per leaf, a 2^19-row trace, 4 queries) that proves in seconds on a laptop, for tests and local runs
  only.
- **Costs**, measured on a 32-core machine under the standard format:
  - a proof is 1,185,676 bytes whatever it covers, against 7,856 bytes per signature, so it is smaller than
    the signatures it covers from 151 of them; `MAX_AUTHORIZATION_PROOF_BYTES` is 2 MiB;
  - verifying one takes about 314 ms;
  - proving 3 signatures (one leaf and one fold) takes about 17.7 s and 6 (two leaves) about 23.8 s, after a
    setup of about 5 s, with about 29 GB of memory at the peak whatever the list.

### 8.2 Records

A **record** is what a node needs beyond the block and its own state: which keys signed.

```
record   one per transaction, in block order
         covered        whether the proof covers this transaction
         owner_keys     one bit per key of the account's definition, set if that key signed
         custody_keys   the same for the guardian's definition; empty unless co-signed
```

- A record is a byte or two, three when co-signed. It replaces about 7.9 KB per signature, and it is all a
  node keeps per transaction for authorization.
- **Encoding.** One byte, then the key bits it says follow, a byte each, bit `i` for the key at index `i` of
  the definition's key hashes (a definition has at most 8 keys):

  | First byte | Then | Meaning |
  |---|---|---|
  | 0 | nothing | not covered |
  | 1 | `owner_keys` | covered, signed by the account's keys alone |
  | 2 | `owner_keys`, `custody_keys` | covered, co-signed |

  Any other first byte is refused, and so is a co-signed record with no custody bit, which is the record of
  one not co-signed. A bit past the definition's last key names no key: such a record is invalid, and its
  checkpoint fails.
- A transaction is **covered** only if every one of its signatures is of a scheme the circuit verifies.
  Otherwise it is fetched whole and its signatures verified.

### 8.3 Authorization, by account definition

For each covered transaction, as it executes:

1. Find the account (table below) and take its config in force at the block's timestamp from the state
   (item 31).
2. At least `threshold` owner bits are set.
3. If an action's body names the signer set `both`, the custody
   bits meet the threshold of the account at `guardian`. If it does not, none is set.
4. Emit one entry per set bit: the transaction ID with that key's hash, owner keys first, in the definition's
   order.

| Kind | Account | Bits expected |
|---|---|---|
| Action | The body's `sender` | Owner, and custody when the signer set is `both` |
| Action with nonce 0 | `sender`; the definition is the body's declaration, which must hash to it | The same |

- The entries are what the proof must cover. If a record names a key that did not sign, no proof matches, and
  the checkpoint fails (8.5).
- **A config change** is authorized by the config in force at its request. Transactions take their keys from
  the new one from the first block at which the change is due.
- **A delayed transfer** is authorized when its request is included. Its release is no transaction: the
  release phase of a block pays it, and has no record and no bits.

### 8.4 Ranges, chain proofs and checkpoints

- **A range** is a run of consecutive blocks, the prover's unit of work: workers prove ranges in parallel. It
  closes at `RANGE_MAX_SIGNATURES` or `RANGE_MAX_BLOCKS`, once its blocks are `RANGE_DEPTH` deep. Ranges chain
  from genesis: each starts where the previous one ended. **Every range has at least one entry**: a proof
  needs one (8.1), so a prover closes no range without a signature, and a range of empty
  blocks stays open past `RANGE_MAX_BLOCKS` until a signature comes. A node refuses a listed range with no
  entry. Empty blocks need no proof, so the proven chain's end waits through an idle stretch at no cost.
- **The chain proof** covers every range from genesis to some range end. The prover folds each range's proof
  onto it as soon as the range is proven. A range's own proof is never sent to a node or stored by one.
- **A checkpoint** is a chain proof that is kept: the last range end that keeps the interval since the
  checkpoint before it within `CHECKPOINT_ENTRIES`. So an interval holds no more
  entries than that, and a node refuses a reply with more (8.5); the one exception is a node that a reorg
  left with no chain proof to keep at an interval's end (8.11). The chain proof at a range end becomes a
  checkpoint when the next range is proven and would not fit the interval; until then it is the latest chain
  proof. The caps on the ranges and the records of one reply (8.5) end an interval the same way. A node
  applies the rule each time its proven chain is extended, to the chain proof it then replaces: it holds a
  chain proof only where a listing it was given ended, so its checkpoints are among those range ends. A
  prover gives its node a listing of one range each time it proves one, so the checkpoints of a prover's node
  are exactly the rule's. A node given a
  listing of several ranges keeps the proof it held before the listing if the listing does not fit that
  interval, and no proof inside the listing, where it has none; a listing is at most one interval, so the
  interval it then starts fits a reply too. Every node
  keeps all the checkpoints, the latest chain proof, and a 32-byte digest of each range since the checkpoint
  before the last (one checkpoint further than the ranges since the last, for 8.6).

```
output(chain proof at range n) = fold(output(chain proof at range n-1), digest(range n))
```

A node that verified one checkpoint keeps its 32-byte output, and checks the next from that and the entries in
between. It never goes back to genesis.

**Stored** (5.1). A range is `proven_ranges[after] = (last, last_height, num_entries, digest or none)`. A chain proof
is `(format, last, last_height, output, proof bytes)`: each checkpoint in `checkpoints[last_height]`, and the
latest one in a row of its own, replaced as the chain proof advances. The records of a block's transactions
(8.2) are `block_records[block_hash]`, in block order. On disk every write of these is synced: they are
written with the state they authorize (8.5 step 6) and dropped with the blocks they cover (8.6). A range's
row holds its digest or none: when a chain proof becomes a checkpoint, the ranges up to the checkpoint that
was last until then lose theirs, in the same write.

**Extending the proven chain** (`Node::extend_proven_chain`). A node extends its proven chain by a
listing (8.5) whose first range starts where that chain ends, over blocks of its current chain that it
already holds: what a prover gives its own node, range by range (8.9). It takes nothing on trust:

- The proven chain must end on the current chain: once a reorg reverted that end, no listing extends it until
  the reverted ranges are dropped (8.6). Each range must end at a block of the current chain above the range
  before it, and list one record per transaction of its blocks.
- It derives the entries from the bodies it holds and the records (8.3). A node's transactions are still of
  the default definition, whose one key hashes to the sender's address, so a covered record must name that key
  and no other, and the entry reads no state. A record that says not covered needs the signature the node
  holds: a transaction held as its body alone must be covered.
- A range with no entry, and a listing of more than `CHECKPOINT_ENTRIES` entries, are refused.
- It folds each range's digest onto the output its proven chain ends with: that of its latest chain proof,
  or, when that proof does not end there (8.6), its last checkpoint's with the digests of the ranges after it.
- The proof must verify for the result, under the node's verifier (8.8) and in its format. Then one write
  holds the ranges with their digests, the records, the new chain proof, and the checkpoint if the replaced
  chain proof becomes one. A refused listing writes nothing.
- No signature is dropped here: the node verified these transactions itself. A node set to replace them does
  so later (8.7).

**The verdict comes later.** Verifying a proof is the slowest step of taking a listing and the only one
that reads nothing of the node, so the node does not do it while it handles an event: every other peer would
wait for it. Everything before the proof is checked when the listing arrives. The node then keeps what it
derived, asks for the proof to be verified with the output it computed (`Action::VerifyProof`: the service
runs the verifier on a thread of its own), and goes on. When it is told the verdict (`Node::proof_verified`)
it writes, if its chain is still the one the listing was derived on:

- The proven chain must not have changed since (another listing extended it, a reorg cut it, a prover took it
  back to a checkpoint), and each range must still end on the current chain. Otherwise nothing is written, at
  no cost to whoever sent the listing: its proof verified.
- A proof that does not verify disconnects the peer that sent it, if it is still connected. A peer that left
  meanwhile changes nothing else: a listing whose proof verifies is written whoever sent it.
- While a listing waits for its verdict the node asks nobody for proven ranges, so at most one listing of a
  peer over blocks the node holds is being verified at a time. The sync of an interval (8.5) is not held back
  by it and has a proof of its own, one at a time, so at most two peers' proofs are being verified at once. If
  one is written first, the other is not: the proven chain changed under it. A prover's own node may be given
  a listing before the last one's verdict.
- The wait has no deadline: no peer owes anything. A node that stops before the verdict wrote nothing, and
  asks again when it starts.

The node keeps in memory where its proven chain ends and the size of the interval since its last checkpoint,
and rebuilds both from its rows at a start.

Checkpoints exist because a chain proof is all or nothing: without them a node would hold the whole chain
before it could verify anything. The interval between two is how much a node holds in memory before it knows
the signatures were there.

| `CHECKPOINT_ENTRIES` | Signatures held in memory before the proof verifies | Bytes kept per signature, record and proof |
|---|---|---|
| 16,384 | 16,384 | About 13 |
| 262,144 | 262,144 | About 3 |
| 1,048,576 | 1,048,576 | About 2 |

Records are a byte or two, so the data in an interval is not what limits it. A small interval costs storage: at
16,384 the checkpoint proofs are most of what a node keeps. A large one costs memory and work: a node holds
the whole interval until its proof verifies, and loses it to a bad reply; it then executes the whole interval
with its state in memory before it writes anything, and loses that to a crash. The design takes 262,144, to
be tuned once execution speed is measured. An interval is one reply, so no listing spans replies.

### 8.5 Sync

| Request | Reply |
|---|---|
| `GetProvenRanges(after)` | The range ends and records from `after` to the replier's next checkpoint, or to its latest chain proof if none lies ahead; and that proof |
| `GetBodies(tx ids)` | Covered transactions, without signatures (8.7) |

**The reply** is nothing, or a listing:

- each range, in chain order, as its last block's hash and the records of the transactions of its blocks, in
  chain order and block order. A range starts after the one listed before it, the first after `after`. The asker
  holds the blocks' transaction lists (step 2), so it knows which record is which transaction's;
- the proof's format tag and its bytes. The proof ends at the last range listed.

A listing holds at least one range and a proof, which is never empty, at most `MAX_PROVEN_RANGES_PER_REPLY` = 8,192
ranges and `MAX_RECORDS_PER_REPLY` = 524,288 records over all of them, twice `CHECKPOINT_ENTRIES` (values
*provisional*, 8.11): a transaction may add no entry, so the entries do not bound the records, and the cap on
ranges is far under the one range per entry that the entries allow. At its largest a reply is about 2.1 MB. It is a bulk message.

**Serving.** A node answers from its storage (5.1):

- `after` must be a block of its current chain. The listing ends at the first checkpoint past `after`, or at
  its latest chain proof if no checkpoint lies ahead and that proof ends past `after`.
- It follows the ranges from the one keyed by `after` until one ends where that proof ends. Each must go
  forward on the current chain and none may pass the proof's end; every block on the way must have its
  records.
- If any of that fails, or the listing would pass a cap, it answers nothing: a partial listing would carry a
  proof that does not end where the ranges do. No penalty either way.
- A request costs the replier at most the reads of one reply. Requests are not limited per peer yet.
- A `ProvenRanges` reply nobody asked for is ignored.

**Asking, for blocks the node holds.** A node with a verifier (8.8) keeps its proven chain up with
what its peers list, over blocks it already holds and verified by their signatures:

- **When.** On a tick, if it is synced (3.7), holds blocks past its proven chain's end, and waits for no such
  reply: it sends `GetProvenRanges(after)` to one peer, with `after` the end of its proven chain. One request
  at a time.
- **Whom.** The peer asked longest ago, the lowest ID among equals, and not before
  `PROVEN_RANGES_ASK_INTERVAL` has passed since it, or any peer at its address, was last asked: a peer that
  reconnects is a new peer to the node, and waits like one that stayed. A peer whose listing extended the proven chain is asked again at once, itself and
  before any other: a reply is one interval, and more may follow. A peer that let a request pass its deadline
  is not asked again until its answer comes or it reconnects: a reply names no request, so a second request
  to it could be answered by the first one's listing.
- **The reply.** The listing extends the proven chain if it holds (8.4): the node derives the entries from its
  own blocks, and takes nothing on trust. Its proof is verified off the event loop, and the listing is written
  with the verdict (8.4, "The verdict comes later"). A listing that is wrong whoever reads it disconnects its sender: a
  proof of another format, a wrong number of records, a record the account cannot have, a range with no entry,
  more than `CHECKPOINT_ENTRIES` entries, or a proof that does not verify. One the node cannot take for a
  reason of its own costs nothing: the listed blocks are not on its chain (the peer may be ahead, or on
  another branch), its proven chain moved since it asked, or it lacks a signature or a digest. A reply that
  lists nothing costs nothing either.
- **No answer.** After `PROOF_REQUEST_TIMEOUT` the node gives the request up, with no penalty, and asks
  another peer. The reply that comes later is ignored, whatever it lists, and the peer can then be asked
  again. A request to a peer that left is forgotten with it.
- The node keeps the signatures of these blocks, which it verified itself, unless it is set to replace
  them (8.7).
- **A node of the devnet** has the verifier of the standard format unless it is started with
  `--insecure-test-proofs` or `--no-proofs`, so it asks. A miner has none.

**Syncing an interval** (`interval_sync`), for blocks the node does not hold yet.

1. Ask for the ranges after the node's last. The listing names the block the interval ends at.
2. Fetch and validate the headers up to that block and each block's transaction list (section 3). There must
   be one record per transaction of each block, and at most `CHECKPOINT_ENTRIES` entries, and at least one in
   each range.
3. Fetch covered transactions as bodies, which must hash to their IDs, and the rest whole.
4. Execute the interval's blocks in memory, running the authorization check (8.3) and collecting the entries.
   Nothing is written, relayed or served.
5. Fold the entries into range digests onto the output the node holds, and verify the reply's proof.
6. It verifies: write the interval's state, its records and the proof in one write. It fails: discard the
   interval, disconnect the peer that sent the reply, and ask another. With no peer left, fetch the signatures.

(The implementation design lists the headers before the ranges. The code asks for the ranges first, so that
it fetches the headers of one interval and no more; what a node accepts is the same.)

(A second departure: the code does step 5 before step 4. It derives the entries from the bodies and the
records without executing, has the proof verified off the event loop, and executes the blocks only once the
proof verified. The reason is that a proof takes tens of milliseconds to verify, during which the event loop
serves no peer if it verifies there; and verifying first means the node holds no executed state while it
waits for the verdict, and executes nothing for a proof that fails. It is possible because every account is
still of the default definition, whose entries read no state (8.4). Once a definition can change, the entries
of a block depend on the state before it: the blocks must then be executed first, as the steps say, and the
state they reach kept until the verdict. What a node accepts is the same in both orders. The rules a block
must meet whatever the state (4.1) are checked before the proof is asked for: an interval with a block that
breaks one is not taken, and no proof is verified for it.)

- A peer cannot invent transactions: the blocks are on the validated header chain and the bodies hash to the
  IDs the headers commit to. For one interval, in memory, the node takes only the signatures on trust.
- The peer that sent the records sent the proof, so a failure is that peer's.
- A peer that does not answer holds the sync back for `PROOF_REQUEST_TIMEOUT`, once.

In the code:

- **When.** A peer's `Handshake` claims more work than the node holds (2.1 step 3). If the node has a verifier
  and its proven chain ends at its tip, as for a new node at genesis or one that has synced every block so far
  from proofs, it asks that peer for the ranges after its tip, in place of headers. Otherwise it syncs by
  signatures (section 3), and asks for ranges once it is synced, over the blocks it then holds (above).
- **The order.** The listing first, since it names the block the interval ends at; then the headers up to that
  block (`GetHeaders` with it as `stop_hash`, a further page only after a full one), each held to the rules
  of a synced header (3.5);
  then each block's transaction IDs, held to the header's commitment (2.5); then the transactions, a covered
  one as its body (`GetBodies`) and another whole (`GetTxs`), at most 512 IDs of each awaited at once. A
  transaction the node already holds is not asked for, and an interval whose transactions it all holds is
  complete once their lists are in. The blocks of a range name as many transactions as the range has
  records: with more, or with fewer once the list of its last block is in, the peer is disconnected, and no
  more IDs are held. All of it comes from the peer that
  sent the listing, and is held in memory. A reply that brings nothing the node waits for does not move the
  deadline of what it does wait for.
- **Verifying, executing and committing.** With every transaction held, the node derives the entries of each
  range from the bodies and the records, folds the digests onto the output its proven chain ends with, and
  asks for the proof to be verified with the result, off the event loop (8.4, "The verdict comes later").
  Until the verdict the sync waits, with no deadline, and needs nothing more of the peer: if the peer leaves,
  the interval is still committed when its proof verifies. With the verdict, if the node's tip and proven
  chain are still where the interval starts, the node applies the blocks in order to a copy of its state
  that lives in memory, each block reading the rows the ones before it wrote. Then one write holds every block with its seal and transaction list, each
  covered transaction as a `txs` row of its body alone and each other with its signature, the state rows
  with each block's undo record, the tip, the ranges with their digests, the records, and the proof (with a
  checkpoint by the rule of 8.4). A transaction the node already held with a signature, in a row or in memory, is
  written with it. The
  blocks can be undone like any other (4.6), and a reorg drops their ranges (8.6).
- **One at a time.** While an interval is being synced the node is not synced (3.7), so it produces no
  block, and a peer that claims more work meanwhile is not synced from yet: those peers are asked when the
  interval ends. (A block a peer announces can still start a sync by signatures with it, 8.11.)
  No interval starts while a sync by signatures is under way with any peer, since that sync moves the tip the
  interval would start at; such a peer is synced from by signatures too. The interval's peer is asked for no
  headers but the interval's. After an interval the same
  peer is asked for the next while it holds more work than the node; when it lists nothing more, the rest of
  its chain is synced by signatures.
- **What ends it.**

  | What happens | The node |
  |---|---|
  | The peer lists nothing, or not within `PROOF_REQUEST_TIMEOUT` | Syncs from it by signatures. No penalty |
  | A proof of another format; a wrong number of records; a record the account cannot have; a range with no entry; more than `CHECKPOINT_ENTRIES` entries; a proof that does not verify | Discards the interval and disconnects the peer |
  | A header, a transaction list or a transaction that breaks the rule a synced one is held to | The penalty of that rule (4.8): disconnects, or bans for an invalid signature |
  | The peer stops answering after its listing (`request_timeout_secs`) | Disconnects it, as a peer that owes a sync reply (3.7) |
  | The peer's headers stop short of the listing's end; it no longer holds a listed block or transaction; the interval has more than `MAX_INTERVAL_BLOCKS` blocks; a block of it breaks a rule of validity; the node's tip moved meanwhile | Discards the interval and syncs from the peer by signatures, which judges the block. No penalty |

  In every case nothing of the interval was written.

### 8.6 Reorgs

- A reorg below the end of a range drops that range and every range after it.
- The node keeps the ranges below the fork: their digests still hold. It asks for the ranges after the fork,
  executes the new blocks to derive their entries, and verifies the new chain proof from the last checkpoint's
  output, the kept digests and the new ones. So a reorg costs the reverted ranges, whatever the checkpoint
  interval.
- A reorg below the last checkpoint falls back to the checkpoint before it: a node keeps the digests of the
  ranges since that one from when the last checkpoint is made (8.4), so it verifies the new chain proof from
  there. A reorg below that checkpoint too falls back to signatures for the reverted blocks.
- The prover keeps every signature, and the chain proof at every range end of the last `PROVER_REORG_DEPTH`
  blocks, and at the last range end at or before them: a range can be longer than that
  depth, and this way a fork within it always has a range end to resume from. It resumes from the range end
  before the fork and proves only the reverted ranges again. A deeper fork resumes from the last checkpoint
  below it.

**In the node.** The write that disconnects a block (E5) also drops what the block takes of the
proven chain, so the rows never name a reverted block:

- A block above the proven chain's end takes nothing.
- Otherwise the range that holds the block goes, with every range after it and the records of their blocks;
  so do the latest chain proof and every checkpoint that ends at or above the block. The records of a dropped
  range's blocks below the fork go with it: the next listing over them writes them again.
- The ranges below stay while the node can still compute the output at their end: each must have its digest.
  A range loses its digest when the second checkpoint after it is made (8.4), and a reorg that drops that
  checkpoint does not give the digest back. So the proven chain goes back to the last checkpoint left, or to
  genesis, whenever a range between that checkpoint and the fork has no digest: when one reorg drops the last
  two checkpoints, and also when a second reorg, before a new checkpoint is made, forks below the checkpoint
  the first one left last. The node keeps its blocks and their state, which it verified, and only lists less
  until a listing extends its proven chain again.
- After the drop the proven chain may end at a range with no chain proof at its end. The next listing folds
  onto the last checkpoint's output and the digests kept since (8.4); until then the node lists its proven
  chain up to that checkpoint only.

**In the prover** (built: `chain_proof_window`). It holds the chain proofs in memory, and forgets those below
the window each time its node keeps a range's listing, by the tip as it is then. When its node's proven chain goes back, it drops its ranges and the proofs above
the new end:

- If it holds the proof at that end, it folds the next range onto it.
- Otherwise it reads the proof from its node, if the node holds one there: its latest chain proof, which is
  the case after a start, or its last checkpoint, when a reorg took the proven chain back to it. The window
  then holds that proof alone.
- Otherwise neither holds one: the proven chain ends at a range end past the node's last checkpoint whose
  proof the prover does not hold: after a fork below everything in its window, a reorg soon after a start, or
  a start after such a reorg.
  The prover has its node take the proven chain back to its last checkpoint, or to genesis without one
  (`rewind_proven_chain_to_last_checkpoint`), reads that checkpoint's proof as above, and proves the ranges
  after it again: an interval at most, unless an earlier reorg left that interval longer (8.11).

The window is not kept across a restart (8.11), and a proof read from the node replaces what it held: it
holds the proof the prover last read from its node, and those it made since.

### 8.7 What a node keeps and serves

- Per covered transaction, a record of a byte or two. Per signature, under a byte of checkpoint proof. That is
  in place of about 7.9 KB of signature: the body of a one-payment transaction is 128 bytes.
- It serves bodies, records and checkpoints, so every node can serve a full sync of the proven chain.
- It cannot serve signatures it never held or has replaced. Uncovered transactions and the newest blocks need a
  peer that kept them.

**Replacing signatures** (`NodeConfig::replace_proven_signatures`, `spq-devnet --replace-signatures`). A node
that verified blocks by their signatures may, once its proven chain covers them (8.4, 8.5), hold each covered
transaction as its body alone, marked with the block its range starts after, as if it had synced it from
proofs.

- On each tick the node goes through its proven chain from the range end it last reached, genesis after a
  start, a range at a time: one write per tick replaces the signatures of the covered transactions it holds
  with them, and a tick stops past the range in which it read the records of
  `REPLACE_SIGNATURES_TXS_PER_TICK` transactions. So a node set to replace them later does so for the blocks
  proven before, and every start reads the proven chain's records again. A reorg or a rewind that cuts the
  proven chain back before that range end takes it back to the new end.
- Replacing is each node's choice, not a rule of the network: its blocks and state are the same either way.
  It is off unless set. A prover's node never replaces: after a reorg its prover proves the ranges since a
  checkpoint again, from the signatures of blocks still on the chain (8.6), so `spq-prover prove` refuses
  the flag.
- A transaction the proof does not cover, and every one past the proven chain's end, keeps its signature.
- Ranges close `RANGE_DEPTH` blocks deep, so only a deeper reorg reverts a transaction whose signature was
  replaced. The node does not return it to its pool (a row of a body alone is never pooled); a peer that kept
  the signature, or its sender, announces it again, and a copy whose signature verifies replaces the row.
- A node that syncs by signatures (section 3) is answered `NotFound` for such a transaction and asks the
  block's other announcers, if it has any. A node with no verifier, a miner among them, needs a peer that
  kept the signatures (8.11).
- On disk the signatures' pages are reused by the rows written after them; the database file does not
  shrink.

**Bodies.**

| RPC | Response |
|---|---|
| `GetBodies(List[tx_id])` | `Bodies(List[body])` + `NotFound(List[tx_id])` |

- At most `MAX_TX_IDS_PER_REQUEST` IDs per request, as `GetTxs`, so a reply is at most 32 bodies of
  `MAX_TX_BODY_BYTES` each. The reply is a bulk message.
- **Any node serves bodies:** the body of every transaction it holds, in `txs` (with or without its
  authorization), in `held_for_pending` or in `waiting`. A body is public, and the requester checks it by its
  hash, which is the `tx_id` it asked for.
- **A `txs` row may hold the body alone** (5.1), with no authorization. Such a row is:
  - served as a body (`GetBodies`), not as a transaction (2.3): the node verified no signature of it;
  - not pooled. Once no pending block lists it and no block of the current chain includes it, it does not
    count as held for announcements and requests: the node fetches an announced copy, and a copy whose
    signature verifies, fetched so or submitted locally, replaces the row and is placed like any verified
    transaction (E1);
  - otherwise used as any other row: the block rules and execution read bodies only.
- **Asking.** A node asks with `GetBodies` for the covered transactions of the interval it syncs
  (8.5 step 3) that it does not already hold in any form. It writes each one it holds no signed copy of as a
  row that holds the body alone, marked with the block its range starts after; one it holds with a signature
  is written with it (8.5). A `Bodies` reply it does not wait for is ignored.
- A file of another format version is refused before anything in it is created or deleted, so no row is
  migrated.

### 8.8 A verifier in every node

The prover builds on a nightly toolchain and nodes on stable, so the verifier must not need the prover's code.
It needs five values per proof format: the fold circuit's preprocessed root, the two circuit hashes, the column
sizes and the proof-system configuration. They are pinned as constants in the node, keyed by the format tag, and
a test on the prover's side checks that the circuits still give them. The verifier then depends only on the
proving library's verifier crates, which build on stable.

In the code (`starknet-pq-proof-verifier`):

- **The config of a format** (`ProofFormat::config`) holds the column sizes, as the rows every circuit is
  padded to, and the FRI parameters. The layout of a proof and its commitment config follow from them, by the
  proving library's own function, so they are not pinned a second time.
- **The keys of a format** (`ProofFormat::circuit_keys`) are the three hashes: the leaf circuit's, the fold
  circuit's and the fold circuit's preprocessed root. Only building the circuits gives them.
  `test_the_pinned_circuit_keys_are_those_of_the_circuits`, in the prover workspace, builds both formats'
  circuits and compares. A change to a circuit, to a config or to the proving revision changes the keys: that
  is a new format, unless no network runs the old one.
- **One revision.** The stable workspace and the prover workspace name the proving repo at the same revision,
  each in its `Cargo.toml`.
- **A proof of the prover, checked on stable.** A proof of two signatures under the insecure test format is
  committed with the crate. Its tests verify it with the pinned keys, and refuse it for other entries, with
  changed bytes and under the standard format; a test of the prover workspace checks that the prover still
  makes those bytes.

### 8.9 The prover

A prover is a node that does not mine. It follows the chain, proves ranges and keeps the chain proof. It is not a
protocol role: it is trusted by no one, and any node may run one.

- **Closing a range** (built: `range_policy`). The next range starts after the previous one's last block, or
  after genesis. It closes at the first block at least `RANGE_DEPTH` deep where it holds
  `RANGE_MAX_SIGNATURES` signatures, or holds a signature and spans `RANGE_MAX_BLOCKS` blocks. A range with
  no signature stays open however many blocks it spans, and the first block that brings one closes it (8.4). `RANGE_MAX_BLOCKS` is at most 1,024, and bounds a range only once it holds a signature: a range whose first
  signature comes later than that spans more blocks. Whatever the settings, a range holds at most 16,384
  signatures (as many as the transactions one block can hold on the wire, `MAX_TXS_PER_BLOCK_WIRE`); a first
  block is added to a range whatever it holds, and a block's gas admits far fewer signatures than that.
- **Proving on several machines** (built: `spq-prover work`, `worker_pool`, `worker_protocol`). One proof
  hardly speeds up past 16 threads, so a prover gives its ranges to **proving workers**, each on a machine of
  its own. A worker has no node and no chain. It connects to the prover, proves the ranges it is given, one at
  a time, and sends each proof back; it also folds proofs the prover gives it into one.
  - The prover gives each closed range, as its signatures (each a transaction ID with a key and its
    signature), to the first worker that is free, and goes on with the ranges after it.
  - A worker whose connection fails, that breaks the protocol, or that stays silent past a range's deadline
    (10 minutes and 30 seconds per signature) loses the range to another worker. A worker on a machine that
    can be taken back therefore costs one range's work at most.
  - A range the prover no longer wants is cancelled on its worker, which stops at its next signature.
  - Nothing between a prover and its workers is authenticated or encrypted. Whoever takes a worker's proof
    verifies it, so a false worker can waste the prover's time and nothing else; it does see the signatures
    of the ranges it is given, which are public. A worker of another proof format is refused when it connects.
  - The prover's address for workers holds at most 64 connections, greeted or not: one past that is closed as
    it is accepted, so a flood there cannot take the file descriptors of the node beside it. A connection
    that does not greet within 30 seconds is closed, and so is a worker that waits 10 minutes for a job with
    nothing said: a worker dials again, so an honest one loses nothing. A job that a worker does not take off
    the wire within 60 seconds goes to another worker.
- **Following the chain** (built: `chain_prover`). The prover looks at its node's chain every second. It takes
  each block at least `RANGE_DEPTH` deep into the open range, reading the block's transactions with their
  signatures from the node, and gives each closed range to the workers, up to `--ranges-in-flight` at once (16 by default, at most 1,024).
  - **The chain proof.** The proofs come back in any order and are folded in chain order: the chain proof that
    ends at the first range is that range's proof, and each later range's proof is folded onto it by a
    worker, one fold per range. A fold goes ahead of the ranges that wait for a worker, and still waits
    for one to be free; the prover does not wait with it, and goes on watching the chain and taking blocks
    meanwhile. After each fold the prover gives its node a listing of that one range with the
    new chain proof (8.4). The node verifies it as it would a peer's, stores it, and decides by itself which
    chain proofs are checkpoints.
  - **The chain moving.** The ranges go on only from the end of the node's proven chain and on its current
    chain. When a reorg takes a block from under them, or the node refuses a listing because it no longer
    starts at the proven chain's end or a range of it no longer ends on the current chain, the prover drops
    every range it has, cancels them on the workers, and starts again from the end of the proven chain. A
    listing refused because the proven chain's end itself left the chain is the next case.
  - **The proven chain's end off the chain.** No listing extends a proven chain whose end a reorg reverted
    (8.4). The prover checks that end at every look: while it is not on the current chain the prover drops its
    ranges, reports the state once, and waits until the end is on the chain again or the node has dropped the
    reverted ranges (8.6).
  - **The records of a range.** A range is listed whole, one record per transaction, and a listing holds
    at most `MAX_RECORDS_PER_REPLY` records (8.5). A range that holds a signature closes before a block whose
    transactions would carry it past that. One that holds none cannot close (8.4): if its records with all the
    transactions of the next block, covered or not, are more than a listing holds, no listing can hold the
    range, and the prover stops with an error that names that block's height. On a network whose one scheme is the circuit's, which `spq-prover prove`
    requires, every transaction is covered and this cannot happen.
  - **A range that fails.** The prover verifies each proof a worker returns, of a range or of a fold, before it
    uses it. A range that was not proven, or whose proof does not verify, is given to the workers again, and a
    fold that failed is tried again with the range's proof kept, each after 30 seconds. Either costs that one job:
    the ranges after it keep their proofs and wait their turn. A listing the node refuses for a reason other
    than the chain moving is a fault of the prover itself: logged, and every range started again after 30
    seconds.
  - **After a restart** the prover reads the chain proof to fold onto from its node, if the node holds one
    where its proven chain ends. After a reorg, and after a start where the node holds none there, it resumes
    from where the node's proven chain then ends: from the proof it holds there, or the one its node holds
    there, and otherwise from the node's last checkpoint, or from genesis without one (8.6).
  - **What it needs of its node.** The verifier of the prover's format (the prover gives it one), and every
    signature of the blocks it proves: a node that took a block on another prover's proof cannot prove past
    it. A chain proof the node already holds must be of the prover's format: one of another format, kept
    from a run under it, stops the prover with an error, since it cannot fold onto that proof. The network's scheme must be the one the circuit verifies; `spq-prover prove` refuses another.
  - The process: `spq-prover prove --workers-listen ADDR`, with `spq-devnet run`'s flags for its node. It
    proves nothing itself, so without a worker nothing is proven.
- **What a prover computes once** (built: `tree_circuits`, `stwo_backend`). Every proof of a circuit opens the
  same commitment to the circuit's fixed columns (its preprocessed trace: the wiring of its gates and the lookup
  tables). A prover makes it once for the leaf and once for the fold when it starts, with the FFT twiddles of
  their one trace size, and each proof borrows them; the proofs are the same bytes as when each made its own.
  At the test format a proof takes 6 to 12% less time for it (on 4 cores: 2.45 s to 2.30 s
  a proof built for AVX2, 4.7 s to 4.1 s built for no target CPU). The two commitments are held as long as the prover; their size at the standard
  format's 2^23-row trace is to be measured.
- **Building it for the machine's CPU.** The proving backend compiles its AVX2 and AVX-512 code only when the
  build's target has them. `prover/.cargo/config.toml` therefore builds x86-64 for `x86-64-v3` (AVX2): without a
  target CPU a proof takes 1.8 times as long (4.1 s against 2.30 s, same machine and format, both with the
  commitments kept). On a machine
  with AVX-512, `RUSTFLAGS="-C target-cpu=native"` takes a further fifth off (1.87 s), for a binary that runs
  only on such a CPU. An aarch64 build needs nothing.
- **Memory.** About 29 GB to prove at the standard format, the same for any range (28.6 GB at the peak for 3
  signatures, 29.2 GB for 6, on a 32-core machine).

### 8.10 Parameters

```
CHECKPOINT_ENTRIES      most entries between two checkpoints, and in one reply       262,144
RANGE_DEPTH             blocks above a block before it enters a range                6
RANGE_MAX_SIGNATURES    signatures at which a range closes                           96
RANGE_MAX_BLOCKS        blocks at which a range closes                               360
PROVER_REORG_DEPTH      blocks back for which the prover keeps every chain proof     100
                        (and the last one at or before them), of the proof it last
                        read from its node and those it made since (8.11)
SIGNATURES_PER_LEAF     signatures one leaf verifies; fixed by the format tag        3
PROOF_REQUEST_TIMEOUT   how long an unanswered proof request holds a sync back       5 s
PROVEN_RANGES_ASK_INTERVAL
                        how long before a node asks a peer, or another peer at its   10 s
                        address, for proven ranges again, after a reply that did not
                        extend its proven chain or none; after one that did, it asks
                        that peer again at once
MAX_INTERVAL_BLOCKS     most blocks of an interval a node syncs from proofs          16,384
```

The values are a starting point. `CHECKPOINT_ENTRIES` is a protocol value: a node refuses a reply with more.
The range and prover values are the prover's own and do not affect validity.

### 8.11 Open questions

- **Does Testnet v1 need more than sync from proofs**, such as sync without replay? That needs a state root and
  execution in the proof, which this design does not have (7.2).
- **Executing before verifying.** By the steps of 8.5 a node runs one interval in memory before its
  checkpoint verifies, and a bad reply costs that execution and one peer. The code verifies first while every
  account is of the default definition (8.5), so a bad reply costs one verification and one peer; the
  question returns with definitions that change. Whether `CHECKPOINT_ENTRIES` bounds this well enough is to
  be measured. The execution of an interval, up to `MAX_INTERVAL_BLOCKS` blocks, still runs on the node's
  event loop.
- **When a definition change takes effect**, and what it does to delayed actions. The check follows the state
  as it is at each transaction.
- **Proving faster than the network fills blocks.** Ranges are proven in parallel, but folding is serial: one
  fold takes about 3.2 s and each needs the one before, so the chain proof advances by at most one range per
  fold, about 30 signatures a second at the initial range size. A busier network needs larger ranges. To be
  measured.
- **Several provers.** A chain proof belongs to one prover's cut into ranges, so a node cannot extend one
  prover's ranges with another's chain proof.
- **How a network moves from one proof format to the next.**
- **Wire caps on proof messages.** A reply holds at most `CHECKPOINT_ENTRIES` entries and one proof of at most
  `MAX_AUTHORIZATION_PROOF_BYTES` (2 MiB). The caps on its ranges and records (8.5) are provisional, and
  they bind the prover: an interval is one reply, so a prover must take a checkpoint before its ranges or its
  transactions pass them, whatever the entries count. A replier whose interval does not fit lists nothing.
- **Requests for ranges are not limited per peer.** Each costs the replier the reads of one reply.
- **What a range's row holds.** A stored range is 81 bytes without its digest, about 0.8 bytes per signature
  at 96 signatures a range, against the few bytes per signature the design aims at: the height and the number
  of entries can be derived, and a node that serves needs the range ends alone.
- **An interval a node cannot serve.** A node makes a checkpoint of the chain proof it replaces. After a reorg
  it may hold ranges past its last checkpoint with no chain proof at their end (8.6); if the ranges that follow
  do not fit that interval, the node has no proof to keep there, and the interval it ends up with is longer
  than one reply: it lists nothing from that checkpoint, and a node that asks it syncs from it by signatures (8.5).
- **The prover's chain proofs across a restart.** The prover keeps its window of chain proofs (8.6) in
  memory. A reorg below the proven chain's end soon after a restart, or a restart soon after such a reorg,
  therefore costs the ranges since the last checkpoint, not the reverted ones alone, unless the proven chain
  then ends at a checkpoint. Keeping the window on disk would avoid that.
- **A false worker that fails every job.** The pool gives a job to the first worker that is free, and a worker
  that answers at once that it cannot prove is free again at once: it can take each job before an honest
  worker asks for one. The prover gives a failed range to the workers again (8.9), so this costs time and no
  proof, which is what the design allows a false worker; bounding the time needs the pool to hold a worker's
  failures against it, or workers that are authenticated.
- **Entries of blocks the node already executed.** Extending the proven chain over held blocks (8.4) derives
  the entries without the state, which the default definition allows. Under the account design the keys come
  from the definition in force at the transaction, so a node must keep what it derived when it executed the
  block, or the key hashes of the signatures it holds.
- **What a row that holds a body alone is marked with.** The storage marks it with a block hash. Fast sync
  writes the block the transaction's range starts after, which is the key of the range's row; nothing reads
  the mark beyond telling such a row from one with a signature. Whether it should name anything is open.
- **The blocks of an interval.** The entries bound an interval's transactions, and nothing bounds its blocks:
  a block without a covered transaction adds no entry. A node holds an interval's headers in memory until the
  proof verifies, so it syncs from proofs only an interval of at most `MAX_INTERVAL_BLOCKS` blocks, a value of
  the code and not of the design, and a longer one by signatures. A prover that kept its intervals under that
  many blocks would make every interval one a node can sync.
- **A node whose proven chain ends below its tip** cannot sync from proofs: an interval starts where the
  proven chain ends, and the node already holds the blocks after it. It syncs by signatures and extends its
  proven chain over the blocks it holds (8.5). So a node that fell back to signatures once stays on them until
  its proven chain has caught up with its tip.
- **Peers that kept signatures.** Nothing tells a node which of its peers replaced their signatures (8.7). A
  node that syncs by signatures, as a node with no verifier must, learns it from `NotFound` and can sync the
  proven blocks only from a peer that kept them. A network where nodes replace them needs nodes that keep
  them, as the prover's does, and a way to find those.
- **One peer for a whole interval.** The listing, headers, transaction lists and transactions all come from
  the peer that sent the listing. Fetching the bodies from several peers would be faster and would need the
  failure to stay attributable to the peer that sent the records and the proof.
- **Blocks announced while an interval syncs.** A block a peer announces meanwhile can start a sync by
  signatures with that peer; if it moves the tip, the interval no longer starts there and is discarded
  unverified.
