# Account transactions: implementation design

**A working document of the coding agents, not a specification.** It turns the account security proposal
(owner, guardian and watchtowers, with delays) into rules to implement. Nothing in it is implemented yet. The
rules of `docs/agents/WORKING_DESIGN.md` are cited here by item and section as **today**.

**Where the code is today.** The transaction kinds of items 28 to 31 exist in `ledger_core` and in the
executor (`Executor::apply_kinds`, `starknet-pq-p2p/src/tx_execution.rs`), with their rows in storage. No
node runs them: the pool, the relay, templates, block application, the prover, the wallet and the devnet
still carry the original transfer. So the rules that stages 1 to 4 change are out of a node's reach, and
stage 5 puts the new transactions on a node for the first time, on the final rules (5.3).

- Parts 1 to 4 and 6 are the rules. Part 5 is the work plan and its tests. Part 7 is what is still open.
- A rule marked **(open)** follows the recommendation of its question in part 7. Every other rule is settled.
- A stage that changes a rule moves that rule into `WORKING_DESIGN.md` in the same pull request.

---

## Part 1. The model

**Roles.**

| Role | What it is | Signs |
|---|---|---|
| Owner | The account's own keys, at their threshold | Transfers and config changes |
| Guardian | An account the owner names in its config. Optional | Co-signs transfers and config changes. Alone, only a recovery, if the owner enabled it |
| Watchtower | An account on the network's whitelist that the owner names in its config | Nothing of the account's. It raises its own alert |

**Names.** The code said custody guardian (`custody_guardian`) and AI guardian (`ai_guardians`). They are
`guardian` and `watchtowers` now, renamed across the code ahead of the change that re-encodes the
definition. The word "custodian" stays in the names of today's rules that stage 3 removes or rewrites.
"Config" and "definition" are the same thing; the code keeps one name.

**One kind of transaction, three actions.** A **transfer**, a **config change** or an **alert**, with a
sender and the sender's next nonce. Today's `cancel` and `execute` kinds (item 28) are removed.

**The signer set** of an action is named in its body and covered by the hash every signer signs. It replaces
today's flag "signed with the custodian" (item 30).

| Signer set | Signatures | Strength |
|---|---|---|
| `both` | The owner's keys at their threshold, and the guardian's at its own | 3 |
| `owner` | The owner's keys at their threshold | 2 |
| `guardian` | The guardian's keys at its own threshold | 1 |

**Three delays per account**, fields of its config:

| Delay | Applies to | Bounds, for an account with a guardian |
|---|---|---|
| `transfer_delay` | A transfer; a config change signed by `both` | `MIN_TRANSFER_DELAY` to `MAX_TRANSFER_DELAY` |
| `owner_delay` | A config change signed by `owner` | At least `transfer_delay`, at most `MAX_OWNER_DELAY`. Default 30 days |
| `recovery_delay` | A config change signed by `guardian` | "never", which turns recovery off, or at least `owner_delay` and at most `MAX_RECOVERY_DELAY`. Default 60 days |

**What each signer set may do**, for an account with a guardian:

| Action | `owner` | `both` | `guardian` |
|---|---|---|---|
| Transfer | Invalid | Valid; waits `transfer_delay`, longer under an alert | Invalid |
| Config change | Valid; due after `owner_delay` | Valid; due after `transfer_delay` | From step 2 (5.2): valid if recovery is on; due after `recovery_delay`; changes the owner's keys only (open) |
| Alert | Valid: the sender's own keys | Invalid | Invalid |

An account with no guardian has one signer set, `owner`, for everything (6.1).

**Times.** Every time is a block's timestamp, in seconds.

- **Boundaries.** Something due at `T` is in force in every block stamped `T` or later. An alert that expires
  at `T` is active only in blocks stamped before `T`. Every rule is tested at `T - 1` and at `T`.
- **The grid.** `due(t, d)` is `t` when the delay `d` is zero, and otherwise `t + d` rounded up to a multiple
  of `TIME_GRID`. Every time at which something becomes due is a `due`: a transfer's release time (at its
  request and at each reschedule), the time a pending config change is due, the expiry of an alert, the end
  of the spacing between two changes (3.4). A transaction for which `due` does not fit a `u64` is invalid.
- **What the grid gives.** On one parent state, what a block holds and what its header commits to (the valid
  transactions, the outcomes of the release phase, `gas`, `release_commitment`) is the same for every
  timestamp of one grid cell: the times from one multiple of `TIME_GRID` up to the next, the first included.
  A producer therefore reuses a template inside a cell (4.5). The one due time off the grid is that of a
  change with a delay of zero, at its own request, which its own block and every later one have reached.
- **What it does not give.** The state a block's own requests write is not the same across a cell: a request
  stores its block's timestamp, and its due time is rounded from it. With a grid of 60 and a delay of 7,200,
  a request at `T` on the grid is due at `T + 7,200`, and one at `T + 1` at `T + 7,260`. So no state computed
  at one timestamp is ever used for a block with another (4.5).

**Network parameters.** Parameters of a network, checked together where its configuration is built, like
today's `DelayParams`; never constants of the code. A devnet sets seconds where production sets hours.

| Parameter | Production value | Refused unless |
|---|---|---|
| `MIN_TRANSFER_DELAY` | 2 hours | At least 1 and at most `MAX_TRANSFER_DELAY` |
| `MAX_TRANSFER_DELAY` | 7 days | At most `MAX_OWNER_DELAY` |
| `MAX_OWNER_DELAY`, `MAX_RECOVERY_DELAY` | 365 days | `MAX_OWNER_DELAY` at most `MAX_RECOVERY_DELAY`, which is at most 365 days: one constant of the code (`MAX_DELAY_BOUND_SECONDS`), which replaced the placeholder of 30 days |
| `TIME_GRID` | 60 seconds | At least 1 and at most `MIN_TRANSFER_DELAY` |
| The alert steps (6.3) | Today's `AlertDelays` table, 3 steps | At most 3 steps, the ones an alert's level can name, each at least 1, increasing, the longest at most `MAX_TRANSFER_DELAY` |
| The whitelist of watchtowers (6.3) | A list of addresses | |
| `MAX_CONFIG_CHANGE_TIP`, `MAX_ALERT_TIP` (6.4) | Open (question 15) | |
| `block_release_gas_limit` (4.2) | `block_gas_limit` | At least the weight of the heaviest transfer |

---

## Part 2. The queue of delayed transfers

### 2.1 The structure

**One ordered table, and nothing per account.**

| Table | Key | Row |
|---|---|---|
| `delayed_transfers` | release time (`u64`, big-endian) ‖ sequence number (`u64`, big-endian): 16 bytes | the transaction's ID (32), the sender (32), the time of the request (8), the sender's **cancel count** at the request (8), the number of records the request paid to create (1 byte: a transfer has at most `MAX_RECIPIENTS`, 16), and the transfers as the transaction carries them |
| `delayed_meta` | one row | the next sequence number (`u64`) |

A one-recipient transfer is 16 bytes of key and 133 of row.

- **Order.** By release time, a `due` time, then by sequence number. The sequence number is a counter of the
  state that starts at 0; a transfer takes its next value each time it is put in the queue, at its request
  and at each reschedule. Transfers that share a release time leave in the order they got it.
- **A transfer enters by its key and leaves at the head.** Nothing reads or removes a row in the middle.
  There is no index from a transaction's ID or from an account to its rows.
- **Cancelling writes nothing to the queue.** An account's config row holds a cancel count, a `u64` that
  grows by one each time the account starts a config change (3.5). A queue row carries the count it was
  requested under. A block that reads a row whose count is not the account's deletes it; the row is **dead**
  from the cancel until then.
- **Funds are not reserved.** A transfer's amounts stay in the sender's balance until its release, and a
  transfer the sender cannot pay at release is dropped. A cancel returns nothing.
- **No cap on an account's delayed transfers, and no cancel of one transfer.** Each row is paid for by its
  request, and gas bounds the queue (2.5).
- **It is on disk and nowhere else.** No index in memory and nothing to rebuild at a restart.
- **Undo** is the rule of item 27 unchanged: a block's undo record holds, for each row it wrote or deleted,
  the row as it was.

### 2.2 The operations

`StateStorage`, the overlay a block executes in (`BlockState`) and both implementations of `Storage` gain
these. `StateStorage` and both storages have the ordered read, as `first_delayed_transfer`, and the read of
the next sequence number; a write reaches a storage as a row of the state. The overlay has the three
operations, as `first_delayed_transfer`, `push_delayed_transfer` and `delete_delayed_transfer`, and no rule
calls them yet.

| Operation | Who calls it | What it does |
|---|---|---|
| `push_delayed(release_time, row)` | A transfer that waits (4.1) | Takes the next sequence number, writes the row |
| `first_delayed(from)` | The release phase, a template | The first row at or after the key `from`, with its key; from the lowest key it is the first row of the table. The key lets the overlay step past rows its own block deleted (task 1.5) |
| `delete_delayed(key)` | The release phase | Deletes the row |
| Reschedule | The release phase | `delete_delayed`, then `push_delayed` with the later time |

The ordered read is the one new kind of read. The overlay merges the rows its block, and the blocks before it
that are still in memory, have written and deleted with what storage returns.

### 2.3 Complexity

`n` is the number of rows in the queue. A block's release phase examines `k` rows (4.1): it releases or
drops `d` of them and reschedules `s`, with `k = d + s`. A storage read or write is one descent of a
B-tree: `O(log n)` pages, 4 levels at 10 million rows and 5 at 100 million.

| Operation | Time | Storage writes |
|---|---|---|
| Insertion | `O(log n)` | 1 row; the counter once a block |
| Release phase of a block that examines `k` rows | `O(k log n)`: a read and a deletion for each row, on the pages at the head, and an insertion for each of the `s` reschedules | `k` deletions, next to each other; `s` rows at later keys; for each release, the sender's record and its recipients' |
| Reschedule of one, at the head | `O(log n)` | 1 deletion, 1 row |
| Cancel of all an account's transfers | `O(1)` | None on the queue; the account's config row |
| Memory beside the storage engine's cache; restart | `O(1)` | |
| Undo record of a block of `r` requests that examines `k` rows | `O(r + k)` queue rows: the key of each row written, the whole of each row deleted; and the account records a release changes | |

A release also reads the sender's config and account record and the records of the watchtowers the config
names, for the alert steps (4.1, step 4), and writes the recipients' records. The overlay keeps what a block
has read, so a block reads each of these rows from storage once, however many queue rows share a sender.

### 2.4 Measurements

Measured on redb on disk with a benchmark harness that is not in this repository. The load is blocks of
about 1,000 releases and 1,000 insertions, each with its undo record and a synced commit, on a virtual
machine with 4 virtual CPUs and 16 GB of memory. The harness writes redb directly, and the rest of a
release (config reads, credits) is in no number.

| Release times spread across the queue (the worst case) | 17.28 million rows | 100 million rows |
|---|---|---|
| Block p50 / p99 (ms) | 55 / 105 | 79 / 155 |
| of which queue operations p50 (ms) | 12 | 22 |
| Undo record (KB) | 192 | 192 |
| Peak memory of the process (GB) | 1.4 | 2.7 |
| Restart (s) | 0.00 | 0.01 |

- With one release time per block (every account on the same delay), insertions are appended at one place
  and a block takes 5 ms at the median.
- **Disk.** Size a node by 300 bytes a one-recipient transfer: a queue that grew block by block took 299,
  against 174 to 203 for one written directly at its steady state. Each further recipient adds 48 bytes to
  the row before the table's overhead: a 16-recipient transfer is 869 bytes of key and row.
- **Memory.** When the table does not fit the page cache, each insertion at a spread place reads a leaf from
  disk: up to 1,000 reads a block.
- A row per account beside the queue (for a cap, reserved funds or a cancel by ID) more than doubled the queue
  operations and the bytes written. That is the cost of deciding any of the three in 2.1 the other way.

### 2.5 What bounds the queue

- **Gas.** A transfer that waits pays for its row at its request (4.2). A transfer names at least one
  recipient (4.2), so the cheapest request is to one existing record: 73,176 gas at today's placeholder
  costs, and a block of 30,000,000 gas takes 409.
- **The longest wait.** A row's release time is less than `MAX_TRANSFER_DELAY + TIME_GRID` after its
  request: no `transfer_delay` and no alert step is longer than `MAX_TRANSFER_DELAY` (6.3), and `due`
  rounds up by less than one grid step. So the rows that are not due yet are at most 7 days and a minute
  of full blocks of requests: about 24.7 million at today's costs and blocks of 10 seconds
  (409 × 8,640 × 7). Rows that are due and that the release budget has not reached (4.2) come on top.
- **No cap on the whole queue (open, question 34).** If the bound is too high, the lever is the cost of a
  delayed row.

---

## Part 3. The config change

### 3.1 The config

Today's account definition (item 31), with these fields changed:

| Field | Today | Here |
|---|---|---|
| Owner key hashes and threshold | Up to 8 keys, a threshold | Unchanged |
| The delays | The three of this column since task 2.4; one delay, `delay_seconds`, before it | `transfer_delay`, `owner_delay`, and `recovery_delay`, a `u64` or "never" |
| `custody_guardian` | An optional address | Renamed `guardian` |
| `ai_guardians` | Up to 8 addresses | Renamed `watchtowers` (6.3) |

- **Bounds** are checked where a config enters, a declaration or a config change, against the network's
  parameters (part 1). With a guardian: `MIN_TRANSFER_DELAY ≤ transfer_delay ≤ MAX_TRANSFER_DELAY`,
  `transfer_delay ≤ owner_delay ≤ MAX_OWNER_DELAY`, and `recovery_delay` is "never" or
  `owner_delay ≤ recovery_delay ≤ MAX_RECOVERY_DELAY`. With no guardian the lower bound
  `MIN_TRANSFER_DELAY` falls, `transfer_delay ≤ owner_delay` still holds, and `recovery_delay` must be
  "never" (6.1).
- An account names neither itself as its guardian nor itself among its watchtowers, and names only
  watchtowers on the network's whitelist.
- **The layout is final from step 1.** An address is the hash of the account's declaration, so every change
  of the layout moves every address. The three delays and the signer set of three values arrive once (5.1);
  step 2 adds only what the `guardian` signer set may do.

### 3.2 The state: one slot

`account_configs`: address → the config, the cancel count (2.1), and the **pending change** or none.

| Field of the pending change | |
|---|---|
| `change` | The fields the change names, as its transaction carries them: today's `DefinitionChange`, each field present or absent. Empty for the trivial change (3.7) |
| `signer_set` | `both`, `owner` or `guardian`: who signed it |
| `requested_at` | The timestamp of the block that included it |

- An account has at most one pending change. Today's four slots for definition changes, their rows in
  `delayed_actions` and the `execute` that releases one are removed.
- **The time it is due is computed, not stored.** Its **own due time** is `due(requested_at, delay)`, where
  `delay` is the stored config's `transfer_delay` for `both`, `owner_delay` for `owner` and
  `recovery_delay` for `guardian`. The stored config is the config in force at the request: a change that
  was due is folded in before the slot is written (3.3, step 7). An alert can hold it past that time (3.6).
- **Only the fields it changes are stored**, not the config it gives. The stored config cannot move while a
  change is pending, so the config the change gives is the same at the request, where it is checked, and at
  every later read.
- The ID of the requesting transaction is not in the state.

### 3.3 A config change, step by step

The checks of item 30 stay in their order, and its payer and nonce checks are unchanged. What a config
change checks, and where it differs from today:

1. **Body.** It names its signer set and the fields it changes. A change that names no field is valid: the
   **trivial change** (3.7). So is one that sets a field to the value it already has.
2. **The sender's config in force is computed** (3.6). Everything below uses it.
3. **Signers.** They are the signer set's (part 1). `both` and `guardian` are invalid on an account with no
   guardian. `guardian` is invalid until step 2 (5.2); from then it is invalid when `recovery_delay` is
   "never", and when the change touches anything but the owner's key hashes and threshold (open, question 9).
4. **The config it gives** is the config in force with the change's fields replaced. It must be one a
   declaration would accept (3.1).
5. **Against a pending change that is not due** (3.4): invalid when its signer set is weaker than the pending
   change's, and when it is the same and the block is stamped before the end of the spacing.
6. **Limits and fee.** Invalid when the time the change would be due does not fit a `u64`, and when its
   priority fee per unit of gas is above `MAX_CONFIG_CHANGE_TIP` (6.4). The fee is the sender's, whoever
   signed, and the transaction is invalid when the sender's balance does not cover it, as today. Its gas
   is the base and the bytes of the config it gives, at the cost of a definition byte.
7. **Effects**, once every check has passed. Steps 1 to 6 write nothing: a transaction that fails one is not
   in a block and pays nothing.
   - The sender pays the fee.
   - If the slot holds a change that is due, it is folded in first: the stored config becomes the config in
     force. This is the only time a stored config is rewritten (3.6).
   - The cancel count grows by one (3.5).
   - The slot is written: the change, the signer set, `requested_at` = the block's timestamp. A pending
     change that was there is replaced.

There is no special case for a delay of zero, which only an account with no guardian can have. Such a
change's own due time is `requested_at`. With no alert holding it (3.6), it is in force for every read from
its transaction on, later in the same block included. An alert of one of the account's watchtowers that was
raised in an earlier block and is active holds it, like any change, until the alert expires.

### 3.4 Replacing a pending change

**A new change replaces the pending one when its signer set is at least as strong, and is invalid otherwise.**

| Pending change signed by | New change signed by | Result |
|---|---|---|
| `guardian` | `guardian` | Replaced, once the spacing has passed (open, question 4) |
| `guardian` | `owner` or `both` | Replaced |
| `owner` | `guardian` | Invalid |
| `owner` | `owner` | Replaced, once the spacing has passed |
| `owner` | `both` | Replaced |
| `both` | `guardian` or `owner` | Invalid |
| `both` | `both` | Replaced, once the spacing has passed |

- **The spacing.** A change that replaces a pending change of the *same* signer set is invalid in a block
  stamped before `due(requested_at, MIN_TRANSFER_DELAY)`, with the pending change's `requested_at`. A
  stronger signer set replaces at once. It applies on every account, against any pending change that is
  not due, and holds whoever has one key to one change per `MIN_TRANSFER_DELAY`, each paid by the account
  (6.4), wherever a change waits at least that long. A change whose delay is below `MIN_TRANSFER_DELAY`,
  which only an account with no guardian can have (6.1), is out of the spacing once it is due and no
  alert holds it (3.6): that account's one key can change its config that often.
- **A replacement starts its own delay.** Its `requested_at` is its own block's and its delay is its own
  signer set's. Nothing is carried over from the change it replaces.
- **Once a change is due the slot counts as empty**: any signer set may start the next one, and the spacing
  does not apply.
- An invalid change is not in a block. The pool refuses it with a reason of its own (4.4).

### 3.5 A config change cancels pending transfers and blocks new ones

- **Cancel.** Starting a config change, of any signer set and whether or not it replaces another, adds one to
  the account's cancel count. Every delayed transfer of the account in the queue is dead from that
  transaction on, and is deleted when a block reads it (4.1).
- **Block.** A transfer of an account is invalid while the account has a pending change that is not due. The
  first transfer in a block stamped at or after that time is checked under the config the change gave (3.6).
- A `guardian` change cancels and blocks like the other two: one rule for the three signer sets.
- Alerts are not blocked, nothing about an alert is canceled, and transfers the account receives are not
  affected.

### 3.6 The config in force

Nothing happens when a pending change becomes due, and nothing ever applies it. **The config in force is a
function of the account's config row, the records of the watchtowers the stored config names, and a block's
timestamp:**

- the stored config, when the slot is empty or its change is not due at that timestamp;
- the stored config with the change's fields replaced, when the change is due.

**A pending change is due** at a timestamp that has reached its own due time (3.2), unless an alert **holds**
it. An alert holds a change while it is active (6.3), if it is of a watchtower the stored config names and
it was raised in a block stamped before the change's own due time.

- Without the hold, a `both` change is due after `transfer_delay`, 2 hours at the least. It could name no
  watchtower, and so undo in 2 hours the wait an alert puts on transfers.
- The hold ends when the alert expires: less than the longest alert step plus `TIME_GRID` after the alert
  was raised, so less than `MAX_TRANSFER_DELAY + TIME_GRID` after the change's own due time.
- **When the watchtowers' records are read.** Only for a row whose slot holds a change, at a timestamp from
  the change's own due time to less than the longest alert step of the network plus `TIME_GRID` after it: no
  alert raised before the own due time can be active later. Then it is one point read per watchtower the
  stored config names, 8 at most. Every other computation of the config in force reads the config row
  alone. The wait of a transfer is apart from this: at its request and at its release it reads the records
  of the watchtowers the config in force names (4.1, step 4). So is the API's report of a pending change
  (4.4), which reads the records of the watchtowers the stored config names, at any time, to say whether
  an alert holds the change and until when; it decides no rule.
- An alert raised at or after the change's own due time holds nothing. So a change that is due stays due:
  an alert that holds was already active when the change's own due time came, an active alert keeps the
  time it was raised (6.3), and it only ends.

Rules:

- **Reads never write.** A read of a config writes no row, whoever reads. A block's timestamp is above its
  parent's, so a change due in one block is due in every block after it. Nothing is written when a change
  becomes due, so a revert across that time restores nothing for it. What a revert does restore is what
  blocks wrote: the config row of a request and the record of an alert, and the function then gives the
  earlier answer.
- **Every read of a config goes through the function**: in a block's execution, in a template, in admission
  and in the API. That covers the sender's config for any action, the guardian's config when its keys sign a
  `both` or `guardian` action of an account it guards, and the sender's config in the release phase (4.1).
  The type that holds a config row gives the stored config to no rule outside its module; the API's
  stored-config field (4.4) reads it for display only.
- **The row is rewritten only when the account's next change is requested** (3.3, step 7). A transfer, a
  release and an alert never write a config row.
- **The transaction that finds a change due is checked under the new config.** Keys that were replaced sign
  nothing in a block stamped at or after that time; a transaction signed under the old config fails in a
  producer's template and the pool drops it (4.5).

### 3.7 No cancel transaction, and the trivial change

- **There is no cancel.** The `cancel` kind, its body and its gas are removed (part 5). Nothing cancels one
  transfer.
- **The trivial change is the cancel.** A config change that names no field is valid, where today the
  executor refuses it (`TxFailure::ChangesNothing`). Its stored change is empty, and it does what every
  config change does:
  - it cancels all the account's delayed transfers (3.5);
  - it replaces a pending change of a weaker signer set, or of its own after the spacing (3.4), which is how
    a pending change is withdrawn;
  - it blocks new transfers for its delay, and then leaves the config as it was.
- A change that names fields but gives the same config is valid and does the same.

### 3.8 Cases worth a test

`T` is the time a change is due, with no alert unless the row says so: a multiple of `TIME_GRID`, unless
the change's delay is zero.

| Case | Outcome |
|---|---|
| A transfer in the block after a `both` change started | Invalid until `T` |
| A transfer in a block stamped `T - 1`, and in one stamped `T` | Invalid; valid under the new config, and the config row is not written |
| An `owner` change while a `both` change is due | Checked under the config in force, so against the new owner keys. It folds the `both` change into the stored config and starts a new pending change |
| A second `owner` change one second before the end of the spacing, and at it | Invalid; replaces |
| A `both` change one block after an `owner` change | Replaces at once; the cancel count grows twice |
| Two changes of one account with a zero delay in one block, and no alert | The first is in force for the second, which is checked under it and replaces nothing |
| A change with a zero delay while an alert raised in an earlier block is active | Not in force in its block: held until the alert expires, and transfers are blocked until then |
| A `both` change whose guardian has a due change of its own | The guardian's config in force is the new one: its old keys do not sign. The guardian's row is not written |
| A change that removes the guardian, and sets `recovery_delay` to "never" as an account with no guardian must (6.1) | Signed by `both`, due after `transfer_delay`; or by `owner`, due after `owner_delay` |
| A change that shortens a delay | Waits the current delay; the shorter one counts from the time the change is due |
| A `guardian` change with `recovery_delay` "never" | Invalid |
| A delayed transfer read after its account's change started | Dropped as canceled, whether the change is pending, due or replaced |
| A reorg that removes the block of a change | The undo record restores the config row: slot, cancel count and config |
| An alert raised before a change's own due time, and still active at it | The change is not due until the alert expires; a transfer stays blocked until then |
| An alert raised at a change's own due time, or after it | Holds nothing: the change is due |
| An alert that holds a change and rises to a longer step | The hold lasts to the new expiry, counted from the time the alert was first raised |
| A reorg across `T` | Nothing to restore: no row was written when the change became due |

---

## Part 4. What a block does with the queue

### 4.1 The release phase

A block's execution starts with it, before the block's first transaction, on the state its parent left. With
`now` the block's timestamp and `budget` starting at `block_release_gas_limit` (4.2):

1. Read the first row of the queue. If there is none, or its release time is above `now`, the phase ends.
2. If the row's weight (4.2) is above `budget`, the phase ends. Otherwise subtract it.
3. Compute the sender's config in force (3.6). A row whose sender has no config row is a broken invariant:
   the block fails with a typed error that names it, and the row is never skipped or read as an empty config.
   If the row's cancel count is not the account's, delete the row: outcome **dropped, canceled**. Go to 1.
4. Compute the release point: `due(requested at, wait)`, where `wait` is the longer of the
   `transfer_delay` of the config in force (step 3) and the longest alert step active at this block among
   the watchtowers that config names (6.3). If it is
   above `now`, delete the row and write it under the release point with the next sequence number: outcome
   **rescheduled**. Go to 1.
5. If the sender's balance is below the sum of the transfer's amounts, delete the row: outcome **dropped,
   insufficient funds**. Nothing is paid, not a part. Go to 1.
6. Debit the sender, credit each recipient, creating the records that do not exist, and delete the row:
   outcome **released**. Go to 1.

- The phase is a function of the parent's state and the block's timestamp. Nothing in the block's body is
  for it. It runs before the transactions, so an alert or a config change in a block acts on the releases of
  the next block on.
- What is ready and not reached stays as it is and is first in the next block.

**The request.** A transfer whose wait is not zero is a transfer that waits:

- it is valid only when the sender's balance covers its fee and its amounts at that block. This reserves
  nothing (2.1);
- it writes its row under `due(timestamp, wait)`, with `wait` as in step 4: an alert that is active at the
  request counts at the request;
- it is invalid, as today's `RequestTooLate`, when `due` of its timestamp and the longest wait it could get,
  the longer of its `transfer_delay` and the network's longest alert step, does not fit a `u64`;
- it pays its whole fee in this block, the weight of its release included (4.2).

A transfer whose wait is zero pays in its block, as today, and never enters the queue; only an account with
no guardian can have one (6.1).

### 4.2 How many a block releases

- **Weight.** A delayed transfer of `n` recipients, of which `c` had no record at the request, has the weight
  `DELAYED_ROW_GAS + n × BALANCE_CHANGE_GAS + c × RECORD_CREATE_GAS`: 20,500 for one existing recipient,
  40,500 for one new one and 348,000 for 16 new ones, at today's placeholder costs. `c` is in the row. `DELAYED_ROW_GAS` covers the row's write and deletion
  and the sender's debit at the release.
- **A transfer names at least one recipient.** A transfer action with an empty list is refused with a
  typed failure, whatever the account's delay: it would move nothing, and a row lighter than one
  recipient's would raise the two bounds of 2.5 and of the limit below.
- **The request pays it.** The gas of a transfer that waits is today's base plus exactly this weight, at the
  prices of the request's block. A release, a reschedule and a drop charge nothing.
- **The limit is a budget of its own**, `block_release_gas_limit`, a consensus parameter equal to
  `block_gas_limit`: at 30,000,000, up to 1,463 releases a block of the lightest transfer. A network is
  refused unless the limit is at least the weight of the heaviest transfer.
- **The header's `gas` and `block_gas_limit` keep their meaning**: the gas of the block's transactions.
  Releases do not crowd transactions out of a block and do not move the base price.
- **The phase stops at the first row that does not fit.** It does not look past it for a lighter one.
- **Every row examined counts its whole weight**, whether it is released, rescheduled or dropped.
- **The budget bounds a block's work, not how late a transfer is.** A transfer is released by the block in
  which the weight of the due rows ahead of it has been worked through. Whoever pays for many transfers due
  in one grid cell makes the releases after them late, never early and never lost; the API shows a transfer
  as waiting until it is released (4.4).
- **A reschedule is work its request did not pay for.** A row is rescheduled only to the release point of a
  longer alert step, so at most once per step of the network's table. A change of `transfer_delay`
  reschedules nothing: every config change raises the cancel count (3.5), so a row that reaches step 4
  was requested under the config in force.

### 4.3 The header and the block hash

**The body does not change.** No released transfer is listed or carried in a block: every node derives them.

**The header gains one field: `release_commitment`, 32 bytes.**

- It is a Merkle root over the phase's outcomes in the order they happened, with the shape of the
  transaction list's tree (`starknet-pq-p2p/src/merkle.rs`) under leaf, node and empty-list tags of its own.
  A leaf is one row examined: the transaction's ID (32 bytes), an outcome byte (released, rescheduled,
  dropped as canceled, dropped for funds), and for a reschedule the new release time (8 bytes). With no row
  examined it is the constant root of the empty list.
- A block is invalid when the field is not what the node's own release phase gives. The protocol has no
  state root (item 5), so without the field two nodes whose release phases disagree would diverge silently.
- The block hash covers the header, so it covers the field. `BlockHeader::ENCODED_BYTES` grows from 136 to
  168.
- A path proves that an outcome is in the list, and nothing about its position: the header does not carry
  the number of leaves.

**Fast sync (section 8).** A released transfer was authorized at its request, which the proof covers like any
transaction. A release needs no signature, no record and no proof entry.

### 4.4 The API

**`spq_getBlock`** gains:

- `release_commitment`: the header's field.
- `releases`, when asked for with a `releases` parameter, like `bodies` today: the phase's outcomes in order.

  | Field | |
  |---|---|
  | `hash` | The ID of the transaction that requested the transfer |
  | `sender` | Its account |
  | `outcome` | `released`, `rescheduled` or `dropped` |
  | `reason` | For `dropped`: `canceled` or `insufficient_funds` |
  | `release_time` | For `rescheduled`: the new one |

- A transfer in the block's own transaction list gains `effect`: `paid`, or `delayed` with its
  `release_time`.

The node keeps the list per block in a local table, written with the block and removed when the block is
reverted. It is not state. A node that does not hold it for a block answers `null`, as for bodies.

**`spq_getTransactionStatus`**: an included transfer that waits gains `delayed`: its state (`waiting`,
`released`, `dropped` with the reason), its release time, and the block that released or dropped it.

- **The status index.** A local table, not state, from the transfer's ID and a block to what that block did
  with it: the request, with the sender and the account's cancel count at the request, and then each
  outcome. The status is the entry of the latest block. Reverting a block removes that block's entries.
- **A canceled transfer is reported at once**, as `dropped` with the reason `canceled` and no block yet: the
  node reads the index entry by ID and then the sender's config row, and a transfer whose latest entry is still
  its request or a reschedule is canceled when the account's cancel count is no longer the entry's. One
  that was released or dropped keeps that status. Two point reads; the queue is not read.
- No Merkle path is served. A client that does not trust its node computes one from the block's `releases`.

**`spq_getAccount`** gains the stored config, the cancel count, the pending change (the fields it changes,
its signer set, `requested_at`, its own due time, whether an alert holds it and until when, whether it is
due), the config in force at the tip, and whether transfers are blocked: whether a pending change is not due.

**Refusals**, each with a code of its own: a transfer with no recipient; a transfer or a config change
whose due time does not fit a `u64`; a transfer while a config change is pending and not due; a config
change weaker than the pending one; a config change inside the spacing; a signer set the account does not
allow; a priority fee above its cap; a watchtower that is not on the whitelist; a config that names the
account itself as its guardian or among its watchtowers; an alert whose level names no step or is not
above the active one; an alert whose expiry does not fit a `u64`.

### 4.5 The pool, admission and templates

These are a node's own policy, not consensus rules. Today's pool and templates carry the original transfer
only; stage 5 builds these for the new transactions.

- **The pool takes all three actions**, transfers that wait included, one transaction per account.
- **Admission checks a transaction against the tip's state, with no release phase**, before it verifies the
  signatures. It misjudges a transaction whose validity the next block's timestamp or release phase
  changes. A release in the next block that debits the sender: a transaction it makes unpayable is
  admitted and fails in the template. A release there that credits the sender, from another account's
  transfer: a transaction it would make payable is refused. A sender's pending change that becomes due in the
  next block, or whose hold ends there: a transfer it unblocks is refused, and a transaction signed under
  the replaced config is admitted and fails in the template. The wallet offers a refused one again a
  block later.
- **A stronger signer set wins the account's place in the pool.** A transaction of the same account and
  nonce signed by a stronger signer set replaces the held one whatever the prices. Otherwise today's
  rule holds: the price and the priority fee both higher by at least `replace_bump`.
- **A pool transaction that fails in a template is dropped**, unless it failed only because it did not fit
  the block's gas.
- **A template runs the release phase and then its selection, once, and the result is reused inside a grid
  cell**: for the same tip, the same selection and a timestamp in the same cell of `TIME_GRID`.
  - What is kept is what the block holds and what its header carries: the transactions of the selection
    that it includes, its gas, and `release_commitment`.
  - **No state is kept.** What a block's own requests store depends on its exact timestamp (part 1), and a
    block found on a template is executed with the timestamp of its header, like any block.

---

## Part 5. The work plan

Two steps.

| Step | What it does |
|---|---|
| 1. The mechanism, in the final layout | Removes `cancel` and `execute`. Adds the queue, the cancel count, the single slot, the release phase, the header field and the API fields. The config has its final layout, with the rules of part 1 for `owner` and `both`. Alerts only rise and expire |
| 2. Recovery | Adds what the `guardian` signer set may do: an authorization with no owner signature, and the recovery change |

### 5.1 Step 1

**Removed.**

| What | Where |
|---|---|
| The `cancel` and `execute` kinds: bodies, encodings, execution, gas | `CancelBody`, `ExecuteBody`, `TransactionBody::{Cancel, Execute}`, `cancel_gas`, `release_gas`; items 28, 30 |
| The table of delayed actions by request hash | `delayed_actions` (item 29) |
| The slots per account | `delayed_by_account`, `ledger_core::delayed_slots`, `MAX_DELAYED_TRANSFER_SLOTS` and `DelayParams::max_pending_transfers`, `MAX_PENDING_CHANGES` |
| Delayed definition changes and the delayed lowering of an alert | Item 30 |
| The refusal of a config change that changes nothing | `TxFailure::ChangesNothing` in `starknet-pq-p2p/src/tx_execution.rs` |
| The flag "signed with the custodian" and the single delay | `ActionBody::signed_with_custodian`, `AccountDefinition::transfer_delay_seconds`, `own_delay_seconds` |

**Added.**

| What | Where |
|---|---|
| `delayed_transfers` and `delayed_meta` (2.1), with the ordered read, on both `Storage` implementations and the overlay | `starknet-pq-p2p` storage trait, `starknet-pq-storage` |
| The config row's cancel count and pending change (3.2) | `account_configs` |
| The time an alert was raised, beside its level | The account record, `ledger_core::account` |
| The signer set in the body; the three delays in the definition; the renames | `ledger_core` |
| The network parameters of part 1 | `DelayParams` |
| The config in force as a function, and every read through it (3.6) | The executor |
| The release phase as the first step of block execution (4.1) | `Executor::apply_kinds` |
| The config change as 3.3 to 3.7, for the signer sets `owner` and `both` | The executor |
| The transfer blocked while a change is pending (3.5) | The executor |
| The weight in the request's gas (4.2) | `ledger_core::gas` |
| `release_commitment` in the header (4.3) | `BlockHeader` |
| The alert that only rises and expires, the whitelist, the tip caps (6.3, 6.4) | The executor |
| The new transactions on a node: messages, pool, templates, block application (4.5) | `starknet-pq-p2p/src/node.rs`, the prover, the wallet, the devnet |
| The local tables of outcomes and of statuses, and the API fields (4.4) | `starknet-pq-api`, the node |

**Who else builds on these types today.** `fakes`, `starknet-pq-wallet` and `starknet-pq-devnet` (the
declaration and the definition), the tests and storage rows of `starknet-pq-p2p` and `starknet-pq-storage`,
and the demo wallet's signer (`devtools/demo-wallet/signer`, a workspace of its own). The compiler finds
the rest: a change of these types fixes every caller in the same pull request.

### 5.2 Step 2: recovery

The signer set `guardian`. It changes authorization at its root, and is separate so that it can be reviewed
alone.

- An authorization that carries the guardian's signatures and none of the owner's. Today every authorization
  has the owner's.
- Its form in the authorization record, which says which keys of a definition signed a transaction, and in
  the entries an authorization proof is of.
- What a recovery change may alter (question 9), and whether the guardian may replace its own (question 4).

### 5.3 The stages

| Stage | Changes consensus rules | Network restarts from genesis |
|---|---|---|
| 1. State and storage | No | Yes: the storage format version rises |
| 2. Transactions and the config layout | The formats, and the bounds of 3.1 on a config that enters | Yes: the transaction version rises and every address moves |
| 3. The switch | Yes | Yes |
| 4. Clean-up | No | Yes: the storage format version rises again |
| 5. The node runs them | Yes, for a node: it applies blocks with `Executor::apply_kinds`, so a block whose release phase examines rows, with the `release_commitment` that gives, becomes valid | Yes |
| 6. API | No | No |
| 7. Recovery (step 2) | Yes | Yes |

- A node applies its blocks with `Executor::apply`, the original transfer's path, and never calls
  `Executor::apply_kinds`. So the rules of the new transactions stay out of a node's reach until stage 5.
  What reaches a node before that is the storage format (stages 1 and 4), any stored or hashed encoding
  stage 2 changes, and the header field of stage 3: each is a restart from genesis, as the table says.
- Stage 1 adds new rows and extends two existing ones, the config row and the account record (tasks 1.2 and
  1.3). Stage 2 changes forms and encodings, checks a config against the bounds of 3.1, and leaves today's
  other rules in force (task 2.5). The two are independent of each other. Stage 3 needs both; stage 4 needs
  stage 3; stage 5 needs stage 3; stages 6 and 7 need stage 5.
- Every stage that changes an encoding, a stored record or a rule updates `docs/agents/WORKING_DESIGN.md` in
  its own pull request: stage 1 the stored rows and the storage format version (item 29), stage 2 the
  transaction body, its checks and the definition (items 28, 30 and 31), stage 3 as task 3.9 lists, stage 4
  the tables it deletes and the format version, stage 5 what a node carries and applies.
- `cancel` and `execute` are removed in stage 3 and not before: until the release phase exists, an `execute`
  is the only thing that releases a delayed action, and the executor's tests rely on it.
- A stage lands as small pull requests, stacked in the order of its tasks: about 500 new lines each where
  the work allows it. A change of rules that cannot be split (stage 3) stays one.
- Every pull request runs the repository's verification commands and the devnet smoke test before it is
  pushed. One that touches `ledger_core` also runs the prover workspace's suite with its ignored tests and
  the demo wallet's checks.

**Stage 1: state and storage.** It adds the new rows beside the old ones. Nothing writes them yet.

| # | Task | Where |
|---|---|---|
| 1.1 | Row types with canonical encodings: the queue key (release time, sequence number); the queue row (transaction ID, sender, time of request, cancel count, records paid for, transfers); the pending change (the change's fields, signer set, requested at) | `ledger_core`, one new module per type |
| 1.2 | The config row holds the definition, the cancel count and the pending change. An address with no declaration has no row | `StateRow::AccountConfig` in `starknet-pq-p2p/src/storage.rs` |
| 1.3 | The account record gains the time its alert was raised | `ledger_core/src/account.rs` |
| 1.4 | `StateRow` and `StateRowKey` gain the queue row and the sequence counter. The undo record's key order extends with them, after the existing variants | `storage.rs` |
| 1.5 | `StateStorage` gains the ordered read: the first queue row at or after a key, and the next sequence number. "At or after a key", because the overlay must step past rows its own block deleted | `storage.rs` |
| 1.6 | The in-memory storage keeps the queue in an ordered map | `storage.rs` |
| 1.7 | The on-disk storage gains the tables `delayed_transfers` and `delayed_meta`, their row codecs and the undo record's codec. `FORMAT_VERSION` rises | `starknet-pq-storage`: `redb_storage.rs`, `table_rows.rs` |
| 1.8 | The block overlay answers the ordered read by merging the rows its block wrote and deleted with what storage returns, under the same checkpoints as the other tables | `starknet-pq-p2p/src/block_state.rs` |

- Tests.
  - Each new encoding: a property-based round trip; truncated, over-long and non-canonical bytes refused
    with a typed error.
  - Differential: the in-memory and the on-disk storage on generated writes, deletes and ordered reads
    (generators in `generated_state_rows.rs`).
  - The overlay against a plain ordered map, on generated writes, deletes, checkpoints and rollbacks.
  - Undo: a block's rows written and reverted leave both storages as they were, the sequence counter
    included.
  - A database of the earlier format version is refused with the format error.
  - The last sequence number is accepted; the next is a typed error and writes nothing.
- Done when the full suite and the devnet smoke test pass and no existing test changed its expected values.

**Stage 2: transactions and the config layout.** It changes what a transaction and a definition say.

| # | Task | Where |
|---|---|---|
| 2.1 | The action body names its signer set, `both`, `owner` or `guardian`, in place of the flag `signed_with_custodian`. The field is covered by the hash every signer signs. `guardian` is encoded now and refused by the checks until stage 7, so the format changes once | `ActionBody` in `ledger_core/src/transaction_kinds.rs` |
| 2.2 | A new transaction version, `V1`, for the new body. A body of version `V0` is refused | `TransactionVersion`, same file |
| 2.3 | The signature checks read the signer set: `owner` carries the sender's authorization alone, `both` carries the guardian's beside it | `Transaction::verify`, `check_signer_keys`, the decoder |
| 2.4 | The definition takes its final layout: `transfer_delay`, `owner_delay`, `recovery_delay` (a `u64` or "never"), `guardian`, `watchtowers`, with the bounds of 3.1. `custody_guardian` and `ai_guardians` are renamed everywhere: the code, the API and the docs | `ledger_core/src/account_definition.rs` and every reader |
| 2.5 | Until stage 3, today's rules read `transfer_delay` where they read `delay_seconds` and the signer set `both` where they read the flag. `owner_delay` and `recovery_delay` are checked, held to the network's bounds (2.6) and stored, and no rule of how long an action waits reads them yet | `ledger_core/src/action_wait.rs` |
| 2.6 | The network parameters of part 1, built and checked together. The bounds of the three delays and the grid come first, as a type of their own (`DelayBounds`); `DelayParams` takes it with the definition's new layout (2.4). The whitelist, the tip caps, the bound on the alert steps and the release limit join `DelayParams` in stage 3, each with the rule that reads it | `ledger_core/src/delay_bounds.rs`, `delay_params.rs`, the node's config |
| 2.7 | `due(t, d)`: the rounding to the grid, the zero delay, the overflow as a typed error | `ledger_core/src/time_grid.rs` |
| 2.8 | The weight of a delayed transfer as a function of its recipients and of the records it creates. Defined and tested here, charged from stage 3 | `ledger_core/src/gas.rs` |
| 2.9 | Everything that builds a transaction or a definition moves to the new forms | `fakes`, `starknet-pq-wallet`, `starknet-pq-devnet`, the demo wallet's signer, the tests of `starknet-pq-p2p` and `starknet-pq-storage`, and whatever else the compiler finds, the prover workspace included |

- Order. Tasks 2.6 to 2.8 only add and land first. The body (2.1 to 2.3) and the definition (2.4, 2.5) are
  two encodings and land apart, each with its callers (2.9) and the format versions it changes. The
  renames of 2.4 change no encoding and land on their own, ahead of the layout. The layout holds the
  order of the three delays and the ceiling of 365 days in the definition's type; the bounds a network
  sets on them (3.1, `DelayBounds`) are enforced where a definition enters the state since `DelayParams`
  took them (2.6), in the change after the layout.
- Tests.
  - A property-based round trip of a body with each signer set and of a definition; an unknown signer-set
    byte and a `V0` body refused with typed errors.
  - Two bodies that differ only in the signer set have different hashes, against exact values.
  - An `owner` body with a guardian authorization attached is refused, and a `both` body without one.
  - Each bound of 3.1 and of the parameters: the largest value within it is accepted, the first past it gets
    the typed error.
  - `due`: zero, a time on the grid, one second past it, the last time that fits and the first that does
    not.
  - Weight, exact values: 20,500, 40,500 and 348,000. The release limit's own bound, the heaviest weight
    accepted and one below it refused, is tested in stage 3, where the limit arrives.
- Done when the full suite, the prover workspace's suite with its ignored tests, the demo wallet's checks
  and the devnet smoke test all pass.

**Stage 3: the switch.** The one change of consensus rules of step 1, in one pull request.

| # | Task | Where |
|---|---|---|
| 3.1 | The config in force as a function of a config row, its watchtowers' records and a timestamp, with the hold of an active alert; every read of a config through it; the stored config unreachable outside its module | `check_signers` and the reads of `starknet-pq-p2p/src/tx_execution.rs` |
| 3.2 | The release phase runs first in a block's execution | `Executor::apply_kinds` in `executor.rs` |
| 3.3 | A transfer that waits: the balance covers fee and amounts; the row is written under `due(timestamp, wait)` with an active alert counted; it pays its weight; `RequestTooLate` on overflow. A transfer with no recipient is refused. A transfer is refused while its account has a pending change that is not due | `request_transfers` in `tx_execution.rs` |
| 3.4 | The config change: one slot of three fields, replacement by signer-set strength, the spacing, the cancel count raised, the due change folded in, the trivial change valid, no special case for a zero delay, `RequestTooLate` when its due time does not fit a `u64`, the tip cap | `request_change`, same file |
| 3.5 | `cancel` and `execute` are refused as unknown kinds. Their execution paths go: `execute_cancel`, `execute_release`, the slot bookkeeping | Same file |
| 3.6 | An alert's level names a step of the table. An alert only rises and expires at `due(raised at, step)`, and keeps the time it was raised when it rises while active. Only an address on the whitelist raises one, and a config names only such addresses. The tip cap. The delayed lowering goes | `request_alert` in `tx_execution.rs`; the lowering's wait in `ledger_core/src/action_wait.rs` |
| 3.7 | The header gains `release_commitment`, a Merkle root over the release outcomes. The encoded header grows from 136 to 168 bytes, and a block whose field differs from the node's own release phase is invalid. Every producer sets it: until stage 5 a node's blocks go through `Executor::apply`, which examines no row, so its templates carry the root of the empty list and a block with any other value is refused | `BlockHeader` in `block.rs`, `merkle.rs` |
| 3.8 | New typed failures: a transfer with no recipient; a transfer blocked by a pending change; a change weaker than the pending one; a change inside the spacing; a signer set not allowed; a priority fee above its cap; a watchtower not on the whitelist; an alert whose level names no step; an alert whose step is not above the active one; an alert whose expiry does not fit a `u64`; a config that names the account itself as its guardian or among its watchtowers; the broken invariant of a queue row whose sender has no config row | `TxFailure` |
| 3.9 | The working design document is updated in the same pull request: items 28 to 31, section 6, the tables of section 5, the executor of section 4.2, and the `Cancel` and `Execute` rows of section 8.3 | `docs/agents/WORKING_DESIGN.md` |

- Tests: 5.4.
- Done when they pass. The devnet flow of 5.4 waits for stage 5.

**Stage 4: clean-up.** It deletes what stage 3 stopped using and changes no behavior.

| What goes | Where |
|---|---|
| `CancelBody`, `ExecuteBody`, their hash tags, `TransactionBody::{Cancel, Execute}`, `cancel_gas`, `release_gas` | `ledger_core` |
| The modules of delayed actions and of slots per account | `ledger_core/src/delayed_action.rs`, `delayed_slots.rs` |
| `StateRow::{DelayedAction, DelayedByAccount}` and their reads | `starknet-pq-p2p/src/storage.rs`, `block_state.rs` |
| The tables `delayed_actions` and `delayed_by_account`; `FORMAT_VERSION` rises | `starknet-pq-storage` |
| The `cancel` and `execute` entries of the authorization record | `starknet-pq-p2p/src/authorization_record.rs` |

**Stage 5: the node runs them.** The first time a node carries these transactions; nothing of the original
transfer's handling is kept beside it. After it a delayed transfer works end to end on a devnet.

- Messages and relay: a node announces, serves and stores the new transactions, and applies a block of them
  through `Executor::apply_kinds`.
- Pool and admission (4.5).
- Templates (4.5): the release phase and the selection executed once, the result kept per tip, selection and
  grid cell, with no state.
- The prover and the authorization record: records and proof entries from the new transactions' signatures.
- Fakes: the fake accounts and signed transactions gain delayed transfers and config changes.
- Wallet: it signs the new transfers and follows one from included, to waiting, to released or dropped.
- Devnet: genesis funds accounts that have delays and a guardian, and the fabricated payments include
  delayed ones.
- The working design gains the item that describes the node's handling.
- Smoke test: `scripts/verify-devnet.sh` drives a transfer that is released, one canceled by a trivial
  change and one dropped for funds.
- Done when a devnet of several producers stays in agreement through blocks that release, reschedule and
  drop.
- It lands as several pull requests in the order above; the node switches from the original transfer in
  the one that changes the messages.

**Stage 6: API** (4.4).

- `spq_getBlock`: `release_commitment`, the `releases` list, and `effect` on the block's own transfers.
- The local table of each block's outcomes, written with the block and removed when it is reverted.
- The status index, keyed by transfer ID and block; `spq_getTransactionStatus` with the `delayed` field, a
  canceled transfer reported at once by two point reads.
- `spq_getAccount`: the stored config, the pending change with the time it is due, the config in force, and
  whether transfers are blocked, with the hold of an alert shown (4.4).
- One error code per refusal of 4.4.
- The API version rises, and `docs/DEVNET.md` lists the new fields.
- The demo wallet shows a transfer as waiting, released or dropped.

**Stage 7: recovery.** Step 2 (5.2), planned in detail once step 1 has merged. Questions 4 and 9 are
settled first.

### 5.4 Tests step 1 needs

By `.claude/rules/testing.md`:

- Property: applying a block and undoing it leaves the state as it was, with a queue, reschedules and config
  changes in the generated blocks, and with timestamps on both sides of a time a change is due.
- Property: a block changes the total supply by the reward minus the burned fees; releases move amounts and
  create or destroy none.
- Property: the release phase of any state and timestamp never exceeds its budget and never releases a row
  whose time is above the timestamp or whose count is stale.
- Property: once the config a change gives is in force, it stays in force at every later block until
  another change replaces it, with alerts raised, rising and expiring among the blocks. And the config in
  force is the same for every timestamp of one grid cell that is not
  before the row's `requested_at`.
- Property: on one parent state, a block holds the same valid transactions, gives the same outcomes of the
  release phase and has the same header fields, the timestamp apart, for every timestamp of one grid cell.
  The states it leaves differ only in what its own requests store: their timestamp and the due times
  computed from it.
- Differential: both `Storage` implementations on the ordered read.
- A transfer with no recipient is refused with its typed failure and writes nothing; one with a single
  recipient is accepted.
- The release phase stops at the first row that does not fit: with a heavy due row first and a lighter one
  behind it, on a budget below the heavy row's weight, nothing is released.
- A due row whose sender cannot pay its amounts is dropped for insufficient funds, with that outcome in the
  commitment, and nothing is paid, not a part.
- A request whose balance covers the fee and the amounts exactly is accepted, and one a unit short is
  refused.
- The trivial change is valid, raises the cancel count and blocks transfers; a queued transfer it cancels
  is dropped at its release time.
- Each row of 3.4 and 3.8, at the boundary: the last second before the time a change is due or the spacing
  ends, and that time itself.
- A broken invariant, on a state seeded to break it: a queue row whose sender has no config row gives the
  typed error and writes nothing.
- An alert: active at the request and counted in the row's release time; raised after the request and found
  at the release, which reschedules; expired before the release, which does not; a second, longer step,
  which reschedules once more; a step equal to the active one and one below it, refused; a level that
  names no step, refused; an address off the whitelist, refused. A row that has already waited the active
  step when a block reads it is released, not rescheduled, and no row is rescheduled twice under one step.
- The boundaries in time, each at the last second before and at the second itself: a row whose release
  time is the block's timestamp is examined, and one a second later is not; in a block stamped at an
  alert's expiry the alert is not active, so a ready row is released and not rescheduled, and a change it
  held is due.
- The spacing: a second change of the same signer set refused inside it, a stronger one accepted inside it.
  Against a zero-delay change that an alert holds, a second change of the same signer set is refused in a
  block stamped before both the hold's end and `due(requested_at, MIN_TRANSFER_DELAY)`, and accepted from
  the earlier of the two, in one case where the hold ends first and one where the spacing does.
- A priority fee at the cap accepted, and one above it refused, for a config change and for an alert.
- The commitment: the root of the empty list, of one outcome and of an odd number of them against exact
  values; a path that verifies, and the same path refused for another outcome or another header.
- From stage 5, the flow on a running devnet (`scripts/verify-devnet.sh`): a delayed transfer that is
  released, one that is canceled by a trivial change, one that is dropped for funds.

---

## Part 6. The rest of the guardian and delay rules

### 6.1 Accounts with no guardian

- One signer set, `owner`. A transfer waits `transfer_delay`, a config change `owner_delay`.
  `recovery_delay` must be "never".
- `transfer_delay ≤ owner_delay` holds as on every account, so an `owner_delay` of zero has a
  `transfer_delay` of zero.
- **Neither delay has a lower bound (open, question 12).** Zero is allowed: with no alert active, the
  transfer pays in its block and the change is in force from its own transaction on (3.3). An active alert
  of a watchtower the account names makes the transfer wait (6.3) and holds the change (3.6). The upper
  bounds of part 1 hold.
- **The first guardian** is set by a config change like any other, after the account's own `owner_delay`.
  The config it gives must meet the bounds of an account with a guardian.
- A guardian is an account. Its own keys, threshold and rotation are its own config; an account it guards
  names its address and is not touched when it rotates.
- **The guardian's signers are checked under the guardian's own config in force.** A `both` or `guardian`
  transaction is invalid when the guardian has no config row, as today
  (`TxFailure::CustodianHasNoDefinition`). A config may name a guardian that has not declared yet: until
  it does, the account moves by `owner` changes alone, which can name another guardian.

### 6.2 Recovery

Step 2 (5.2).

- A `guardian` change is valid only when `recovery_delay` is not "never", and may replace the owner's key
  hashes and threshold and nothing else (open, question 9). It cannot change the guardian, the delays or the
  watchtowers.
- It cancels the account's delayed transfers and blocks new ones, like every change (3.5).
- The account pays its fee. The spacing holds a guardian to one recovery change per `MIN_TRANSFER_DELAY`
  (3.4); the owner ends it with an `owner` change, which the guardian cannot replace, and should name the
  new guardian in that same change.

### 6.3 Watchtowers and alerts

- **The steps are a table of the network**: today's `AlertDelays`, a network parameter, of at most 3
  durations, since an alert's level is encoded as 1 to 3, each at least 1, increasing, the longest at most `MAX_TRANSFER_DELAY`. An alert names a step by its level, never
  a duration, and one whose level names no step of the table is invalid.
- **The whitelist is a parameter of the network, in force from step 1**: the addresses that may raise an
  alert. An alert from any other sender is invalid, and a config may name only addresses on it.
- **A watchtower's record holds its level and the time it was raised.** The alert is **active** from the
  block that raised it and expires at `due(raised at, the step)`. An alert that rises while it is active
  keeps the time it was raised, so only its step, and with it its expiry, moves.
- **It only rises.** An alert action is valid when its step is above the watchtower's active step, or when
  no alert is active. Nothing lowers one; it expires.
- **An alert step is a wait each transfer serves from its own request**, not a freeze. While an alert is
  active, a transfer of an account whose config in force names the watchtower has the release point
  `due(requested at, max(transfer_delay, the step))`. With several watchtowers the longest active step
  counts.
- **It counts at the request and at the release.** A transfer requested while an alert is active is queued
  under that release point from the start. One requested before is rescheduled if the alert is active when
  a block reads it as ready and its release point under the alert's step is above that block's timestamp
  (4.1, step 4); a row that has already waited the step goes on to its release. One requested before the
  alert and due after it expired is not delayed.
- Raising an alert writes the watchtower's own record and nothing else: no config row and no queue row
  is rewritten. A transfer rescheduled by an alert that has since
  expired keeps its later time.
- It acts on releases from the next block on (4.1). It cancels nothing.
- **An alert can hold a pending config change**, under the conditions of 3.6: it is active, of a watchtower
  the stored config names, and was raised before the change's own due time. It holds the change until it
  expires, where a transfer waits from its own request: a change has no row to reschedule. Today (item 30)
  an alert delays every delayed definition change, whenever it was raised; here one raised at or after the
  own due time holds nothing, so that a change that is due stays due.

### 6.4 Fees and tips

- Every action pays its fee from the sender's balance, in the block that includes it. A transfer that waits
  pays everything then, the weight of its release included (4.2); only its amounts move at the release.
- **`MAX_CONFIG_CHANGE_TIP` and `MAX_ALERT_TIP` cap the priority fee per unit of gas.** A config change or an
  alert whose priority fee is above its cap is invalid. It is not lowered to the cap: what a transaction
  signs is what it pays.
- The tip goes to the producer, as any tip.
- **What a stolen owner key can burn, on an account with a guardian.** `owner` changes, one per
  `MIN_TRANSFER_DELAY` by the spacing (3.4), each costing at most its gas at the base price plus the cap,
  until the owner and the guardian sign a `both` change. Each also cancels the account's queued transfers
  (3.5), whose fees were paid at their requests and are not returned. On an account with no guardian the
  one key signs everything, and nothing bounds what its thief takes.
- **Recovery is for a lost owner key, not a stolen one.** Whoever holds the owner's key can keep an `owner`
  change pending, replacing it once each spacing, and a pending `owner` change refuses the weaker
  `guardian` change (3.4). Against a stolen key the remedy is a `both` change, which the owner, who still
  has the key, signs with the guardian. A key that is both lost and stolen is not recovered (question 15,
  every key stolen).

---

## Part 7. What is open

Each question has the rule the text above follows meanwhile. The numbers are those of the review rounds, so
they have gaps: the questions decided since are rules above.

| # | Question | Recommendation, followed above | Where |
|---|---|---|---|
| 4 | May the guardian alone replace its own pending recovery? | Yes, after the spacing, like the owner | 3.4 |
| 8 | Is there a "maintenance" change that cancels nothing? | Defer: it is a second kind of change, with its own risks. Not designed here | |
| 9 | What may a `guardian` change alter? | The owner's keys and threshold only | 3.3, 6.2 |
| 12 | Delays of an account with no guardian | No lower bound | 6.1 |
| 15 | The values of the two tip caps; the default delays a wallet offers; who maintains the watchtower whitelist; several owner keys in one transaction; every key stolen | None blocks step 1 | Part 1, 6.3, 6.4 |
| 34 | Is there a cap on the whole queue? | None: gas and `MAX_TRANSFER_DELAY` bound the rows that are not due, and the rows that are due come on top until the release budget reaches them (2.5). One can be added later as one more check at a request | 2.5 |

**Where the rules depart from the proposal, on purpose.**

- A `guardian` change cancels and blocks transfers like the other two (3.5). The cost: whoever holds the
  guardian's key alone can stop an account's transfers while it keeps a recovery pending. The owner ends
  that with an `owner` change, and transfers stay blocked until that change is due.
- An alert or a config change acts on releases from the next block on, not at once (4.1): the release phase
  depends on nothing a producer chooses but the timestamp.
- An alert only rises and expires; nothing lowers one (6.3).
- A replacement of a pending change starts its own delay (3.4).
- The spacing between two changes of one signer set (3.4), and the caps on tips (6.4).
