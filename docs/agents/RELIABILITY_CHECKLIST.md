# Reliability checklist

Checks to run on a change, chosen by what the change touches. Read the diff, find the rows whose
trigger matches, and run only those checks. Most changes match two or three rows.

This list is for authors before they push and for reviewers (people and bots) on every PR. It
does not replace `AGENTS.md` or `.claude/rules/`; it turns their rules, the design's and past
mistakes into questions a diff can answer.

| # | Trigger: the diff touches | Check | Why it is here |
|---|---|---|---|
| 1 | The fields or encoding of a transaction body, a block header or an account record | The tests that pin the encoding and the hash to exact bytes, and the round-trip tests, are updated; a structure that has neither gets them. Gas is still computed from every field that costs. `docs/agents/WORKING_DESIGN.md` describes the structure as changed. | `docs/agents/WORKING_DESIGN.md` (items 27 to 31 for the account record and the transaction kinds); `AGENTS.md` (code agrees with the design) |
| 2 | A rule of block validity, admission to the pool, or execution | `docs/agents/WORKING_DESIGN.md` changes in the same PR. A test shows a block or transaction that breaks the rule being rejected, not only one that passes. | `docs/agents/WORKING_DESIGN.md`; `AGENTS.md` |
| 3 | Arithmetic or an integer conversion on amounts, gas, prices, fees, difficulty, times, heights or counts | The computation is exact: no floating point, no rounding that depends on evaluation order. A value that would make it overflow is refused with a typed error where it enters (a transaction, a block, a message, a stored row, a configuration). Past that point an overflow is a typed error naming the broken invariant or an `expect` naming the guarantee, never a saturated, clamped or wrapped value, nor `false`, `0`, `MAX` or `None` in its place (exceptions: `.claude/rules/code-style.md`). Tests pin the refusal where the value enters, not a substitute. | #38 (the replacement margin was not computed exactly); #124 and #133 (a release point past `u64::MAX` read as never due, fixed in #136); #127 (gas saturated at `u64::MAX`) |
| 4 | What `starknet-pq-storage` writes, or the layout of a stored record | A database written before the change still opens and yields the same state, or the change says that it does not and why. | A node restarts from its disk state (`docs/agents/WORKING_DESIGN.md`) |
| 5 | Applying a block to the state | Undoing the block restores the exact state before it, including records the block created. | `docs/agents/WORKING_DESIGN.md` item 27 (undo records) |
| 6 | A type that holds a secret key, a seed or signing randomness | It derives neither `Debug` nor `Display`, is never logged or put in an error, and nothing branches or indexes on its value. | `AGENTS.md` golden rules |
| 7 | Parsing bytes from a peer or a file | Lengths are checked before allocation, with an explicit cap. Truncated, oversized and non-canonical inputs have a rejecting test. | `.claude/rules/code-style.md` (untrusted input) |
| 8 | A message of the peer protocol, or the order in which messages are handled | A peer that sends the message at the wrong time, twice, or never cannot stall the node or grow its memory without bound. | `docs/agents/WORKING_DESIGN.md` |
| 9 | A CI workflow, a gate script, `deny.toml`, or a rule or instruction file | The PR description says so in its first line and gives the reason. A change that makes a check weaker is never bundled with the change the check would judge. | `AGENTS.md` (How changes land: a change merges once its gates pass, so it must not relax its own) |
| 10 | A test that waits on time, sockets or another process | It polls a condition with a deadline and has no retry around the assertion. A fixed wait appears only to show that something has not happened, with a comment saying so. | `.claude/rules/testing.md` (flaky tests) |

## Adding and removing rows

- The rows above are the starting set. Rows 1 to 9 restate rules the repository already had,
  and row 10 the rule on flaky tests that was added with this list; each names its source in
  the last column. Only row 3 comes from a mistake that happened.
- From here on, a row is added when the same kind of mistake reached review or `main` in two
  PRs and its trigger can be read from a diff. Its last column names those PRs. A mistake seen
  once gets a test, not a row.
- A row whose check has become a test or a CI check that fails on the mistake is deleted: the
  machine now does it.
- Keep the list short enough to read in a minute. When a row is added, look for one to remove.
