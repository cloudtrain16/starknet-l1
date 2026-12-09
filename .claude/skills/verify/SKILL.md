---
name: verify
description: "Smoke-test a change on the real binary before committing. Use after any change to the crates a running node is made of (ledger_core, starknet-pq-p2p, -net, -producer, -miner, -storage, -wallet, -metrics, -devnet) or to scripts/, and whenever asked to verify, run or try the node."
---

# Verify a change on a running network

Tests passing does not show that the node still works. Before committing a change to anything a
running node is made of, run the real binary:

```bash
scripts/verify-devnet.sh
```

It builds `spq-devnet`, starts two block producers, a miner and a wallet on localhost, and prints one line
per step. It takes 10 to 15 seconds after the build, most of it the wait for ten blocks at about
one a second. A pass looks like this:

```
ok    every process answers on its metrics endpoint (...)
ok    the chain reaches height 10 on every process (...)
ok    the miner sealed the chain's blocks and the producers hashed nothing (...)
ok    the wallet's payments are included in blocks (...)
ok    both producers are on the same tip (...)
ok    no signature or block was judged invalid (...)
PASS
```

## Reading a failure

A `FAIL` line names the step and what the script last saw, followed by the last lines of every
process's log and the directory where the full logs are kept.

| Failed step | Look first at |
|---|---|
| any step, ending in `(<name> exited)` | That process's log, which ends with the error. `Address already in use` means another run holds the ports; set `BASE_PORT`. |
| every process answers | A process that started but does not serve its metrics endpoint. |
| the chain reaches height | The miner (its log has a `sealed a candidate` line per seal; without one, the candidates do not reach it or it finds no seal), block relay or validation. `new tip` lines show whose block each is; `spq_blocks_invalid_total` shows a rejected block. |
| the miner sealed | The miner's counters, or a producer that hashes. |
| payments are included | The wallet, transaction relay or the pool. The wallet's status line reports `sent`, `confirmed` and `pending`. |
| both producers are on the same tip | Block relay or fork choice. Compare the `new tip` lines of the two producers. |
| no signature or block was judged invalid | Signature verification or the validation rules. An honest network never produces either. |

Fix the cause and run it again. Do not raise `STEP_TIMEOUT_SECS` to get a pass: on a development
machine the whole run takes 10 to 15 seconds.

## What it does not cover

Reorganizations, restarts from disk, a late joiner and the difficulty adjustment have tests of
their own in `crates/starknet-pq-devnet/tests`, which CI runs. When a change touches one of those,
run that test by name as well, for example:

```bash
cargo nextest run -p starknet-pq-devnet --test partition_reorg
```

To look at a longer run by hand, `scripts/devnet.sh` runs a network until interrupted and writes
logs to `devnet-logs/`.

## Keeping this check useful

This is a smoke test: one happy path, fast, never flaky. It is not part of CI and should not
grow into a second test suite. A flow that would make the run longer or needs another process belongs
in `crates/starknet-pq-devnet/tests`. If the script fails without a real defect, fix the script
in the same change.
