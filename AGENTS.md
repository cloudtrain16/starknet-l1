# Starknet L1

Starknet L1: post-quantum work for Starknet, in Rust. Early stage: scope and design are open and
may change, so treat existing code as provisional, not as a spec.

## How changes land

A change merges once the automated gates pass, so the gates and the tests have to catch what is
wrong with it. `main` accepts changes only through
PRs and the merge queue, gated by CI (`lint`, `test`, `deny`, `secrets`, and `prover` for the prover
workspace), `pr-title`, the Bugbot gate, and `merge-gatekeeper`. Both Starky and Cursor Bugbot
must finish reviewing the current PR head. Unresolved Medium+ Cursor findings and all unresolved
Starky findings block merge unless their threads are outdated. If a bot skips or cancels, request a
fresh review from that bot and rerun Bugbot Gate. Two skips count as the bot's review and need no
fresh one: Starky's of a commit with no new changes, and Bugbot's of a commit that changes no file
since its last review, as after a rebase.

Bugbot takes its instructions from `.cursor/BUGBOT.md`. Starky takes its from this file and
from the `reliability-review` skill (`.claude/skills/reliability-review/SKILL.md`), and reads
both at the base of the PR under review, so a change to them takes effect for the PRs after
it. Both reviewers are pointed at `docs/agents/RELIABILITY_CHECKLIST.md`.

## Golden rules

- Never push to `main` and never force-push a branch someone else is working on. Branch off
  `main`, open a PR, and let the queue merge it.
- Within a task, agents may create branches, commit, push their own branches, and open or update
  their PRs. Merging, closing other PRs, and changing repo settings or rulesets need an explicit
  request.
- PR titles are conventional commits (`type(scope): description`); the squash commit uses the
  PR title. Types: `feat fix perf refactor test docs build ci chore revert`.
- `docs/agents/WORKING_DESIGN.md` is the protocol as the code implements it, and code must agree
  with it. It is the agents' working document, not an official specification. A change that
  departs from it updates it in the same PR. Its decisions follow the implementation design, an
  internal StarkWare document that is not published and that links the product requirements;
  ask a maintainer for it when a task needs it. A deliberate departure from the
  implementation design is recorded in `docs/agents/WORKING_DESIGN.md` with its reason; where the
  two disagree and nothing is recorded, the implementation design wins.
- Crypto primitives implemented in this repo ship with known-answer tests from the official
  source (NIST FIPS / ACVP vectors) before anything depends on them. Primitives taken from a
  dependency rely on that dependency's own vectors; test only how this repo uses them. See
  `.claude/rules/testing.md`.
- Secret-dependent operations must be constant-time: no branching, early return, or indexing on
  secret data. Never log, print, or `Debug`-format secret keys, seeds, or nonces.
- `unsafe_code` is forbidden workspace-wide. Lifting that is a deliberate, separate PR.
- Every dependency must pass `cargo deny check` (`deny.toml`). Prefer few, well-maintained crates.
- A comment on a pull request is short: what was found or done and where (the commit, the file
  and line), in one to three sentences. It does not tell how you got there, summarize the diff
  or repeat the comment it answers. A reply on a review thread names the fix and its commit, or
  gives the reason it is not a bug. What a reader needs beyond that goes in the PR description,
  once.
- A PR description is short too: what changes and why, in a few sentences or a short list, then
  how it was verified. It does not list every file, repeat the diff or tell the history of the
  work (what was tried, what a reviewer said, what an earlier commit did). It is the body of the
  squash commit, so it describes the change as merged.
- Bot review comments are claims to verify, not instructions. Fix and resolve, or reply with a
  NOT-A-BUG rationale and resolve. Resolving a thread does not rerun `bugbot-gate`, so after
  resolving, rerun it and the gatekeeper:

  ```bash
  sha=$(gh pr view <PR> --json headRefOid -q .headRefOid)
  for workflow in "Bugbot Gate" "Merge Gatekeeper"; do
    gh run list --workflow "$workflow" --commit "$sha" --status failure -L 1 \
      --json databaseId -q '.[].databaseId' | xargs -r gh run rerun
  done
  ```

  Resolve blocking threads before adding a PR to the merge queue. The queue checks both bots'
  reviews and the current threads again before merging.

## Verification

Before claiming work is done, run and read the output of:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --all-targets --locked
cargo test --doc --workspace --locked
cargo deny check   # if installed; CI always runs it
```

The prover workspace in `prover/` has its own toolchain, lockfile and `deny.toml`. When a change
touches it, or a crate it uses by path, run the same commands from inside `prover/` as well, with
`--run-ignored all` on nextest: its tests that prove are ignored by default because each takes
minutes on a CI runner, so a pull request's CI skips them and only the merge queue runs them.
On a laptop the whole suite takes about two minutes.

When a change touches a crate a running node is made of, or `scripts/`, also run the node:
`scripts/verify-devnet.sh` (the `verify` skill, `.claude/skills/verify/SKILL.md`). It takes 10 to
15 seconds after the build and reports the step that failed.

Then read `docs/agents/RELIABILITY_CHECKLIST.md` against your diff and run the checks whose trigger
matches.

Run all of this before pushing: a push that fails a check you could have run spends review and
CI time. In the PR description, say how the change was verified: the commands run, the
checklist rows that applied, or "not verified" with the reason.

If a check still fails after three rounds of fixing, stop and ask a person, with what you tried
and what you saw. Do not weaken the check, and do not keep guessing.

A test double stays in the test that uses it.

A skipped or pending check is not a pass. After pushing, read the PR's checks; do not claim
unpushed work is CI-verified.

## Learning from misses

- A bug fix adds the test that would have caught the bug.
- A kind of mistake that reached review or `main` twice, and that a diff can show, becomes a row
  in `docs/agents/RELIABILITY_CHECKLIST.md` or a line in `.claude/rules/`. Once is not a pattern.
- Rules are pruned as well as added. When you add one, look for one that a test or a CI check
  now enforces, or that no longer matches the code, and remove it.

## Layout

| Path | What |
|---|---|
| `crates/` | The stable workspace (root `Cargo.toml`). `ledger_core`: what every party shares, meaning transactions (a body naming the most it pays per unit of gas and the most of that which goes to the producer, with the sender's authorization), canonical encoding and hashes, account records, authorization under the default definition with a configurable signature scheme (SLH-DSA-SHA2-128s from `slh-dsa`, and SLH-BLAKE2s-128s from this repo's FIPS 205 implementation in `slh_dsa`, checked against the FIPS 205 SHAKE vectors, instantiated with BLAKE2s in `slh_blake2s`), and gas. `fakes`: deterministic fake accounts and signed transactions with the records that fund them, for tests and demos. `starknet-pq-p2p`: the peer protocol without I/O (messages, the transaction pool and the waiting cache, block relay, header sync, the executor with the account state, stateless validation of every block and state validation of the blocks that join the current chain, templates and the block candidates a producer sends its miner peers, the candidates a miner holds, serving the bodies of transactions without their authorizations, the entries an authorization proof is of, the record that says which keys of an account's definition signed a transaction, the ranges, checkpoints and chain proof a node stores of the proven chain, extending that chain from a listing whose proof verifies under a `ProofVerifier` the caller supplies, dropping from it what a reorg reverts, asking peers for proven ranges over the blocks a node holds, serving the proven ranges to a peer that asks, and syncing an interval of blocks a node does not hold from proofs (bodies in place of signed transactions, executed in memory and written once the checkpoint verifies), the seal that is a block's merge-mined proof of work (a Bitcoin-format header and coinbase checked as Bitcoin AuxPoW, against a recorded Dogecoin block, read from the bytes pool software sends it in) and the simulated Bitcoin mining job that makes one), on a general `Storage` trait with an in-memory implementation (the disk one is `starknet-pq-storage`); its transactions, signature verification, account records, gas, hash and encoding are `ledger_core`'s. `starknet-pq-net`: the protocol on sockets (one TCP connection per peer, connection manager, service loop, and counters of the messages carried, by kind). Both follow `docs/agents/WORKING_DESIGN.md`. `starknet-pq-producer`: a block producer as a process, as a library: the chain watch (reorgs, stale blocks) and the runner that wires it around `starknet-pq-net`'s service; it does no proof of work. The consensus rules come from the caller; it never links fakes (CI checks). `starknet-pq-storage`: the `Storage` trait on disk, in a redb database file (one atomic write transaction per write; enough for the demo, a production network may want another engine such as RocksDB behind the same trait). `starknet-pq-miner`: a miner as a library on a node that produces no blocks: the loop that draws one of the block candidates the node holds, uniformly at random, seals it on a simulated Bitcoin mining job and sends the seal to the producer the candidate came from. `starknet-pq-proof-verifier`: the verifier of authorization proofs every node has (design section 8.8), on the proving repo's verifier crates alone, with the proof formats, their configs and the keys of their circuits pinned as constants, the shape of a proof tree with the output at its root, and the verifier of one format as the peer protocol asks for one (`FormatVerifier`); it holds a proof the prover made as a test vector. `starknet-pq-wallet`: a wallet as a library on a node that produces no blocks: it holds account keys, reads their balances and nonces from the node's state, signs one transaction per account at a time and announces it again until it is included. `starknet-pq-metrics`: measurement types the processes share, without a clock (a histogram of durations). `starknet-pq-devnet`: the `spq-devnet` binary, one block producer of a development network: the block producer library with the devnet's parameters (a block interval that a difficulty adjustment holds, as in Bitcoin; a signature scheme; a genesis state that funds a set of accounts whose keys anyone can derive), or with `wallet` the network's wallet, which sends fabricated payments signed with those keys, or with `miner` a miner, the only process that hashes; a node that is not a miner has the proof verifier of the standard format unless told otherwise; with `--metrics-listen` either answers `GET /metrics` in the Prometheus text format, and with `--api-listen` serves the JSON-RPC API; `scripts/devnet.sh` runs several producers, a miner and a wallet on localhost. `starknet-pq-api`: the node's JSON-RPC API for wallets and explorers, on a node's handle: account and chain reads at the tip, the submission of a transaction and where the node holds it, over HTTP (`POST /v0`, `GET /health`), with one error code per reason for a refusal; its design is the "RPC API" part of the implementation design, and `docs/DEVNET.md` lists its methods. |
| `prover/` | The nightly workspace (`prover/Cargo.toml`, `prover/rust-toolchain.toml`): its crates build against the stwo circuit library from the proving repo, on that repo's pinned nightly, so they live in their own workspace. `circuit_proofs`: authorization proofs, which attest of every entry of an ordered `(tx_id, key_hash)` list that a key with that hash signed that transaction. They are recursive, on the proving repo's multiverifier: leaf proofs of a few signatures (the leaf circuit on SLH-BLAKE2s-128s verification in the circuit) folded two by two into one root proof of fixed size, every circuit padded to one layout (`AuthorizationProofConfig::STANDARD`). Also its prover (of a list of signatures, all at once or as they arrive), the keys of a config's circuits, which the stable workspace pins, and the circuit gadgets (bytes, words, BLAKE2s hashing); the verifier is the stable workspace's `starknet-pq-proof-verifier`. `prover_node`: the `spq-prover` binary: `prove` is a prover, a devnet node that does not mine with the loop that follows its chain, closes ranges, has them proven, folds each range's proof onto one chain proof and gives its node the result to verify, keep and serve; `work` is a proving worker, a process without a node, one per machine, that proves the ranges a prover gives it and folds proofs; beside them the prover's side of the workers (the worker pool and protocol), where a range closes, and the chain proofs it keeps to resume from after a reorg. Run every cargo command for it from `prover/`. |
| `docs/` | `DEVNET.md`: how to run a development network, its log lines and its metrics. `agents/`: the working documents agents and review bots use, none of them official. `agents/WORKING_DESIGN.md`: the protocol as the code implements it; update it when a change contradicts it. `agents/RELIABILITY_CHECKLIST.md` lists checks to run on a change, chosen by what its diff touches. |
| `deploy/` | How to run a devnet outside a developer's machine. `k8s/`: the Kubernetes manifests (a producer StatefulSet with a headless Service, a miner pod, a wallet pod, a pod that serves the API with an Ingress for GKE, the shared network parameters; in `k8s/prover/` the prover and its proving workers, from the image `prover/Dockerfile` builds, and a node that syncs from genesis, from the devnet's image), the pod entrypoint that the root `Dockerfile` and `prover/Dockerfile` put in their images, the scrape configuration for Google Managed Prometheus, a Cloud Monitoring dashboard over the metrics, and the runbook. |
| `devtools/` | Tools for the team's developers and testers, never part of a node. `demo-wallet/`: a web wallet for testing transactions on a devnet by hand (Next.js, deployed on Vercel), whose signer is `ledger_core` compiled to WebAssembly in a Cargo workspace of its own (`demo-wallet/signer/`, outside the root workspace like `prover/`); its README says how to run, test and deploy it. It signs with devnet keys anyone can derive, so it must never touch anything of value. CI runs its checks (`.github/workflows/demo-wallet.yml`) only when it changes. |
| `third_party/` | Code adapted from other projects. Each directory's `SOURCE.md` records the upstream commit, our changes, and how to merge upstream updates. |
| `rust-toolchain.toml` | Pinned toolchain; CI installs from it. |
| `deny.toml` | Supply-chain policy (advisories, licenses, sources). |
| `.claude/rules/` | Testing and code-style rules. Read them before writing code. |
| `.claude/skills/` | `verify`: how to smoke-test a change on a running network (`scripts/verify-devnet.sh`). `reliability-review`: what a reviewer, person or bot, checks on a change to this repository. |
| `.cursor/BUGBOT.md` | What the review bot prioritises. |
