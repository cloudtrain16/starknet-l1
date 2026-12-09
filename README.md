# Starknet L1

Starknet L1 is the node software for Starknet L1 (SNL1), a post-quantum network for holding and
moving STRK. The network has one token, one account type (a k-of-n multisig, where a single key
is 1 of 1), a few transaction types and no smart contracts. Its point is safety over convenience.
An account can make every outgoing transfer and every change to its config wait in public, so an
owner whose key was stolen has time to cancel. Watchtowers can lengthen that wait during an
attack, and a guardian signs with the owner, never alone.

Blocks are sealed by proof of work merge-mined with Bitcoin. Signatures are post-quantum, and so
are the hash and the proofs. A node checks a transaction's signature when the transaction is new.
Later a STARK proof covers the signatures of a range of blocks. A node that joins after that
checks the proof instead of the signatures, which it never downloads: fast sync
(`docs/agents/WORKING_DESIGN.md`, section 8).

The project is early. A development network runs end to end, but on the original transaction: an
account has one key and its transfers execute at once. The account features above have their types,
storage and execution rules, and the node does not run them yet. See [Status](#status).

Starknet L1 is under active development. It has not been audited yet and runs development
networks, and its protocol and formats are still changing.

## Where the design lives

Neither document below is an official specification of Starknet L1.

1. **The implementation design.** The design the code is built to, with the product
   requirements behind it. It is an internal StarkWare document and is not published. It has
   one part per subject (accounts, cryptography, transactions, fees, AI guardians, consensus,
   the bridge, state and storage, fast sync, the RPC API, testnet readiness). Several of its
   questions are still open, among them the signature scheme, the block time and the bridge's
   signers.
2. **[`docs/agents/WORKING_DESIGN.md`](docs/agents/WORKING_DESIGN.md).** The working document
   of the agents that write the code: the protocol as the code implements it today.
   It opens with a numbered list of its decisions. The account design
   starts at the item "Accounts with configs, delayed transfers and alerts" and runs
   through item 31. [`docs/agents`](docs/agents/README.md) holds it with the review checklist.

## Status

| Area | Today | Not yet |
|---|---|---|
| Consensus | Proof-of-work chain with a difficulty adjustment that holds a block interval. A block's seal is a Bitcoin-format header and coinbase, checked as AuxPoW. | Real pools: the miner seals a simulated Bitcoin mining job. Checkpoints. |
| Network | Transaction and block relay, header sync, a transaction pool. One TCP connection per peer. | Discovery (the code is vendored in `third_party/reth-discv5` but not wired; peers are given by address). Session authentication. |
| Transactions and fees | Transfers from one account to many. The base price is burned, the priority fee goes to the producer, plus a constant block reward. | The open fee questions (fee drain, a maximum fee). |
| Signatures | SLH-DSA-SHA2-128s and SLH-BLAKE2s-128s, both hash-based. The second is not a NIST parameter set: this repository implements SLH-DSA once, checks it against the FIPS 205 SHAKE vectors, and instantiates it with BLAKE2s. A network uses one. | The choice of scheme. |
| Accounts | The account design's transaction, an action (transfers, a config change or an alert), and account configs with key hashes, a guardian, delays and watchtowers, as types and encodings in `ledger_core`. A config row and a queue of delayed transfers in storage. The executor's rules for a block of actions, with the release phase of the queue and the header's commitment to its outcomes, tested but not called by the node. | Running them on the node: its account today has one key and its transfers execute at once. An authorization of several signatures, for a threshold above one. Recovery by the guardian. |
| Authorization proofs | Recursive STARK proofs that a range of blocks' transactions are signed (SLH-BLAKE2s-128s, in `prover/`), a prover that follows the chain and keeps one chain proof of it (`spq-prover prove`), and proving workers that make the proofs on several machines (`spq-prover work`). A node that is behind syncs on the prover's checkpoints, by proofs in place of signatures (fast sync: `docs/agents/WORKING_DESIGN.md`, section 8). | Proofs of the state. |
| STRK bridge | | All of it. |
| Running it | Storage on disk (redb), a devnet script, Kubernetes manifests, Prometheus metrics and a Cloud Monitoring dashboard. A devnet runs on GKE. | A wallet for users (the devnet wallet sends fabricated payments) and an explorer. |

## Quickstart

The toolchains are pinned (`rust-toolchain.toml`, and a nightly in `prover/rust-toolchain.toml`),
so rustup installs them on the first build. The tests run with
[cargo-nextest](https://nexte.st).

Run the tests of the main workspace:

```bash
cargo nextest run --workspace --all-targets --locked
```

Run a development network of three producers, a miner, a wallet and a late joiner on localhost.
It logs to `devnet-logs/` and runs until interrupted:

```bash
scripts/devnet.sh 3
```

Start a small network of its own (two producers, a miner and a wallet) and check it end to end,
the way an agent does before a commit. It takes 10 to 15 seconds after the build:

```bash
scripts/verify-devnet.sh
```

The prover workspace builds and tests from its own directory. Its tests that prove are ignored
by default and take about two minutes on a laptop:

```bash
cd prover && cargo nextest run --workspace --all-targets --locked --run-ignored all
```

[`docs/DEVNET.md`](docs/DEVNET.md) says what the devnet runs, what its log lines mean and what
each metric counts. The header of `scripts/devnet.sh` lists all of its options. [`deploy/k8s`](deploy/k8s/README.md) runs a devnet on Kubernetes.

## Repository

| Path | What |
|---|---|
| `crates/ledger_core` | What every party shares: transactions, encodings and hashes, account records and definitions, signature schemes, gas. |
| `crates/starknet-pq-p2p` | The peer protocol without I/O: pool, relay, sync, validation, the executor and its state. |
| `crates/starknet-pq-net` | The protocol on sockets. |
| `crates/starknet-pq-producer`, `-miner`, `-wallet` | A block producer, a miner and a wallet, as libraries. |
| `crates/starknet-pq-storage` | Chain and state on disk. |
| `crates/starknet-pq-api` | The node's JSON-RPC API for wallets and explorers. |
| `crates/starknet-pq-proof-verifier` | The verifier of authorization proofs, on the stable toolchain. |
| `crates/starknet-pq-devnet` | The `spq-devnet` binary that runs each of them. |
| `crates/fakes`, `crates/starknet-pq-metrics` | Fake accounts for tests; shared metric types. |
| `prover/` | A separate workspace on a nightly toolchain: authorization proofs (`circuit_proofs`), and the prover and proving workers of the `spq-prover` binary (`prover_node`). |
| `docs/` | The devnet guide, and in `docs/agents/` the agents' working design and reliability checklist. |
| `deploy/` | Kubernetes manifests, dashboard and runbook. |
| `scripts/` | The devnet and the verify script. |
| `third_party/` | Code adapted from other projects, each with a `SOURCE.md`. |

The layout table in [`AGENTS.md`](AGENTS.md) describes each crate in full.

## Contributing

Every change reaches `main` through a pull request and the merge queue, and has to pass CI,
automated review and its own tests. [`AGENTS.md`](AGENTS.md) has the rules: conventional-commit
PR titles, what to run before pushing, and constant-time code on secrets.
[`.claude/rules/`](.claude/rules) has the testing and code-style rules.

The repository is published to be read. It does not take outside pull requests at this stage.

## Security

[`SECURITY.md`](SECURITY.md) says how to report a vulnerability.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). `third_party/` holds code adapted
from other projects under their own licenses, which each directory carries with a `SOURCE.md`.
