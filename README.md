# Starknet L1

Node software for Starknet L1, a post-quantum base layer for STRK.

**Disclaimer: this is a working repository.** Starknet L1 is in early, active development. The
design, scope, protocol and data formats will change, and parts described here are not built yet.
The code has not been audited and runs only on development networks. Do not use it to hold
anything of value.

## Overview

This repository contains the node software for Starknet L1 (SN L1), a post-quantum base layer
for holding and moving STRK. The background and motivation for the network are at
[starknet.io/l1](https://starknet.io/l1).

**The current scope of Starknet L1 is deliberately minimal:**

- **One token, no smart contracts.** One token (STRK), one account type and a few transaction
  types. Applications run on the layers above, such as Starknet L2, which keeps the base layer
  lightweight.
- **Post-quantum cryptography.** SN L1's signatures, hash and proofs are all hash-based: SLH-DSA
  signatures, a post-quantum hash and STARK proofs.

**Accounts designed to recover from a stolen key:**

- **Multisig.** Every account is designed as a k-of-n multisig, where a single key is 1-of-1.
  Today an authorization carries one signature.
- **Delayed transfers.** An account can make every outgoing transfer, and every change to its own
  rules, wait in public for a delay it sets, so the owner has time to cancel what they did not
  authorize.
- **Watchtowers.** An account can choose watchtowers from a list the network approves. A
  watchtower can raise an alert that extends the account's delays during a suspected attack.

The node does not run these account rules yet: see [Status](#status).

Blocks are sealed by proof of work. Nodes check signatures as transactions arrive, and STARK proofs
then cover the signatures of whole ranges of blocks. A node that joins later verifies those proofs
instead of the signatures they cover, so it does not download those signatures (fast sync, in
section 8 of the [design notes](docs/agents/WORKING_DESIGN.md)).

## Status

A development network runs end to end. Its accounts have one key and their transfers execute at
once.

| Area | Built | Not yet |
|---|---|---|
| Consensus | Proof-of-work chain with difficulty adjustment. Blocks are sealed with a Bitcoin-format header and coinbase, verified as AuxPoW. | Real mining pools (the miner uses a simulated Bitcoin job). A limit on how deep a reorg can go (an open question). |
| Networking | Transaction and block relay, header sync, transaction pool. One TCP connection per peer. | Peer discovery (vendored in `third_party/reth-discv5`, not yet wired in; peers are given by address). Session authentication. |
| Transactions and fees | Transfers from one account to many. The base fee is burned, the priority fee goes to the block producer, plus a fixed block reward. | Open fee questions, such as a maximum fee. |
| Signatures | Two hash-based schemes: SLH-DSA-SHA2-128s, and SLH-BLAKE2s-128s (our FIPS 205 implementation, checked against the official SHAKE vectors, then instantiated with BLAKE2s, which has no official vectors and is not a NIST parameter set). A network uses one. | Final choice of scheme. |
| Accounts | The account transaction (transfers, a config change or an alert), account configs with key hashes, a guardian, delays and watchtowers, and a queue of delayed transfers in storage. The rules for executing them, tested. | Running those rules on the node. Authorizations with several signatures, for a threshold above one. Recovery by the guardian. |
| Authorization proofs | Recursive STARK proofs that a range of blocks is correctly signed, a prover that follows the chain, and proving workers that spread the work across machines. Fast sync from the prover's checkpoints. | Proofs of state. |
| STRK bridge | — | Not started. |
| Operations | On-disk storage (redb), devnet scripts, Kubernetes manifests, Prometheus metrics and a monitoring dashboard. | A user wallet and a block explorer. |

## Quickstart

**Prerequisites:** [rustup](https://rustup.rs/) and [cargo-nextest](https://nexte.st/). The
toolchains are pinned (`rust-toolchain.toml`, plus a nightly in `prover/rust-toolchain.toml`) and
installed on the first build.

Run the tests:

```bash
cargo nextest run --workspace --all-targets --locked
```

Start a local development network (three block producers, a miner, a wallet and a late-joining
node). Logs go to `devnet-logs/`; stop it with Ctrl-C:

```bash
scripts/devnet.sh 3
```

Run an end-to-end check on a small network (about 15 seconds after the build):

```bash
scripts/verify-devnet.sh
```

Test the prover, which lives in its own workspace. The proving tests are skipped by default and
take several minutes on a laptop:

```bash
cd prover && cargo nextest run --workspace --all-targets --locked --run-ignored all
```

See [`docs/DEVNET.md`](docs/DEVNET.md) for more on running a devnet.

## Repository layout

| Path | Contents |
|---|---|
| `crates/ledger_core` | Shared core: transactions, encodings and hashes, accounts, signature schemes, gas. |
| `crates/starknet-pq-p2p` | Peer protocol logic without I/O: pool, relay, sync, validation, execution and state. |
| `crates/starknet-pq-net` | The peer protocol over TCP. |
| `crates/starknet-pq-producer`, `-miner`, `-wallet` | Block producer, miner and wallet, as libraries. |
| `crates/starknet-pq-storage` | Chain and state storage on disk. |
| `crates/starknet-pq-api` | JSON-RPC API for wallets and explorers. |
| `crates/starknet-pq-proof-verifier` | Verifier for authorization proofs. |
| `crates/starknet-pq-devnet` | The `spq-devnet` binary. |
| `crates/fakes`, `crates/starknet-pq-metrics` | Test fixtures and shared metric types. |
| `prover/` | Separate workspace (nightly toolchain): authorization proofs and the `spq-prover` binary. |
| `docs/` | Devnet guide and design notes. |
| `deploy/` | Kubernetes manifests, dashboard and runbook. |
| `devtools/demo-wallet` | A web wallet for testing transactions on a devnet by hand. Devnet keys only. |
| `scripts/` | Devnet and verification scripts. |
| `third_party/` | Adapted third-party code, each with a `SOURCE.md`. |

## Design

[`docs/agents/WORKING_DESIGN.md`](docs/agents/WORKING_DESIGN.md) describes the protocol as the code
implements it today. It is a working document, not a specification, and it changes with the code.

## Community

Questions and discussion: [community forum](https://community.starknet.io/c/l1/29).

We are not accepting outside pull requests at this stage.

## Security

See [`SECURITY.md`](SECURITY.md) to report a vulnerability privately.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Code in `third_party/` is adapted from other projects and stays under its original license. Each
directory there has a `SOURCE.md` that records the upstream source, its license, and our changes.
