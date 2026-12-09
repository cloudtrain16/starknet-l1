# Source

Adapted from reth's `reth-discv5` crate:

- Repository: https://github.com/paradigmxyz/reth
- Commit: `7dba8d3db1adb2cce8910fff308968d80bec746d` (2026-11-02, "fix(examples): keep custom precompile after Prague (#28237)")
- Path: `crates/net/discv5` (crate `reth-discv5`, reth version 2.9.0)
- License: MIT OR Apache-2.0 (reth's `LICENSE-MIT` and `LICENSE-APACHE` are kept alongside)

The first commit that added this directory, `chore(discovery): copy reth-discv5 verbatim from paradigmxyz/reth`,
holds the upstream files unmodified. All Starknet L1 changes come in later commits.

The Discovery v5 protocol itself is implemented by the `discv5` crate (https://github.com/sigp/discv5), a regular
crates.io dependency, not copied.

## Changes from upstream

Build:

- Workspace member `starknet-pq-discv5`, with explicit crates.io dependency versions instead of reth's workspace
  inheritance.
- `discv5` 0.12 and `enr` 0.14 from crates.io. reth pins `discv5` to a git revision, which `cargo deny` rejects
  here. `discv5` 0.12 doesn't re-export `enr`, so `discv5::enr::` paths became `enr::`.
- `rand` 0.10 (the version `discv5` uses) instead of 0.9.
- `rustfmt.toml`: reth's options that stable rustfmt supports, so that formatting stays close to upstream.

Removed (Ethereum or reth specific):

- Fork ids and network-stack keys (`eth`, `eth2`, `opel`, `opstack`): `network_stack_id.rs`, `get_fork_id`,
  `ConfigBuilder::fork`, and the per-network metrics.
- discv4 compatibility: `enr.rs` (discv4 id conversions), `NodeRecord` / `PeerId`, unsigned `enode` boot nodes.
  Without enodes, the `libp2p` feature of `discv5` (used for `Multiaddr`) is no longer needed.
- The geth fallback that dials a peer's UDP port when its ENR has no TCP port.
- reth crates: `reth-chainspec`, `reth-ethereum-forks`, `reth-metrics`, `reth-network-peers`, `reth-tracing`.

Changed:

- The node key is `enr::CombinedKey` instead of a secp256k1 `SecretKey`, but `Discv5::start` accepts only its
  secp256k1 variant (`Error::UnsupportedNodeKey`): sigp/discv5 sessions use secp256k1 ECDH and ECDSA, so an Ed25519
  node could sign its record but never open a session.
- A discovered peer is a `DiscoveredPeer { enr, transport_socket }` instead of a discv4 `NodeRecord` plus fork id. An
  ENR without a TCP port is unreachable (`Error::TransportPortMissing`).
- Building an oversized local ENR returns `Error::LocalEnr` instead of panicking.
- Metrics use the `metrics` crate directly (names `discv5_<field>`) instead of `reth-metrics`' derive.
- "RLPx" (Ethereum's transport) is renamed to the transport / TCP socket in names and docs.
- `bootstrap` is a plain `fn`: with only signed ENRs there is nothing to request over the network.

Added (Starknet L1):

- `network_id.rs`: protocol identity `spqdv5` in every packet header (isolation from Ethereum's `discv5`), and
  `NetworkId` advertised in the ENR under key `spq`.
- `Config::builder` takes the `NetworkId`. `Config::build` sets the protocol identity and the table filter (only ENRs
  with an `spq` entry enter the kbuckets).
- `filter::NetworkIdFilter`: drops discovered peers of another Starknet L1 network. `add_node` and the boot nodes
  (`bootstrap`) are checked against it too (`Error::OtherNetwork`); discv5's table filter only sees that an `spq`
  entry exists, not its value.
- The post-quantum disclaimer in the crate docs (`src/lib.rs`) and `README.md`.

## Merging reth updates

The copy is tracked as a patch: take reth's own changes to `crates/net/discv5` between the recorded commit and a
newer one, and apply them here with a three-way merge.

```bash
OLD=7dba8d3db1adb2cce8910fff308968d80bec746d   # the commit recorded above
NEW=<reth commit to update to>

git -C <reth checkout> fetch origin "$NEW"
git -C <reth checkout> diff "$OLD" "$NEW" --relative=crates/net/discv5 > /tmp/reth-discv5.patch
git apply -3 --directory=third_party/reth-discv5 /tmp/reth-discv5.patch
```

- Start from a clean working tree: `git apply -3` refuses files that differ from the index. It exits with 1 when a
  hunk conflicts and leaves `<<<<<<< ours` / `>>>>>>> theirs` markers in the file; resolve them and `git add` the
  file. Hunks in code this copy didn't touch apply cleanly.
- `git apply -3` needs the upstream file versions of `OLD` in this repository's history. That is why the verbatim
  copy is a commit of its own: keep it as a separate PR, so that a squash merge doesn't fold it into these changes.
- Expect conflicts where this copy diverged (see above), most of all in `Cargo.toml`, which is rewritten here.
  Upstream changes to removed code (fork ids, discv4, enodes) are dropped.
- Upstream may move to a newer `discv5` release. Bump it here only to a crates.io version.
- Afterwards, update the commit above and run the checks from `AGENTS.md` (fmt, clippy, tests, `cargo deny`).
