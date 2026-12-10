# Running a development network

How to run a network of this repository's binaries on one machine, and how to read what its
processes print and export. The [README](../README.md) has the short version.

## A network on localhost

`scripts/devnet.sh 3` runs three block producers on localhost (the `spq-devnet` binary of
`crates/starknet-pq-devnet`: the real producer with a difficulty adjusted every 60 blocks to hold
a set block interval, `BLOCK_INTERVAL_SECS`, and a genesis state that funds a set of accounts), a
miner (`spq-devnet miner`: a node that dials every producer, takes their block candidates and
seals one at a time, drawn at random, with SHA-256d work on a simulated Bitcoin header; it is the
only process that hashes, and a network without one makes no blocks), a
wallet (`spq-devnet wallet`: a node that produces no blocks, holds the keys of
those accounts, sends signed payments to the producers and tracks the balances and nonces) and a
late joiner; logs go to `devnet-logs/`. With `DATA_DIR=<dir>` every process keeps its chain and state on disk (`--data-dir`, a redb database file) and continues from them on the next run.

To run a network on Kubernetes, one producer, miner or wallet per pod with its own volume, see
[`deploy/k8s`](../deploy/k8s/README.md).

## Replacing signatures with proofs

With `--replace-signatures` a node with a proof verifier drops the 7.9 KB signature of each
transaction its proven chain covers and keeps the body and a record of a byte or two (design
section 8.7). It does so a range at a time, about 8,000 transactions a second, also for the blocks proven before
the flag was set, so it can be turned on by restarting a node with it. The newest blocks, which no
proof covers yet, keep their signatures.

Such a node cannot serve the signatures it dropped, so a node that syncs by signatures, as a miner
does, needs a peer that kept them: leave the flag off on at least one producer. `spq-prover prove`
refuses it. The database file does not shrink; later rows reuse the space.

## The JSON-RPC API

With `--api-listen ADDR` a process serves the node's API for wallets and explorers on `ADDR`
(`crates/starknet-pq-api`; its design is the "RPC API" part of the implementation design, which
is not published).
`API_PORT=9545 scripts/devnet.sh` gives it to the first producer. It is JSON-RPC 2.0 at
`POST /v0`, with parameters by name and batches of up to 50 calls. `GET /health` answers 200
while no header sync or block download from a peer is under way and the tip is the best block
the node stores, and 503 otherwise, for a load balancer. The tip is behind only after a start
that found a stored block it had not connected, and stays behind until the node next stores a
block, its own or a peer's. Having no peer does not by itself fail the check: a node alone at
its tip answers 200, and one alone in that state after a start answers 503 until a peer gives
it a block. The body says which: `"status"` is `"ok"`, `"syncing"` or `"tip_behind"`, beside
`"tip_height"` and `"peers"`. A node that is shutting down answers 503 with `{"status":"stopped"}`
alone. The API is not authenticated, and it answers a browser's CORS preflight for any
origin, so a web page can call it: give it a public address only behind a load balancer that
ends TLS and limits clients.

```
curl -s -H 'Content-Type: application/json' http://127.0.0.1:9545/v0 \
    -d '{"jsonrpc":"2.0","id":1,"method":"spq_getTip"}'
```

Hashes and addresses are `0x` and 64 lowercase hex digits, byte strings are `0x` and lowercase
hex, amounts and prices are decimal strings, and heights, times, nonces and gas are numbers.
`spq_getTip` answers the tip itself. `spq_getAccount` and `spq_getTransactionStatus` name the
tip they were made at, and take an optional `at`, a block hash: they fail with `TIP_MOVED` if
the tip is another block. `spq_getNetwork` and `spq_getBlock` name no tip and take no `at`.

| Method | Parameters | Result |
|---|---|---|
| `spq_getNetwork` | none | `api_version`, `network_id`, `genesis_hash`, `scheme`, `tx_format` (`"transfer"`), `block_interval_secs`, `max_future_timestamp_secs`, `funded_accounts`, `node_commit` (`null` unless the build was given `SPQ_NODE_COMMIT`) |
| `spq_getTip` | none | `hash`, `height`, `timestamp`, `next_base_price` |
| `spq_getAccount` | `address`, `at` | `tip`, `address`, `exists`, `balance`, `nonce`, `pool_tx` (the account's transaction in the pool, or `null`) |
| `spq_submitTransaction` | `transaction`: the canonical encoding, as hex | `hash`, and `status`: `pool`, `waiting` or `included` |
| `spq_getTransactionStatus` | `hash`, `at` | `tip`, and `status`: `unknown`, `pool` (with `price_below_base`), `waiting`, or `included` (with `block_hash`, `height`, `position` and `depth`, which is 1 in the tip, plus `receipt` when available) |
| `spq_getBlock` | `block_id`: a hash, a height on the current chain or `"latest"`; `bodies` | `hash`, `height`, `parent_hash`, `timestamp`, `gas`, `base_price`, `reward_address`, `tx_list_commitment`, `tx_hashes`, and with `bodies` the decoded `transactions`, which is `null` if the node does not hold every body of the block; the whole result is `null` for a block the node does not store |

For the current transfer format, an included transaction's `receipt` contains numeric
`gas` and decimal-string `burned` and `priority_fee` in base units. With `bodies: true`,
an executed block on the current chain also returns `receipts` in `tx_hashes` order.
The array is empty for an empty block. The fields are omitted when execution data is
unavailable or the transaction is no longer included. A wallet can pin its status read
with `at` and an indexer can read all receipts in one block request.

A transaction the node refuses is an error: its code, its name as the message, and `data`.

| Code | Name | `data` |
|---|---|---|
| 1 | `MALFORMED_TRANSACTION`: the bytes do not decode, or not canonically | `reason` |
| 2 | `INVALID_SIGNATURE` | |
| 3 | `NEVER_INCLUDABLE`: no block can include it | |
| 4 | `NONCE_EXPIRED`: the nonce is below the account's | `expected_nonce` |
| 5 | `NONCE_AHEAD`: the nonce is above the account's, which has one live transaction | `expected_nonce` |
| 6 | `GAS_ABOVE_MAX` | |
| 7 | `BALANCE_NOT_COVERED`: the balance does not cover the most it can cost | |
| 8 | `POOL_FULL` | |
| 9 | `MARGIN_NOT_MET`: the account's pool transaction is not outbid in both price and priority | `pool_tx` |
| 10 | `WAITING_FULL` | |
| 20 | `TIP_MOVED`: a read pinned with `at`, at another tip | `tip` |

The signature is checked once the bytes decode and before the node's own checks, so a
transaction with a bad signature and a spent nonce is `INVALID_SIGNATURE`. A price below the next base price is not refused: the
transaction waits in the pool, and its status says `price_below_base`.

To use funded accounts by hand next to the devnet's wallet, start the wallet with
`--wallet-accounts N` (`WALLET_ACCOUNTS=N scripts/devnet.sh`): it pays between the first `N`
funded accounts only, and neither spends from the others nor pays them.

## Reading the logs

Each process prints a status line every few seconds (`h=… tip=… peers=… pool=…`, and
`proven=…`, the height where its proven chain ends; for the wallet also `sent`, `confirmed`,
`pending`; for a miner `sealed`, `stale`, `jobs`, `hashes`) and logs these events:

| Line | Meaning |
|---|---|
| `block producer started … height=H` | the process is up; `H` > 0 means it continued from its data directory |
| `new tip height=H added=N txs=T producer=…` | the chain grew by `N` blocks (more than 1 after a sync); `producer=own` for its own block |
| `reorg … dropped=D added=N` | `D` blocks left the chain for a branch with more work |
| `block production paused: no template` / `block production resumed` | the producer is catching up, then announcing candidates again |
| `miner started` / `sealed a candidate block_hash=… peer=…` | a miner is up; it found a seal and sent it to the producer whose candidate it is |
| `peer connected` / `peer disconnected … peers=N` | a connection opened or closed, with the count after it |
| `configured peer unreachable … attempts=N` (warning) | a `--peer` address refuses connections; it is dialed again every 5 s |
| `no peer: payments paused` (warning) / `connected: payments running` | the wallet lost or regained its producers |

`--verbose` adds the per-transaction and per-connection detail.

## Metrics

With `--metrics-listen ADDR` a process answers `GET /metrics` on `ADDR` with its figures in the
Prometheus text format, read at the moment of the scrape. The endpoint is not authenticated.
Names ending in `_total` are counters since the process started. The four marked as histograms
count since the process started too, as `_bucket{le}`, `_sum` and `_count` series in seconds.
The others are gauges.

| Metric | Meaning |
|---|---|
| `spq_info{network, scheme, role}` | always 1; `role` is `producer`, `miner`, `relay`, `wallet` or `prover` |
| `spq_process_start_time_seconds` | when the process started |
| `spq_difficulty_hashes`, `spq_block_interval_target_seconds` | expected hashes per block at the tip's target; the network's block interval, which the difficulty adjustment holds and the timeouts are multiples of |
| `spq_chain_height`, `spq_chain_tip_hash_prefix` | the tip: its height, and the first six bytes of its hash as a number, equal on processes with the same tip |
| `spq_chain_tip_timestamp_seconds`, `spq_chain_tip_base_price`, `spq_chain_tip_gas` | the tip's header |
| `spq_chain_gas`, `spq_chain_blocks_with_txs`, `spq_chain_own_blocks` | the main chain above genesis: its gas, its blocks with transactions, its blocks made by this producer |
| `spq_chain_reorgs_total`, `spq_chain_blocks_dropped_total`, `spq_chain_reorg_max_depth` | reorgs, the blocks they took out of the chain, and the deepest one |
| `spq_proven_height` | the height of the last block of the node's proven chain (design section 8.4), 0 while it has none: a chain proof the node verified attests which keys signed the transactions of the blocks up to it, and nothing of their headers, state or execution |
| `spq_miner_seals_sent_total`, `spq_miner_seals_stale_total`, `spq_miner_jobs_started_total`, `spq_miner_hashes_total` | a miner's: seals sent to the producer whose candidate they seal; seals found after the candidate was gone; draws of a candidate to seal; proof-of-work hashes computed. Zero on any other process |
| `spq_peers` | connected peers |
| `spq_pool_txs`, `spq_waiting_txs` | transactions in the pool and in the waiting cache |
| `spq_pending_held_bytes` | bytes of the transactions held in memory for pending blocks alone |
| `spq_txs_pooled_total`, `spq_txs_waiting_total`, `spq_txs_refused_total` | where arriving transactions went |
| `spq_signatures_verified_total`, `spq_signatures_invalid_total` | transaction signatures verified; those that did not verify |
| `spq_blocks_invalid_total{validation}` | blocks that failed `stateless` or `state` validation |
| `spq_chain_blocks_connected_total`, `spq_chain_blocks_disconnected_total` | blocks that joined the chain, a block again each time it joins, and blocks reverted off it |
| `spq_chain_txs_connected_total`, `spq_chain_txs_disconnected_total` | the transactions of those blocks; their difference is what the chain gained |
| `spq_block_interval_seconds` | histogram: the time between the timestamps of a block that joined the chain and of its parent, to the second; the first block after genesis is not measured |
| `spq_messages_total{message, direction}`, `spq_message_bytes_total{message, direction}` | protocol messages `received` and `sent`, and the bytes they took on the wire, by kind of message (`Txs`, `BlockAnnounce`, …) |
| `spq_message_handling_seconds_total{message}` | time the node took to handle the messages it received, by kind: for `Txs` it is mostly signature verification, for `BlockAnnounce` and `BlockTxIds` validation and execution |
| `spq_message_send_wait_seconds{message}` | histogram: the time a message written to a peer took from being queued to it to being written to its connection, by kind. It is the wait behind the messages queued to that peer before, so a `BlockAnnounce`, `Candidate` or `CandidateSeal` in the buckets of 100 ms and more means announcements wait behind replies (P2P design 1.4) |
| `spq_proofs_verified_total`, `spq_proofs_rejected_total`, `spq_proof_verification_seconds_total` | authorization proofs of listings that verified and that did not, and the time spent verifying them. A proof is verified on a thread of its own, so this time is not in `spq_message_handling_seconds_total` |
| `spq_storage_file_bytes` | (with `--data-dir`) size of the database file |
| `spq_wallet_accounts`, `spq_wallet_balance` | (wallet) its accounts and the sum of their balances |
| `spq_wallet_txs_sent_total`, `spq_wallet_txs_confirmed`, `spq_wallet_txs_pending` | (wallet) payments sent, included now, and waiting for a block |
| `spq_wallet_rebroadcasts_total`, `spq_wallet_txs_reverted_total` | (wallet) announcements repeated; confirmed payments a reorg took out |
| `spq_wallet_payment_interval_seconds`, `spq_wallet_payment_gas` | (wallet) the time between two payments and the gas of each: the block interval over the first is the payments per block it paces, and that times the second the gas per block. That is `TXS_PER_BLOCK` up to the interval's rounding down to the millisecond and its floor of 10 ms: 141 a minute paces 141.18, 1024 per 10 seconds 1000 |
| `spq_wallet_inclusion_seconds` | (wallet) histogram: from sending a payment to first seeing it included, to the second and no finer than the wallet reads its accounts |
| `spq_wallet_signing_seconds` | (wallet) histogram: time to sign a payment |

