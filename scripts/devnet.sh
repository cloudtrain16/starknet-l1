#!/usr/bin/env bash
# Runs a development network of block producers on localhost: N producers (default 3), MINERS
# miners that each dial every producer and seal their block candidates, a wallet that sends
# signed payments to the first WALLET_PEERS of the producers (the others learn the transactions
# from those), and after a minute a late joiner that only relays.
# With PROVER=1 also a prover (`spq-prover prove`, design section 8.7), and the late joiner is
# a node that syncs from the prover alone with its proofs (`spq-prover sync`), so that it takes
# the proven ranges without verifying their signatures; it keeps its chain in memory, even with
# DATA_DIR, so every run syncs it from genesis.
# Each producer logs to devnet-logs/producer-<i>.log, each miner to devnet-logs/miner-<i>.log,
# the wallet to devnet-logs/wallet.log and the prover to devnet-logs/prover.log (status lines
# and logs together).
#
#   scripts/devnet.sh [N]
#
# Environment: BLOCK_INTERVAL_SECS (the block interval the difficulty is adjusted to, default
# 10), DIFFICULTY (expected hashes per block at the start, default 90000000 for one miner; the
# adjustment corrects it for more), MINERS (default 1; 0 makes no blocks), BASE_PORT (default
# 9000), RUN_SECS (0 = until this script is interrupted, default 0), LATE_JOINER_AFTER_SECS
# (default 60, 0 for none), TXS_PER_BLOCK (payments the wallet sends per block interval,
# default 5, 0 for no wallet), WALLET_PEERS (producers the wallet connects to, default 1), SPLIT_ACCOUNTS (1: the
# wallet announces each account's payments to one of its producers only, default 0), WALLET_ACCOUNTS (the
# wallet pays between the first that many funded accounts only and leaves the others to people; unset = all),
# API_PORT (the first producer serves the JSON-RPC API on 127.0.0.1:API_PORT; unset = no API), DATA_DIR (a directory
# where every process keeps its chain and state, in a subdirectory of its own, and continues
# from them on the next run; unset = in memory, every run starts from genesis).
#
# Prover: PROVER (1: run one, default 0), STANDARD_PROOFS (1: the standard proof format, about
# 13 GB of memory and every core; default 0, the insecure test format, about 3.5 GB, which
# has no security), RANGE_TXS, RANGE_BLOCKS and PROOF_DEPTH (where a range closes, default 16, 30
# and 2: ranges that close within minutes on this network), CHAIN_PROOF_DEPTH (blocks above a
# range before the prover combines it onto its chain proof and drops the range's own proof,
# default 6 where the binary's is 100, so that a short run shows it), and the late joiner comes after
# LATE_JOINER_AFTER_SECS of 240 by default, when the first ranges are proven. Either format
# proves about one signature in 2 seconds on 15 cores, so under the default 5 payments per
# 10-second block the prover falls slowly behind, which is no fault. With DATA_DIR, the prover's
# directory is bound to the format of its first run: a run with the other STANDARD_PROOFS
# refuses to start there (its log says so), so delete "$DATA_DIR/prover" when changing it.
#
# Written for bash 3.2, the one macOS ships: no negative array indices, and arrays that may be
# empty are expanded as ${array[@]+"${array[@]}"}, which `set -u` allows.
set -euo pipefail

count=${1:-3}
difficulty=${DIFFICULTY:-90000000}
miner_count=${MINERS:-1}
base_port=${BASE_PORT:-9000}
run_secs=${RUN_SECS:-0}
prover=${PROVER:-0}
if [ "$prover" = 1 ]; then
    late_joiner_after=${LATE_JOINER_AFTER_SECS:-240}
else
    late_joiner_after=${LATE_JOINER_AFTER_SECS:-60}
fi
block_interval_secs=${BLOCK_INTERVAL_SECS:-10}
txs_per_block=${TXS_PER_BLOCK:-5}
data_dir=${DATA_DIR:-}
wallet_peer_count=${WALLET_PEERS:-1}
if [ "$wallet_peer_count" -lt 1 ] || [ "$wallet_peer_count" -gt "$count" ]; then
    echo "WALLET_PEERS must be between 1 and $count" >&2
    exit 1
fi
network=1

cd "$(dirname "$0")/.."
cargo build --release -p starknet-pq-devnet
node_bin=target/release/spq-devnet
prover_args=()
if [ "$prover" = 1 ]; then
    # The prover workspace, on its own toolchain.
    (cd prover && cargo build --release -p prover_node)
    prover_bin=prover/target/release/spq-prover
    if [ "${STANDARD_PROOFS:-0}" != 1 ]; then
        prover_args+=(--insecure-test-proofs)
    fi
fi
mkdir -p devnet-logs

pids=()
cleanup() {
    kill "${pids[@]}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

start_node() {
    # start_node <index> <producer-id or 0> <extra args...>
    local index=$1 producer=$2
    shift 2
    local args=(run --listen "127.0.0.1:$((base_port + index))" --network "$network" \
        --difficulty "$difficulty" --block-interval-secs "$block_interval_secs" \
        --run-secs "$run_secs")
    if [ "$producer" -gt 0 ]; then
        args+=(--producer "$producer")
    fi
    if [ -n "$data_dir" ]; then
        args+=(--data-dir "$data_dir/producer-$index")
    fi
    if [ "$index" -eq 0 ] && [ -n "${API_PORT:-}" ]; then
        args+=(--api-listen "127.0.0.1:$API_PORT")
    fi
    "$node_bin" "${args[@]}" "$@" >"devnet-logs/producer-$index.log" 2>&1 &
    pids+=($!)
    echo "producer-$index: pid $! on 127.0.0.1:$((base_port + index)) (producer $producer)"
}

for ((i = 0; i < count; i++)); do
    peers=()
    if [ "$i" -gt 0 ]; then
        peers+=(--peer "127.0.0.1:$base_port")
    fi
    if [ "$i" -gt 1 ]; then
        peers+=(--peer "127.0.0.1:$((base_port + i - 1))")
    fi
    start_node "$i" "$((i + 1))" ${peers[@]+"${peers[@]}"}
done

for ((i = 0; i < miner_count; i++)); do
    miner_args=(miner --listen "127.0.0.1:$((base_port + 80 + i))" --network "$network" \
        --difficulty "$difficulty" --block-interval-secs "$block_interval_secs" \
        --run-secs "$run_secs" --miner "$((i + 1))" --seed "$((2026 + i))")
    # Candidates are not relayed: a miner dials every producer.
    for ((j = 0; j < count; j++)); do
        miner_args+=(--peer "127.0.0.1:$((base_port + j))")
    done
    if [ -n "$data_dir" ]; then
        miner_args+=(--data-dir "$data_dir/miner-$i")
    fi
    "$node_bin" "${miner_args[@]}" >"devnet-logs/miner-$i.log" 2>&1 &
    pids+=($!)
    echo "miner-$i: pid ${pids[-1]} on 127.0.0.1:$((base_port + 80 + i)), sealing for $count producer(s)"
done

if [ "$txs_per_block" -gt 0 ]; then
    wallet_peers=()
    for ((i = 0; i < wallet_peer_count; i++)); do
        wallet_peers+=(--peer "127.0.0.1:$((base_port + i))")
    done
    if [ -n "$data_dir" ]; then
        wallet_peers+=(--data-dir "$data_dir/wallet")
    fi
    if [ "${SPLIT_ACCOUNTS:-0}" = 1 ]; then
        wallet_peers+=(--split-accounts)
    fi
    if [ -n "${WALLET_ACCOUNTS:-}" ]; then
        wallet_peers+=(--wallet-accounts "$WALLET_ACCOUNTS")
    fi
    "$node_bin" wallet --listen "127.0.0.1:$((base_port + 99))" --network "$network" \
        --difficulty "$difficulty" --block-interval-secs "$block_interval_secs" \
        --run-secs "$run_secs" --txs-per-block "$txs_per_block" \
        "${wallet_peers[@]}" >devnet-logs/wallet.log 2>&1 &
    pids+=($!)
    echo "wallet: pid $! on 127.0.0.1:$((base_port + 99)), $txs_per_block payments per block" \
        "to the first $wallet_peer_count producer(s)"
fi

if [ "$prover" = 1 ]; then
    prove_args=(prove --listen "127.0.0.1:$((base_port + 98))" --network "$network" \
        --difficulty "$difficulty" --block-interval-secs "$block_interval_secs" \
        --run-secs "$run_secs" --peer "127.0.0.1:$base_port" ${prover_args[@]+"${prover_args[@]}"} \
        --range-txs "${RANGE_TXS:-16}" --range-blocks "${RANGE_BLOCKS:-30}" \
        --depth "${PROOF_DEPTH:-2}" --chain-proof-depth "${CHAIN_PROOF_DEPTH:-6}")
    if [ -n "$data_dir" ]; then
        prove_args+=(--data-dir "$data_dir/prover")
    fi
    "$prover_bin" "${prove_args[@]}" >devnet-logs/prover.log 2>&1 &
    pids+=($!)
    echo "prover: pid $! on 127.0.0.1:$((base_port + 98))"
fi

if [ "$late_joiner_after" -gt 0 ]; then
    sleep "$late_joiner_after"
    if [ "$prover" = 1 ]; then
        # From the prover alone: blocks fetched from a producer could come before its proofs.
        "$prover_bin" sync --listen "127.0.0.1:$((base_port + count))" --network "$network" \
            --difficulty "$difficulty" --block-interval-secs "$block_interval_secs" \
            --run-secs "$run_secs" --peer "127.0.0.1:$((base_port + 98))" ${prover_args[@]+"${prover_args[@]}"} \
            >"devnet-logs/producer-$count.log" 2>&1 &
        pids+=($!)
        echo "producer-$count: pid $! on 127.0.0.1:$((base_port + count)), syncing with proofs"
    else
        start_node "$count" 0 --peer "127.0.0.1:$base_port"
    fi
fi

echo "logs in devnet-logs/; Ctrl-C stops every process"
wait
