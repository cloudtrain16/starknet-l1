#!/usr/bin/env bash
# Runs a development network of block producers on localhost: N producers (default 3), the
# first of which injects fabricated batches, and after a minute a late joiner that only relays.
# Each producer logs to devnet-logs/producer-<i>.log (status lines and logs together).
#
#   scripts/devnet.sh [N]
#
# Environment: DIFFICULTY (expected hashes per block, default 75000000), BASE_PORT (default
# 9000), RUN_SECS (0 = until this script is interrupted, default 0), LATE_JOINER_AFTER_SECS
# (default 60, 0 for none).
set -euo pipefail

count=${1:-3}
difficulty=${DIFFICULTY:-75000000}
base_port=${BASE_PORT:-9000}
run_secs=${RUN_SECS:-0}
late_joiner_after=${LATE_JOINER_AFTER_SECS:-60}
network=1

cd "$(dirname "$0")/.."
cargo build --release -p starknet-pq-devnet
node_bin=target/release/spq-devnet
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
        --difficulty "$difficulty" --run-secs "$run_secs")
    if [ "$producer" -gt 0 ]; then
        args+=(--producer "$producer")
    fi
    "$node_bin" "${args[@]}" "$@" >"devnet-logs/producer-$index.log" 2>&1 &
    pids+=($!)
    echo "producer-$index: pid ${pids[-1]} on 127.0.0.1:$((base_port + index)) (producer $producer)"
}

for ((i = 0; i < count; i++)); do
    peers=()
    if [ "$i" -gt 0 ]; then
        peers+=(--peer "127.0.0.1:$base_port")
    fi
    if [ "$i" -gt 1 ]; then
        peers+=(--peer "127.0.0.1:$((base_port + i - 1))")
    fi
    inject=()
    if [ "$i" -eq 0 ]; then
        inject=(--inject-batches 30)
    fi
    start_node "$i" "$((i + 1))" "${peers[@]}" "${inject[@]}"
done

if [ "$late_joiner_after" -gt 0 ]; then
    sleep "$late_joiner_after"
    start_node "$count" 0 --peer "127.0.0.1:$base_port"
fi

echo "logs in devnet-logs/; Ctrl-C stops every producer"
wait
