#!/usr/bin/env bash
# Smoke test of the real binary, for a developer or an agent before a commit. Not run by CI:
# the flows it covers have tests of their own in crates/starknet-pq-devnet/tests.
#
# Starts two block producers, a miner that seals for both and a wallet on localhost, in memory,
# and checks from their metrics endpoints that the chain grows, the miner sealed its blocks, the
# wallet's payments are included, both producers are on the same tip, and no process judged a
# signature or a block invalid; and from the second producer's JSON-RPC API that it answers its
# health check and names a tip at that height. Prints one line
# per step, so a failure names the step that failed, and then the last lines of every log.
# A process of this run that exits fails the run at once, so the figures read always come
# from the processes started here, never from an earlier run still holding the ports.
#
#   scripts/verify-devnet.sh
#
# Environment: BASE_PORT (default 19000; the script uses BASE_PORT to BASE_PORT+199),
# STEP_TIMEOUT_SECS (how long each step may take, default 60).
set -euo pipefail

base_port=${BASE_PORT:-19000}
step_timeout_secs=${STEP_TIMEOUT_SECS:-60}
target_height=10
target_confirmed_payments=5
# Every wait in this script is bounded by a step timeout, so the processes need no longer.
run_secs=$((step_timeout_secs * 6))

cd "$(dirname "$0")/.."
# Cargo says where it put the binary: the target directory and a build target (CARGO_TARGET_DIR,
# CARGO_BUILD_TARGET or a config file) both move it. Compiler messages still go to the terminal.
node_bin=$(cargo build --release -p starknet-pq-devnet --message-format=json-render-diagnostics \
    | sed -n 's/.*"executable":"\([^"]*spq-devnet\)".*/\1/p' | tail -n 1)
if [ ! -x "$node_bin" ]; then
    echo "FAIL  the build reported no spq-devnet binary (got '$node_bin')"
    exit 1
fi
log_dir=$(mktemp -d)

pids=()
cleanup() {
    kill "${pids[@]}" 2>/dev/null || true
}
trap cleanup EXIT
# An interrupt stops the script; the EXIT trap then stops the processes.
trap 'exit 130' INT
trap 'exit 143' TERM

# Blocks about every second on a development machine, where the miner's one thread computes
# about 9 million hashes a second; the difficulty adjustment is off so the pace does not change
# during the run.
common=(--network 4242 --difficulty 9000000 --fixed-difficulty --block-interval-secs 1
    --funded-accounts 16 --status-secs 2 --run-secs "$run_secs")
names=(producer-0 producer-1 wallet miner)
metrics_ports=("$((base_port + 100))" "$((base_port + 101))" "$((base_port + 199))"
    "$((base_port + 198))")
api_port=$((base_port + 150))

"$node_bin" run --listen "127.0.0.1:$base_port" --producer 1 \
    --metrics-listen "127.0.0.1:${metrics_ports[0]}" "${common[@]}" \
    >"$log_dir/producer-0.log" 2>&1 &
pids+=($!)
"$node_bin" run --listen "127.0.0.1:$((base_port + 1))" --producer 2 \
    --peer "127.0.0.1:$base_port" --api-listen "127.0.0.1:$api_port" \
    --metrics-listen "127.0.0.1:${metrics_ports[1]}" "${common[@]}" \
    >"$log_dir/producer-1.log" 2>&1 &
pids+=($!)
"$node_bin" wallet --listen "127.0.0.1:$((base_port + 99))" --peer "127.0.0.1:$base_port" \
    --txs-per-block 4 \
    --metrics-listen "127.0.0.1:${metrics_ports[2]}" "${common[@]}" \
    >"$log_dir/wallet.log" 2>&1 &
pids+=($!)
# Candidates are not relayed: the miner dials both producers.
"$node_bin" miner --listen "127.0.0.1:$((base_port + 98))" --peer "127.0.0.1:$base_port" \
    --peer "127.0.0.1:$((base_port + 1))" \
    --metrics-listen "127.0.0.1:${metrics_ports[3]}" "${common[@]}" \
    >"$log_dir/miner.log" 2>&1 &
pids+=($!)

# metric <process index> <metric name, with labels if it has any>: the sample's value, or
# nothing when the endpoint does not answer or has no such sample.
metric() {
    curl --silent --max-time 2 --noproxy '*' "http://127.0.0.1:${metrics_ports[$1]}/metrics" \
        | awk -v name="$2" '$1 == name { print $2; exit }' || true
}

fail() {
    echo "FAIL  $1"
    for name in "${names[@]}"; do
        echo "--- last lines of $name.log"
        tail -n 15 "$log_dir/$name.log" || true
    done
    echo "logs kept in $log_dir"
    exit 1
}

# Fails the run if a process this script started is no longer running.
require_all_running() {
    local index
    for index in 0 1 2 3; do
        if ! kill -0 "${pids[$index]}" 2>/dev/null; then
            fail "$1 (${names[$index]} exited)"
        fi
    done
}

# step <description> <function>: polls the function until it succeeds or the step times out.
# The function leaves what it last saw in `seen`, which the failure line reports.
step() {
    local description=$1 check=$2 deadline=$((SECONDS + step_timeout_secs))
    seen=""
    while :; do
        require_all_running "$description"
        if "$check"; then
            break
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            fail "$description (after ${step_timeout_secs}s: $seen)"
        fi
        sleep 1
    done
    # The figures count only if the processes that gave them are this run's.
    require_all_running "$description"
    echo "ok    $description ($seen)"
}

all_answer() {
    seen=""
    local index height answered=0
    for index in 0 1 2 3; do
        height=$(metric "$index" spq_chain_height)
        seen+="${names[$index]}=${height:-no answer} "
        [ -n "$height" ] && answered=$((answered + 1))
    done
    [ "$answered" -eq 4 ]
}

chain_grows() {
    seen=""
    local index height reached=0
    for index in 0 1 2 3; do
        height=$(metric "$index" spq_chain_height)
        seen+="${names[$index]} height=${height:-?} "
        [ "${height:-0}" -ge "$target_height" ] && reached=$((reached + 1))
    done
    [ "$reached" -eq 4 ]
}

# Every block needed a seal from the miner, the only process that hashes.
miner_sealed() {
    local sent hashes producer_hashes
    sent=$(metric 3 spq_miner_seals_sent_total)
    hashes=$(metric 3 spq_miner_hashes_total)
    producer_hashes=$(metric 0 spq_miner_hashes_total)
    seen="miner seals sent=${sent:-?} hashes=${hashes:-?}, producer-0 hashes=${producer_hashes:-?}"
    [ "${sent:-0}" -ge "$target_height" ] && [ "${producer_hashes:-1}" -eq 0 ]
}

payments_included() {
    local confirmed sent
    confirmed=$(metric 2 spq_wallet_txs_confirmed)
    sent=$(metric 2 spq_wallet_txs_sent_total)
    seen="wallet sent=${sent:-?} confirmed=${confirmed:-?}"
    [ "${confirmed:-0}" -ge "$target_confirmed_payments" ]
}

# Two samples of one producer are not atomic, so the tip is read as (height, hash prefix) and
# compared only when both producers report the same height.
producers_agree() {
    local height_0 height_1 tip_0 tip_1
    height_0=$(metric 0 spq_chain_height)
    tip_0=$(metric 0 spq_chain_tip_hash_prefix)
    height_1=$(metric 1 spq_chain_height)
    tip_1=$(metric 1 spq_chain_tip_hash_prefix)
    seen="producer-0 height=${height_0:-?} tip=${tip_0:-?}, producer-1 height=${height_1:-?} tip=${tip_1:-?}"
    [ -n "$tip_0" ] && [ "$height_0" = "$height_1" ] && [ "$tip_0" = "$tip_1" ]
}

nothing_invalid() {
    seen=""
    local index name value total=0
    for index in 0 1 2 3; do
        for name in spq_signatures_invalid_total \
            'spq_blocks_invalid_total{validation="stateless"}' \
            'spq_blocks_invalid_total{validation="state"}'; do
            value=$(metric "$index" "$name")
            if [ -z "$value" ]; then
                seen="${names[$index]} did not report $name"
                return 1
            fi
            total=$((total + value))
        done
    done
    seen="invalid signatures and blocks on the four processes: $total"
    [ "$total" -eq 0 ]
}

# The second producer's API: the health check passes, and spq_getTip names a tip at the target
# height or above.
api_answers() {
    local health tip height
    health=$(curl --silent --max-time 2 --noproxy '*' --output /dev/null \
        --write-out '%{http_code}' "http://127.0.0.1:$api_port/health" || true)
    tip=$(curl --silent --max-time 2 --noproxy '*' --header 'Content-Type: application/json' \
        --data '{"jsonrpc":"2.0","id":1,"method":"spq_getTip"}' \
        "http://127.0.0.1:$api_port/v0" || true)
    height=$(printf '%s' "$tip" | sed -n 's/.*"height":\([0-9][0-9]*\).*/\1/p')
    seen="health check: HTTP ${health:-no answer}; spq_getTip: ${tip:-no answer}"
    [ "$health" = 200 ] && [ -n "$height" ] && [ "$height" -ge "$target_height" ]
}

step "every process answers on its metrics endpoint" all_answer
step "the chain reaches height $target_height on every process" chain_grows
step "the second producer's API passes its health check and names the tip" api_answers
step "the miner sealed the chain's blocks and the producers hashed nothing" miner_sealed
step "the wallet's payments are included in blocks" payments_included
step "both producers are on the same tip" producers_agree
step "no signature or block was judged invalid" nothing_invalid

rm -rf "$log_dir"
echo "PASS"
