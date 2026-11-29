#!/usr/bin/env bash
# End-to-end check of authorization proofs on the real binaries, for a developer or an agent
# before a commit that touches the prover or the protocol's proof sync. Not run by CI: the flow
# has an in-process test of its own (prover/crates/prover_node/tests/prove_and_sync.rs).
#
# Starts a block producer, a miner that seals its blocks, a wallet and a prover (`spq-prover
# prove`, insecure test proofs unless STANDARD_PROOFS=1) on localhost, in memory. Once the prover has proven two ranges with transactions, it starts a
# node that syncs from the prover alone (`spq-prover sync`), and checks from the metrics
# endpoints that it takes the proven transactions on their proofs, fetched as bodies without
# their authorizations, reaches the producer's tip,
# and that no process judged a signature or a block invalid. Prints one line per step, so a
# failure names the step that failed, and then the last lines of every log. A process of this
# run that exits fails the run at once.
#
#   scripts/verify-prover.sh
#
# Environment: BASE_PORT (default 19400; the script uses BASE_PORT to BASE_PORT+199),
# STEP_TIMEOUT_SECS (how long each step may take, default 120), STANDARD_PROOFS (1: the standard
# proof format, which needs about 13 GB for the prover and 2.2 GB for the syncing node; default
# 0, the insecure test format, 3.4 GB and 0.6 GB), WORKERS (how many proving workers,
# `spq-prover work`, prove the prover's ranges; default 0, the prover proves in its own process.
# Each worker takes the memory of a prover).
set -euo pipefail

base_port=${BASE_PORT:-19400}
step_timeout_secs=${STEP_TIMEOUT_SECS:-120}
range_txs=3
target_ranges=2
num_workers=${WORKERS:-0}
proof_format=(--insecure-test-proofs)
if [ "${STANDARD_PROOFS:-0}" = 1 ]; then
    proof_format=()
fi
# Every wait in this script is bounded by a step timeout, so the processes need no longer.
run_secs=$((step_timeout_secs * 8))

cd "$(dirname "$0")/.."
# Cargo says where it put each binary: the target directory and a build target both move it.
# Compiler messages still go to the terminal.
built() {
    sed -n "s/.*\"executable\":\"\([^\"]*$1\)\".*/\1/p" | tail -n 1
}
node_bin=$(cargo build --release -p starknet-pq-devnet --message-format=json-render-diagnostics \
    | built spq-devnet)
prover_bin=$(cd prover && cargo build --release -p prover_node \
    --message-format=json-render-diagnostics | built spq-prover)
for bin in "$node_bin" "$prover_bin"; do
    if [ ! -x "$bin" ]; then
        echo "FAIL  the build reported no binary (got '$bin')"
        exit 1
    fi
done
log_dir=$(mktemp -d)

pids=()
worker_pids=()
cleanup() {
    kill "${pids[@]}" ${worker_pids[@]+"${worker_pids[@]}"} 2>/dev/null || true
}
trap cleanup EXIT
# An interrupt stops the script; the EXIT trap then stops the processes.
trap 'exit 130' INT
trap 'exit 143' TERM

# Blocks about every second on a development machine, where the miner's one thread computes
# about 9 million SHA-256d hashes a second, with the difficulty adjustment off;
# SLH-BLAKE2s-128s, the scheme the proofs cover, is the binaries' default.
common=(--network 4343 --difficulty 9000000 --fixed-difficulty --block-interval-secs 1
    --funded-accounts 16 --status-secs 2 --run-secs "$run_secs")
names=(producer wallet prover miner syncer)
metrics_ports=("$((base_port + 100))" "$((base_port + 199))" "$((base_port + 198))"
    "$((base_port + 197))" "$((base_port + 101))")

"$node_bin" run --listen "127.0.0.1:$base_port" --producer 1 \
    --metrics-listen "127.0.0.1:${metrics_ports[0]}" "${common[@]}" \
    >"$log_dir/producer.log" 2>&1 &
pids[0]=$!
# A producer does no proof of work: without the miner there are no blocks to prove. It starts
# before the wallet, or the payments sent before the first block would all be in that block
# and make the first range several times the size the check asks for, and as slow to prove.
"$node_bin" miner --listen "127.0.0.1:$((base_port + 97))" --peer "127.0.0.1:$base_port" \
    --metrics-listen "127.0.0.1:${metrics_ports[3]}" "${common[@]}" \
    >"$log_dir/miner.log" 2>&1 &
pids[3]=$!
"$node_bin" wallet --listen "127.0.0.1:$((base_port + 99))" --peer "127.0.0.1:$base_port" \
    --txs-per-block 2 \
    --metrics-listen "127.0.0.1:${metrics_ports[1]}" "${common[@]}" \
    >"$log_dir/wallet.log" 2>&1 &
pids[1]=$!
workers_listen=()
if [ "$num_workers" -gt 0 ]; then
    workers_listen=(--workers-listen "127.0.0.1:$((base_port + 96))")
fi
"$prover_bin" prove --listen "127.0.0.1:$((base_port + 98))" --peer "127.0.0.1:$base_port" \
    ${proof_format[@]+"${proof_format[@]}"} --range-txs "$range_txs" --range-blocks 1024 --depth 2 --chain-proof-depth 2 \
    ${workers_listen[@]+"${workers_listen[@]}"} \
    --metrics-listen "127.0.0.1:${metrics_ports[2]}" "${common[@]}" \
    >"$log_dir/prover.log" 2>&1 &
pids[2]=$!
for ((worker = 0; worker < num_workers; worker++)); do
    "$prover_bin" work --prover "127.0.0.1:$((base_port + 96))" \
        ${proof_format[@]+"${proof_format[@]}"} >"$log_dir/worker-$worker.log" 2>&1 &
    worker_pids+=($!)
done
touch "$log_dir/syncer.log"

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
    for index in "${!pids[@]}"; do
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
    for index in "${!pids[@]}"; do
        height=$(metric "$index" spq_chain_height)
        seen+="${names[$index]}=${height:-no answer} "
        [ -n "$height" ] && answered=$((answered + 1))
    done
    [ "$answered" -eq "${#pids[@]}" ]
}

workers_connected() {
    local connected
    connected=$(metric 2 spq_prover_workers)
    seen="prover workers=${connected:-?}"
    [ "${connected:-0}" -eq "$num_workers" ]
}

# The chain proof is one proof for every proven range: it reaches a height, was combined at
# least once since there are two ranges or more, and no combine failed.
chain_proof_made() {
    local height combined failures
    height=$(metric 2 spq_prover_chain_proof_height)
    combined=$(metric 2 spq_prover_chain_proofs_combined_total)
    failures=$(metric 2 spq_prover_chain_proof_failures_total)
    seen="chain proof height=${height:-?} combines=${combined:-?} failures=${failures:-?}"
    if [ "${failures:-0}" -gt 0 ]; then
        fail "the prover could not extend its chain proof ($seen)"
    fi
    [ "${height:-0}" -ge 1 ] && [ "${combined:-0}" -ge $((target_ranges - 1)) ]
}

# The prover holds the chain proof in place of the proofs of the ranges it covers.
range_proofs_dropped() {
    local dropped
    dropped=$(metric 2 spq_range_proofs_dropped_under_chain_proof_total)
    seen="range proofs dropped under the chain proof=${dropped:-?}"
    [ "${dropped:-0}" -ge "$target_ranges" ]
}

ranges_proven() {
    local ranges txs failures
    ranges=$(metric 2 spq_prover_ranges_proven_total)
    txs=$(metric 2 spq_prover_txs_proven_total)
    failures=$(metric 2 spq_prover_failures_total)
    seen="prover ranges=${ranges:-?} txs=${txs:-?} failures=${failures:-?}"
    if [ "${failures:-0}" -gt 0 ]; then
        fail "the prover could not prove a range ($seen)"
    fi
    [ "${ranges:-0}" -ge "$target_ranges" ] && [ "${txs:-0}" -ge $((target_ranges * range_txs)) ]
}

# Every range closes at the block that brings it to `range_txs` transactions, so the first
# `target_ranges` ranges, which the syncing node's first proof request returns, hold at least
# this many.
proven_txs_floor=$((target_ranges * range_txs))

took_proofs() {
    local proofs authorized bodies chain_proofs
    proofs=$(metric 4 spq_authorization_proofs_verified_total)
    authorized=$(metric 4 spq_txs_authorized_by_proof_total)
    bodies=$(metric 4 'spq_messages_total{message="Bodies",direction="received"}')
    chain_proofs=$(metric 4 spq_chain_proofs_verified_total)
    seen="syncer ranges taken=${proofs:-?} transactions taken on a proof=${authorized:-?}"
    seen+=" bodies replies=${bodies:-?} chain proofs verified=${chain_proofs:-?}"
    # The proven transactions came without authorizations, in `Bodies` replies: at least one,
    # since the requests of consecutive blocks join into one message. And the ranges came on
    # the prover's one chain proof, not each with its own.
    [ "${proofs:-0}" -ge "$target_ranges" ] && [ "${authorized:-0}" -ge "$proven_txs_floor" ] &&
        [ "${bodies:-0}" -ge 1 ] && [ "${chain_proofs:-0}" -ge 1 ]
}

# Two samples of one process are not atomic, so the tip is read as (height, hash prefix) and
# compared only when both report the same height.
syncer_on_the_tip() {
    local height_0 height_4 tip_0 tip_4
    height_0=$(metric 0 spq_chain_height)
    tip_0=$(metric 0 spq_chain_tip_hash_prefix)
    height_4=$(metric 4 spq_chain_height)
    tip_4=$(metric 4 spq_chain_tip_hash_prefix)
    seen="producer height=${height_0:-?} tip=${tip_0:-?}, syncer height=${height_4:-?} tip=${tip_4:-?}"
    [ -n "$tip_0" ] && [ "$height_0" = "$height_4" ] && [ "$tip_0" = "$tip_4" ]
}

nothing_invalid() {
    seen=""
    local index name value total=0
    for index in "${!pids[@]}"; do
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
    seen="invalid signatures and blocks on the five processes: $total"
    [ "$total" -eq 0 ]
}

step "every process answers on its metrics endpoint" all_answer
if [ "$num_workers" -gt 0 ]; then
    step "the prover's $num_workers proving workers are connected" workers_connected
fi
step "the prover proves $target_ranges ranges of $range_txs transactions or more" ranges_proven
step "the prover's chain proof covers those ranges" chain_proof_made
step "the prover dropped the proofs of the ranges under its chain proof" range_proofs_dropped

# From the prover alone: blocks fetched from the producer could come before the proofs.
"$prover_bin" sync --listen "127.0.0.1:$((base_port + 1))" --peer "127.0.0.1:$((base_port + 98))" \
    ${proof_format[@]+"${proof_format[@]}"} --metrics-listen "127.0.0.1:${metrics_ports[4]}" "${common[@]}" \
    >"$log_dir/syncer.log" 2>&1 &
pids+=($!)

step "the syncing node answers on its metrics endpoint" all_answer
step "the syncing node takes the proven transactions on their proofs" took_proofs
step "the syncing node is on the producer's tip" syncer_on_the_tip
step "no signature or block was judged invalid" nothing_invalid

rm -rf "$log_dir"
echo "PASS"
